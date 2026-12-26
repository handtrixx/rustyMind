#!/usr/bin/env python3
"""Isolated smoke test for the in-memory KB backend.

Usage: python3 tests/memory_smoke.py --image rustymind:smoke
The script creates only temporary containers, a network, and a temporary directory.
"""
import argparse
import io
import json
import os
import shutil
import subprocess
import tempfile
import tarfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILS = 0


def ok(condition, name, detail=""):
    global FAILS
    print(("PASS: " if condition else "FAIL: ") + name + ("" if condition or not detail else f" -- {detail}"))
    if not condition:
        FAILS += 1


def run(*args, check=True):
    result = subprocess.run(args, capture_output=True, text=True)
    if check and result.returncode:
        raise RuntimeError(f"command failed: {args}\n{result.stderr[-1000:]}")
    return result


def free_port():
    import socket
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", default="rustymind:smoke")
    args = parser.parse_args()
    name = f"rm-memory-smoke-{os.getpid()}"
    network = name + "-net"
    redis = name + "-redis"
    app = name + "-app"
    work = tempfile.mkdtemp(prefix="rm-memory-smoke-")
    data = os.path.join(work, "data")
    os.makedirs(data)
    users = os.path.join(work, "users.json")
    env_file = os.path.join(work, "app.env")
    token = "admin-test-token"
    with open(users, "w") as handle:
        json.dump({"users": [{"name": "alice", "token": token, "admin": True,
                              "collections": ["acme/kb"], "write_repos": ["acme/kb"],
                              "modules": ["kb-read", "kb-write", "mirror"]}]}, handle)
    os.chmod(users, 0o600)
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    archive_buffer = io.BytesIO()
    with tarfile.open(fileobj=archive_buffer, mode="w:gz") as archive:
        content = b"---\ntitle: Imported\n---\nImported body"
        entry = tarfile.TarInfo("repo-main/kb/imported.md")
        entry.size = len(content)
        archive.addfile(entry, io.BytesIO(content))
    archive_bytes = archive_buffer.getvalue()
    gitea = name + "-gitea"
    gitea_archive = os.path.join(work, "gitea.tar.gz")
    gitea_script = os.path.join(work, "fake_gitea.py")
    with open(gitea_archive, "wb") as handle:
        handle.write(archive_bytes)
    with open(gitea_script, "w") as handle:
        handle.write('''from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
archive = open("/tmp/gitea.tar.gz", "rb").read()
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/api/v1/repos/acme/kb/archive/"):
            self.send_response(200)
            self.send_header("Content-Type", "application/gzip")
            self.send_header("Content-Length", str(len(archive)))
            self.end_headers()
            self.wfile.write(archive)
        else:
            self.send_response(404)
            self.end_headers()
    def log_message(self, *args):
        pass
ThreadingHTTPServer(("0.0.0.0", 18000), Handler).serve_forever()
''')

    env = {
        "KB_STORAGE_BACKEND": "memory",
        "KB_MEMORY_PATH": "/data/kb.snapshot",
        "KB_ENCRYPTION_KEY": "test-key",
        "GIT_REPOS": "acme/kb",
        "GIT_PREFIX": "kb",
        "GIT_REF": "main",
        "GITEA_URL": "http://127.0.0.1:18000",
        "GITEA_TOKEN": "test-token",
        "WRITE_REPOS": "acme/kb",
        "WRITE_GITEA_TOKEN": "",
        "REDIS_URL": f"redis://{redis}:6379/0",
        "USERS_FILE": "/run/users.json",
        "VAULT_DB": "/data/vault.sqlite3",
        "SETTINGS_FILE": "/data/settings.json",
        "ALLOWED_HOSTS": "127.0.0.1,localhost",
        "MODULES": "kb-read,kb-write,mirror",
        "UI_ENABLED": "false",
        "PORT": "8000",
        "POLL_SECONDS": "5",
        "KB_MIRROR_ENABLED": "true",
        "KB_MIRROR_DIR": "/data/export",
        "KB_MIRROR_REMOTE": "",
        "KB_MIRROR_DRY_RUN": "false",
        "VAULTWARDEN_MIRROR_ENABLED": "false",
    }
    with open(env_file, "w") as handle:
        for key, value in env.items():
            handle.write(f"{key}={value}\n")
    os.chmod(env_file, 0o600)

    def http(method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(base + path, data=data, method=method)
        request.add_header("Authorization", "Bearer " + token)
        if data:
            request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                return response.status, json.loads(response.read().decode() or "{}")
        except urllib.error.HTTPError as error:
            raw = error.read().decode(errors="replace")
            try:
                return error.code, json.loads(raw)
            except ValueError:
                return error.code, {"raw": raw}

    def start_app(container):
        run("docker", "run", "-d", "--name", container, "--network", network,
            "-p", f"127.0.0.1:{port}:8000", "--env-file", env_file,
            "-v", f"{data}:/data", "-v", f"{users}:/run/users.json:ro", args.image)
        for _ in range(60):
            try:
                if urllib.request.urlopen(base + "/healthz", timeout=2).status == 200:
                    return
            except Exception:
                time.sleep(1)
        logs = run("docker", "logs", "--tail", "30", container, check=False).stderr
        raise RuntimeError("memory smoke instance did not become healthy:\n" + logs[-1500:])

    try:
        run("docker", "network", "create", network)
        run("docker", "run", "-d", "--name", redis, "--network", network, "redis:8")
        for _ in range(30):
            if run("docker", "exec", redis, "redis-cli", "ping", check=False).stdout.strip() == "PONG":
                break
            time.sleep(1)
        start_app(app)
        run("docker", "run", "-d", "--name", gitea, "--network", f"container:{app}",
            "-v", f"{gitea_archive}:/tmp/gitea.tar.gz:ro",
            "-v", f"{gitea_script}:/tmp/server.py:ro",
            "python:3.12-alpine", "python", "/tmp/server.py")
        time.sleep(1)
        gitea_status = run("docker", "ps", "--filter", f"name={gitea}", "--format", "{{.Status}}").stdout.strip()
        if not gitea_status.startswith("Up"):
            raise RuntimeError("fake Gitea is not running:\n" + run("docker", "logs", gitea, check=False).stderr)
        status, created = http("POST", "/v1/tools/kb_new", {"id": "hello", "title": "Hello", "body": "ordinary body"})
        ok(status == 200 and created.get("ok") is True, "memory kb_new succeeds", (status, created))
        snapshot = os.path.join(data, "kb.snapshot")
        ok(os.path.isfile(snapshot), "accepted write creates the encrypted snapshot immediately")
        raw = open(snapshot, "rb").read() if os.path.isfile(snapshot) else b""
        ok(b"ordinary body" not in raw, "snapshot does not contain plaintext page body")
        status, page = http("POST", "/v1/tools/kb_read_page", {"doc_id": "git:acme/kb:kb/hello.md"})
        text = page.get("text", "") if isinstance(page, dict) else str(page)
        ok(status == 200 and "ordinary body" in text, "memory kb_read_page returns the page", (status, page))
        status, updated = http("POST", "/v1/tools/kb_update", {"id": "hello", "body": "second", "append": True})
        ok(status == 200 and updated.get("ok") is True, "memory kb_update succeeds", (status, updated))
        status, archived = http("POST", "/v1/tools/kb_archive", {"id": "hello"})
        ok(status == 200 and archived.get("archived") is True, "memory kb_archive succeeds", (status, archived))
        status, exported = http("POST", "/v1/tools/kb_mirror", {"repo": "acme/kb"})
        ok(status == 200 and isinstance(exported, list) and exported and exported[0].get("ok") is True, "memory Markdown Git export succeeds", (status, exported))
        export_file = os.path.join(data, "export", "acme_kb.git", "acme", "kb", "kb", "hello.md")
        export_text = open(export_file).read() if os.path.isfile(export_file) else ""
        ok(export_text.startswith("---\ntitle:") and "second" in export_text and "ARCHIVE:" in export_text, "Git export is plaintext Obsidian-compatible Markdown", (export_file, export_text[:500]))
        status, refused = http("POST", "/v1/tools/kb_mirror", {"operation": "import", "repo": "acme/kb", "dry_run": True})
        ok(status == 400 and "dry_run" in str(refused), "import dry_run is refused without a write", (status, refused))
        status, imported = http("POST", "/v1/tools/kb_mirror", {"operation": "import", "repo": "acme/kb"})
        ok(status == 200 and imported.get("imported") == 1, "Gitea Markdown import succeeds", (status, imported))
        status, page = http("POST", "/v1/tools/kb_read_page", {"doc_id": "git:acme/kb:kb/imported.md"})
        text = page.get("text", "") if isinstance(page, dict) else str(page)
        ok(status == 200 and "Imported body" in text, "imported page is readable", (status, page))
        status, again = http("POST", "/v1/tools/kb_mirror", {"operation": "import", "repo": "acme/kb"})
        ok(status == 200 and again.get("skipped") == 1, "re-import is idempotent", (status, again))
        run("docker", "rm", "-f", gitea)
        run("docker", "stop", app)
        run("docker", "rm", app)
        start_app(app)
        status, page = http("POST", "/v1/tools/kb_read_page", {"doc_id": "git:acme/kb:kb/hello.md"})
        text = page.get("text", "") if isinstance(page, dict) else str(page)
        browse_status, browse = http("POST", "/v1/tools/kb_browse", {"collection": "acme/kb"})
        titles = [item.get("title", "") for item in browse.get("pages", [])] if isinstance(browse, dict) else []
        ok(status == 200 and browse_status == 200 and "second" in text and any("ARCHIVE:" in title for title in titles), "restart reloads the encrypted snapshot", (status, page, titles))
    finally:
        for container in (app, redis, gitea):
            run("docker", "rm", "-f", container, check=False)
        run("docker", "network", "rm", network, check=False)
        shutil.rmtree(work, ignore_errors=True)
    print("memory smoke: " + ("ALL PASS" if FAILS == 0 else f"{FAILS} FAILURE(S)"))
    raise SystemExit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
