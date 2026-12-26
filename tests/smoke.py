#!/usr/bin/env python3
"""End-to-end smoke test for rustyMind: boots a throwaway instance and exercises the
vault, auth and CLI flows over real HTTP. No Gitea or embeddings server needed (the
indexer just logs that it cannot reach them; the vault does not depend on it).

    python3 tests/smoke.py [--image IMAGE]      # default: build ./ as rustymind:smoke

Needs Docker. Everything it creates (containers, network, temp dir) is removed again.
Exit code 0 = all checks passed.
"""
import argparse
import base64
import concurrent.futures
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAILS = 0


def ok(cond, name, detail=""):
    global FAILS
    print(("PASS: " if cond else "FAIL: ") + name + ("" if cond or not detail else f" -- {detail}"))
    if not cond:
        FAILS += 1


def sh(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def fp(v):
    return hashlib.sha256(v.encode()).hexdigest()[:12]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default=None)
    args = ap.parse_args()
    image = args.image
    if not image:
        image = "rustymind:smoke"
        print(f"building {image} ...")
        r = sh("docker", "build", "-q", "-t", image, ROOT)
        if r.returncode != 0:
            sys.exit("build failed:\n" + r.stderr[-800:])

    work = tempfile.mkdtemp(prefix="rm-smoke-")
    # A stand-in git host for the dist module: serves one repository archive, like Gitea's
    # /api/v1/repos/<repo>/archive/<ref>.tar.gz (entries prefixed with "<repo>-<ref>/").
    png = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0xFF, 0x00, 0xFE])
    fixtures = {
        "skills/demo/SKILL.md": (b"# demo skill\n", 0o644),
        "skills/demo/run.sh": (b"#!/bin/sh\necho hi\n", 0o755),
        "skills/demo/logo.png": (png, 0o644),
        "skills/demo/huge.bin": (b"x" * 200000, 0o644),
        "rules/agents.md": (b"rules for everyone\n", 0o644),
        "other/private.md": (b"not in any bundle\n", 0o644),
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path, (data, mode) in fixtures.items():
            ti = tarfile.TarInfo("cfg-main/" + path)
            ti.size, ti.mode = len(data), mode
            tf.addfile(ti, io.BytesIO(data))
        link = tarfile.TarInfo("cfg-main/skills/demo/link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tf.addfile(link)
    archive_bytes = buf.getvalue()

    # A second stand-in repository for the agent-config module: rules, host notes, skills.
    cfg_files = {
        "rules/agents.md": b"---\nkind: agents\n---\n\n## Shared\n\nshared rules\n\n## Mac only skip\n\nlinux text\n",
        "hosts/alpha-host.md": b"---\nkind: host\nskip-sections: Mac only\n---\nalpha-host note\n",
        "hosts/beta-host.md": b"beta-host note\n",
        "skills/alpha/SKILL.md": b"---\nname: alpha\ndescription: Use when alpha things come up.\n---\n\n# Alpha\n\nstep one\n",
        "skills/alpha/references/api.md": b"api reference line\n" * 10,
        "skills/alpha/assets/logo.png": png,
        "skills/private/SKILL.md": b"---\nname: private\ndescription: Use when only scribe may know.\naudience: [scribe]\n---\nsecret procedure\n",
        "skills/maconly/SKILL.md": b"---\nname: maconly\ndescription: Use when on a Mac.\nhosts: alpha-host\n---\nmac procedure\n",
        "skills/broken/SKILL.md": b"---\nname: other\ndescription: x\n---\nbody\n",
    }
    cfg_contents = {p_: (d_, hashlib.sha1(d_).hexdigest()) for p_, d_ in cfg_files.items()}  # path -> (bytes, sha), changed by writes
    cfg_puts = []

    def cfg_archive_bytes():
        cbuf = io.BytesIO()
        with tarfile.open(fileobj=cbuf, mode="w:gz") as tf:
            for path, (data, _sha) in cfg_contents.items():
                ti = tarfile.TarInfo("agentcfg-main/" + path)
                ti.size, ti.mode = len(data), 0o644
                tf.addfile(ti, io.BytesIO(data))
        return cbuf.getvalue()
    cfg_down = {"on": False}  # flip to simulate an unreachable configuration repository

    contents = {}  # path -> (bytes, sha) of the stand-in repository acme/kbw
    puts = []  # every PUT the write point made: (path, body, Authorization header)
    contents2, puts2 = {}, []  # the same for a second write repository, acme/kbw2
    repo_stores = {"acme/kbw": (contents, puts), "acme/kbw2": (contents2, puts2), "acme/agentcfg": (cfg_contents, cfg_puts)}
    ref_lock_once = {}  # (repo, path) -> inject one ref conflict without changing file content

    def split_contents(raw_path):
        for repo in repo_stores:
            prefix = f"/api/v1/repos/{repo}/contents/"
            if raw_path.startswith(prefix):
                return repo, raw_path[len(prefix):].split("?")[0]
        return None, None

    class FakeGit(BaseHTTPRequestHandler):
        def _json(self, code, obj):
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_PUT(self):  # noqa: N802
            repo, path = split_contents(self.path)
            if repo is None:
                return self._json(404, {})
            store, log = repo_stores[repo]
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            log.append((path, body, self.headers.get("Authorization", "")))
            old = store.get(path)
            if ref_lock_once.pop((repo, path), False) and old is not None:
                data, _ = old
                store[path] = (data, "external-" + hashlib.sha1(data).hexdigest())
                return self._json(403, {"message": "cannot lock ref refs/heads/main: expected an older sha"})
            if (old is None) != (body.get("sha") is None) or (old and old[1] != body.get("sha")):
                return self._json(403, {"message": "cannot lock ref refs/heads/main: expected an older sha"})
            data = base64.b64decode(body["content"])
            store[path] = (data, hashlib.sha1(data).hexdigest())
            self._json(201 if old is None else 200, {"content": {"path": path}})

        def do_GET(self):  # noqa: N802
            repo, path = split_contents(self.path)
            if repo is not None:
                store = repo_stores[repo][0]
                if path not in store:
                    return self._json(404, {})
                data, sha = store[path]
                return self._json(200, {"content": base64.b64encode(data).decode(), "sha": sha, "encoding": "base64"})
            if self.path.startswith("/api/v1/repos/acme/agentcfg/archive/"):
                if cfg_down["on"]:
                    self.send_response(500)
                    self.end_headers()
                    return
                raw_ = cfg_archive_bytes()
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw_)))
                self.end_headers()
                self.wfile.write(raw_)
            elif self.path.startswith("/api/v1/repos/acme/cfg/archive/"):
                self.send_response(200)
                self.send_header("Content-Length", str(len(archive_bytes)))
                self.end_headers()
                self.wfile.write(archive_bytes)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *a):  # silence
            pass

    fake = ThreadingHTTPServer(("0.0.0.0", 0), FakeGit)
    threading.Thread(target=fake.serve_forever, daemon=True).start()
    fake_port = fake.server_address[1]

    # A stand-in OpenID Connect provider: discovery, authorize, token (PKCE + client secret
    # checked), JWKS. Tokens are RS256, signed with the host's openssl, like a real IdP's.
    if not shutil.which("openssl"):
        sys.exit("the OIDC checks need the openssl command line tool")
    idp_dir = tempfile.mkdtemp(prefix="rm-smoke-idp-")
    idp_key = os.path.join(idp_dir, "key.pem")
    sh("openssl", "genrsa", "-out", idp_key, "2048")
    modulus = sh("openssl", "rsa", "-in", idp_key, "-noout", "-modulus").stdout.strip().split("=")[1]
    b64u = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()  # noqa: E731
    jwk_n = b64u(bytes.fromhex(modulus))
    idp = {"codes": {}, "identity": {}, "tamper": None}

    def make_jwt(claims):
        head = b64u(json.dumps({"alg": "RS256", "kid": "k1", "typ": "JWT"}).encode())
        body = b64u(json.dumps(claims).encode())
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", idp_key], input=f"{head}.{body}".encode(), capture_output=True).stdout
        return f"{head}.{body}.{b64u(sig)}"

    class FakeIdp(BaseHTTPRequestHandler):
        issuer = ""

        def _send(self, code, obj=None, headers=None):
            raw = json.dumps(obj if obj is not None else {}).encode()
            self.send_response(code)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):  # noqa: N802
            u = urllib.parse.urlparse(self.path)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            if u.path.endswith("/.well-known/openid-configuration"):
                return self._send(200, {"issuer": FakeIdp.issuer, "authorization_endpoint": FakeIdp.issuer + "/auth",
                                        "token_endpoint": FakeIdp.issuer + "/token", "jwks_uri": FakeIdp.issuer + "/certs"})
            if u.path.endswith("/certs"):
                return self._send(200, {"keys": [{"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig", "n": jwk_n, "e": "AQAB"}]})
            if u.path.endswith("/auth"):
                code = "code-" + hashlib.sha256(os.urandom(8)).hexdigest()[:16]
                idp["codes"][code] = {"challenge": q["code_challenge"], "method": q["code_challenge_method"], "nonce": q["nonce"],
                                      "client_id": q["client_id"], "redirect_uri": q["redirect_uri"], "prompt": q.get("prompt"), "max_age": q.get("max_age")}
                state = q["state"] if idp["tamper"] != "state" else "forged"
                return self._send(302, headers={"Location": f"{q['redirect_uri']}?code={code}&state={state}"})
            self._send(404)

        def do_POST(self):  # noqa: N802
            form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()).items()}
            entry = idp["codes"].pop(form.get("code", ""), None)
            if not self.path.endswith("/token") or not entry or form.get("client_secret") != "idp-secret" or form.get("client_id") != entry["client_id"] \
                    or form.get("redirect_uri") != entry["redirect_uri"] or b64u(hashlib.sha256(form.get("code_verifier", "").encode()).digest()) != entry["challenge"]:
                return self._send(400, {"error": "invalid_grant"})
            now = int(time.time())
            ident = dict(idp["identity"])
            claims = {"iss": FakeIdp.issuer, "aud": "rustymind", "sub": ident.get("sub", "nobody"), "iat": now, "exp": now + 300,
                      "auth_time": now, "nonce": entry["nonce"], "amr": ident.get("amr", ["pwd", "otp"])}
            if "email" in ident:
                claims["email"], claims["email_verified"] = ident["email"], ident.get("email_verified", True)
            if idp["tamper"] == "nonce":
                claims["nonce"] = "someone-elses"
            if idp["tamper"] == "aud":
                claims["aud"] = "another-client"
            if idp["tamper"] == "expired":
                claims["exp"] = now - 3600
            self._send(200, {"id_token": make_jwt(claims), "access_token": "unused", "token_type": "Bearer"})

        def log_message(self, *a):  # silence
            pass

    idp_server = ThreadingHTTPServer(("0.0.0.0", 0), FakeIdp)
    threading.Thread(target=idp_server.serve_forever, daemon=True).start()
    idp_port = idp_server.server_address[1]
    FakeIdp.issuer = f"http://host.docker.internal:{idp_port}/realms/main"
    name = f"rm-smoke-{os.getpid()}"
    net = name + "-net"
    admin = "admin-" + hashlib.sha256(os.urandom(8)).hexdigest()
    bob = "bob-" + hashlib.sha256(os.urandom(8)).hexdigest()
    reader = "reader-" + hashlib.sha256(os.urandom(8)).hexdigest()
    syncer = "syncer-" + hashlib.sha256(os.urandom(8)).hexdigest()
    scribe = "scribe-" + hashlib.sha256(os.urandom(8)).hexdigest()
    dual = "dual-" + hashlib.sha256(os.urandom(8)).hexdigest()
    try:
        os.makedirs(os.path.join(work, "data"), mode=0o777)
        os.chmod(os.path.join(work, "data"), 0o777)
        users = os.path.join(work, "users.json")
        json.dump({"users": [
            {"name": "admin", "token": admin, "admin": True, "oidc": ["sub:admin-sub"]},
            {"name": "bob", "token": bob, "oidc": ["email:Bob@Example.com"]},
            {"name": "reader", "token": reader, "modules": ["kb-read"]},
            {"name": "syncer", "token": syncer, "modules": ["dist"], "bundles": ["skills"]},
            {"name": "scribe", "token": scribe, "write_repos": ["acme/kbw"]},
            {"name": "dual", "token": dual, "write_repos": ["acme/kbw", "acme/kbw2"]},
        ]}, open(users, "w"))
        os.chmod(users, 0o666)
        sh("docker", "network", "create", net)
        sh("docker", "run", "-d", "--name", name + "-redis", "--network", net, "--network-alias", "redis", "redis:8")
        r = sh("docker", "run", "-d", "--name", name, "--network", net, "-p", "127.0.0.1::8000",
               "--add-host", "host.docker.internal:host-gateway",
               "-e", f"GITEA_URL=http://host.docker.internal:{fake_port}",
               "-e", "DIST_BUNDLES=skills=acme/cfg:skills,rules=acme/cfg:rules,whole=acme/cfg",
               "-e", "AGENT_CONFIG_REPO=acme/agentcfg", "-e", "DIST_MAX_FILE_BYTES=100000", "-e", "DIST_MAX_BUNDLE_BYTES=1000000",
               "-e", "WRITE_GITEA_TOKEN=writer-token", "-e", "WRITE_REPOS=acme/kbw,acme/kbw2",
               "-e", f"OIDC_ISSUER={FakeIdp.issuer}", "-e", "OIDC_ALLOW_INSECURE_ISSUER=true", "-e", "OIDC_CLIENT_ID=rustymind",
               "-e", "OIDC_CLIENT_SECRET=idp-secret", "-e", "OIDC_REDIRECT_URL=http://127.0.0.1/auth/callback",
               "-e", "OIDC_REQUIRE_AMR=otp,mfa", "-e", "OIDC_STEPUP_SECONDS=4", "-e", "SESSION_SECRET=smoke-session-secret-0123456789",
               "-e", "AUTH_FAIL_LIMIT=40", "-e", "AUTH_FAIL_WINDOW_SECONDS=300",
               "-e", "GITEA_TOKEN=dummy", "-e", "GIT_REPOS=acme/none", "-e", "EMBED_URL=http://127.0.0.1:1/v1/embeddings",
               "-e", "REDIS_URL=redis://redis:6379/0", "-e", "USERS_FILE=/run/users.json",
               "-e", "VAULT_DB=/data/vault.sqlite3", "-e", "ALLOWED_HOSTS=127.0.0.1,localhost",
               "-e", "POLL_SECONDS=3600", "--user", f"{os.getuid()}:{os.getgid()}",
               "-v", f"{users}:/run/users.json", "-v", f"{work}/data:/data", image)
        if r.returncode != 0:
            sys.exit("start failed: " + r.stderr)
        port = sh("docker", "port", name, "8000/tcp").stdout.strip().split(":")[-1]
        base = f"http://127.0.0.1:{port}"
        for _ in range(60):
            try:
                if urllib.request.urlopen(base + "/healthz", timeout=2).status == 200:
                    break
            except Exception:  # noqa: BLE001
                time.sleep(1)
        else:
            sys.exit("instance did not become healthy:\n" + sh("docker", "logs", "--tail", "20", name).stderr[-800:])

        def http(method, path, token=admin, body=None):
            data = json.dumps(body).encode() if body is not None else None
            req = urllib.request.Request(base + path, data=data, method=method)
            if token:
                req.add_header("Authorization", "Bearer " + token)
            if data:
                req.add_header("Content-Type", "application/json")
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    return resp.status, json.loads(resp.read().decode() or "{}")
            except urllib.error.HTTPError as e:
                raw = e.read().decode(errors="replace")
                try:
                    return e.code, json.loads(raw)
                except ValueError:
                    return e.code, {"raw": raw}

        print("-- auth")
        ok(http("GET", "/v1/vault/entries", token=None)[0] == 401, "no token is rejected (401)")
        ok(http("GET", "/v1/vault/entries", token="wrong")[0] == 401, "wrong token is rejected (401)")
        ok(http("GET", "/v1/vault/entries")[0] == 200, "admin token is accepted")

        print("-- vault: values, versions, restore")
        st, r = http("POST", "/v1/vault/entry", body={"namespace": "app", "key": "DB_PASSWORD", "value": "one",
                                                     "meta": {"tags": ["db"], "note": "rotate yearly"}})
        ok(st == 200 and r.get("version") == 1, "put -> version 1", r)
        ok(http("POST", "/v1/vault/entry", body={"namespace": "app", "key": "DB_PASSWORD", "value": "one"})[1].get("version") == 1,
           "identical put is a no-op")
        st, r = http("POST", "/v1/vault/entry", body={"namespace": "app", "key": "DB_PASSWORD", "value": "two"})
        ok(r.get("version") == 2, "changed value -> version 2", r)
        st, r = http("GET", "/v1/vault/entries?ns=app")
        e = r["entries"][0]
        ok(e["value"] == "two" and e["fp"] == fp("two") and e["meta"]["tags"] == ["db"], "fetch returns value, fingerprint and kept meta", e)
        st, r = http("GET", "/v1/vault/history?ns=app&key=DB_PASSWORD")
        ok([v["version"] for v in r["versions"]] == [2, 1] and "one" not in json.dumps(r), "history lists versions, never values")
        st, r = http("POST", "/v1/vault/restore", body={"namespace": "app", "key": "DB_PASSWORD", "version": 1})
        ok(st == 200 and r["version"] == 3, "restore makes version 1 current as version 3", r)
        ok(http("GET", "/v1/vault/entries?ns=app")[1]["entries"][0]["value"] == "one", "restored value is live")

        print("-- vault: isolation and strict fetch")
        ok(http("GET", "/v1/vault/entries?ns=app", token=bob)[0] == 403, "another user cannot read the namespace")
        ok(http("GET", "/v1/vault/entries?ns=does-not-exist")[0] == 403, "unknown namespace is a hard 403, not an empty list")
        http("POST", "/mcp-none", body={})  # unrelated path must not crash the service
        st, _ = http("POST", "/v1/vault/entry", body={"namespace": "app", "key": "X", "value": "v", "meta": {"kind": "weird"}})
        ok(st == 400, "invalid metadata is rejected (400)")

        print("-- rmvault: fetch -> compose env file, diff-env, files")
        rmv_bin = os.path.join(work, "rmvault")
        sh("docker", "cp", f"{name}:/usr/local/bin/rmvault", rmv_bin)
        os.chmod(rmv_bin, 0o755)
        env = dict(os.environ, RUSTYMIND_URL=base, RUSTYMIND_TOKEN=admin)

        def rmv(*a, stdin=None):
            r = subprocess.run([rmv_bin, *a], input=stdin, capture_output=True, env=env, timeout=60)
            return r.returncode, r.stdout, r.stderr.decode(errors="replace")

        nasty = {"PW_DOLLAR": "pa$$word$HOME", "PW_QUOTE": 'it\'s "q"', "PW_PEM": "-----BEGIN-----\nAAAA\n-----END-----\n"}
        for k, v in nasty.items():
            http("POST", "/v1/vault/entry", body={"namespace": "proj", "key": k, "value": v})
        envfile = os.path.join(work, "proj.env")
        code, out, err = rmv("fetch", "--ns", "proj", "--env-out", envfile)
        ok(code == 0 and stat.S_IMODE(os.stat(envfile).st_mode) == 0o600, "fetch writes a 0600 env file", err)
        code, out, _ = rmv("diff-env", "--ns", "proj", "--env-file", envfile)
        ok(code == 0 and b"0 different" in out, "diff-env: the fetched file matches the vault")
        text = open(envfile).read().replace("PW_DOLLAR=", "PW_DOLLAR=\"x\"#")
        open(envfile, "w").write(text)
        code, out, _ = rmv("diff-env", "--ns", "proj", "--env-file", envfile)
        ok(code == 3 and b"DIFFERS" in out and b"pa$$word" not in out, "diff-env: a changed file exits 3 and names keys, not values")
        pem = b"-----BEGIN KEY-----\nAAAA\n-----END KEY-----\n"
        code, out, _ = rmv("put", "proj", "tls-key", "--file", "tls.key", "--mode", "0640", stdin=pem)
        fdir = os.path.join(work, "files")
        code, out, err = rmv("fetch", "--ns", "proj", "--prefix", "tls-", "--files-dir", fdir)
        p = os.path.join(fdir, "tls.key")
        ok(code == 0 and os.path.exists(p) and open(p, "rb").read() == pem and stat.S_IMODE(os.stat(p).st_mode) == 0o640,
           "file entries are materialised byte-exact with their mode", (out, err))
        code, out, _ = rmv("fetch", "--ns", "nope", "--env-out", os.path.join(work, "none.env"))
        ok(code != 0 and not os.path.exists(os.path.join(work, "none.env")), "fetch of an unreadable namespace writes nothing")

        def mcp(path, token, method, params=None):
            body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
            req = urllib.request.Request(base + path, data=json.dumps(body).encode(), method="POST", headers={
                "Authorization": "Bearer " + token, "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream"})
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    return resp.status, json.loads(resp.read().decode())
            except urllib.error.HTTPError as e:
                return e.code, {}

        def tool_names(path, token):
            st, r = mcp(path, token, "tools/list")
            return sorted(t["name"] for t in r.get("result", {}).get("tools", []))

        def call(path, token, name, args=None):
            st, r = mcp(path, token, "tools/call", {"name": name, "arguments": args or {}})
            res = r.get("result", {})
            text = (res.get("content") or [{}])[0].get("text", "{}")
            try:
                return json.loads(text)
            except ValueError:
                return {"raw": text}

        print("-- resilience: a dropped Redis connection is replaced")
        st, r = http("POST", "/v1/tools/semantic_status", body={})
        ok(st == 200 and "documents" in r, "the index answers before the connection is dropped", st)
        sh("docker", "exec", name + "-redis", "redis-cli", "CLIENT", "KILL", "TYPE", "normal")
        st, r = http("POST", "/v1/tools/semantic_status", body={})
        ok(st == 200 and "documents" in r, "after the server kills every client connection the next call reconnects instead of failing", (st, r))
        st, r = http("POST", "/v1/tools/semantic_status", body={})
        ok(st == 200 and "documents" in r, "...and keeps working")

        print("-- modules: what each consumer sees")
        st, r = http("GET", "/v1/modules")
        mods = {m["name"]: m for m in r.get("modules", [])}
        ok(sorted(mods) == ["admin", "agent-config", "agent-config-write", "dist", "kb-read", "kb-write", "mirror", "vault"] and all(m["enabled"] for m in mods.values()),
           "eight modules, all enabled", sorted(mods))
        all_admin = tool_names("/mcp", admin)
        ok(len(all_admin) == 46, "admin sees all 46 tools on /mcp", len(all_admin))
        bob_tools = tool_names("/mcp", bob)
        ok("vault_get" in bob_tools and "semantic_search" in bob_tools and not any(t.startswith(("admin_", "kb_mirror", "vault_mirror", "vault_rewrap")) for t in bob_tools),
           "a normal user sees kb + vault but no admin/mirror tools", bob_tools)
        reader_tools = tool_names("/mcp", reader)
        ok(reader_tools and all(t in ("semantic_search", "list_memories", "kb_read_page", "kb_browse", "kb_grep", "semantic_status", "kb_cleanup_report") for t in reader_tools),
           "a user limited to kb-read sees only kb-read tools", reader_tools)
        ok(tool_names("/mcp/vault", admin) == sorted(["vault_put", "vault_get", "vault_list", "vault_delete", "vault_history", "vault_restore", "vault_grant", "vault_revoke"]),
           "/mcp/vault serves only the vault module")
        ok(all(t in ("semantic_search", "list_memories", "kb_read_page", "kb_browse", "kb_grep", "semantic_status", "kb_cleanup_report") for t in tool_names("/mcp/kb-read", admin)),
           "/mcp/kb-read serves only kb-read tools")
        ok(mcp("/mcp/not-a-module", admin, "tools/list")[0] == 404, "an unknown module endpoint is a 404")

        print("-- modules: enforced on the call, not only hidden")
        r1 = call("/mcp", reader, "vault_get", {"namespace": "app", "key": "DB_PASSWORD"})
        ok("may not use the vault module" in json.dumps(r1), "kb-read user cannot call a vault tool over MCP", r1)
        r2 = call("/mcp/kb-read", admin, "vault_get", {"namespace": "app", "key": "DB_PASSWORD"})
        ok("not served on this endpoint" in json.dumps(r2), "a vault tool is refused on the kb-read endpoint", r2)
        r3 = call("/mcp", bob, "admin_users")
        ok("may not use the admin module" in json.dumps(r3), "non-admin cannot call admin tools", r3)
        st, r = http("POST", "/v1/vault/entry", token=reader, body={"namespace": "reader", "key": "k", "value": "v"})
        ok(st == 403, "the vault REST routes obey the same gate (403 for a kb-read user)", (st, r))

        print("-- REST door: same tools, same answers")
        st, r = http("GET", "/v1/tools")
        ok(st == 200 and len(r["tools"]) == 46 and all("input_schema" in t or "inputSchema" in t for t in r["tools"]), "GET /v1/tools lists tools with schemas", st)
        st, r = http("GET", "/v1/tools?module=vault", token=bob)
        ok(st == 200 and all(t["module"] == "vault" for t in r["tools"]) and len(r["tools"]) == 8, "?module= filters, per user")
        st, r = http("POST", "/v1/tools/vault_put", body={"namespace": "rest", "key": "K", "value": "rest-value"})
        ok(st == 200 and r.get("ok") is True, "POST /v1/tools/vault_put", (st, r))
        via_mcp = call("/mcp", admin, "vault_get", {"namespace": "rest", "key": "K"})
        st, via_rest = http("POST", "/v1/tools/vault_get", body={"namespace": "rest", "key": "K"})
        ok(st == 200 and via_rest == via_mcp and via_rest["value"] == "rest-value", "REST and MCP return the same answer")
        ok(http("POST", "/v1/tools/does_not_exist", body={})[0] == 404, "unknown tool is 404")
        ok(http("POST", "/v1/tools/vault_put", body={"namespace": "rest"})[0] == 400, "bad arguments are 400")
        ok(http("POST", "/v1/tools/admin_users", token=bob, body={})[0] == 403, "a hidden tool is 403 over REST")
        ok(http("POST", "/v1/tools/vault_get", token="wrong", body={})[0] == 401, "bad token is 401")
        st, r = http("POST", "/v1/tools/kb_grep", body={"pattern": "anything"})
        ok(st == 200 and r.get("matches") == [] and r.get("pages_searched") == 0, "kb_grep works (empty index here)", (st, r))
        st, r = http("POST", "/v1/tools/kb_grep", body={"pattern": "(unclosed"})
        ok(st == 400 and "invalid pattern" in json.dumps(r), "kb_grep rejects an invalid pattern")

        print("-- admin module: users and tokens without editing files")
        st, r = http("POST", "/v1/tools/admin_users", body={})
        ok(st == 200 and r["writable"] is True and {u["name"] for u in r["users"]} == {"admin", "bob", "reader", "syncer", "scribe", "dual"}, "admin_users lists users, registry writable", (st, r))
        ok("token" not in json.dumps(r["users"]) or all("token_fp" in u for u in r["users"]), "listing has fingerprints, no tokens")
        st, r = http("POST", "/v1/tools/admin_user_set", body={"name": "ci-bot", "modules": ["vault"], "collections": ["acme/kb-main"]})
        ci = r.get("token", "")
        ok(st == 200 and r.get("created") is True and len(ci) == 64, "create a user: token returned once", (st, {k: v for k, v in r.items() if k != "token"}))
        ok(tool_names("/mcp", ci) == sorted(["vault_put", "vault_get", "vault_list", "vault_delete", "vault_history", "vault_restore", "vault_grant", "vault_revoke"]),
           "the new user works at once, limited to the vault module")
        st, r = http("POST", "/v1/tools/admin_user_set", body={"name": "ci-bot", "modules": ["vault", "kb-read"]})
        ok(st == 200 and r.get("created") is False and "token" not in r, "update scopes: no new token")
        ok("semantic_search" in tool_names("/mcp", ci), "the scope change applies immediately")
        ok(http("POST", "/v1/tools/admin_user_set", body={"name": "ci-bot", "modules": ["valt"]})[0] == 400, "a module typo is rejected")
        ok(http("POST", "/v1/tools/admin_user_set", body={"name": "admin", "admin": False})[0] == 400, "the last admin cannot be demoted")
        http("POST", "/v1/vault/entry", token=ci, body={"key": "mine", "value": "ci-secret"})
        st, r = http("POST", "/v1/tools/admin_user_rotate", body={"name": "ci-bot"})
        ci2 = r.get("token", "")
        ok(st == 200 and ci2 and ci2 != ci and "ci-bot" in json.dumps(r["namespaces_rewrapped"]), "rotate: new token, namespaces rewrapped", (st, {k: v for k, v in r.items() if k != "token"}))
        ok(http("GET", "/v1/vault/entries?ns=ci-bot", token=ci)[0] == 401, "the old token is rejected")
        st, r = http("POST", "/v1/tools/admin_user_set", body={"name": "empty-vault", "modules": ["kb-read"]})
        ev = r.get("token", "")
        st, r = http("POST", "/v1/tools/admin_user_rotate", body={"name": "empty-vault"})
        ok(st == 200 and r.get("token") and r["token"] != ev and r.get("namespaces_rewrapped") == [], "rotating a user with an empty vault works (nothing to re-wrap)", (st, {k: v for k, v in r.items() if k != "token"}))
        ok(http("GET", "/v1/me", token=ev)[0] == 401 and http("GET", "/v1/me", token=r.get("token", ""))[0] == 200, "...and only the new token authenticates")
        http("POST", "/v1/tools/admin_user_delete", body={"name": "empty-vault"})
        st, r = http("GET", "/v1/vault/entries?ns=ci-bot", token=ci2)
        ok(st == 200 and r["entries"][0]["value"] == "ci-secret", "the secret survived the rotation")
        st, r = http("POST", "/v1/tools/admin_user_delete", body={"name": "ci-bot"})
        ok(st == 200 and r.get("deleted") is True and "ci-bot" in r.get("namespaces_taken_over", []), "delete: the admin takes over the namespace", (st, r))
        st, r = http("GET", "/v1/vault/entries?ns=ci-bot")
        ok(st == 200 and r["entries"][0]["value"] == "ci-secret", "the admin can still read the removed user's secret")
        ok(http("GET", "/v1/vault/entries?ns=ci-bot", token=ci2)[0] == 401, "the removed user is locked out")
        ok(http("POST", "/v1/tools/admin_user_delete", body={"name": "admin"})[0] == 400, "you cannot remove yourself")
        st, r = http("POST", "/v1/tools/admin_audit", body={"limit": 200})
        actions = {x["action"] for x in r.get("rows", [])}
        ok({"user-create", "user-update", "user-rotate", "user-delete"} <= actions, "the audit log recorded every user change", sorted(actions))
        flat = json.dumps(r)
        ok("secret" not in flat.lower().replace("secret-", "") or "ci-secret" not in flat, "the audit log never holds values")
        st, r = http("POST", "/v1/tools/admin_config", body={})
        cfgv = {v["name"]: v for v in r.get("variables", [])}
        ok(cfgv.get("GITEA_TOKEN", {}).get("secret") and cfgv["GITEA_TOKEN"]["value"] == "(set)" and "dummy" not in json.dumps(r), "admin_config masks secrets", cfgv.get("GITEA_TOKEN"))
        ok(cfgv.get("MODULES", {}).get("value") == "kb-read,kb-write,vault,dist,agent-config,agent-config-write,mirror,admin", "admin_config shows the effective modules")

        print("-- CLI parity: every feature from a shell")
        ctl_bin = os.path.join(work, "rmctl")
        sh("docker", "cp", f"{name}:/usr/local/bin/rmctl", ctl_bin)
        os.chmod(ctl_bin, 0o755)

        def ctl(*a, token=admin, stdin=None):
            r = subprocess.run([ctl_bin, *a], input=stdin, capture_output=True, env=dict(os.environ, RUSTYMIND_URL=base, RUSTYMIND_TOKEN=token), timeout=60)
            return r.returncode, r.stdout.decode(), r.stderr.decode(errors="replace")

        code, out, _ = ctl("me")
        ok(code == 0 and json.loads(out)["name"] == "admin" and json.loads(out)["admin"] is True, "rmctl me")
        code, out, _ = ctl("modules")
        ok(code == 0 and all(m in out for m in ("kb-read", "kb-write", "vault", "dist", "mirror", "admin")), "rmctl modules lists the six modules", out)
        code, out, _ = ctl("tools", "--module", "vault")
        ok(code == 0 and sorted(out.split()) == sorted(["vault_put", "vault_get", "vault_list", "vault_delete", "vault_history", "vault_restore", "vault_grant", "vault_revoke"]), "rmctl tools --module vault")
        code, out, _ = ctl("call", "vault_put", "--arg", "namespace=cli", "--arg", "key=K", "--arg", "value=cli-value")
        ok(code == 0 and json.loads(out)["ok"] is True, "rmctl call: any tool, --arg key=value", out)
        code, out, _ = ctl("call", "vault_get", "--json", '{"namespace": "cli", "key": "K"}', "--module", "vault")
        ok(code == 0 and json.loads(out)["value"] == "cli-value", "rmctl call --json over a module endpoint", out)
        code, out, _ = ctl("call", "vault_get", stdin=b'{"namespace": "cli", "key": "K"}')
        ok(code == 0 and json.loads(out)["value"] == "cli-value", "rmctl call reads its arguments from stdin")
        code, out, err = ctl("call", "vault_get", "--json", '{"namespace": "cli", "key": "K"}', "--module", "kb-read")
        ok(code != 0 and "not served on this endpoint" in out, "rmctl call: a tool outside the endpoint's module fails", out)
        code, out, _ = ctl("vault", "history", "cli", "K")
        ok(code == 0 and "current" in out, "rmctl vault history")
        ctl("vault", "put", "cli", "K", stdin=b"second")
        code, out, _ = ctl("vault", "restore", "cli", "K", "1")
        ok(code == 0 and json.loads(out)["restored"] == 1, "rmctl vault restore")
        code, out, _ = ctl("grep", "anything")
        ok(code == 0, "rmctl grep")
        code, out, err = ctl("users", "set", "cli-bot", "--modules", "vault,kb-read", "--collections", "acme/kb-main")
        tok = out.strip()
        ok(code == 0 and len(tok) == 64 and "token issued once" in err, "rmctl users set: the token goes to stdout only", (out[:8], err))
        code, out, _ = ctl("users")
        ok("cli-bot" in out and tok not in out, "rmctl users lists fingerprints, never tokens")
        code, out, _ = ctl("me", token=tok)
        ok(code == 0 and sorted(json.loads(out)["modules"]) == ["kb-read", "vault"], "the new user's token works and carries its modules")
        code, out, err = ctl("users", "rotate", "cli-bot")
        tok2 = out.strip()
        ok(code == 0 and len(tok2) == 64 and tok2 != tok and ctl("me", token=tok)[0] != 0 and ctl("me", token=tok2)[0] == 0, "rmctl users rotate: new token works, old is rejected")
        code, out, _ = ctl("audit", "--action", "user-create")
        ok(code == 0 and "cli-bot" in out, "rmctl audit filters by action")
        code, out, _ = ctl("config")
        ok(code == 0 and "MODULES" in out and "(set)" in out and "dummy" not in out, "rmctl config masks secrets")
        code, out, _ = ctl("users", "delete", "cli-bot")
        ok(code == 0 and json.loads(out)["deleted"] is True, "rmctl users delete")
        code, out, err = ctl("users", "delete", "admin")
        ok(code != 0 and "refusing to remove the user you are authenticated as" in err, "rmctl exits non-zero when a tool reports an error (cannot delete yourself)", (code, out, err))

        print("-- dist: file bundles (skills, rules, config templates) from git")
        st, r = http("POST", "/v1/tools/dist_list", body={})
        by = {b["name"]: b for b in r.get("bundles", [])}
        ok(st == 200 and sorted(by) == ["rules", "skills", "whole"], "dist_list shows the configured bundles", r)
        ok(by["skills"]["files"] == 3 and by["skills"]["skipped"] == 2, "skills: 3 files served, the link and the oversize file are skipped", by["skills"])
        st, m = http("POST", "/v1/tools/dist_manifest", body={"bundle": "skills"})
        files = {f["path"]: f for f in m.get("files", [])}
        ok(sorted(files) == ["demo/SKILL.md", "demo/logo.png", "demo/run.sh"], "manifest paths are relative to the bundle", sorted(files))
        ok(files["demo/run.sh"]["mode"] == "0755" and files["demo/SKILL.md"]["mode"] == "0644", "the executable bit survives, nothing else does")
        ok(files["demo/logo.png"]["sha256"] == hashlib.sha256(png).hexdigest(), "manifest sha256 is of the raw bytes")
        reasons = {k["path"]: k["reason"] for k in m.get("skipped", [])}
        ok("link" in reasons.get("demo/link", "") and "DIST_MAX_FILE_BYTES" in reasons.get("demo/huge.bin", ""), "skipped files are listed with the reason", reasons)
        st, g = http("POST", "/v1/tools/dist_get", body={"bundle": "skills", "path": "demo/logo.png"})
        ok(st == 200 and g["encoding"] == "base64" and base64.b64decode(g["content"]) == png, "a binary file comes back as base64, byte-identical")
        st, g = http("POST", "/v1/tools/dist_get", body={"bundle": "skills", "path": "demo/SKILL.md"})
        ok(g["encoding"] == "utf8" and g["content"] == "# demo skill\n", "a text file comes back as utf8")
        ok(http("POST", "/v1/tools/dist_get", body={"bundle": "skills", "path": "demo/huge.bin"})[0] == 400, "a skipped file cannot be fetched")
        ok(http("POST", "/v1/tools/dist_get", body={"bundle": "skills", "path": "../other/private.md"})[0] == 400, "a path outside the bundle is not a file of it")
        ok(http("POST", "/v1/tools/dist_manifest", body={"bundle": "nope"})[0] == 400, "an unknown bundle is refused")
        st, wm = http("POST", "/v1/tools/dist_manifest", body={"bundle": "whole"})
        ok("other/private.md" in {f["path"] for f in wm.get("files", [])}, "a bundle without a path is the whole repository")
        # per-user bundles
        ok(http("POST", "/v1/tools/dist_manifest", token=syncer, body={"bundle": "skills"})[0] == 200, "a user granted 'skills' can read it")
        st, r = http("POST", "/v1/tools/dist_manifest", token=syncer, body={"bundle": "rules"})
        ok(st == 403 and "no access to bundle" in json.dumps(r), "...and gets a 403 for a bundle that was not granted", (st, r))
        st, r = http("POST", "/v1/tools/dist_list", token=syncer, body={})
        ok([b["name"] for b in r.get("bundles", [])] == ["skills"], "dist_list only shows granted bundles", r)
        ok(http("POST", "/v1/tools/vault_list", token=syncer, body={})[0] == 403, "a dist-only user cannot use the vault")
        # rmctl sync
        target = os.path.join(work, "synced")
        code, out, err = ctl("sync", "skills", "--to", target, "--dry-run")
        ok(code == 0 and "would update demo/run.sh" in out and not os.path.exists(os.path.join(target, "demo", "run.sh")), "rmctl sync --dry-run writes nothing", out + err)
        code, out, err = ctl("sync", "skills", "--to", target)
        ok(code == 0 and "3 updated" in out, "rmctl sync materialises the bundle", out + err)
        got = lambda n: open(os.path.join(target, n), "rb").read()
        ok(got("demo/logo.png") == png and got("demo/SKILL.md") == b"# demo skill\n", "synced files are byte-identical")
        ok(os.stat(os.path.join(target, "demo", "run.sh")).st_mode & 0o111 != 0 and os.stat(os.path.join(target, "demo", "SKILL.md")).st_mode & 0o111 == 0, "synced file modes match the manifest")
        ok(not os.path.exists(os.path.join(target, "demo", "link")) and not os.path.exists(os.path.join(target, "demo", "huge.bin")), "skipped files are not written")
        code, out, _ = ctl("sync", "skills", "--to", target)
        ok(code == 0 and "0 updated, 3 unchanged" in out, "a second sync changes nothing")
        open(os.path.join(target, "demo", "SKILL.md"), "w").write("locally edited\n")
        code, out, _ = ctl("sync", "skills", "--to", target)
        ok(code == 0 and "1 updated" in out and got("demo/SKILL.md") == b"# demo skill\n", "a locally changed file is restored from the bundle")
        code, out, err = ctl("sync", "rules", "--to", os.path.join(work, "no"), token=syncer)
        ok(code != 0 and not os.path.exists(os.path.join(work, "no", "agents.md")), "rmctl sync of a bundle you were not granted fails and writes nothing", out + err)
        code, out, _ = ctl("bundles")
        ok(code == 0 and "skills" in out and "rules" in out, "rmctl bundles lists them")
        # admin can grant bundles; unknown names are refused
        st, r = http("POST", "/v1/tools/admin_user_set", body={"name": "syncer", "bundles": ["skills", "rules"]})
        ok(st == 200 and http("POST", "/v1/tools/dist_manifest", token=syncer, body={"bundle": "rules"})[0] == 200, "an admin can change a user's bundles")
        st, r = http("POST", "/v1/tools/admin_user_set", body={"name": "syncer", "bundles": ["typo"]})
        ok(st == 400 and "unknown bundle" in json.dumps(r), "a bundle name that is not configured is refused", r)
        http("POST", "/v1/tools/admin_user_set", body={"name": "syncer", "bundles": ["skills"]})

        print("-- kb write point: one commit per change, the user in a trailer")
        st, r = http("POST", "/v1/tools/kb_new", token=scribe, body={"id": "smoke-page", "title": "Smoke page", "body": "first line\n", "tags": "smoke"})
        ok(st == 200 and r.get("ok") is True and r.get("path") == "kb/smoke-page.md", "kb_new commits the page", (st, r))
        path, body, auth = puts[-1] if puts else (None, {}, "")
        ok(auth == "token writer-token" and body.get("branch") == "main", "the commit uses the writer token and the configured branch", (auth, body.get("branch")))
        ok(body.get("message") == "kb: add smoke-page (Smoke page)\n\nWritten-by: scribe", "the commit message carries a Written-by trailer with the user", body.get("message"))
        ok("kb-id:** `smoke-page`" in contents.get("kb/smoke-page.md", (b"",))[0].decode(), "the page is rendered with its header")
        ok(http("POST", "/v1/tools/kb_new", token=scribe, body={"id": "smoke-page", "title": "again", "body": "x"})[0] == 400, "creating an existing page is refused")
        st, r = http("POST", "/v1/tools/kb_update", token=scribe, body={"id": "smoke-page", "body": "second line\n", "append": True})
        ok(st == 200 and puts[-1][1].get("sha") and puts[-1][1]["message"] == "kb: update smoke-page\n\nWritten-by: scribe", "kb_update commits against the current blob sha", (st, r))
        ok(b"first line" in contents["kb/smoke-page.md"][0] and b"second line" in contents["kb/smoke-page.md"][0], "append keeps the earlier text")

        print("-- kb write point: per-repository serialization and conflict retry")
        st, r = http("POST", "/v1/tools/kb_new", token=scribe, body={"id": "parallel-page", "title": "Parallel", "body": "start\n"})
        ok(st == 200, "parallel test page is created", (st, r))
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(http, "POST", "/v1/tools/kb_update", token=scribe,
                            body={"id": "parallel-page", "body": "parallel-a\n", "append": True}),
                pool.submit(http, "POST", "/v1/tools/kb_update", token=scribe,
                            body={"id": "parallel-page", "body": "parallel-b\n", "append": True}),
            ]
            results = [future.result() for future in futures]
        ok(all(st == 200 for st, _ in results), "simultaneous updates to one repo are serialized", results)
        parallel_text = contents.get("kb/parallel-page.md", (b"", ""))[0].decode()
        ok("parallel-a" in parallel_text and "parallel-b" in parallel_text, "both serialized updates are retained")

        st, r = http("POST", "/v1/tools/kb_new", token=scribe, body={"id": "retry-page", "title": "Retry", "body": "before\n"})
        ok(st == 200, "retry test page is created", (st, r))
        ref_lock_once[("acme/kbw", "kb/retry-page.md")] = True
        st, r = http("POST", "/v1/tools/kb_update", token=scribe, body={"id": "retry-page", "body": "after retry\n", "append": True})
        retry_text = contents.get("kb/retry-page.md", (b"", ""))[0].decode()
        ok(st == 200 and "after retry" in retry_text, "a ref conflict retries once with a fresh sha", (st, r))

        before = len(puts)
        leak = "pass" + "word = " + "Zq8vN2kLx9Wm4TrPd7YbCc3Hs"
        st, r = http("POST", "/v1/tools/kb_new", token=scribe, body={"id": "leaky", "title": "Leaky", "body": leak + "\n"})
        ok(st == 400 and "secret scan" in json.dumps(r) and len(puts) == before and "Zq8vN2" not in json.dumps(r), "a secret-shaped body is refused, nothing is committed, the value is not echoed", (st, r))
        st, r = http("POST", "/v1/tools/kb_new", token=bob, body={"id": "bobs-page", "title": "Bob", "body": "x"})
        ok(st == 403 and len(puts) == before, "a user without write scope cannot commit", (st, r))
        st, r = http("POST", "/v1/tools/kb_archive", token=scribe, body={"id": "smoke-page"})
        ok(st == 200 and puts[-1][1]["message"] == "kb: archive smoke-page\n\nWritten-by: scribe", "kb_archive commits with the trailer, nothing is deleted", (st, r))
        ok("kb/smoke-page.md" in contents and not any(b.get("sha") is None and p == "kb/smoke-page.md" for p, b, _ in puts[1:]), "no write ever removed or re-created the page")
        code, out, err = ctl("new", "cli-page", "--title", "From the CLI", "--body", "cli body", token=scribe)
        ok(code == 0 and puts[-1][1]["message"].endswith("Written-by: scribe") and puts[-1][0] == "kb/cli-page.md", "rmctl new writes through the same door", out + err)

        print("-- kb write point: more than one repository")
        n1, n2 = len(puts), len(puts2)
        st, r = http("POST", "/v1/tools/kb_new", token=dual, body={"id": "two-repos", "title": "Two repos", "body": "x\n"})
        ok(st == 400 and "acme/kbw, acme/kbw2" in json.dumps(r) and "pass repo" in json.dumps(r) and len(puts) == n1 and len(puts2) == n2,
           "a user who can write to two repositories must say which; the error lists them", (st, r))
        st, r = http("POST", "/v1/tools/kb_new", token=dual, body={"id": "two-repos", "title": "Two repos", "body": "x\n", "repo": "acme/kbw2"})
        ok(st == 200 and r.get("repo") == "acme/kbw2" and len(puts2) == n2 + 1 and len(puts) == n1, "repo selects the repository; only that one gets the commit", (st, r))
        ok(puts2[-1][1]["message"].endswith("Written-by: dual") and puts2[-1][2] == "token writer-token", "the second repository gets the same trailer and the same writer token")
        st, r = http("POST", "/v1/tools/kb_update", token=dual, body={"id": "two-repos", "body": "more\n", "append": True, "repo": "acme/kbw2"})
        ok(st == 200 and b"more" in contents2["kb/two-repos.md"][0], "kb_update follows the repo argument")
        st, r = http("POST", "/v1/tools/kb_new", token=scribe, body={"id": "not-mine", "title": "x", "body": "x", "repo": "acme/kbw2"})
        ok(st == 403 and len(puts2) == n2 + 2, "a user cannot name a repository outside their write scope", (st, r))
        st, r = http("POST", "/v1/tools/kb_new", token=dual, body={"id": "elsewhere", "title": "x", "body": "x", "repo": "acme/other"})
        ok(st == 400 and "not a write repository" in json.dumps(r), "a repository that is not configured is refused even when named", (st, r))
        code, out, err = ctl("new", "via-cli", "--title", "Via CLI", "--body", "b", "--repo", "acme/kbw2", token=dual)
        ok(code == 0 and "kb/via-cli.md" in contents2, "rmctl new --repo", out + err)

        print("-- agent-config: rules, host notes and skills over MCP")
        toks = {}
        for who, host in (("host-alpha-host", "alpha-host"), ("host-beta-host", "beta-host"), ("unbound", "")):
            body_ = {"name": who, "modules": ["agent-config"]}
            if host:
                body_["host"] = host
            st, r = http("POST", "/v1/tools/admin_user_set", body=body_)
            ok(st == 200 and r.get("token"), "admin creates " + who + (" bound to host " + host if host else " without a host"), (st, r))
            toks[who] = r["token"]
        st, r = http("POST", "/v1/tools/admin_user_set", body={"name": "bad-host", "host": "../etc"})
        ok(st == 400 and "host" in json.dumps(r), "a host name that is not a plain name is refused", (st, r))
        ok(any(u["name"] == "host-alpha-host" and u["host"] == "alpha-host" for u in http("POST", "/v1/tools/admin_users", body={})[1]["users"]), "the registry shows the host binding")
        txt = lambda resp: resp.get("text", "")  # noqa: E731
        st, r = http("POST", "/v1/tools/rules_get", token=toks["host-alpha-host"], body={})
        ok(st == 200 and "This server is alpha-host." in txt(r) and "shared rules" in txt(r) and txt(r).rstrip().endswith("alpha-host note"), "rules_get renders the shared rules plus the host's own note", (st, r))
        ok("Mac only skip" not in txt(r) and "linux text" not in txt(r), "...minus the sections the host note skips")
        st, r = http("POST", "/v1/tools/rules_get", token=toks["host-beta-host"], body={})
        ok("This server is beta-host." in txt(r) and "linux text" in txt(r) and txt(r).rstrip().endswith("beta-host note"), "another host gets its own note and the sections alpha-host skips", (st, r))
        st, r = http("POST", "/v1/tools/rules_get", token=toks["host-beta-host"], body={"host": "alpha-host"})
        ok(st == 200 and txt(r).rstrip().endswith("alpha-host note"), "a token bound to a host may read another host's rules (the binding picks the default only)", (st, r))
        st, r = http("POST", "/v1/tools/rules_get", token=toks["unbound"], body={})
        ok("not bound to a host" in txt(r) and "alpha-host note" not in txt(r), "an unbound token gets the shared rules and says so", (st, r))
        st, r = http("POST", "/v1/tools/rules_get", token=toks["unbound"], body={"host": "alpha-host"})
        ok(txt(r).rstrip().endswith("alpha-host note"), "...and may name a host", (st, r))
        st, r = http("POST", "/v1/tools/host_note_get", token=toks["host-alpha-host"], body={})
        ok(txt(r).strip() == "alpha-host note", "host_note_get returns the note alone", (st, r))
        st, r = http("POST", "/v1/tools/host_note_get", token=toks["unbound"], body={"host": "nowhere"})
        ok(st == 400 and "alpha-host, beta-host" in json.dumps(r), "an unknown host lists the hosts that have a note", (st, r))
        # the skill tool: the index is the description, filtered per caller
        def skill_desc(tok):
            st_, r_ = http("GET", "/v1/tools", token=tok)
            return [t for t in r_.get("tools", []) if t["name"] == "skill"]
        d = skill_desc(toks["host-alpha-host"])
        ok(len(d) == 1 and "- alpha: Use when alpha things come up." in d[0]["description"] and "- maconly: Use when on a Mac." in d[0]["description"], "the skill tool's description is the index of the caller's skills", d[:1])
        ok("private" not in d[0]["description"] and "broken" not in d[0]["description"], "...without skills for other audiences and without broken ones")
        d2 = skill_desc(toks["host-beta-host"])
        ok("alpha" in d2[0]["description"] and "maconly" not in d2[0]["description"], "a skill for one host is not listed on another")
        d3 = http("GET", "/v1/tools", token=scribe)[1]["tools"]
        ok(any("- private:" in t["description"] for t in d3 if t["name"] == "skill"), "the audience named in a skill sees it in its own index")
        st, r = http("POST", "/v1/tools/skill", token=toks["host-alpha-host"], body={"name": "alpha"})
        ok(st == 200 and "# Skill: alpha" in txt(r) and "step one" in txt(r) and "references/api.md (190 bytes)" in txt(r) and "name: alpha" not in txt(r), "skill(name) returns the instructions without frontmatter and lists the reference files", (st, r))
        st, r = http("POST", "/v1/tools/skill", token=toks["host-alpha-host"], body={"name": "private"})
        ok(st == 400 and "secret procedure" not in json.dumps(r) and "available:" in json.dumps(r), "a skill for another audience is not loadable and not revealed", (st, r))
        st, r = http("POST", "/v1/tools/skill", token=toks["host-alpha-host"], body={})
        ok("- alpha:" in txt(r) and "- private" not in txt(r), "skill with no name lists the caller's skills")
        st, r = http("POST", "/v1/tools/skill_file", token=toks["host-alpha-host"], body={"name": "alpha", "path": "references/api.md", "limit": 40})
        ok(st == 200 and "offset=40" in txt(r) and txt(r).startswith("api reference line"), "skill_file pages a long file", (st, r))
        st, r = http("POST", "/v1/tools/skill_file", token=toks["host-alpha-host"], body={"name": "alpha", "path": "references/api.md", "offset": 40, "limit": 100000})
        ok(st == 200 and "offset=" not in txt(r) and txt(r).count("api reference line") >= 7, "...and continues from the offset", (st, r))
        st, r = http("POST", "/v1/tools/skill_file", token=toks["host-alpha-host"], body={"name": "alpha", "path": "assets/logo.png"})
        ok(st == 400 and "not text" in json.dumps(r), "a binary file is refused, not mangled", (st, r))
        st, r = http("POST", "/v1/tools/skill_file", token=toks["host-alpha-host"], body={"name": "alpha", "path": "../rules/agents.md"})
        ok(st == 400 and "has no file" in json.dumps(r), "a path outside the skill is refused", (st, r))
        st, r = http("POST", "/v1/tools/skill_file", token=toks["host-alpha-host"], body={"name": "private", "path": "SKILL.md"})
        ok(st == 400, "skill_file follows the audience too", (st, r))
        st, r = http("POST", "/v1/tools/skill", token=admin, body={"name": "private"})
        ok(st == 200 and "secret procedure" in txt(r), "an admin sees every audience")
        st, r = http("POST", "/v1/tools/skill", token=scribe, body={"name": "private"})
        ok(st == 200 and "secret procedure" in txt(r), "the audience named in the skill can load it")
        # the module follows the usual gate: a user without it does not see the tools
        ok(not any(t in tool_names("/mcp", reader) for t in ("rules_get", "skill", "skill_file", "host_note_get")), "a user limited to kb-read does not even see the agent-config tools")
        ok({"rules_get", "host_note_get", "skill", "skill_file"} == {t for t in tool_names("/mcp/agent-config", admin)}, "the module has its own endpoint /mcp/agent-config")
        # an unreachable repository: the last good copy is served and flagged
        cfg_down["on"] = True
        time.sleep(62)  # the parsed copy is reused for 30 s and the archive for 60 s; after that the repository is asked again
        st, r = http("POST", "/v1/tools/rules_get", token=toks["host-alpha-host"], body={})
        ok(st == 200 and "last good copy" in txt(r) and "This server is alpha-host." in txt(r), "an unreachable repository serves the last good copy, flagged", (st, r))
        cfg_down["on"] = False
        st, r = http("POST", "/v1/tools/rules_get", token=toks["host-alpha-host"], body={})
        ok(st == 200 and "last good copy" not in txt(r), "...and recovers by itself", (st, r))
        st, r = http("POST", "/v1/tools/admin_audit", body={"limit": 200})
        acts = {x["action"] for x in r.get("rows", [])}
        ok({"rules-get", "skill-get", "skill-file"} <= acts, "loads are audited", sorted(acts))
        print("-- agent-config-write: changing rules, notes and skills through the write point")
        wtok = {}
        for who, extra in (("author", {}), ("other-author", {}), ("hostbound", {"host": "alpha-host"}), ("readonly-cfg", {"modules": ["agent-config"]})):
            body_ = {"name": who, "modules": ["agent-config", "agent-config-write"]}
            body_.update(extra)
            st, r = http("POST", "/v1/tools/admin_user_set", body=body_)
            wtok[who] = r["token"]
        ok(not any(t in tool_names("/mcp", wtok["readonly-cfg"]) for t in ("rules_set", "skill_put", "skill_file_put", "skill_archive", "host_note_set")), "a user without the write module does not see the write tools")
        st, r = http("POST", "/v1/tools/skill_put", token=wtok["readonly-cfg"], body={"name": "x-skill", "description": "Use when testing something here.", "body": "b"})
        ok(st == 403, "...and cannot call them", (st, r))
        n = len(cfg_puts)
        st, r = http("POST", "/v1/tools/rules_set", token=wtok["author"], body={"text": "# new rules\n"})
        ok(st == 400 and "admin" in json.dumps(r) and len(cfg_puts) == n, "only an admin changes the shared rules", (st, r))
        st, r = http("POST", "/v1/tools/rules_set", body={"text": "---\nkind: agents\n---\n\n## Shared\n\nrules, edited\n"})
        ok(st == 200 and len(cfg_puts) == n + 1 and cfg_puts[-1][0] == "rules/agents.md" and cfg_puts[-1][1]["message"].endswith("Written-by: admin"), "an admin changes them: one commit, signed Written-by: admin", (st, r))
        ok(cfg_puts[-1][2] == "token writer-token", "...with the writer token")
        st, r = http("POST", "/v1/tools/rules_get", token=wtok["author"], body={"host": "beta-host"})
        ok("rules, edited" in r.get("text", "") and "last good copy" not in r.get("text", ""), "the next read sees the change at once (no waiting for the cache)", (st, r))
        st, r = http("POST", "/v1/tools/rules_set", body={"text": "pass" + "word = " + "hunter2" * 4 + "\n"})
        ok(st == 400 and "secret scan" in json.dumps(r) and len(cfg_puts) == n + 1, "the secret scan refuses a rules text with a secret", (st, r))
        st, r = http("POST", "/v1/tools/rules_set", body={"text": "  \n"})
        ok(st == 400, "an empty rules text is refused", (st, r))
        # host notes
        st, r = http("POST", "/v1/tools/host_note_set", token=wtok["hostbound"], body={"host": "alpha-host", "text": "alpha-host note, edited by its own token\n"})
        ok(st == 200 and "edited by its own token" in http("POST", "/v1/tools/host_note_get", token=wtok["hostbound"], body={})[1].get("text", ""), "a host's own token changes its note", (st, r))
        st, r = http("POST", "/v1/tools/host_note_set", token=wtok["hostbound"], body={"host": "beta-host", "text": "edited across hosts by the alpha-host token\n"})
        ok(st == 200 and "edited across hosts" in http("POST", "/v1/tools/host_note_get", token=wtok["hostbound"], body={"host": "beta-host"})[1].get("text", ""), "...and across hosts too (convention, not enforcement)", (st, r))
        st, r = http("POST", "/v1/tools/host_note_set", token=wtok["author"], body={"host": "alpha-host", "text": "edited by an unbound token\n"})
        ok(st == 200, "an unbound token with the write module can change a note too", (st, r))
        st, r = http("POST", "/v1/tools/host_note_set", body={"host": "new-host", "text": "a brand new note\n"})
        ok(st == 200 and r.get("created") is True and "a brand new note" in http("POST", "/v1/tools/host_note_get", body={"host": "new-host"})[1].get("text", ""), "an admin can add a note for a new host", (st, r))
        ok(http("POST", "/v1/tools/host_note_set", body={"host": "../x", "text": "x\n"})[0] == 400, "a host name that is not a plain name is refused")
        # skills: private by default for a non-admin
        n = len(cfg_puts)
        st, r = http("POST", "/v1/tools/skill_put", token=wtok["author"], body={"name": "my-notes", "description": "Use when the author needs their own checklist.", "body": "# My notes\n\n1. first\n"})
        ok(st == 200 and r.get("created") is True and r.get("audience") == ["author"] and len(cfg_puts) == n + 1 and cfg_puts[-1][1]["message"] == "skill: add my-notes\n\nWritten-by: author", "a non-admin creates a skill: private to the author, signed", (st, r))
        d = skill_desc(wtok["author"])
        ok("- my-notes: Use when the author needs their own checklist." in d[0]["description"], "it is in the author's index at once")
        ok("my-notes" not in skill_desc(wtok["other-author"])[0]["description"], "...and nobody else's")
        st, r = http("POST", "/v1/tools/skill", token=wtok["other-author"], body={"name": "my-notes"})
        ok(st == 400 and "first" not in json.dumps(r), "...nor loadable by anyone else", (st, r))
        ok("my-notes" in http("POST", "/v1/tools/skill", token=admin, body={})[1].get("text", ""), "an admin sees it")
        for bad, why in (({"name": "Bad Name", "description": "Use when testing the name rules.", "body": "b"}, "a name with capitals and spaces"),
                         ({"name": "no-trigger", "description": "This skill explains many things in detail.", "body": "b"}, "a description that is not a trigger"),
                         ({"name": "short-desc", "description": "Use when.", "body": "b"}, "a description that is too short"),
                         ({"name": "empty-body", "description": "Use when the body is empty here.", "body": "  "}, "an empty body"),
                         ({"name": "shared-try", "description": "Use when sharing is attempted by a user.", "body": "b", "audience": ["*"]}, "publishing it to everyone"),
                         ({"name": "for-other", "description": "Use when writing for someone else here.", "body": "b", "audience": ["other-author"]}, "writing a skill for someone else"),
                         ({"name": "alpha", "description": "Use when taking over the shared alpha skill.", "body": "mine now"}, "taking over a shared skill")):
            st, r = http("POST", "/v1/tools/skill_put", token=wtok["author"], body=bad)
            ok(st == 400, "refused: " + why, (st, r))
        st, r = http("POST", "/v1/tools/skill_put", token=wtok["other-author"], body={"name": "my-notes", "description": "Use when taking over the author's skill.", "body": "stolen"})
        ok(st == 400 and "my-notes" in skill_desc(wtok["author"])[0]["description"], "refused: overwriting someone else's private skill", (st, r))
        st, r = http("POST", "/v1/tools/skill_put", token=wtok["author"], body={"name": "my-notes", "description": "Use when the author needs their own checklist.", "body": "# My notes\n\n1. first\n2. second\n"})
        ok(st == 200 and r.get("created") is False and "second" in http("POST", "/v1/tools/skill", token=wtok["author"], body={"name": "my-notes"})[1].get("text", ""), "the author updates their skill", (st, r))
        # reference files
        st, r = http("POST", "/v1/tools/skill_file_put", token=wtok["author"], body={"name": "my-notes", "path": "references/list.md", "content": "item one\nitem two\n"})
        ok(st == 200 and "item two" in http("POST", "/v1/tools/skill_file", token=wtok["author"], body={"name": "my-notes", "path": "references/list.md"})[1].get("text", ""), "the author adds a reference file, readable at once", (st, r))
        ok("references/list.md" in http("POST", "/v1/tools/skill", token=wtok["author"], body={"name": "my-notes"})[1].get("text", ""), "...and the skill lists it")
        for path, why in (("../rules/agents.md", "a path that leaves the skill"), ("SKILL.md", "SKILL.md through the file tool"), ("/etc/x", "an absolute path"), ("a//b", "an empty path part")):
            st, r = http("POST", "/v1/tools/skill_file_put", token=wtok["author"], body={"name": "my-notes", "path": path, "content": "x"})
            ok(st == 400, "refused: " + why, (st, r))
        st, r = http("POST", "/v1/tools/skill_file_put", token=wtok["author"], body={"name": "my-notes", "path": "references/leak.md", "content": "api" + "_key = " + "abcdef0123456789" * 2 + "\n"})
        ok(st == 400 and "secret scan" in json.dumps(r), "refused: a secret in a reference file", (st, r))
        st, r = http("POST", "/v1/tools/skill_file_put", token=wtok["author"], body={"name": "alpha", "path": "references/x.md", "content": "x"})
        ok(st == 400, "refused: a file in a shared skill", (st, r))
        st, r = http("POST", "/v1/tools/skill_file_put", token=wtok["author"], body={"name": "does-not-exist", "path": "a.md", "content": "x"})
        ok(st == 400 and "skill_put first" in json.dumps(r), "refused: a file for a skill that does not exist", (st, r))
        # an admin publishes a shared skill; nobody else can change or archive it
        st, r = http("POST", "/v1/tools/skill_put", body={"name": "shared-one", "description": "Use when everybody needs the shared procedure.", "body": "shared steps\n"})
        ok(st == 200 and r.get("audience") == "everyone", "an admin publishes a shared skill", (st, r))
        ok("shared-one" in skill_desc(wtok["other-author"])[0]["description"], "...everyone sees it")
        st, r = http("POST", "/v1/tools/skill_put", token=wtok["author"], body={"name": "shared-one", "description": "Use when changing the shared procedure now.", "body": "x"})
        ok(st == 400 and "shared-one" in skill_desc(wtok["other-author"])[0]["description"], "refused: a user changing a shared skill", (st, r))
        st, r = http("POST", "/v1/tools/skill_archive", token=wtok["author"], body={"name": "shared-one", "reason": "no longer needed"})
        ok(st == 400, "refused: a user archiving a shared skill", (st, r))
        st, r = http("POST", "/v1/tools/skill_put", body={"name": "admin-for-two", "description": "Use when two named users need this skill.", "body": "x", "audience": ["author", "other-author"]})
        ok(st == 200 and "admin-for-two" in skill_desc(wtok["other-author"])[0]["description"] and "admin-for-two" in skill_desc(wtok["author"])[0]["description"] and "admin-for-two" not in skill_desc(wtok["hostbound"])[0]["description"], "an admin can set an audience of named users", (st, r))
        # archiving keeps history and removes it from the index
        st, r = http("POST", "/v1/tools/skill_archive", token=wtok["author"], body={"name": "my-notes", "reason": "done with it"})
        ok(st == 200 and "my-notes" not in skill_desc(wtok["author"])[0]["description"] and cfg_puts[-1][1]["message"].startswith("skill: archive my-notes"), "the author archives their skill: gone from the index, one commit", (st, r))
        ok("archived:" in cfg_contents["skills/my-notes/SKILL.md"][0].decode() and "references/list.md" in " ".join(cfg_contents), "...but the files stay in git")
        st, r = http("POST", "/v1/tools/skill", token=wtok["author"], body={"name": "my-notes"})
        ok(st == 400, "an archived skill cannot be loaded", (st, r))
        st, r = http("POST", "/v1/tools/skill_archive", body={"name": "shared-one", "reason": "replaced by something else"})
        ok(st == 200 and "shared-one" not in skill_desc(wtok["other-author"])[0]["description"], "an admin archives a shared skill", (st, r))
        st, r = http("POST", "/v1/tools/skill_put", body={"name": "shared-one", "description": "Use when everybody needs the shared procedure.", "body": "shared steps again\n"})
        ok(st == 200 and "shared-one" in skill_desc(wtok["other-author"])[0]["description"], "...and brings it back with skill_put", (st, r))
        st, r = http("POST", "/v1/tools/kb_new", token=scribe, body={"id": "into-config", "title": "x", "body": "x", "repo": "acme/agentcfg"})
        ok(st in (400, 403) and not any(p_[0].endswith("into-config.md") for p_ in cfg_puts), "the knowledge-base write tools cannot write into the configuration repository", (st, r))
        st, r = http("POST", "/v1/tools/admin_audit", body={"limit": 300})
        acts = {x["action"] for x in r.get("rows", [])}
        ok({"rules-set", "host-note-set", "skill-put", "skill-file-put", "skill-archive"} <= acts, "every change is in the audit log", sorted(acts))
        ok("hunter2" not in json.dumps(r) and "abcdef0123" not in json.dumps(r), "...without the text")
        for who in wtok:
            http("POST", "/v1/tools/admin_user_delete", body={"name": who})

        st, r = http("POST", "/v1/tools/skill", token=toks["unbound"], body={"json": True})
        ok(st == 200 and "alpha" in [x["name"] for x in r["skills"]] and "private" not in [x["name"] for x in r["skills"]] and [x for x in r["skills"] if x["name"] == "alpha"][0]["files"] == 2, "skill with json lists the caller's skills as data", (st, r))
        st, r = http("POST", "/v1/tools/skill", token=toks["unbound"], body={"name": "alpha", "json": True})
        ok(st == 200 and r["body"].startswith("# Alpha") and {f["path"] for f in r["files"]} == {"references/api.md", "assets/logo.png"} and r["audience"] == [], "...and one skill with its body and files", (st, r))
        st, r = http("POST", "/v1/tools/rules_get", token=toks["unbound"], body={"json": True, "host": "alpha-host"})
        ok(st == 200 and r["host"] == "alpha-host" and "rules, edited" in r["rendered"] and r["can_edit"] is False and r["shared"] is None and r["notes"] == {} and "alpha-host" in r["hosts_with_note"], "rules_get with json gives the render and no editable sources to a non-admin", (st, r))
        st, r = http("POST", "/v1/tools/rules_get", body={"json": True, "host": "alpha-host"})
        ok(st == 200 and r["can_edit"] is True and "## Shared" in r["shared"] and "alpha-host" in r["notes"], "...but the sources to an admin", (st, r))
        code, out, err = ctl("stub", "--host", "laptop-x")
        ok(code == 0 and "**laptop-x**" in out and '`{"host": "laptop-x"}`' in out and "rules_get" in out, "rmctl stub prints the fixed AGENTS.md for a host", out + err)
        stub_path = os.path.join(work, "AGENTS.md")
        open(stub_path, "w").write("<!-- generated by something - DO NOT EDIT -->\nrendered rules\n")
        code, out, err = ctl("stub", "--host", "laptop-x", "--out", stub_path)
        ok(code == 0 and open(stub_path).read().startswith("# Agent rules"), "rmctl stub --out replaces a rendered rules file", out + err)
        code, out, err = ctl("stub", "--host", "other", "--out", stub_path)
        ok(code == 0 and "**other**" in open(stub_path).read(), "...and an earlier stub", out + err)
        open(stub_path, "w").write("my own hand-written notes\n")
        code, out, err = ctl("stub", "--host", "laptop-x", "--out", stub_path)
        ok(code != 0 and open(stub_path).read() == "my own hand-written notes\n", "...but never a file that is neither", out + err)
        code, out, err = ctl("stub", "--host", "laptop-x", "--out", stub_path, "--force")
        ok(code == 0 and open(stub_path).read().startswith("# Agent rules"), "--force replaces it", out + err)
        code, out, err = ctl("rules", token=toks["unbound"], )
        ok(code == 0 and "not bound to a host" in out, "rmctl rules", out + err)
        code, out, err = ctl("skills", token=toks["unbound"])
        ok(code == 0 and "- alpha:" in out, "rmctl skills lists the caller's skills", out + err)
        code, out, err = ctl("skill", "alpha", token=toks["unbound"])
        ok(code == 0 and "step one" in out, "rmctl skill NAME", out + err)
        code, out, err = ctl("skill", "alpha", "--file", "references/api.md", "--offset", "170", token=toks["unbound"])
        ok(code == 0 and "reference line" in out, "rmctl skill NAME --file PATH --offset N", out + err)
        for who in ("host-alpha-host", "host-beta-host", "unbound"):
            http("POST", "/v1/tools/admin_user_delete", body={"name": who})

        print("-- two tenants on one server: separate read scope, write scope, vault and no administration")
        tokens = {}
        for who, repo in (("tenant-a", "acme/kbw"), ("tenant-b", "acme/kbw2")):
            st, r = http("POST", "/v1/tools/admin_user_set", body={"name": who, "collections": [repo], "write_repos": [repo], "modules": ["kb-read", "kb-write", "vault"]})
            ok(st == 200 and r.get("token"), "admin creates " + who + " with a scope of its own repository", (st, r))
            tokens[who] = r["token"]
        ta, tb = tokens["tenant-a"], tokens["tenant-b"]
        n1, n2 = len(puts), len(puts2)
        st, r = http("POST", "/v1/tools/kb_new", token=ta, body={"id": "tenant-a-note", "title": "A's note", "body": "a\n"})
        ok(st == 200 and len(puts) == n1 + 1 and len(puts2) == n2 and puts[-1][1]["message"].endswith("Written-by: tenant-a"), "tenant A writes to its repository, signed as tenant-a", (st, r))
        st, r = http("POST", "/v1/tools/kb_new", token=tb, body={"id": "tenant-b-note", "title": "B's note", "body": "b\n"})
        ok(st == 200 and len(puts2) == n2 + 1 and len(puts) == n1 + 1 and puts2[-1][1]["message"].endswith("Written-by: tenant-b"), "tenant B writes to its own, signed as tenant-b", (st, r))
        n1, n2 = len(puts), len(puts2)
        st, r = http("POST", "/v1/tools/kb_new", token=tb, body={"id": "intrusion", "title": "x", "body": "x", "repo": "acme/kbw"})
        ok(st == 403 and len(puts) == n1, "B cannot write to A's repository", (st, r))
        st, r = http("POST", "/v1/tools/kb_new", token=ta, body={"id": "intrusion", "title": "x", "body": "x", "repo": "acme/kbw2"})
        ok(st == 403 and len(puts2) == n2, "A cannot write to B's repository", (st, r))
        st, r = http("POST", "/v1/tools/kb_update", token=ta, body={"id": "tenant-b-note", "body": "hijacked\n", "append": True, "repo": "acme/kbw2"})
        ok(st == 403 and len(puts2) == n2, "A cannot update a page in B's repository", (st, r))
        for tool_name, body_ in (("semantic_search", {"query": "note", "collection": "acme/kbw2"}), ("kb_grep", {"pattern": "b", "collection": "acme/kbw2"}),
                                 ("kb_browse", {"collection": "acme/kbw2"})):
            st, r = http("POST", "/v1/tools/" + tool_name, token=ta, body=body_)
            ok(st in (400, 403) and "read scope" in json.dumps(r), f"A cannot use {tool_name} on B's repository", (st, r))
        st, r = http("POST", "/v1/tools/kb_read_page", token=ta, body={"doc_id": "git:acme/kbw2:kb/tenant-b-note.md"})
        ok(st in (400, 403) and "read scope" in json.dumps(r), "A cannot read a page of B by its id", (st, r))
        st, r = http("POST", "/v1/tools/kb_read_page", token=tb, body={"doc_id": "git:acme/kbw2:kb/tenant-b-note.md"})
        ok("read scope" not in json.dumps(r), "B's own page passes the read-scope check", (st, r))
        st, r = http("POST", "/v1/tools/kb_read_page", token=tb, body={"doc_id": "git:acme/kbw:kb/tenant-a-note.md"})
        ok(st in (400, 403) and "read scope" in json.dumps(r), "...and B cannot read A's", (st, r))
        # the vault: one namespace per user
        ok(http("POST", "/v1/vault/entry", token=ta, body={"namespace": "tenant-a", "key": "db", "value": "a-secret"})[0] in (200, 201), "A stores a secret in its own namespace")
        ok(http("POST", "/v1/vault/entry", token=tb, body={"namespace": "tenant-b", "key": "db", "value": "b-secret"})[0] in (200, 201), "B stores one in its own")
        st, r = http("GET", "/v1/vault/entries?ns=tenant-a", token=tb)
        ok(st == 403 and "a-secret" not in json.dumps(r), "B cannot read A's namespace", st)
        st, r = http("GET", "/v1/vault/entries?ns=tenant-b", token=ta)
        ok(st == 403 and "b-secret" not in json.dumps(r), "A cannot read B's namespace", st)
        st, r = http("POST", "/v1/vault/entry", token=ta, body={"namespace": "tenant-b", "key": "planted", "value": "x"})
        ok(st == 403, "A cannot write into B's namespace", st)
        st, r = http("POST", "/v1/tools/vault_list", token=tb, body={})
        ok(st == 200 and "tenant-a" not in json.dumps(r), "B's namespace list does not mention A's", (st, r))
        # no administration, no mirrors, and the other tenant's token is not discoverable
        for tool_name in ("admin_users", "admin_audit", "admin_settings", "admin_user_set", "kb_mirror", "vault_mirror"):
            ok(http("POST", "/v1/tools/" + tool_name, token=ta, body={})[0] == 403, f"a tenant cannot use {tool_name}")
        st, r = http("GET", "/v1/me", token=ta)
        ok(st == 200 and r.get("name") == "tenant-a" and r.get("collections") == ["acme/kbw"] and tb not in json.dumps(r), "/v1/me tells a tenant who it is and nothing about the others", r)
        st, r = http("POST", "/v1/tools/vault_grant", token=ta, body={"namespace": "tenant-a", "user": "tenant-b"})
        ok(st in (400, 403) and http("GET", "/v1/vault/entries?ns=tenant-a", token=tb)[0] == 403, "a tenant cannot hand its namespace to another user (only an admin grants)", (st, r))
        ok(http("POST", "/v1/tools/vault_grant", body={"namespace": "tenant-a", "user": "tenant-b"})[0] == 200 and http("GET", "/v1/vault/entries?ns=tenant-a", token=tb)[0] == 200, "an admin can share it, and only then B reads it")
        st, r = http("POST", "/v1/tools/vault_revoke", token=ta, body={"namespace": "tenant-a", "user": "tenant-b"})
        ok(st == 200 and http("GET", "/v1/vault/entries?ns=tenant-a", token=tb)[0] == 403, "the owner can revoke it again", (st, r))
        # removing a tenant leaves the other untouched and keeps its secrets with the admin
        st, r = http("POST", "/v1/tools/admin_user_delete", body={"name": "tenant-b"})
        ok(st == 200 and http("POST", "/v1/tools/semantic_status", token=ta, body={})[0] == 200 and http("GET", "/v1/vault/entries?ns=tenant-a", token=ta)[0] == 200, "deleting tenant B leaves A working", (st, r))
        ok(http("GET", "/v1/me", token=tb)[0] == 401, "B's token stops working")
        http("POST", "/v1/tools/admin_user_delete", body={"name": "tenant-a"})

        print("-- rmvault import / export (migrating .env files)")
        envf = os.path.join(work, "legacy.env")
        open(envf, "w").write('# comment\nDB_PASSWORD="pa$$word #1"\nAPI_KEY=abc123\nEMPTY=\n')
        code, out, _ = rmv("import", "--ns", "legacy", "--env-file", envf)
        out = out.decode()
        ok(code != 0 and "REFUSED  EMPTY" in out and "empty value" in out and "nothing written" in out, "import refuses an empty value and writes nothing", out)
        ok(http("GET", "/v1/vault/entries?ns=legacy")[0] == 403, "...the namespace was not created")
        open(envf, "w").write('# comment\nDB_PASSWORD="pa$$word #1"\nAPI_KEY=abc123\n')
        code, out, _ = rmv("import", "--ns", "legacy", "--env-file", envf, "--dry-run")
        ok(code == 0 and b"dry run" in out and b"create   DB_PASSWORD" in out and b"pa$$word" not in out, "import --dry-run shows the plan by key name only")
        ok(http("GET", "/v1/vault/entries?ns=legacy")[0] == 403, "...and writes nothing")
        code, out, _ = rmv("import", "--ns", "legacy", "--env-file", envf, "--tag", "legacy", "--consumer", "web/.env")
        ok(code == 0 and b"verified 2 entries by fingerprint" in out, "import writes and verifies by fingerprint", out)
        st, r = http("GET", "/v1/vault/entries?ns=legacy")
        got = {e["key"]: e for e in r["entries"]}
        ok(got["DB_PASSWORD"]["value"] == "pa$$word #1" and got["API_KEY"]["meta"]["tags"] == ["legacy"], "values and tags arrived exactly")
        code, out, _ = rmv("import", "--ns", "legacy", "--env-file", envf)
        ok(code == 0 and b"0 create, 0 update, 2 same" in out, "importing again changes nothing (idempotent)", out)
        code, out, _ = rmv("diff-env", "--ns", "legacy", "--env-file", envf)
        ok(code == 0 and b"0 different" in out, "diff-env agrees with the source file")
        code, out, _ = rmv("fetch", "--ns", "legacy", "--env-out", "-")
        exported = out.decode()
        ok(code == 0 and 'DB_PASSWORD="pa\\$\\$word #1"' in exported and "API_KEY=" in exported, "export (fetch --env-out -) writes compose-safe lines to stdout", exported)

        print("-- read-only registry (the quickstart default): clear errors, nothing changes")
        name3 = name + "-ro"
        sh("docker", "run", "-d", "--name", name3, "--network", net, "-p", "127.0.0.1::8000",
           "-e", "GITEA_TOKEN=dummy", "-e", "GIT_REPOS=acme/none", "-e", "EMBED_URL=http://127.0.0.1:1/v1/embeddings",
           "-e", "REDIS_URL=redis://redis:6379/2", "-e", "USERS_FILE=/run/users.json",
           "-e", "VAULT_DB=/data/vault3.sqlite3", "-e", "ALLOWED_HOSTS=127.0.0.1,localhost",
           "-e", "POLL_SECONDS=3600", "--user", f"{os.getuid()}:{os.getgid()}",
           "-v", f"{users}:/run/users.json:ro", "-v", f"{work}/data:/data", image)
        port3 = sh("docker", "port", name3, "8000/tcp").stdout.strip().split(":")[-1]
        for _ in range(60):
            try:
                if urllib.request.urlopen(f"http://127.0.0.1:{port3}/healthz", timeout=2).status == 200:
                    break
            except Exception:  # noqa: BLE001
                time.sleep(1)
        base_main = base
        base = f"http://127.0.0.1:{port3}"
        st, r = http("POST", "/v1/tools/admin_users", body={})
        ok(st == 200 and r["writable"] is False, "admin_users reports the registry as read-only", r.get("writable"))
        st, r = http("POST", "/v1/tools/admin_user_set", body={"name": "nope"})
        ok(st == 400 and "not writable" in json.dumps(r) and "mount it read-write" in json.dumps(r), "creating a user explains what to do", (st, r))
        st, r = http("POST", "/v1/tools/admin_user_rotate", body={"name": "bob"})
        ok(st == 400 and "read-only" in json.dumps(r), "rotation explains the host-side alternative", (st, r))
        st, r = http("POST", "/v1/tools/admin_users", body={})
        ok(len(r["users"]) >= 3 and "nope" not in json.dumps(r), "nothing was changed")
        base = base_main
        sh("docker", "rm", "-f", name3)

        print("-- a second instance with MODULES=kb-read (adopt just the knowledge base)")
        name2 = name + "-kb"
        r = sh("docker", "run", "-d", "--name", name2, "--network", net, "-p", "127.0.0.1::8000",
               "-e", "GITEA_TOKEN=dummy", "-e", "GIT_REPOS=acme/none", "-e", "EMBED_URL=http://127.0.0.1:1/v1/embeddings",
               "-e", "REDIS_URL=redis://redis:6379/1", "-e", "USERS_FILE=/run/users.json",
               "-e", "VAULT_DB=/data/vault2.sqlite3", "-e", "ALLOWED_HOSTS=127.0.0.1,localhost",
               "-e", "MODULES=kb-read", "-e", "POLL_SECONDS=3600", "--user", f"{os.getuid()}:{os.getgid()}",
               "-v", f"{users}:/run/users.json:ro", "-v", f"{work}/data:/data", image)
        port2 = sh("docker", "port", name2, "8000/tcp").stdout.strip().split(":")[-1]
        for _ in range(60):
            try:
                if urllib.request.urlopen(f"http://127.0.0.1:{port2}/healthz", timeout=2).status == 200:
                    break
            except Exception:  # noqa: BLE001
                time.sleep(1)
        base_main = base
        base = f"http://127.0.0.1:{port2}"
        ok(tool_names("/mcp", admin) and all(t in ("semantic_search", "list_memories", "kb_read_page", "kb_browse", "kb_grep", "semantic_status", "kb_cleanup_report") for t in tool_names("/mcp", admin)),
           "only kb-read tools exist, even for an admin")
        ok(mcp("/mcp/vault", admin, "tools/list")[0] == 404, "disabled modules have no endpoint")
        st, r = http("POST", "/v1/tools/vault_get", body={"namespace": "x", "key": "y"})
        ok(st == 403 and "not enabled" in json.dumps(r), "a disabled module is refused (403, not enabled)", (st, r))
        ok(http("GET", "/v1/vault/entries")[0] == 403, "the vault REST routes are closed too")
        ok(http("POST", "/v1/tools/admin_user_set", body={"name": "x"})[0] == 403, "the admin module is off here too")
        st, r = http("GET", "/v1/modules")
        ok([m["name"] for m in r["modules"] if m["enabled"]] == ["kb-read"], "/v1/modules reports what is enabled")
        base = base_main
        sh("docker", "rm", "-f", name2)

        print("-- OIDC login: sessions, CSRF, step-up, mapping, assurance, throttling")

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):  # the "browser" is driven by hand
                return None

        opener = urllib.request.build_opener(NoRedirect)

        def raw(method, url, headers=None, data=None):
            req = urllib.request.Request(url, method=method, headers=headers or {}, data=data)
            try:
                with opener.open(req, timeout=30) as resp:
                    return resp.status, resp.headers, resp.read().decode(errors="replace")
            except urllib.error.HTTPError as e:
                return e.code, e.headers, e.read().decode(errors="replace")

        # the bare address of an instance must lead to the web interface, not to an empty page
        st, hh, _ = raw("GET", base + "/")
        ok(st in (302, 307) and hh["Location"] == "/ui/", "the root address redirects to the web interface", (st, hh.get("Location")))
        st, hh, text = raw("GET", base + "/ui/")
        ok(st == 200 and "<title>rustyMind</title>" in text and "default-src 'none'" in (hh.get("Content-Security-Policy") or ""),
           "the web interface page is served with its strict Content-Security-Policy")
        st, hh, _ = raw("GET", base + "/ui")
        ok(st == 308 and hh["Location"] == "/ui/", "/ui redirects to /ui/")

        def cookie_of(headers, cname):
            for c in headers.get_all("Set-Cookie") or []:
                if c.startswith(cname + "="):
                    return c
            return None

        def cookie_val(setcookie):
            return setcookie.split(";")[0].split("=", 1)[1]

        def browser_login(identity, reauth=False, tamper=None, drop_login_cookie=False):
            """Walk the authorization code flow like a browser would. Returns (callback status, session Set-Cookie or None, body)."""
            idp["identity"], idp["tamper"] = identity, tamper
            st, h, _ = raw("GET", base + "/auth/login?return=/ui/%23vault" + ("&reauth=1" if reauth else ""))
            assert st == 302, st
            login_cookie = cookie_of(h, "rm_login")
            st2, h2, _ = raw("GET", h["Location"].replace("host.docker.internal", "127.0.0.1"))
            assert st2 == 302, st2
            query = h2["Location"].split("?", 1)[1]
            hdrs = {} if drop_login_cookie else {"Cookie": "rm_login=" + cookie_val(login_cookie)}
            st3, h3, body = raw("GET", base + "/auth/callback?" + query, headers=hdrs)
            return st3, cookie_of(h3, "rm_session"), body, h

        def with_session(path, setcookie, method="GET", body=None, csrf=None, extra=None):
            hdrs = {"Cookie": "rm_session=" + cookie_val(setcookie)}
            if csrf:
                hdrs["X-RM-CSRF"] = csrf
            hdrs.update(extra or {})
            data = None
            if body is not None:
                hdrs["Content-Type"] = "application/json"
                data = json.dumps(body).encode()
            st, h, text = raw(method, base + path, headers=hdrs, data=data)
            try:
                return st, json.loads(text or "{}"), h
            except ValueError:
                return st, {"raw": text}, h

        st, h, text = raw("GET", base + "/auth/status")
        ok(st == 200 and json.loads(text) == {"oidc": True, "session": None}, "/auth/status reports OIDC and no session", text)
        st, sess_cookie, text, login_headers = browser_login({"sub": "admin-sub", "email": "admin@example.com"})
        loc = login_headers["Location"]
        ok("code_challenge_method=S256" in loc and "state=" in loc and "nonce=" in loc and "scope=openid" in loc and "prompt=" not in loc,
           "the login redirect uses PKCE (S256), state and nonce", loc)
        lc = cookie_of(login_headers, "rm_login")
        ok("HttpOnly" in lc and "SameSite=Lax" in lc and "Max-Age=600" in lc, "the login cookie is HttpOnly, SameSite=Lax and short-lived", lc)
        ok(st == 302 and sess_cookie is not None, "a mapped identity with the required method signs in", (st, text[:200]))
        ok("HttpOnly" in sess_cookie and "SameSite=Lax" in sess_cookie, "the session cookie is HttpOnly and SameSite=Lax", sess_cookie)
        ok(cookie_val(sess_cookie).count(".") == 1 and "admin" not in cookie_val(sess_cookie).split(".")[1], "the session cookie is signed", cookie_val(sess_cookie)[:40])
        st, status_doc, _ = with_session("/auth/status", sess_cookie)
        csrf = status_doc["session"]["csrf"]
        ok(status_doc["oidc"] and status_doc["session"]["user"] == "admin" and len(csrf) >= 24, "/auth/status shows the session's user and CSRF value", status_doc)
        st, me, _ = with_session("/v1/me", sess_cookie)
        ok(st == 200 and me["name"] == "admin" and me["admin"] is True, "the session acts as the mapped registry user", me)
        # CSRF and origin
        st, r, _ = with_session("/v1/tools/kb_scan", sess_cookie, "POST", {"text": "hello"})
        ok(st == 403 and "CSRF" in json.dumps(r), "a state-changing request without the CSRF header is refused", (st, r))
        st, r, _ = with_session("/v1/tools/kb_scan", sess_cookie, "POST", {"text": "hello"}, csrf="wrong")
        ok(st == 403, "a wrong CSRF value is refused")
        st, r, _ = with_session("/v1/tools/kb_scan", sess_cookie, "POST", {"text": "hello"}, csrf=csrf, extra={"Origin": "https://evil.example.com"})
        ok(st == 403, "a cross-origin request is refused even with the CSRF value")
        st, r, _ = with_session("/v1/tools/kb_scan", sess_cookie, "POST", {"text": "hello"}, csrf=csrf, extra={"Origin": base})
        ok(st == 200, "with the CSRF header and the same origin it works", (st, r))
        # sessions are for the GUI: REST door only
        st, hh, text = raw("POST", base + "/mcp", headers={"Cookie": "rm_session=" + cookie_val(sess_cookie), "Content-Type": "application/json",
                                                           "Accept": "application/json, text/event-stream"}, data=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
        ok(st == 401, "a session cookie is not accepted on the MCP endpoint")
        # forged and tampered cookies
        payload, sig = cookie_val(sess_cookie).split(".")
        forged_payload = base64.urlsafe_b64encode(base64.urlsafe_b64decode(payload + "==").replace(b"admin", b"bobby")).rstrip(b"=").decode()
        for label, c in (("tampered payload", f"x={forged_payload}.{sig}"), ("no signature", f"x={payload}"), ("garbage", "x=garbage")):
            ok(with_session("/v1/me", c)[0] == 401, f"a {label} session cookie is rejected")
        # step-up: a secret can be shown right after signing in, not minutes later
        http("POST", "/v1/tools/vault_put", body={"namespace": "admin", "key": "STEP", "value": "stepval"})
        st, r, _ = with_session("/v1/tools/vault_get", sess_cookie, "POST", {"namespace": "admin", "key": "STEP"}, csrf=csrf)
        ok(st == 200 and r.get("value") == "stepval", "a fresh session may show a secret", (st, r))
        st, r, _ = with_session("/v1/tools/vault_list", sess_cookie, "POST", {"namespace": "admin"}, csrf=csrf)
        ok(st == 200, "listing does not need a recent login")
        time.sleep(5)
        st, r, _ = with_session("/v1/tools/vault_get", sess_cookie, "POST", {"namespace": "admin", "key": "STEP"}, csrf=csrf)
        ok(st == 401 and r.get("reauth") is True and "stepval" not in json.dumps(r), "after the step-up window, showing a secret asks for reauthentication", (st, r))
        ok(with_session("/v1/tools/admin_user_rotate", sess_cookie, "POST", {"name": "bob"}, csrf=csrf)[0] == 401, "so does rotating a token")
        ok(with_session("/v1/tools/vault_list", sess_cookie, "POST", {"namespace": "admin"}, csrf=csrf)[0] == 200, "non-risky calls keep working")
        st, sess2, text, hdrs2 = browser_login({"sub": "admin-sub"}, reauth=True)
        ok("prompt=login" in hdrs2["Location"] and "max_age=0" in hdrs2["Location"], "reauthentication asks the IdP to prompt (prompt=login, max_age=0)", hdrs2["Location"])
        csrf2 = with_session("/auth/status", sess2)[1]["session"]["csrf"]
        st, r, _ = with_session("/v1/tools/vault_get", sess2, "POST", {"namespace": "admin", "key": "STEP"}, csrf=csrf2)
        ok(st == 200 and r.get("value") == "stepval", "after reauthenticating the secret can be shown again", (st, r))
        # mapping and refusal
        st, none_cookie, text, _ = browser_login({"sub": "stranger", "email": "stranger@example.com"})
        ok(st == 403 and none_cookie is None and "no registry user is mapped" in text, "an identity that maps to no registry user is refused", (st, text[:120]))
        st, ck, text, _ = browser_login({"sub": "b1", "email": "bob@example.com", "email_verified": True})
        ok(st == 302 and with_session("/v1/me", ck)[1].get("name") == "bob", "a verified e-mail maps (case-insensitively) to its user")
        st, ck, text, _ = browser_login({"sub": "b2", "email": "bob@example.com", "email_verified": False})
        ok(st == 403 and ck is None, "an unverified e-mail never maps")
        st, ck, text, _ = browser_login({"sub": "admin-sub", "amr": ["pwd"]})
        ok(st == 403 and ck is None and "amr" in text, "a login without the required method (MFA) is refused", text[:160])
        for label, tamper in (("a wrong nonce", "nonce"), ("a wrong audience", "aud"), ("an expired token", "expired"), ("a tampered state", "state")):
            st, ck, text, _ = browser_login({"sub": "admin-sub"}, tamper=tamper)
            ok(st in (400, 403) and ck is None, f"{label} is refused", (st, text[:120]))
        idp["tamper"] = None
        st, ck, text, _ = browser_login({"sub": "admin-sub"}, drop_login_cookie=True)
        ok(st == 403 and ck is None, "a callback without the login cookie is refused")
        st, _, text = raw("GET", base + "/auth/callback?code=x&state=y")
        ok(st == 403, "a callback that did not start here is refused")
        # logout
        st, r, hh = with_session("/auth/logout", sess_cookie, "POST", {}, csrf=csrf)
        ok(st == 200 and "Max-Age=0" in (cookie_of(hh, "rm_session") or ""), "logout clears the cookie")
        # audit and config
        st, r = http("POST", "/v1/tools/admin_audit", body={"limit": 500})
        acts = {x["action"] for x in r.get("rows", [])}
        ok({"oidc-login", "oidc-denied", "stepup-required"} <= acts, "logins, refusals and step-up demands are in the audit log", sorted(acts))
        st, r = http("POST", "/v1/tools/admin_config", body={})
        cv = {v["name"]: v for v in r.get("variables", [])}
        ok(cv["OIDC_CLIENT_SECRET"]["value"] == "(set)" and cv["SESSION_SECRET"]["value"] == "(set)" and "idp-secret" not in json.dumps(r) and "smoke-session" not in json.dumps(r),
           "admin_config shows the OIDC settings and never the secrets")
        # failed-authentication throttling (an address of its own, so the other checks are unaffected)
        spoof = {"X-Forwarded-For": "203.0.113.77"}
        codes = []
        for i in range(42):
            req = urllib.request.Request(base + "/v1/me", headers={"Authorization": f"Bearer wrong-{i}", **spoof})
            try:
                urllib.request.urlopen(req, timeout=10)
            except urllib.error.HTTPError as e:
                codes.append(e.code)
        ok(codes[:40] == [401] * 40 and codes[40:] == [429, 429], "40 wrong tokens from one address are answered 401, then the address is throttled (429)", codes[-4:])
        req = urllib.request.Request(base + "/v1/me", headers={"Authorization": "Bearer " + admin, **spoof})
        try:
            urllib.request.urlopen(req, timeout=10)
            st, ra = 200, None
        except urllib.error.HTTPError as e:
            st, ra = e.code, e.headers.get("Retry-After")
        ok(st == 429 and ra and int(ra) > 0, "a throttled address is refused even with a valid token, with Retry-After", (st, ra))
        ok(http("GET", "/v1/me")[0] == 200, "other addresses are not affected")

        print("-- run-time settings: file, validation, live apply, hand edits, lock-out guard")
        def settings_view():
            st, r = http("POST", "/v1/tools/admin_settings", body={})
            return st, r, {x["name"]: x for x in r.get("settings", [])}

        st, r, sv = settings_view()
        ok(st == 200 and r["file"] == "/data/settings.json" and r["writable"] is True and r["pending_restart"] == [], "admin_settings lists the editable settings and the file", (st, {k: r.get(k) for k in ("file", "writable")}))
        ok(sv["WRITE_REPOS"]["source"] == "env" and sv["WRITE_REPOS"]["value"] == "acme/kbw,acme/kbw2" and sv["AUTH_FAIL_LIMIT"]["source"] == "env" and sv["DIST_MAX_FILE_BYTES"]["source"] == "env",
           "a value from the environment is reported as such", {k: sv[k]["source"] for k in ("WRITE_REPOS", "AUTH_FAIL_LIMIT")})
        ok(sv["MODULES"]["restart"] is True and sv["WRITE_REPOS"]["restart"] is False, "settings that need a restart are marked")
        ok(not any("SECRET" in n or "TOKEN" in n or "PASSWORD" in n for n in sv), "no secret is an editable setting")
        ok(http("POST", "/v1/tools/admin_settings", token=bob, body={})[0] == 403 and http("POST", "/v1/tools/admin_setting_set", token=bob, body={"key": "WRITE_REPOS", "value": "x/y"})[0] == 403,
           "only an admin can read or change settings")
        # live apply: one write repository fewer, effective at once
        st, r = http("POST", "/v1/tools/admin_setting_set", body={"key": "WRITE_REPOS", "value": "acme/kbw"})
        ok(st == 200 and r.get("ok") is True and r.get("restart_required") is False, "a setting is changed from the tool", (st, r))
        st, r = http("POST", "/v1/tools/kb_new", token=dual, body={"id": "after-edit", "title": "x", "body": "x", "repo": "acme/kbw2"})
        ok(st == 400 and "not a write repository" in json.dumps(r), "the change applies at once, without a restart", (st, r))
        settings_path = os.path.join(work, "data", "settings.json")
        saved = json.load(open(settings_path))
        ok(saved["settings"] == {"WRITE_REPOS": ["acme/kbw"]} and stat.S_IMODE(os.stat(settings_path).st_mode) == 0o600, "it is saved in the settings file (mode 600) as a typed value", saved)
        _, _, sv = settings_view()
        ok(sv["WRITE_REPOS"]["source"] == "file" and sv["WRITE_REPOS"]["value"] == "acme/kbw", "the file now wins over the environment", sv["WRITE_REPOS"])
        # validation: a bad value is refused and nothing is saved
        st, r = http("POST", "/v1/tools/admin_setting_set", body={"key": "DIST_BUNDLES", "value": "not-a-spec"})
        ok(st == 400 and "DIST_BUNDLES" in json.dumps(r) and "DIST_BUNDLES" not in open(settings_path).read(), "an invalid value is refused and not saved", (st, r))
        ok(http("POST", "/v1/tools/admin_setting_set", body={"key": "AUTH_FAIL_LIMIT", "value": "many"})[0] == 400, "a value of the wrong type is refused")
        ok(http("POST", "/v1/tools/admin_setting_set", body={"key": "GITEA_TOKEN", "value": "x"})[0] == 400, "a variable that is not an editable setting is refused")
        st, r = http("POST", "/v1/tools/admin_setting_set", body={"key": "OIDC_ISSUER", "value": ""})
        ok(st == 200, "clearing a list or text setting is allowed when the rest stays consistent")
        http("POST", "/v1/tools/admin_setting_unset", body={"key": "OIDC_ISSUER"})
        # a list setting that adds a bundle, live
        st, r = http("POST", "/v1/tools/admin_setting_set", body={"key": "DIST_BUNDLES", "value": "skills=acme/cfg:skills,rules=acme/cfg:rules,whole=acme/cfg,extra=acme/cfg:other"})
        st2, dl = http("POST", "/v1/tools/dist_list", body={})
        ok(st == 200 and "extra" in [b["name"] for b in dl.get("bundles", [])], "a new bundle is served as soon as it is saved", dl)
        # restart-only settings are saved and flagged
        st, r = http("POST", "/v1/tools/admin_setting_set", body={"key": "MODULES", "value": "kb-read,vault"})
        _, r2, sv = settings_view()
        ok(st == 200 and r.get("restart_required") is True and r2["pending_restart"] == ["MODULES"] and sv["MODULES"]["pending_restart"] is True, "a setting that needs a restart says so", (r, r2["pending_restart"]))
        ok(http("GET", "/v1/modules")[1]["modules"][0]["enabled"] is True and len(http("GET", "/v1/modules")[1]["modules"]) == 8, "...and the running modules do not change until then")
        http("POST", "/v1/tools/admin_setting_unset", body={"key": "MODULES"})
        _, r2, sv = settings_view()
        ok(r2["pending_restart"] == [], "putting it back clears the pending restart")
        # lock-out guard
        st, r = http("POST", "/v1/tools/admin_setting_set", body={"key": "ADMIN_HOSTS", "value": "elsewhere.example.com"})
        ok(st == 400 and "lock you out" in json.dumps(r) and "ADMIN_HOSTS" not in open(settings_path).read(), "a change that would lock out the host in use is refused", (st, r))
        st, r = http("POST", "/v1/tools/admin_setting_set", body={"key": "ADMIN_HOSTS", "value": "127.0.0.1"})
        ok(st == 200 and http("POST", "/v1/tools/admin_users", body={})[0] == 200, "a host list that contains the host in use is accepted")
        http("POST", "/v1/tools/admin_setting_unset", body={"key": "ADMIN_HOSTS"})
        # hand edit: picked up within seconds; a broken edit is ignored
        with open(settings_path, "w") as f:
            json.dump({"settings": {"AUTH_FAIL_LIMIT": 55, "WRITE_REPOS": ["acme/kbw"]}}, f)
        time.sleep(8)
        _, _, sv = settings_view()
        ok(sv["AUTH_FAIL_LIMIT"]["value"] == "55" and sv["AUTH_FAIL_LIMIT"]["source"] == "file", "editing the file by hand applies within seconds", sv["AUTH_FAIL_LIMIT"])
        with open(settings_path, "w") as f:
            f.write("{ not json")
        time.sleep(8)
        _, _, sv = settings_view()
        ok(sv["AUTH_FAIL_LIMIT"]["value"] == "55", "a broken file is ignored and the settings in effect stay")
        with open(settings_path, "w") as f:
            json.dump({"settings": {"DIST_BUNDLES": ["bad"]}}, f)
        time.sleep(8)
        _, _, sv = settings_view()
        ok(sv["AUTH_FAIL_LIMIT"]["value"] == "55" and sv["DIST_BUNDLES"]["value"] != "bad", "a file with an invalid value is not applied")
        with open(settings_path, "w") as f:
            json.dump({"settings": {}}, f)
        time.sleep(8)
        _, _, sv = settings_view()
        ok(sv["AUTH_FAIL_LIMIT"]["source"] == "env" and sv["WRITE_REPOS"]["source"] == "env" and sv["WRITE_REPOS"]["value"] == "acme/kbw,acme/kbw2", "emptying the file returns to the environment values")
        # CLI parity
        code, out, err = ctl("config", "list")
        ok(code == 0 and "WRITE_REPOS" in out and "settings file: /data/settings.json" in out and "[restart]" in out, "rmctl config list", out[:200] + err)
        code, out, _ = ctl("config", "get", "AUTH_FAIL_LIMIT")
        ok(code == 0 and out.strip() == "40", "rmctl config get", out)
        code, out, err = ctl("config", "set", "AUTH_FAIL_LIMIT", "45")
        ok(code == 0 and "saved" in out and "restart" not in out, "rmctl config set", out + err)
        ok(ctl("config", "get", "AUTH_FAIL_LIMIT")[1].strip() == "45", "...and it applied")
        code, out, err = ctl("config", "set", "MODULES", "kb-read")
        ok(code == 0 and "a restart is needed" in out, "rmctl config set tells when a restart is needed", out + err)
        ctl("config", "unset", "MODULES")
        code, out, err = ctl("config", "unset", "AUTH_FAIL_LIMIT")
        ok(code == 0 and "removed" in out and ctl("config", "get", "AUTH_FAIL_LIMIT")[1].strip() == "40", "rmctl config unset goes back to the environment value", out + err)
        code, out, err = ctl("config", "set", "DIST_BUNDLES", "garbage")
        ok(code != 0 and "DIST_BUNDLES" in (out + err), "rmctl config set refuses an invalid value")
        st, r = http("POST", "/v1/tools/admin_audit", body={"limit": 500})
        acts = {x["action"] for x in r.get("rows", [])}
        ok({"setting-set", "setting-unset"} <= acts, "every change is in the audit log", sorted(acts))
        ok("acme/kbw2" not in json.dumps([x for x in r["rows"] if x["action"].startswith("setting-")]), "the audit log names the setting, not the value")

        print("-- access model: address ranges, trusted proxies, an admin module that needs a session")

        def http_h(method, path, token=admin, body=None, headers=None):
            hdrs = dict(headers or {})
            if token:
                hdrs["Authorization"] = "Bearer " + token
            data = None
            if body is not None:
                hdrs["Content-Type"] = "application/json"
                data = json.dumps(body).encode()
            st_, _h, text = raw(method, base + path, headers=hdrs, data=data)
            try:
                return st_, json.loads(text or "{}")
            except ValueError:
                return st_, {"raw": text}

        spoof = lambda ip: {"X-Forwarded-For": ip}  # noqa: E731
        me = "203.0.113.9"
        st, r = http_h("POST", "/v1/tools/admin_setting_set", body={"key": "ADMIN_ALLOWED_CIDRS", "value": "198.51.100.0/24"}, headers=spoof(me))
        ok(st == 400 and "lock you out" in json.dumps(r) and "ADMIN_ALLOWED_CIDRS" not in open(settings_path).read(), "a range that excludes the caller's own address is refused", (st, r))
        st, r = http_h("POST", "/v1/tools/admin_setting_set", body={"key": "ADMIN_ALLOWED_CIDRS", "value": "203.0.113.0/24"}, headers=spoof(me))
        ok(st == 200, "a range that contains it is accepted", (st, r))
        ok(http_h("POST", "/v1/tools/admin_users", body={}, headers=spoof(me))[0] == 200, "the admin module answers inside the range")
        st, r = http_h("POST", "/v1/tools/admin_users", body={}, headers=spoof("198.51.100.1"))
        ok(st == 403 and "not served to this address" in json.dumps(r), "...and refuses an address outside it", (st, r))
        ok(http_h("POST", "/v1/tools/admin_users", body={})[0] == 403, "...and a caller whose address is the proxy's (no forwarded address)")
        ok(http_h("POST", "/v1/tools/kb_scan", body={"text": "x"}, headers=spoof("192.0.2.77"))[0] == 200, "other modules have no address rule")
        st, tools = http_h("GET", "/v1/tools", headers=spoof("198.51.100.1"))
        ok(st == 200 and not any(t["name"].startswith("admin_") for t in tools["tools"]), "tools outside the caller's address are not even listed", [t["name"] for t in tools["tools"]][:3])
        # a trusted-proxy list that would make the forwarded address worthless cannot be saved by someone relying on it
        st, r = http_h("POST", "/v1/tools/admin_setting_set", body={"key": "TRUSTED_PROXIES", "value": "192.0.2.0/24"}, headers=spoof(me))
        ok(st == 400 and "lock you out" in json.dumps(r), "changing the trusted proxies so the caller would lose access is refused", (st, r))
        http_h("POST", "/v1/tools/admin_setting_unset", body={"key": "ADMIN_ALLOWED_CIDRS"}, headers=spoof(me))
        st, r = http_h("POST", "/v1/tools/admin_setting_set", body={"key": "TRUSTED_PROXIES", "value": "192.0.2.0/24"}, headers=spoof(me))
        ok(st == 200, "...but is fine while no address rule depends on it", (st, r))
        st, r = http_h("POST", "/v1/tools/admin_setting_set", body={"key": "ADMIN_ALLOWED_CIDRS", "value": "203.0.113.0/24"}, headers=spoof(me))
        ok(st == 400 and "lock you out" in json.dumps(r), "a forwarded address from a proxy that is not trusted is not believed (it cannot be used to claim an allowed address)", (st, r))
        http_h("POST", "/v1/tools/admin_setting_unset", body={"key": "TRUSTED_PROXIES"})
        ok(http_h("POST", "/v1/tools/admin_setting_set", body={"key": "ADMIN_ALLOWED_CIDRS", "value": "not-a-range"})[0] == 400, "an invalid range is refused")
        st, r = http_h("POST", "/v1/tools/admin_setting_set", body={"key": "VAULT_ALLOWED_CIDRS", "value": "198.51.100.0/24"})
        ok(st == 200 and http_h("POST", "/v1/tools/vault_list", body={}, headers=spoof("203.0.113.5"))[0] == 403 and http_h("POST", "/v1/tools/vault_list", body={}, headers=spoof("198.51.100.5"))[0] == 200,
           "the vault can have its own address range", st)
        http_h("POST", "/v1/tools/admin_setting_unset", body={"key": "VAULT_ALLOWED_CIDRS"})
        # the admin module only for a signed-in session
        st, r = http_h("POST", "/v1/tools/admin_setting_set", body={"key": "ADMIN_REQUIRE_SESSION", "value": "true"})
        ok(st == 400 and "signed-in session" in json.dumps(r), "switching on 'admin needs a session' from a token is refused", (st, r))
        st, ck, text, _ = browser_login({"sub": "admin-sub"})
        csrf3 = with_session("/auth/status", ck)[1]["session"]["csrf"]
        st, r, _ = with_session("/v1/tools/admin_setting_set", ck, "POST", {"key": "ADMIN_REQUIRE_SESSION", "value": "true"}, csrf=csrf3)
        ok(st == 200, "...but allowed from a signed-in session", (st, r))
        st, r = http_h("POST", "/v1/tools/admin_users", body={})
        ok(st == 200 and len(r.get("users", [])) >= 3, "after that a token can still READ the admin module", (st, r))
        st, r = http_h("POST", "/v1/tools/admin_user_set", body={"name": "bob", "write_repos": []})
        ok(st == 403 and "signed-in session" in json.dumps(r), "...but no longer change anything with it", (st, r))
        ok(http_h("POST", "/v1/tools/kb_scan", body={"text": "x"})[0] == 200 and http_h("POST", "/v1/tools/vault_list", body={})[0] == 200, "...while the knowledge base and the vault still work with it")
        st, r, _ = with_session("/v1/tools/admin_users", ck, "POST", {}, csrf=csrf3)
        ok(st == 200 and len(r.get("users", [])) >= 3, "the session still administers", (st, r))
        st, mods_doc, _ = with_session("/v1/modules", ck)
        ok([m["usable"] for m in mods_doc["modules"] if m["name"] == "admin"] == [True], "the module list shows admin usable for the session")
        code, out, err = ctl("config", "list")
        ok(code == 0 and "WRITE_REPOS" in out, "rmctl, which uses a token, can read the settings", out + err)
        code, out, err = ctl("config", "set", "WRITE_REPOS", "acme/kbw3")
        ok(code != 0 and "elevation" in (out + err), "...and is refused when it changes them", out + err)

        print("-- operators and elevations: a token administers only while a human allows it")

        def fresh_session():
            _st, ck_, _t, _h = browser_login({"sub": "admin-sub"})
            return ck_, with_session("/auth/status", ck_)[1]["session"]["csrf"]

        def as_admin(tool_name, body):
            ck_, cs_ = fresh_session()
            return with_session("/v1/tools/" + tool_name, ck_, "POST", body, csrf=cs_)[:2]

        st, r = as_admin("admin_user_set", {"name": "ops-bot", "operator": True})
        ok(st == 200 and r.get("token"), "a session creates an operator", (st, r))
        ops = r["token"]
        st, r = http_h("POST", "/v1/tools/admin_settings", token=ops, body={})
        ok(st == 200 and any(s["name"] == "ADMIN_HOSTS" and s["session_only"] for s in r.get("settings", [])), "the operator reads the settings (and sees which are session-only)", st)
        st, r = http_h("POST", "/v1/tools/admin_users", token=ops, body={})
        ok(st == 200 and any(u["name"] == "ops-bot" and u["operator"] for u in r.get("users", [])), "...and the users")
        st, tl = http_h("GET", "/v1/tools", token=ops)
        ok(st == 200 and {"admin_setting_set", "admin_elevate", "admin_users"} <= {t["name"] for t in tl.get("tools", [])}, "the operator's tool list shows the changing tools too, so a client learns them once")
        st, r = http_h("POST", "/v1/tools/admin_setting_set", token=ops, body={"key": "WRITE_REPOS", "value": "acme/kbw3"})
        ok(st == 403 and "elevation" in json.dumps(r), "without an elevation it cannot change anything", (st, r))
        st, r = http_h("POST", "/v1/tools/admin_elevate", token=ops, body={"user": "ops-bot", "minutes": 30})
        ok(st == 403, "it cannot elevate itself", (st, r))
        ok(http_h("POST", "/v1/tools/admin_elevate", body={"user": "ops-bot", "minutes": 30})[0] == 403, "an admin token cannot elevate either, when sessions are required")
        st, r = as_admin("admin_elevate", {"user": "ops-bot", "minutes": 0})
        ok(st == 400, "an elevation needs 1 to 720 minutes", (st, r))
        st, r = as_admin("admin_elevate", {"user": "bob", "minutes": 5})
        ok(st == 400 and "operator" in json.dumps(r), "only an operator or admin can be elevated", (st, r))
        st, r = as_admin("admin_elevate", {"user": "ops-bot", "minutes": 30, "note": "smoke test"})
        ok(st == 200 and r.get("until_iso"), "a signed-in admin elevates the operator", (st, r))
        st, r = http_h("POST", "/v1/tools/admin_setting_set", token=ops, body={"key": "WRITE_REPOS", "value": "acme/kbw3"})
        ok(st == 200, "now the operator's token changes an everyday setting", (st, r))
        for key in ("ADMIN_HOSTS", "OIDC_ISSUER", "ADMIN_REQUIRE_SESSION", "TRUSTED_PROXIES", "MODULES"):
            st, r = http_h("POST", "/v1/tools/admin_setting_set", token=ops, body={"key": key, "value": "x" if key != "ADMIN_REQUIRE_SESSION" else "false"})
            ok(st == 400 and "decides who gets in" in json.dumps(r), "...but not " + key + " (it decides who gets in)", (st, r))
        st, r = http_h("POST", "/v1/tools/admin_setting_unset", token=ops, body={"key": "ADMIN_REQUIRE_SESSION"})
        ok(st == 400, "...nor remove the session requirement", (st, r))
        st, r = http_h("POST", "/v1/tools/admin_user_set", token=ops, body={"name": "ops-peer", "collections": ["acme/kb-main"]})
        ok(st == 200 and r.get("created"), "it creates an ordinary user", (st, r))
        for bad, why in (({"name": "ops-peer", "admin": True}, "make an admin"), ({"name": "ops-peer", "operator": True}, "make an operator"),
                         ({"name": "ops-peer", "oidc": ["sub:x"]}, "map an OIDC identity"), ({"name": "admin", "write_repos": []}, "change an admin"),
                         ({"name": "ops-bot", "collections": []}, "change an operator")):
            st, r = http_h("POST", "/v1/tools/admin_user_set", token=ops, body=bad)
            ok(st == 400, "...but cannot " + why, (st, r))
        for tool_name, body in (("admin_user_rotate", {"name": "ops-peer"}), ("admin_user_delete", {"name": "ops-peer"}),
                                ("admin_elevate", {"user": "ops-bot", "minutes": 600}), ("vault_rewrap", {"action": "abort", "user": "ops-peer"})):
            st, r = http_h("POST", "/v1/tools/" + tool_name, token=ops, body=body)
            ok(st in (400, 403), "...and cannot " + tool_name, (st, r))
        ok(http_h("POST", "/v1/tools/kb_mirror", token=ops, body={})[0] in (400, 403), "an operator is not an admin: the mirrors stay closed")
        st, r = http_h("POST", "/v1/tools/admin_elevations", token=ops, body={})
        ok(st == 200 and [e["user"] for e in r["elevations"]] == ["ops-bot"] and r["elevations"][0]["note"] == "smoke test", "the elevation is listed with who and why", (st, r))
        code, out, err = ctl("elevate", "list")
        ok(code == 0 and "ops-bot" in out and "smoke test" in out, "rmctl elevate list", out + err)
        st, r = http_h("POST", "/v1/tools/admin_audit", token=ops, body={"limit": 100})
        acts = {(x["action"], x["principal"]) for x in r.get("rows", [])}
        ok(("elevate", "admin") in acts and ("setting-set", "ops-bot") in acts and ("user-create", "ops-bot") in acts, "the audit log shows who granted it and what was done with it", sorted(acts)[:8])
        st, r = http_h("POST", "/v1/tools/admin_elevate_end", token=ops, body={"user": "admin"})
        ok(st == 403 or (st == 400 and "someone else" in json.dumps(r)), "an operator cannot end someone else's elevation", (st, r))
        st, r = http_h("POST", "/v1/tools/admin_elevate_end", token=ops, body={})
        ok(st == 200 and r.get("ended") is True, "it can end its own", (st, r))
        st, r = http_h("POST", "/v1/tools/admin_setting_set", token=ops, body={"key": "WRITE_REPOS", "value": "acme/kbw4"})
        ok(st == 403, "and then it is back to reading only", (st, r))
        as_admin("admin_elevate", {"user": "ops-bot", "minutes": 5})
        st, r = as_admin("admin_elevate_end", {"user": "ops-bot"})
        ok(st == 200 and r.get("ended") is True, "an admin session ends anyone's elevation", (st, r))
        # an elevation grants nothing to a user that is not an operator, and is gone with the user
        st, r = http_h("POST", "/v1/tools/admin_users", token=ops, body={})
        ok(st == 200, "the operator can still read")
        as_admin("admin_setting_unset", {"key": "WRITE_REPOS"})
        as_admin("admin_user_delete", {"name": "ops-peer"})
        as_admin("admin_user_delete", {"name": "ops-bot"})
        # the way out: edit the file by hand
        with open(settings_path, "w") as f:
            json.dump({"settings": {}}, f)
        time.sleep(8)
        ok(http_h("POST", "/v1/tools/admin_users", body={})[0] == 200, "removing the key from the settings file by hand restores token access (break-glass)")

        print("-- container identity: PUID, PGID, UMASK and TZ")
        ident_env = ["-e", f"GITEA_URL=http://host.docker.internal:{fake_port}", "-e", "GITEA_TOKEN=dummy", "-e", "GIT_REPOS=acme/none",
                     "-e", "EMBED_URL=http://127.0.0.1:1/v1/embeddings", "-e", "REDIS_URL=redis://redis:6379/0", "-e", "USERS_FILE=/run/users.json",
                     "-e", "VAULT_DB=/data/vault.sqlite3", "-e", "ALLOWED_HOSTS=127.0.0.1,localhost", "-e", "POLL_SECONDS=3600"]

        def variant(vname, env, data_dir, extra=()):
            sh("docker", "rm", "-f", vname)
            return sh("docker", "run", "-d", "--name", vname, "--network", net, "-p", "127.0.0.1::8000", "--add-host", "host.docker.internal:host-gateway",
                      *ident_env, *env, *extra, "-v", f"{users}:/run/users.json", "-v", f"{data_dir}:/data", image)

        def variant_base(vname):
            port_ = sh("docker", "port", vname, "8000/tcp").stdout.strip().split(":")[-1]
            return f"http://127.0.0.1:{port_}"

        def variant_call(vbase, tool_name, body):
            req = urllib.request.Request(vbase + "/v1/tools/" + tool_name, data=json.dumps(body).encode(), method="POST",
                                         headers={"Authorization": "Bearer " + admin, "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as resp_:
                return json.loads(resp_.read())

        def variant_up(vbase):
            for _ in range(60):
                try:
                    if urllib.request.urlopen(vbase + "/healthz", timeout=2).status == 200:
                        return True
                except Exception:  # noqa: BLE001
                    time.sleep(1)
            return False

        ident_dir = os.path.join(work, "ident-data")
        os.makedirs(ident_dir)
        os.chmod(ident_dir, 0o777)
        with open(os.path.join(ident_dir, "preexisting.txt"), "w") as f:
            f.write("x")
        r = variant(name + "-ident", ["-e", "PUID=1234", "-e", "PGID=2345", "-e", "UMASK=027", "-e", "TZ=Asia/Tokyo"], ident_dir)
        ok(r.returncode == 0, "a container started as root with PUID/PGID starts", r.stderr)
        vb = variant_base(name + "-ident")
        ok(variant_up(vb), "...and serves")
        cfgd = variant_call(vb, "admin_config", {})
        rt = cfgd.get("runtime", {})
        ok(rt.get("uid") == 1234 and rt.get("gid") == 2345, "the service runs as PUID:PGID", rt)
        ok(rt.get("tz") == "Asia/Tokyo" and rt.get("utc_offset") == "+09:00", "TZ sets the time zone (offset +09:00)", rt)
        stv = os.stat(os.path.join(ident_dir, "vault.sqlite3"))
        ok((stv.st_uid, stv.st_gid) == (1234, 2345), "files the service creates belong to PUID:PGID", (stv.st_uid, stv.st_gid))
        ok(stat.S_IMODE(stv.st_mode) & 0o007 == 0, "UMASK=027 keeps 'other' out of the files it creates", oct(stat.S_IMODE(stv.st_mode)))
        pre = os.stat(os.path.join(ident_dir, "preexisting.txt"))
        ok((pre.st_uid, pre.st_gid) == (1234, 2345), "files already in the data directory are handed over to PUID:PGID too", (pre.st_uid, pre.st_gid))
        variant_call(vb, "admin_user_set", {"name": "tz-probe", "collections": ["acme/kb-main"]})
        rows = variant_call(vb, "admin_audit", {"limit": 5}).get("rows", [])
        ok(any(x["ts"].endswith("+09:00") for x in rows), "audit timestamps carry the configured offset", [x["ts"] for x in rows][:2])
        sh("docker", "rm", "-f", name + "-ident")

        for label, env, needle in (("a time zone the image does not know", ["-e", "TZ=Europe/Atlantis"], "TZ=Europe/Atlantis"),
                                   ("PUID=0", ["-e", "PUID=0"], "refusing to run the service as root"),
                                   ("a PUID that is not a number", ["-e", "PUID=abc"], "plain numbers"),
                                   ("an invalid UMASK", ["-e", "UMASK=999"], "UMASK")):
            sh("docker", "rm", "-f", name + "-bad")
            out = sh("docker", "run", "--name", name + "-bad", "--network", net, *ident_env, *env, "-v", f"{users}:/run/users.json", image)
            ok(out.returncode != 0 and needle in (out.stderr + out.stdout), "refused at start: " + label, (out.stderr + out.stdout)[-200:])
            sh("docker", "rm", "-f", name + "-bad")

        # an orchestrator that sets the user keeps working: PUID and PGID are then irrelevant
        user_dir = os.path.join(work, "user-data")
        os.makedirs(user_dir)
        os.chmod(user_dir, 0o777)
        r = variant(name + "-user", ["-e", "TZ=Europe/Berlin"], user_dir, extra=["--user", f"{os.getuid()}:{os.getgid()}"])
        vb = variant_base(name + "-user")
        ok(r.returncode == 0 and variant_up(vb), "a container started with --user still works")
        rt = variant_call(vb, "admin_config", {}).get("runtime", {})
        ok(rt.get("uid") == os.getuid() and rt.get("tz") == "Europe/Berlin" and rt.get("utc_offset") in ("+01:00", "+02:00"), "...with the given user and the time zone", rt)
        sh("docker", "rm", "-f", name + "-user")

        print("-- token rotation")
        http("POST", "/v1/vault/entry", token=bob, body={"key": "mine", "value": "bobs-secret"})
        script = os.path.join(ROOT, "tools", "ops", "rotate-token.py")
        # the script edits users.json in place, so give it a writable copy the container also sees
        os.chmod(users, 0o666)
        r = subprocess.run([sys.executable, script, "bob", "--users-file", users, "--url", base, "--admin", "admin",
                            "--no-vault-entry"], capture_output=True, text=True, timeout=120)
        ok(r.returncode == 0 and "verified" in r.stdout, "rotate-token.py succeeds", r.stdout[-300:] + r.stderr[-300:])
        new_bob = {u["name"]: u["token"] for u in json.load(open(users))["users"]}["bob"]
        st, r2 = http("GET", "/v1/vault/entries?ns=bob", token=new_bob)
        ok(st == 200 and any(x["value"] == "bobs-secret" for x in r2.get("entries", [])), "namespace readable with the new token")
        ok(http("GET", "/v1/vault/entries?ns=bob", token=bob)[0] == 401, "old token rejected")
    finally:
        sh("docker", "rm", "-f", name, name + "-redis", name + "-ident", name + "-bad", name + "-user")
        sh("docker", "network", "rm", net)
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(idp_dir, ignore_errors=True)
        fake.shutdown()
        idp_server.shutdown()

    print("smoke: " + ("ALL PASS" if FAILS == 0 else f"{FAILS} FAILURE(S)"))
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
