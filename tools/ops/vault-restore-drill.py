#!/usr/bin/env python3
"""Restore drill for the rustyMind vault.

A backup you have never restored is a hope, not a backup. This boots a THROWAWAY
rustyMind (own docker network + redis, loopback port, dummy Gitea/embedding
settings) from a backup snapshot and compares what it serves with the LIVE vault,
entry by entry, using value fingerprints (values are held in memory only, never
printed or written). It proves: the snapshot opens (incl. schema migration by the
image you pass), every wrapped key still unwraps with the tokens in the backed-up
users.json, and every value decrypts to the same bytes as the live one.

  vault-restore-drill.py [--backup-dir DIR] [--stamp YYYYmmdd-HHMMSS | --fresh]
                         [--image IMG] [--live-url URL] [--live-users PATH]
                         [--live-host HOST]

  --fresh       take a new snapshot first (so live and backup are the same moment)
  --image       image to boot (default rustymind:latest; pass the NEW image to rehearse
                an upgrade: the old-schema snapshot must migrate and still match)
Exit 0 = restored vault matches live; 1 = any mismatch / failure.
"""
import argparse
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def run(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def entries(url, token, host=None):
    req = urllib.request.Request(url.rstrip("/") + "/v1/vault/entries")
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("User-Agent", "restore-drill/1")
    if host:
        req.add_header("Host", host)
    with urllib.request.urlopen(req, timeout=60) as r:
        data = json.loads(r.read().decode())
    out = {}
    for e in data.get("entries", []):
        out[(e["namespace"], e["key"])] = hashlib.sha256(e["value"].encode()).hexdigest()[:16]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backup-dir", default=os.environ.get("BACKUP_DIR", "./backup"))
    ap.add_argument("--stamp", default=None)
    ap.add_argument("--fresh", action="store_true")
    ap.add_argument("--image", default=os.environ.get("RUSTYMIND_IMAGE", "rustymind:latest"))
    ap.add_argument("--live-url", default=os.environ.get("RUSTYMIND_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--live-users", default=os.environ.get("USERS_FILE", "./users.json"))
    ap.add_argument("--live-host", default=None)
    a = ap.parse_args()

    if a.fresh:
        r = run(sys.executable, os.path.join(HERE, "vault-backup.py"), "--dir", a.backup_dir)
        print(r.stdout.strip() or r.stderr.strip())
        if r.returncode != 0:
            sys.exit("error: fresh backup failed")
    manifests = sorted(glob.glob(os.path.join(a.backup_dir, "manifest-*.json")))
    if a.stamp:
        manifests = [m for m in manifests if a.stamp in m]
    if not manifests:
        sys.exit("error: no backup manifest found")
    mpath = manifests[-1]
    m = json.load(open(mpath))
    vault_snap = os.path.join(a.backup_dir, m["vault_file"])
    users_snap = os.path.join(a.backup_dir, m["users_file"])
    print(f"drill from {os.path.basename(mpath)} (created {m['created']}), image {a.image}")

    # integrity of the backup files against the manifest
    for f, want in ((vault_snap, m["vault_sha256"]), (users_snap, m["users_sha256"])):
        h = hashlib.sha256(open(f, "rb").read()).hexdigest()
        if h != want:
            sys.exit(f"error: {os.path.basename(f)} does not match its manifest checksum")
    print("backup files match their manifest checksums")

    name = f"rm-drill-{os.getpid()}"
    net = f"{name}-net"
    work = tempfile.mkdtemp(prefix="rm-drill-")
    failures = []
    try:
        os.makedirs(os.path.join(work, "data"))
        shutil.copyfile(vault_snap, os.path.join(work, "data", "vault.sqlite3"))
        shutil.copyfile(users_snap, os.path.join(work, "users.json"))
        uid = os.getuid()
        os.chmod(work, 0o755)  # the container user must be able to traverse
        os.chmod(os.path.join(work, "data"), 0o755)
        os.chmod(os.path.join(work, "data", "vault.sqlite3"), 0o644)
        os.chmod(os.path.join(work, "users.json"), 0o644)

        r = run("docker", "network", "create", net)
        if r.returncode != 0:
            sys.exit("error: docker network: " + r.stderr.strip())
        r = run("docker", "run", "-d", "--name", f"{name}-redis", "--network", net, "--network-alias", "rm-redis", "redis:8")
        if r.returncode != 0:
            sys.exit("error: redis: " + r.stderr.strip())
        r = run("docker", "run", "-d", "--name", name, "--network", net, "--user", f"{uid}:{os.getgid()}",
                "-p", "127.0.0.1::8000",
                "-e", "GITEA_TOKEN=drill-dummy", "-e", "GIT_REPOS=drill/none", "-e", "GIT_REF=main",
                "-e", "EMBED_URL=http://127.0.0.1:1/v1/embeddings", "-e", "REDIS_URL=redis://rm-redis:6379/0",
                "-e", "USERS_FILE=/run/users.json", "-e", "VAULT_DB=/data/vault.sqlite3",
                "-e", "ALLOWED_HOSTS=127.0.0.1", "-e", "POLL_SECONDS=3600",
                "-v", f"{work}/users.json:/run/users.json:ro", "-v", f"{work}/data:/data", a.image)
        if r.returncode != 0:
            sys.exit("error: starting the drill instance: " + r.stderr.strip())
        port = run("docker", "port", name, "8000/tcp").stdout.strip().split(":")[-1]
        base = f"http://127.0.0.1:{port}"
        up = False
        for _ in range(60):
            try:
                with urllib.request.urlopen(base + "/healthz", timeout=2) as resp:
                    up = resp.status == 200
                    if up:
                        break
            except Exception:  # noqa: BLE001
                pass
            time.sleep(1)
        if not up:
            logs = run("docker", "logs", "--tail", "15", name)
            sys.exit("error: drill instance did not become healthy:\n" + (logs.stdout + logs.stderr)[-800:])
        print(f"drill instance up on {base}")

        backed_users = json.load(open(users_snap))["users"]
        live_users = json.load(open(a.live_users))["users"]
        b_admin = next(u["token"] for u in backed_users if u.get("admin"))
        l_admin = next(u["token"] for u in live_users if u.get("admin"))
        restored = entries(base, b_admin, host="127.0.0.1")
        live = entries(a.live_url, l_admin, host=a.live_host)
        print(f"restored: {len(restored)} entries | live: {len(live)} entries")

        missing = sorted(set(live) - set(restored))
        extra = sorted(set(restored) - set(live))
        differ = sorted(k for k in set(live) & set(restored) if live[k] != restored[k])
        for k in missing:
            failures.append(f"missing in restore: {k[0]}/{k[1]}")
        for k in extra:
            failures.append(f"only in restore (deleted on live since the backup?): {k[0]}/{k[1]}")
        for k in differ:
            failures.append(f"value differs: {k[0]}/{k[1]}")

        # every backed-up principal must authenticate and read its own accessible set
        for u in backed_users:
            if u.get("modules") and "vault" not in u["modules"]:
                continue  # a user limited to other modules (an operator, a kb-only agent) has no vault to read
            try:
                entries(base, u["token"], host="127.0.0.1")
            except urllib.error.HTTPError as e:
                failures.append(f"principal {u['name']} cannot read from the restored vault (HTTP {e.code})")
        print(f"{len(backed_users)} principals checked against the restored registry")
    finally:
        run("docker", "rm", "-f", name, f"{name}-redis")
        run("docker", "network", "rm", net)
        shutil.rmtree(work, ignore_errors=True)

    if failures:
        print("DRILL FAILED:")
        for f in failures:
            print("  -", f)
        sys.exit(1)
    print("DRILL PASSED: the restored vault matches the live vault entry for entry")


if __name__ == "__main__":
    main()
