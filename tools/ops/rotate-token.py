#!/usr/bin/env python3
"""Rotate one rustyMind user's token in users.json.

users.json is mounted read-only into the container, so the swap is a host step.
The script backs up the file, generates a new token in-process, rewrites the file
in place (same inode for a single-file bind mount), and verifies that the new token
works while the old one is rejected. Any failure restores the original file.

  python3 tools/ops/rotate-token.py USER [--users-file F] [--url URL]
                                         [--admin NAME] [--out FILE] [--dry-run]

The token is never printed or put on argv. It is delivered only through users.json
and, optionally, a mode-600 --out file.
"""
import argparse
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request


def http(url, token, method="GET", body=None, host=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("User-Agent", "rotate-token/1")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if host:
        req.add_header("Host", host)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"error": raw[:200]}


def write_in_place(path, obj, compact):
    """Rewrite the file keeping its inode with one write, so a bind mount follows it."""
    ino = os.stat(path).st_ino
    text = json.dumps(obj) if compact else json.dumps(obj, indent=2)
    with open(path, "r+") as f:
        f.seek(0)
        f.write(text)
        f.truncate()
        f.flush()
        os.fsync(f.fileno())
    assert os.stat(path).st_ino == ino, "inode changed - bind mount would go stale"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("user")
    ap.add_argument("--users-file", default=os.environ.get("USERS_FILE", "./users.json"))
    ap.add_argument("--url", default=os.environ.get("RUSTYMIND_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--host", default=None, help="Host header override (e.g. when --url is loopback)")
    ap.add_argument("--admin", default="admin", help="accepted for compatibility; no re-wrap is performed")
    ap.add_argument("--out", default=None, help="also write the new token to this mode-600 file")
    ap.add_argument("--dry-run", action="store_true", help="check everything, change nothing")
    a = ap.parse_args()

    path = a.users_file
    raw = open(path).read()
    reg = json.loads(raw)
    compact = raw.count("\n") <= 1
    users = {u["name"]: u for u in reg["users"]}
    if a.user not in users:
        sys.exit(f"error: {a.user!r} is not in {path}")
    if a.admin not in users or not users[a.admin].get("admin"):
        sys.exit(f"error: {a.admin!r} is not an admin in {path}")
    old_tok = users[a.user]["token"]

    base = a.url.rstrip("/")
    if a.dry_run:
        print(f"dry-run ok: would rotate {a.user} via {base} (users file {path})")
        return

    new_tok = secrets.token_hex(32)
    backup = f"{path}.bak-{time.strftime('%Y%m%d-%H%M%S')}"
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(raw)
    swapped = False

    def rollback(why):
        print(f"ROLLBACK: {why}", file=sys.stderr)
        if swapped:
            with open(path, "r+") as f:
                f.seek(0)
                f.write(raw)
                f.truncate()
                f.flush()
                os.fsync(f.fileno())
        sys.exit(f"error: {why} (backup: {backup})")

    users[a.user]["token"] = new_tok
    try:
        write_in_place(path, reg, compact)
        swapped = True
    except Exception as e:  # noqa: BLE001
        rollback(f"could not rewrite users file: {e}")

    # The registry reloads on mtime; allow a short window for that reload.
    verified = False
    for _ in range(10):
        st_new, _ = http(base + "/v1/me", new_tok, host=a.host)
        st_old, _ = http(base + "/v1/me", old_tok, host=a.host)
        if st_new == 200 and st_old == 401:
            verified = True
            break
        time.sleep(1)
    if not verified:
        rollback(f"verification failed (new={st_new}, old={st_old})")
    print(f"verified: new token authenticates (HTTP {st_new}), old token is rejected (HTTP {st_old})")

    if a.out:
        fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(new_tok + "\n")
        print(f"new token also written to {a.out} (mode 600) - delete it after distributing")
    print(f"done. users.json backup: {backup}")


if __name__ == "__main__":
    main()
