#!/usr/bin/env python3
"""Rotate one rustyMind user's token without orphaning their vault namespaces.

users.json is mounted read-only into the container, so the swap is a host step.
The server side is two-phase (stage -> commit), the staged copy works as a
read-only fallback in between, so there is no lock-out window:

  1. back up users.json next to itself (users.json.bak-<timestamp>, mode 600)
  2. generate the new token in-process (secrets.token_hex(32))
  3. POST /v1/vault/rewrap stage   - wraps every namespace key the user holds
  4. rewrite users.json IN PLACE   - same inode (single-file bind mount), one write
  5. POST /v1/vault/rewrap commit  - promotes the staged copies (old token unwraps nothing)
  6. verify: new token -> 200, old token -> 401
  7. if the vault holds the token as an entry (default: <admin>/kb-token__<user>),
     update it, so `rmvault get` stays the way to hand the token to its consumer

Any failure before step 5 completes rolls back (users.json restored, staged copies
dropped). The token is never printed and never put on argv; it is delivered only
through users.json, the vault entry, and (optionally) a mode-600 --out file.

  python3 deploy/rotate-token.py USER [--users-file F] [--url URL] [--admin NAME]
                                      [--vault-entry NS/KEY | --no-vault-entry]
                                      [--out FILE] [--dry-run]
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
    """Rewrite the file keeping its inode (a single-file bind mount follows the
    inode, not the path) with ONE write so the server never sees a half file."""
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
    ap.add_argument("--admin", default="admin", help="admin principal that performs the re-wrap")
    ap.add_argument("--vault-entry", default=None, help="NS/KEY holding the token (default ADMIN/kb-token__USER)")
    ap.add_argument("--no-vault-entry", action="store_true")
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
    admin_tok = users[a.admin]["token"]
    old_tok = users[a.user]["token"]
    if a.user == a.admin:
        print("note: rotating the admin that performs the re-wrap - works, the staged copy covers the gap")

    base = a.url.rstrip("/")
    st, _ = http(base + "/v1/vault/entries?ns=" + a.admin, admin_tok, host=a.host)
    if st != 200:
        sys.exit(f"error: admin check against {base} failed (HTTP {st})")
    if a.dry_run:
        print(f"dry-run ok: would rotate {a.user} via {base} (users file {path}, admin {a.admin})")
        return

    new_tok = secrets.token_hex(32)
    backup = f"{path}.bak-{time.strftime('%Y%m%d-%H%M%S')}"
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(raw)
    original_raw = raw
    swapped = False

    def rollback(why):
        print(f"ROLLBACK: {why}", file=sys.stderr)
        try:
            if swapped:
                with open(path, "r+") as f:
                    f.seek(0)
                    f.write(original_raw)
                    f.truncate()
                    f.flush()
                    os.fsync(f.fileno())
            http(base + "/v1/vault/rewrap", admin_tok, "POST", {"user": a.user, "action": "abort"}, a.host)
        except Exception as e:  # noqa: BLE001
            print(f"rollback problem: {e} (backup: {backup})", file=sys.stderr)
        sys.exit(f"error: {why}")

    # 3. stage
    st, rep = http(base + "/v1/vault/rewrap", admin_tok, "POST",
                   {"user": a.user, "action": "stage", "new_token": new_tok}, a.host)
    if st != 200:
        rollback(f"stage failed: HTTP {st} {rep.get('error', rep)}")
    if rep.get("failed"):
        rollback(f"stage could not unwrap namespaces {rep['failed']} with the current token")
    print(f"staged {len(rep.get('namespaces', []))} namespace key(s) for {a.user}")

    # 4. swap in users.json
    users[a.user]["token"] = new_tok
    try:
        write_in_place(path, reg, compact)
        swapped = True
    except Exception as e:  # noqa: BLE001
        rollback(f"could not rewrite users file: {e}")

    # 5. commit (the registry reloads on mtime; retry briefly)
    committed = None
    for _ in range(10):
        st, rep = http(base + "/v1/vault/rewrap", admin_tok if a.user != a.admin else new_tok, "POST",
                       {"user": a.user, "action": "commit"}, a.host)
        if st == 200 and not rep.get("failed"):
            committed = rep
            break
        time.sleep(1)
    if committed is None:
        rollback(f"commit did not go through (HTTP {st} {rep})")
    print(f"committed {len(committed['namespaces'])} namespace key(s)")

    # 6. verify
    st_new, _ = http(base + "/v1/vault/entries?ns=" + a.user, new_tok, host=a.host)
    st_old, _ = http(base + "/v1/vault/entries?ns=" + a.user, old_tok, host=a.host)
    if st_new not in (200, 403) or st_old != 401:
        # 403 = authenticated but namespace not readable by this user; both prove auth works
        print(f"WARNING: verification unexpected (new={st_new}, old={st_old}); backup: {backup}", file=sys.stderr)
        sys.exit(2)
    print(f"verified: new token authenticates (HTTP {st_new}), old token is rejected (HTTP {st_old})")

    # 7. vault copy of the token
    if not a.no_vault_entry:
        ns, key = (a.vault_entry.split("/", 1) if a.vault_entry else (a.admin, f"kb-token__{a.user}"))
        admin_now = new_tok if a.user == a.admin else admin_tok
        st, hist = http(f"{base}/v1/vault/history?ns={ns}&key={key}", admin_now, host=a.host)
        if st == 200 and hist.get("versions"):
            st, rep = http(base + "/v1/vault/entry", admin_now, "POST",
                           {"namespace": ns, "key": key, "value": new_tok}, a.host)
            print(f"vault entry {ns}/{key}: " + ("updated" if st == 200 else f"UPDATE FAILED (HTTP {st}) - fix by hand"))
        else:
            print(f"vault entry {ns}/{key}: not present, left alone")

    if a.out:
        fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(new_tok + "\n")
        print(f"new token also written to {a.out} (mode 600) - delete it after distributing")
    print(f"done. users.json backup: {backup}")
    print(f"hand the token to its consumer with: rmvault get {a.admin} kb-token__{a.user}")


if __name__ == "__main__":
    main()
