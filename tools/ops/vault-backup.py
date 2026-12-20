#!/usr/bin/env python3
"""Consistent snapshot of the rustyMind audit database and users registry.

The filename is retained for cron compatibility. Only audit history, client activity,
administration grants, users.json and settings.json are included; no vault entry or key
table is read. SQLite's online backup API avoids a torn WAL copy.

  vault-backup.py [--db PATH] [--users PATH] [--settings PATH] [--dir DIR] [--keep N]

Output per run (mode 600, directory 700):
  vault-YYYYmmdd-HHMMSS.sqlite3   consistent audit snapshot (legacy filename)
  users-YYYYmmdd-HHMMSS.json      the registry at that moment (tokens = secrets!)
  settings-YYYYmmdd-HHMMSS.json   the run-time settings file, when present
  manifest-YYYYmmdd-HHMMSS.json   sha256, row counts and integrity result
  LAST-OK                         timestamp of the last successful run

Treat the backup directory like the secrets themselves: users.json contains tokens.
Exit code 0 only when the snapshot passes its integrity check.
"""
import argparse
import datetime
import glob
import hashlib
import json
import os
import shutil
import sqlite3
import sys


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=os.environ.get("AUDIT_DB", os.environ.get("VAULT_DB", "./data/vault.sqlite3")))
    ap.add_argument("--users", default=os.environ.get("USERS_FILE", "./users.json"))
    ap.add_argument("--settings", default=None, help="settings file (default: settings.json next to the audit database)")
    ap.add_argument("--dir", default=os.environ.get("BACKUP_DIR", "./backup"))
    ap.add_argument("--keep", type=int, default=14)
    a = ap.parse_args()

    os.makedirs(a.dir, mode=0o700, exist_ok=True)
    os.chmod(a.dir, 0o700)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    snap = os.path.join(a.dir, f"vault-{stamp}.sqlite3")
    users_copy = os.path.join(a.dir, f"users-{stamp}.json")
    manifest = os.path.join(a.dir, f"manifest-{stamp}.json")

    src = sqlite3.connect(f"file:{a.db}?mode=ro", uri=True, timeout=30)
    dst = sqlite3.connect(snap)
    try:
        src.backup(dst)
        dst.execute("PRAGMA journal_mode=DELETE")
    finally:
        dst.close()
        src.close()
    os.chmod(snap, 0o600)

    chk = sqlite3.connect(f"file:{snap}?mode=ro&immutable=1", uri=True)
    try:
        integrity = chk.execute("PRAGMA integrity_check").fetchone()[0]
        counts = {}
        for t in ("vault_audit", "kb_audit", "client_activity", "admin_grants"):
            try:
                counts[t] = chk.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            except sqlite3.Error:
                counts[t] = None
    finally:
        chk.close()
    if integrity != "ok":
        os.remove(snap)
        sys.exit(f"error: snapshot failed integrity_check: {integrity}")

    shutil.copyfile(a.users, users_copy)
    os.chmod(users_copy, 0o600)
    settings_src = a.settings or os.path.join(os.path.dirname(os.path.abspath(a.db)), "settings.json")
    if os.path.isfile(settings_src):
        settings_copy = os.path.join(a.dir, f"settings-{stamp}.json")
        shutil.copyfile(settings_src, settings_copy)
        os.chmod(settings_copy, 0o600)

    # vault_file/vault_sha256 are legacy manifest keys retained for existing monitoring.
    m = {
        "created": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "vault_file": os.path.basename(snap),
        "vault_sha256": sha256(snap),
        "users_file": os.path.basename(users_copy),
        "users_sha256": sha256(users_copy),
        "integrity": integrity,
        "counts": counts,
    }
    with open(manifest, "w") as f:
        json.dump(m, f, indent=2)
    os.chmod(manifest, 0o600)

    stamps = sorted({os.path.basename(p)[len("manifest-"):-len(".json")] for p in glob.glob(os.path.join(a.dir, "manifest-*.json"))})
    for old in stamps[:-a.keep] if a.keep > 0 else []:
        for pat in (f"vault-{old}.sqlite3", f"users-{old}.json", f"settings-{old}.json", f"manifest-{old}.json"):
            try:
                os.remove(os.path.join(a.dir, pat))
            except FileNotFoundError:
                pass

    with open(os.path.join(a.dir, "LAST-OK"), "w") as f:
        f.write(m["created"] + "\n")
    os.chmod(os.path.join(a.dir, "LAST-OK"), 0o644)
    print(f"ok: {os.path.basename(snap)} integrity=ok audit_rows={counts['vault_audit']} "
          f"kb_rows={counts['kb_audit']} clients={counts['client_activity']} grants={counts['admin_grants']} "
          f"kept={min(len(stamps), a.keep)}")


if __name__ == "__main__":
    main()
