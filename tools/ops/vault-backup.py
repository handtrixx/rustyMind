#!/usr/bin/env python3
"""Consistent snapshot of the rustyMind vault + users registry.

The live vault is a SQLite database in WAL mode: a raw file copy by a regular
file-level backup can be torn. This takes a consistent snapshot with SQLite's online
backup API, checks it, and keeps the last N snapshots in a directory your regular
volume backup can pick up.

  vault-backup.py [--db PATH] [--users PATH] [--settings PATH] [--dir DIR] [--keep N]

Output per run (mode 600, directory 700):
  vault-YYYYmmdd-HHMMSS.sqlite3   consistent snapshot (ciphertext + wrapped keys)
  users-YYYYmmdd-HHMMSS.json      the registry at that moment (tokens = key material!)
  settings-YYYYmmdd-HHMMSS.json   the run-time settings file, when there is one (no secrets)
  manifest-YYYYmmdd-HHMMSS.json   sha256 of both, row counts, integrity result
  LAST-OK                         timestamp of the last successful run (for monitoring)

NOTE: vault + users.json together decrypt everything; treat the backup directory like
the secrets themselves. Back it up only to encrypted storage, never copy it around in
the clear.
Exit code 0 only when the snapshot passed its integrity check.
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
    ap.add_argument("--db", default=os.environ.get("VAULT_DB", "./data/vault.sqlite3"))
    ap.add_argument("--users", default=os.environ.get("USERS_FILE", "./users.json"))
    ap.add_argument("--settings", default=None, help="settings file (default: settings.json next to the vault database)")
    ap.add_argument("--dir", default=os.environ.get("BACKUP_DIR", "./backup"))
    ap.add_argument("--keep", type=int, default=14)
    a = ap.parse_args()

    os.makedirs(a.dir, mode=0o700, exist_ok=True)
    os.chmod(a.dir, 0o700)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    snap = os.path.join(a.dir, f"vault-{stamp}.sqlite3")
    users_copy = os.path.join(a.dir, f"users-{stamp}.json")
    manifest = os.path.join(a.dir, f"manifest-{stamp}.json")

    # 1. consistent snapshot (read-only source connection, SQLite online backup)
    src = sqlite3.connect(f"file:{a.db}?mode=ro", uri=True, timeout=30)
    dst = sqlite3.connect(snap)
    try:
        src.backup(dst)
        # The snapshot must be ONE self-contained file: the live DB is in WAL mode and
        # the backup inherits that, which leaves -wal/-shm files beside it.
        dst.execute("PRAGMA journal_mode=DELETE")
    finally:
        dst.close()
        src.close()
    os.chmod(snap, 0o600)

    # 2. verify the snapshot itself
    chk = sqlite3.connect(f"file:{snap}?mode=ro&immutable=1", uri=True)
    try:
        integrity = chk.execute("PRAGMA integrity_check").fetchone()[0]
        counts = {}
        for t in ("vault_entries", "vault_namespace_keys", "vault_audit"):
            try:
                counts[t] = chk.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            except sqlite3.Error:
                counts[t] = None
    finally:
        chk.close()
    if integrity != "ok":
        os.remove(snap)
        sys.exit(f"error: snapshot failed integrity_check: {integrity}")

    # 3. the registry (wrapped keys are useless without the tokens in it)
    shutil.copyfile(a.users, users_copy)
    os.chmod(users_copy, 0o600)
    settings_src = a.settings or os.path.join(os.path.dirname(os.path.abspath(a.db)), "settings.json")
    if os.path.isfile(settings_src):
        settings_copy = os.path.join(a.dir, f"settings-{stamp}.json")
        shutil.copyfile(settings_src, settings_copy)
        os.chmod(settings_copy, 0o600)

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

    # 4. prune to the newest --keep snapshots (all three files of a stamp together)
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
    print(f"ok: {os.path.basename(snap)} integrity=ok entries={counts['vault_entries']} "
          f"namespace_keys={counts['vault_namespace_keys']} kept={min(len(stamps), a.keep)}")


if __name__ == "__main__":
    main()
