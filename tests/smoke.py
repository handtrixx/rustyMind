#!/usr/bin/env python3
"""End-to-end smoke test for rustyMind: boots a throwaway instance and exercises the
vault, auth and CLI flows over real HTTP. No Gitea or embeddings server needed (the
indexer just logs that it cannot reach them; the vault does not depend on it).

    python3 tests/smoke.py [--image IMAGE]      # default: build ./ as rustymind:smoke

Needs Docker. Everything it creates (containers, network, temp dir) is removed again.
Exit code 0 = all checks passed.
"""
import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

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
    name = f"rm-smoke-{os.getpid()}"
    net = name + "-net"
    admin = "admin-" + hashlib.sha256(os.urandom(8)).hexdigest()
    bob = "bob-" + hashlib.sha256(os.urandom(8)).hexdigest()
    try:
        os.makedirs(os.path.join(work, "data"), mode=0o777)
        os.chmod(os.path.join(work, "data"), 0o777)
        users = os.path.join(work, "users.json")
        json.dump({"users": [
            {"name": "admin", "token": admin, "admin": True},
            {"name": "bob", "token": bob},
        ]}, open(users, "w"))
        os.chmod(users, 0o644)
        sh("docker", "network", "create", net)
        sh("docker", "run", "-d", "--name", name + "-redis", "--network", net, "--network-alias", "redis", "redis:8")
        r = sh("docker", "run", "-d", "--name", name, "--network", net, "-p", "127.0.0.1::8000",
               "-e", "GITEA_TOKEN=dummy", "-e", "GIT_REPOS=acme/none", "-e", "EMBED_URL=http://127.0.0.1:1/v1/embeddings",
               "-e", "REDIS_URL=redis://redis:6379/0", "-e", "USERS_FILE=/run/users.json",
               "-e", "VAULT_DB=/data/vault.sqlite3", "-e", "ALLOWED_HOSTS=127.0.0.1,localhost",
               "-e", "POLL_SECONDS=3600", "--user", f"{os.getuid()}:{os.getgid()}",
               "-v", f"{users}:/run/users.json:ro", "-v", f"{work}/data:/data", image)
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
        sh("docker", "rm", "-f", name, name + "-redis")
        sh("docker", "network", "rm", net)
        shutil.rmtree(work, ignore_errors=True)

    print("smoke: " + ("ALL PASS" if FAILS == 0 else f"{FAILS} FAILURE(S)"))
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
