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
    reader = "reader-" + hashlib.sha256(os.urandom(8)).hexdigest()
    try:
        os.makedirs(os.path.join(work, "data"), mode=0o777)
        os.chmod(os.path.join(work, "data"), 0o777)
        users = os.path.join(work, "users.json")
        json.dump({"users": [
            {"name": "admin", "token": admin, "admin": True},
            {"name": "bob", "token": bob},
            {"name": "reader", "token": reader, "modules": ["kb-read"]},
        ]}, open(users, "w"))
        os.chmod(users, 0o666)
        sh("docker", "network", "create", net)
        sh("docker", "run", "-d", "--name", name + "-redis", "--network", net, "--network-alias", "redis", "redis:8")
        r = sh("docker", "run", "-d", "--name", name, "--network", net, "-p", "127.0.0.1::8000",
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

        print("-- modules: what each consumer sees")
        st, r = http("GET", "/v1/modules")
        mods = {m["name"]: m for m in r.get("modules", [])}
        ok(sorted(mods) == ["admin", "kb-read", "kb-write", "mirror", "vault"] and all(m["enabled"] for m in mods.values()),
           "five modules, all enabled", sorted(mods))
        all_admin = tool_names("/mcp", admin)
        ok(len(all_admin) == 28, "admin sees all 28 tools on /mcp", len(all_admin))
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
        ok(st == 200 and len(r["tools"]) == 28 and all("input_schema" in t or "inputSchema" in t for t in r["tools"]), "GET /v1/tools lists tools with schemas", st)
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
        ok(st == 200 and r["writable"] is True and {u["name"] for u in r["users"]} == {"admin", "bob", "reader"}, "admin_users lists users, registry writable", (st, r))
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
        ok(cfgv.get("MODULES", {}).get("value") == "kb-read,kb-write,vault,mirror,admin", "admin_config shows the effective modules")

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
        ok(code == 0 and all(m in out for m in ("kb-read", "kb-write", "vault", "mirror", "admin")), "rmctl modules lists the five modules", out)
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
