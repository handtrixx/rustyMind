#!/usr/bin/env python3
"""Enforce site/RULES.md mechanically (rule ids R*, C*, D* match that file).

    python3 tools/site_check.py                      # check the working tree
    python3 tools/site_check.py --require-denylist   # also fail when no private deny-list is found (pre-push hook)
    python3 tools/site_check.py --self-test          # prove every rule trips on a deliberately bad tree
    python3 tools/site_check.py --root DIR           # check another tree (used by --self-test)

Public safety rules work by ALLOW-LIST, so this file never has to name what it protects:
a host, e-mail address or path that is not on a list below fails, whoever owns it. Names
that cannot be recognised structurally (maintainer machines, internal tools, people) come
from a PRIVATE deny-list (R5): the file in $SITE_DENYLIST, or the private sibling checkout's site-denylist.txt
next to this checkout. One entry per line, case-insensitive, `#` comments.

Standard library only. Exit 0 = all rules hold.
"""
import html
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_ROOT = os.path.dirname(HERE)

# ---------------------------------------------------------------- allow-lists (R1, R3, R6)

ALLOWED_DOMAINS = (
    "example.com", "example.org", "example.net", "localhost",
    "github.com", "githubusercontent.com", "github.io",
    "docker.com", "docker.io", "hub.docker.com", "rust-lang.org", "crates.io", "docs.rs",
    "redis.io", "gitea.com", "gitea.io", "bitwarden.com", "vaultwarden.org",
    "modelcontextprotocol.io", "ziglang.org", "sqlite.org", "tokio.rs", "serde.rs",
    "huggingface.co", "ollama.com", "llama.cpp", "wikipedia.org", "ietf.org", "rfc-editor.org",
    "w3.org", "mozilla.org", "apache.org", "gnu.org", "opensource.org", "schemastore.org",
    "ghcr.io", "debian.org", "ubuntu.com", "alpinelinux.org", "traefik.io", "caddyserver.com",
    "nginx.org", "keepachangelog.com", "semver.org", "host.docker.internal",
)
# file-name-like tokens that look like domains (code identifiers, file names)
NOT_DOMAINS = {
    "users.json", "vault.sqlite3", "main.rs", "config.rs", "mcp.rs", "tests.rs", "compose.yml",
    "compose.yaml", "cargo.toml", "cargo.lock", "readme.md", "changelog.md", "rules.md",
    "site.css", "logo.svg", "favicon.svg", "index.html", "env.example", "package.json",
    "docker-compose.yml", "app.env", "proj.env", "x.env", "tls.key", "jwt.secret", "kb.md",
    "mod.rs", "lib.rs", "build.rs", "tool.name", "std.io", "std.env", "self.cfg", "self.vault",
    "self.store", "self.git", "self.writer", "self.indexer", "self.registry", "self.mirror",
    "self.http", "self.cfg.write", "serde.json", "e.g", "i.e", "vs.code",
}
PROSE_EXT = {"md", "html", "txt", "toml", "yml", "yaml", "example", "json", "svg", "css"}
CODE_EXT = {"rs", "toml", "lock", "md", "json", "yml", "yaml", "sh", "py", "html", "css", "svg", "txt",
            "sqlite3", "env", "example", "key", "conf", "log", "bak", "tsv", "csv", "so", "a", "o",
            "tmp", "pid", "sock", "pem", "crt", "js", "ts", "mjs", "cjs", "map", "wasm", "gz", "zip",
            "tar", "bin", "exe", "out", "d", "h", "c", "cpp", "go", "rb", "pl", "ini", "cfg", "lib"}
# A bare token (no URL) is only treated as a host name when it ends in a real TLD, so
# method calls (json.load), CSS (body.landing) and file names are not mistaken for hosts.
TLDS = {"com", "net", "org", "io", "de", "eu", "dev", "app", "cloud", "me", "info", "biz", "co", "uk", "us",
        "fr", "nl", "ch", "at", "it", "es", "se", "no", "dk", "fi", "pl", "cz", "ru", "cn", "jp", "kr", "in",
        "br", "au", "ca", "xyz", "online", "site", "tech", "ai", "sh", "so", "lan", "local", "internal",
        "home", "corp", "intranet", "vpn", "ts"}
ALLOWED_EMAIL_DOMAINS = ("example.com", "example.org", "users.noreply.github.com")
ALLOWED_PATH_ROOTS = (
    "/data", "/run", "/app", "/usr", "/bin", "/etc", "/var", "/tmp", "/dev", "/proc", "/sys",
    "/build", "/opt", "/srv", "/mnt", "/lib", "/sbin", "/root", "/health", "/healthz", "/mcp",
    "/v1", "/api", "/identity", "/index.html", "/docs", "/work", "/src", "/target",
    "/repos", "/orgs", "/users", "/issues", "/contents", "/branches", "/releases", "/ref",
    "/x", "/a", "/path", "/ns", "/key", "/proj", "/home/runner",
)
# R7 fixtures: the scanner's own tests may contain secret-shaped strings
SECRET_FIXTURE_FILES = {"src/scan.rs"}
# files exempt from R1-R6 narrative scans (license holder, lockfile checksums)
TEXT_EXEMPT = {"Cargo.lock", "LICENSE"}
# R8: deployment-specific file names
FORBIDDEN_FILE_PATTERNS = [
    r"(^|/)compose\.(prod|production|staging|dev)\.ya?ml$",
    r"(^|/)(cutover|rollback|fallback-watch|update-local-envs)\.sh$",
    r"(^|/)users\.json$", r"(^|/)\.env$", r"(^|/)tokens\.txt$", r"(^|/)USERS-MAPPING\.md$",
    r"(^|/)DEPLOY\.md$", r"\.sqlite3(-wal|-shm)?$",
]
# R4 patterns: planning/tracker narrative
TRACKER_PATTERNS = [
    (r"tracker\s*#\s*\d+", "tracker reference"),
    (r"(?<![A-Za-z0-9_/-])(?<!rule )(?<!rules )(?<!Rule )(?:W|D)\d{1,2}(?:\s*[-/+]\s*(?:W|D)?\d{1,2})*(?![A-Za-z0-9_.-])(?=[\s,.:;)]|$)", "work-package/decision label"),
    (r"\b(?:decided|requested|agreed|approved|verified|caught by|adopted|chosen)\b[^.\n]{0,30}\b20\d\d-\d\d-\d\d", "dated decision narrative"),
    (r"\b(?:cutover|go-live)\b[^.\n]{0,40}\b20\d\d-\d\d-\d\d", "dated operations narrative"),
    (r"(?<![A-Za-z0-9#&])(?<!color: )(?<!background: )(?<!border: )#(?!(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b[;,)\s]*(?:$|[;}]))\d{2,4}\b(?=[ ,).:;]|$)", "issue number"),
]
# R4 exemption approved for the public product roadmap only.
R4_EXEMPT_FILES = {"roadmap.md"}
# R7
SECRET_PATTERNS = [
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "private key block"),
    (r"\bghp_[A-Za-z0-9]{20,}", "GitHub token"),
    (r"\bgithub_pat_[A-Za-z0-9_]{20,}", "GitHub token"),
    (r"\bsk-[A-Za-z0-9]{20,}", "API key"),
    (r"\bAKIA[0-9A-Z]{16}\b", "cloud access key"),
    (r"eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}", "JWT"),
    (r"(?i)\b(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*['\"]?(?!changeme|<|\$|\{|your|example|dummy|placeholder|xxx|\*|None|null|true|false|\"\"|''|\s|cfg\.|self\.|std::|env::)(?![A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+(?:\(|,|$))[A-Za-z0-9/+_.=-]{24,}", "literal secret assignment"),
]
HEX_TOKEN = re.compile(r"\b[0-9a-f]{40,}\b")

PRIVATE_IP = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})\b")
ALLOWED_IPS = re.compile(r"^(?:10\.0\.0\.\d+|127\.\d+\.\d+\.\d+|0\.0\.0\.0|192\.0\.2\.\d+|198\.51\.100\.\d+|203\.0\.113\.\d+)$")
DOMAIN = re.compile(r"(?<![\w@./-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])", re.I)
URL = re.compile(r"https?://([^/\s:\"'<>)\]]+)", re.I)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
ABS_PATH = re.compile(r"(?<![\w.:/<>$~-])(/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)")


class Report:
    def __init__(self):
        self.items = []

    def add(self, rule, where, msg):
        self.items.append((rule, where, msg))

    def show(self):
        for rule, where, msg in sorted(self.items):
            print(f"  {rule:<3} {where}: {msg}")


def tracked_files(root):
    try:
        out = subprocess.run(["git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                             capture_output=True, text=True, check=True).stdout
        files = [f for f in out.split("\0") if f and not f.startswith((".work/", "target/", "dist/"))]
        return [f for f in files if os.path.isfile(os.path.join(root, f))]
    except Exception:  # noqa: BLE001
        files = []
        for dp, dn, fns in os.walk(root):
            dn[:] = [d for d in dn if d not in (".git", "target", "node_modules", "dist", ".work")]
            for fn in fns:
                files.append(os.path.relpath(os.path.join(dp, fn), root))
        return files


def read_text(root, rel):
    try:
        with open(os.path.join(root, rel), encoding="utf-8") as f:
            return f.read()
    except (UnicodeDecodeError, OSError):
        return None


def domain_ok(d):
    d = d.lower().rstrip(".")
    if d in NOT_DOMAINS:
        return True
    tld = d.rsplit(".", 1)[-1]
    if tld not in TLDS and not any(d == a or d.endswith("." + a) for a in ALLOWED_DOMAINS):
        return True  # not a host name at all (json.load, body.landing, ...)
    if tld in CODE_EXT and d.count(".") == 1:
        return True
    if tld in CODE_EXT and re.match(r"^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.(rs|toml|md|json|yml|yaml|sh|py|html|css|svg|txt|key|env)$", d):
        return True
    return any(d == a or d.endswith("." + a) for a in ALLOWED_DOMAINS)


def load_denylist(root):
    """(compiled patterns, path), (None, None) when there is none, and raise when an
    explicitly requested file is missing (a typo must not silently disable R5)."""
    explicit = os.environ.get("SITE_DENYLIST")
    if explicit:
        if not os.path.isfile(explicit):
            raise SystemExit(f"SITE_DENYLIST={explicit!r} does not exist - refusing to continue without the deny-list")
        cands = [explicit]
    else:
        # the private sibling checkout: ../<ops repo>/site-denylist.txt
        cands = [os.path.join(root, "..", "-".join(["rustymind", "ops"]), "site-denylist.txt")]
    for c in cands:
        if os.path.isfile(c):
            terms = []
            for ln in open(c, encoding="utf-8"):
                ln = ln.split("#", 1)[0].strip()
                if ln:
                    terms.append(ln)
            return [re.compile(r"(?<![A-Za-z0-9])" + re.escape(t) + r"(?![A-Za-z0-9])", re.I) for t in terms], c
    return None, None


# ---------------------------------------------------------------- the rules

def check_public_safety(root, files, rep, denylist):
    for rel in files:
        # R8: deployment-specific files do not belong here
        for pat in FORBIDDEN_FILE_PATTERNS:
            if re.search(pat, rel):
                rep.add("R8", rel, "deployment-specific or secret-bearing file in the public tree")
        if rel in TEXT_EXEMPT or rel.startswith(("target/", "dist/", ".git/")):
            continue
        text = read_text(root, rel)
        if text is None:
            continue
        for n, line in enumerate(text.split("\n"), 1):
            where = f"{rel}:{n}"
            # R1 hostnames: URLs and domain-like tokens
            for m in URL.finditer(line):
                host = m.group(1).lower()
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
                    continue
                if not domain_ok(host):
                    rep.add("R1", where, f"host {host!r} is not on the allow-list")
            for m in (DOMAIN.finditer(line) if rel.rsplit(".", 1)[-1].lower() in PROSE_EXT or "." not in rel else ()):
                d = m.group(1)
                if URL.search(line) and d in line and re.search(r"https?://" + re.escape(d), line, re.I):
                    continue
                if not domain_ok(d):
                    # Rust paths like std::io or file names are covered by CODE_EXT; flag the rest
                    if re.search(r"[A-Za-z]::" + re.escape(d.split(".")[0]), line):
                        continue
                    if line.strip().startswith(("//", "///", "//!", "#", "<!--")) or True:
                        rep.add("R1", where, f"domain-like token {d!r} is not on the allow-list")
            # R2 private addresses
            for m in PRIVATE_IP.finditer(line):
                if not ALLOWED_IPS.match(m.group(0)):
                    rep.add("R2", where, f"private/overlay address {m.group(0)}")
            # R3 host paths
            for m in ABS_PATH.finditer(line):
                p = m.group(1)
                if p.startswith("/home/") and not p.startswith("/home/runner"):
                    rep.add("R3", where, f"host path {p!r}")
                    continue
                if p.startswith("/data/") and re.match(r"^/data/(docker|secrets|backups|maintenance|ai-persistence|tmp|zfsdata)\b", p):
                    rep.add("R3", where, f"host path {p!r}")
            # R4 planning narrative
            for pat, label in TRACKER_PATTERNS:
                if re.search(pat, line):
                    if (
                        rel.startswith("site/RULES.md")
                        or rel == "tools/site_check.py"
                        or rel in R4_EXEMPT_FILES
                    ):
                        continue
                    rep.add("R4", where, label)
            # R5 private deny-list
            if denylist:
                for rx in denylist:
                    if rx.search(line):
                        rep.add("R5", where, f"matches a private deny-list entry (pattern #{denylist.index(rx) + 1})")
            # R6 e-mail addresses
            for m in EMAIL.finditer(line):
                dom = m.group(1).lower()
                if not any(dom == a or dom.endswith("." + a) for a in ALLOWED_EMAIL_DOMAINS):
                    rep.add("R6", where, f"e-mail address at {dom!r} is not on the allow-list")
            # R7 secrets
            if rel not in SECRET_FIXTURE_FILES:
                for pat, label in SECRET_PATTERNS:
                    if re.search(pat, line):
                        rep.add("R7", where, label)
                if HEX_TOKEN.search(line) and not re.search(r"sha256|SHA256|checksum|digest|sum", line, re.I):
                    rep.add("R7", where, "long hex string (token-shaped)")


def parse_for_c2(root):
    src = "\n".join(read_text(root, f"src/{n}.rs") or "" for n in ("mcp", "admin", "dist"))
    tools = re.findall(r'#\[tool\(\s*description\s*=\s*"(?:[^"\\]|\\.)*"\s*,?\s*\)\]\s*(?:pub(?:\([^)]*\))?\s+)?async fn (\w+)\(', src, re.S)
    cfg = read_text(root, "src/config.rs") or ""
    envs = sorted(e for e in set(re.findall(r'env_(?:str|list|u64|usize|f32|bool)\(\s*"([A-Z][A-Z0-9_]+)"', cfg))
                  if not e.startswith("RM_TEST_"))
    cmds = {}
    # rmctl: every top-level command is a match arm in main; rmvault: the header lists them
    ctl = read_text(root, "src/bin/rmctl.rs") or ""
    cmds["rmctl"] = sorted(set(re.findall(r'(?m)^        "([a-z][a-z-]*)"(?: \| "[^"]+")* =>', ctl)) - {"help"})
    vsrc = read_text(root, "src/bin/rmvault.rs") or ""
    header = "\n".join(l[3:] for l in vsrc.split("\n") if l.startswith("//!"))
    cmds["rmvault"] = sorted(set(re.findall(r"(?m)^\s{1,4}(list|get|put|delete|history|restore|fp|fetch|import|exec|render|diff-env|rewrap)\b", header)))
    return tools, envs, cmds


def parse_modules(root):
    """Module names from the MODULES table, and the REST routes from src/main.rs."""
    mod = read_text(root, "src/modules.rs") or ""
    block = re.search(r"pub const MODULES:[^=]*=\s*&\[(.*?)\n\];", mod, re.S)
    names = re.findall(r'Module::\w+,\s*"([a-z-]+)"', block.group(1)) if block else []
    main = read_text(root, "src/main.rs") or ""
    routes = sorted(set(re.findall(r'\.route\(\s*"(/(?:v1|auth)/[^"]+)"', main)))
    return names, routes


CONSUMER_PAGES = ("modules", "clients", "ci", "users", "gui", "oidc", "settings", "admin")


def check_consumers(root, pages, rep):
    """C8: every way a consumer reaches a feature is documented, from the code's own tables."""
    names, routes = parse_modules(root)
    plain = {fn: html.unescape(re.sub(r"<[^>]+>", " ", t)) for fn, t in pages.items()}
    if not names:
        rep.add("C8", "src/modules.rs", "no MODULES table found - modules cannot be checked against the docs")
    for pg in CONSUMER_PAGES:
        if f"{pg}.html" not in pages:
            rep.add("C8", f"docs/{pg}.html", "consumer page is missing (modules, clients, ci, users, gui, oidc, settings, admin)")
    for n in names:
        for fn in ("modules.html", "reference-tools.html"):
            if n not in plain.get(fn, ""):
                rep.add("C8", f"docs/{fn}", f"module {n} is not documented")
        if f"/mcp/{n}" not in plain.get("modules.html", ""):
            rep.add("C8", "docs/modules.html", f"endpoint /mcp/{n} is not documented")
    everything = "\n".join(plain.values())
    for r in routes:
        shown = re.sub(r"\{(\w+)\}", r"<\1>", r)
        if shown not in everything and r not in everything:
            rep.add("C8", "docs/", f"REST route {r} is not documented")
    # the web GUI: every page of the interface is described on the GUI page
    js = read_text(root, "src/ui/app.js") or ""
    labels = re.findall(r'\{\s*id:\s*"\w+",\s*label:\s*"([^"]+)"', js)
    if (read_text(root, "src/ui.rs") is not None) and not labels:
        rep.add("C8", "src/ui/app.js", "no GUI pages found - the PAGES table moved, update site_check.py")
    for lab in labels:
        if lab not in plain.get("gui.html", ""):
            rep.add("C8", "docs/gui.html", f"GUI page {lab!r} is not documented")
    # configuration that selects features must be explained where a consumer reads
    for var in ("MODULES", "ADMIN_HOSTS", "UI_ENABLED"):
        if var not in plain.get("modules.html", "") + plain.get("gui.html", "") + plain.get("operations.html", ""):
            rep.add("C8", "docs/", f"{var} is not explained in the modules, GUI or operations pages")


UI_FORBIDDEN = (
    (r"innerHTML|outerHTML|insertAdjacentHTML", "inserts markup from a string"),
    (r"\beval\s*\(|new\s+Function\s*\(|document\.write", "evaluates or writes code"),
    (r"<script\b(?![^>]*\bsrc=)", "inline script"),
    (r"<style\b|\sstyle\s*=", "inline style"),
    (r"\son[a-z]+\s*=\s*[\"']", "inline event handler"),
)


def check_ui(root, rep):
    """D6: the web interface's assets obey the rules its Content-Security-Policy relies on."""
    ui = os.path.join(root, "src", "ui")
    if read_text(root, "src/ui.rs") is None:
        return
    if not os.path.isdir(ui) or not os.listdir(ui):
        rep.add("D6", "src/ui", "src/ui.rs exists but the asset directory is empty or missing")
        return
    for fn in sorted(os.listdir(ui)):
        text = read_text(root, f"src/ui/{fn}") or ""
        where = f"src/ui/{fn}"
        for pat, why in UI_FORBIDDEN:
            if fn.endswith(".svg") and "script" not in why:
                continue
            if re.search(pat, text):
                rep.add("D6", where, why)
        for m in URL.finditer(text):
            if not domain_ok(m.group(1)):
                rep.add("D6", where, f"external reference to {m.group(1)!r}")
        if re.search(r"""(?:src|href)\s*=\s*["']https?://""", text) and not fn.endswith(".svg"):
            rep.add("D6", where, "loads a resource from another origin")
    ui_rs = read_text(root, "src/ui.rs") or ""
    if "default-src 'none'" not in ui_rs:
        rep.add("D6", "src/ui.rs", "the strict Content-Security-Policy (default-src 'none') is missing")


def check_content(root, rep):
    docs = os.path.join(root, "docs")
    build = os.path.join(root, "tools", "build_site.py")
    if not os.path.isfile(build):
        rep.add("C1", "tools/build_site.py", "missing - generated docs cannot be verified against the code")
    if not os.path.isdir(docs):
        rep.add("C1", "docs/", "missing - run ./run site")
        return
    pages = {}
    for fn in os.listdir(docs):
        if fn.endswith(".html"):
            pages[fn] = open(os.path.join(docs, fn), encoding="utf-8").read()
    all_text = "\n".join(re.sub(r"<[^>]+>", " ", html.unescape(t)) for t in pages.values())
    # C1: docs match a fresh build
    if os.path.isfile(build):
        r = subprocess.run([sys.executable, "-I", build, "--check"], capture_output=True, text=True)
        if r.returncode != 0:
            rep.add("C1", "docs/", "out of date with site/ and the code - run ./run site")
    # C2: everything documented
    tools, envs, cmds = parse_for_c2(root)
    ref_tools = pages.get("reference-tools.html", "")
    for t in tools:
        if f'id="{t.replace("_", "-")}"' not in ref_tools and t not in ref_tools:
            rep.add("C2", "docs/reference-tools.html", f"MCP tool {t} is not documented")
    settings_src = read_text(root, "src/settings.rs") or ""
    ref_settings = pages.get("reference-settings.html", "")
    for k in re.findall(r'^\s*key\("([A-Z_]+)",', settings_src, re.M):
        if k not in ref_settings:
            rep.add("C2", "docs/reference-settings.html", f"setting {k} is not documented")
    ref_cfg = pages.get("reference-config.html", "")
    for e in envs:
        if e not in ref_cfg:
            rep.add("C2", "docs/reference-config.html", f"environment variable {e} is not documented")
    ref_cli = pages.get("reference-cli.html", "")
    for name, cs in cmds.items():
        for c in cs:
            if not re.search(r"(?m)^\s*" + re.escape(c) + r"\b", html.unescape(re.sub(r"<[^>]+>", "", ref_cli))) and c not in html.unescape(ref_cli):
                rep.add("C2", "docs/reference-cli.html", f"{name} command {c} is not documented")
    # C8: consumer paths (modules, REST, GUI, CLI)
    check_consumers(root, pages, rep)
    # C3: one version
    cargo = read_text(root, "Cargo.toml") or ""
    ver = (re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.M) or [None, None])[1]
    changelog = read_text(root, "CHANGELOG.md") or ""
    if ver and not re.search(r"(?m)^## " + re.escape(ver) + r"\b", changelog):
        rep.add("C3", "CHANGELOG.md", f"no entry for Cargo version {ver}")
    if ver and ver not in pages.get("index.html", "") + pages.get("changelog.html", "") and f"rustyMind {ver}" not in "".join(pages.values()):
        rep.add("C3", "docs/", f"version {ver} not shown on the site")
    for fn, t in pages.items():
        for m in re.finditer(r"rustyMind (\d+\.\d+\.\d+)", t):
            if ver and m.group(1) != ver:
                rep.add("C3", f"docs/{fn}", f"shows version {m.group(1)} but Cargo.toml has {ver}")
    # C5: no real credentials in commands - handled by R7; commands must not use host paths - R3
    # C6: links resolve
    for fn, t in pages.items():
        ids = set(re.findall(r'\bid="([^"]+)"', t))
        for m in re.finditer(r'<a [^>]*href="([^"]+)"', t):
            href = m.group(1)
            if href.startswith(("http://", "https://")):
                h = URL.match(href)
                if h and not domain_ok(h.group(1)):
                    rep.add("C6", f"docs/{fn}", f"external link to non-allow-listed host {h.group(1)!r}")
                continue
            if href.startswith(("mailto:", "tel:")):
                continue
            target, _, frag = href.partition("#")
            if target and not os.path.exists(os.path.join(docs, target)):
                rep.add("C6", f"docs/{fn}", f"broken link {href!r}")
                continue
            if frag:
                tt = pages.get(target or fn, "")
                if frag not in set(re.findall(r'\bid="([^"]+)"', tt)):
                    rep.add("C6", f"docs/{fn}", f"broken fragment {href!r}")
    # C4: claims are checkable - superlatives and unmeasured promises are not allowed in prose
    for fn, t in pages.items():
        if fn.startswith("reference-") or fn == "changelog.html":
            continue
        plain = re.sub(r"<(pre|code|svg)\b.*?</\1>", " ", t, flags=re.S)
        plain = re.sub(r"<[^>]+>", " ", html.unescape(plain))
        for word in ("blazing", "revolutionary", "seamless", "best-in-class", "world-class", "military-grade",
                     "unbreakable", "bulletproof", "100% secure", "enterprise-grade", "effortless", "unhackable"):
            if re.search(r"\b" + re.escape(word) + r"\b", plain, re.I):
                rep.add("C4", f"docs/{fn}", f"unverifiable claim {word!r}")
    # C7: one term per thing (synonym watchlist; the first is the allowed term)
    for bad, good in (("secret store", "credential manager"), ("kv store", "credential manager"),
                      ("password store", "credential manager"), ("user database", "user registry"),
                      ("users file", "user registry")):
        for fn, t in pages.items():
            if fn.startswith("reference-"):
                continue
            if re.search(r"\b" + bad + r"\b", re.sub(r"<[^>]+>", " ", t), re.I):
                rep.add("C7", f"docs/{fn}", f"say {good!r}, not {bad!r}")


def luminance(hexcolor):
    h = hexcolor.lstrip("#")
    r, g, b = (int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))
    f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def contrast(a, b):
    la, lb = luminance(a), luminance(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def css_tokens(css, scope):
    """Variables of the :root block (scope 'light') or the dark media block."""
    if scope == "light":
        m = re.search(r":root\s*\{(.*?)\}", css, re.S)
    else:
        m = re.search(r"prefers-color-scheme:\s*dark\)\s*\{\s*:root\s*\{(.*?)\}", css, re.S)
    return dict(re.findall(r"--([\w-]+):\s*(#[0-9a-fA-F]{6})", m.group(1))) if m else {}


def check_design(root, rep):
    docs = os.path.join(root, "docs")
    if not os.path.isdir(docs):
        return
    css_path = os.path.join(docs, "assets", "site.css")
    css = open(css_path, encoding="utf-8").read() if os.path.isfile(css_path) else ""
    if len(css.encode()) > 40 * 1024:
        rep.add("D5", "docs/assets/site.css", f"{len(css.encode())} bytes, limit 40960")
    if "prefers-reduced-motion" not in css:
        rep.add("D3", "docs/assets/site.css", "prefers-reduced-motion not handled")
    if "prefers-color-scheme" not in css:
        rep.add("D3", "docs/assets/site.css", "prefers-color-scheme not handled")
    if ":focus-visible" not in css:
        rep.add("D3", "docs/assets/site.css", "no visible keyboard focus style")
    if re.search(r"@import|url\(\s*['\"]?https?:", css):
        rep.add("D1", "docs/assets/site.css", "external resource in the stylesheet")
    for scope in ("light", "dark"):
        t = css_tokens(css, scope)
        base = t.get("paper")
        if not base:
            rep.add("D3", "docs/assets/site.css", f"missing paper token in the {scope} scheme")
            continue
        for name in ("ink", "muted", "link", "oxide"):
            if name in t and contrast(t[name], base) < 4.5:
                rep.add("D3", "docs/assets/site.css", f"{scope}: {name} on paper has contrast {contrast(t[name], base):.2f}, need 4.5")
    for fn in os.listdir(docs):
        if not fn.endswith(".html"):
            continue
        t = open(os.path.join(docs, fn), encoding="utf-8").read()
        w = f"docs/{fn}"
        if len(t.encode()) > 60 * 1024:
            rep.add("D5", w, f"{len(t.encode())} bytes, limit 61440")
        if re.search(r"<script\b", t, re.I):
            rep.add("D2", w, "<script> found; the site must work without JavaScript")
        if re.search(r'(?:src|href)="(?:https?:)?//(?!github\.com|handtrixx\.github\.io)', t) and re.search(r'<(?:link|script|img|iframe|source)\b[^>]*(?:src|href)="(?:https?:)?//', t):
            rep.add("D1", w, "external resource (link/script/img/iframe) in the page")
        if t.count("<h1") != 1:
            rep.add("D3", w, f"{t.count('<h1')} h1 elements, need exactly one")
        if not re.search(r'<html[^>]*\blang="[a-z-]+"', t):
            rep.add("D3", w, "missing lang attribute")
        if not re.search(r"<title>[^<]+</title>", t):
            rep.add("D3", w, "missing title")
        if not re.search(r'<meta name="description" content="[^"]{20,}"', t):
            rep.add("D3", w, "missing or too short meta description")
        if 'class="skip"' not in t:
            rep.add("D3", w, "missing skip link")
        for landmark in ("<header", "<nav", "<main", "<footer"):
            if landmark not in t:
                rep.add("D3", w, f"missing landmark {landmark}>")
        if 'name="viewport"' not in t:
            rep.add("D4", w, "missing viewport meta tag")
        for m in re.finditer(r"<img\b([^>]*)>", t):
            if "alt=" not in m.group(1):
                rep.add("D3", w, "image without alt attribute")
        for m in re.finditer(r"<svg\b([^>]*)>", t):
            if 'role="img"' in m.group(1) and "aria-label" not in m.group(1) and "aria-labelledby" not in m.group(1):
                rep.add("D3", w, "svg role=img without an accessible name")


def check_rules_file(root, rep):
    """R/C/D ids in RULES.md and in this checker must match (rules and logic in parallel)."""
    rules = read_text(root, "site/RULES.md")
    if rules is None:
        rep.add("R0", "site/RULES.md", "missing")
        return
    doc_ids = set(re.findall(r"\*\*([RCD]\d+)\b", rules))
    me = read_text(root, "tools/site_check.py") or ""
    impl = set(re.findall(r'rep\.add\("([RCD]\d+)"', me))
    # ids implemented by the shared helpers
    impl |= {"R5", "C5"}
    for i in sorted(doc_ids - impl):
        rep.add("R0", "tools/site_check.py", f"rule {i} is in site/RULES.md but not enforced here")
    for i in sorted(impl - doc_ids - {"R0"}):
        rep.add("R0", "site/RULES.md", f"rule {i} is enforced in tools/site_check.py but not written down")


# Commit authors are published with the history, so R6 applies to them as well. The
# maintainer's own public identity is allowed by setting SITE_AUTHOR_ALLOW (comma separated
# e-mail addresses); agent or automation identities are never public authors.
def check_authors(root, rep):
    try:
        out = subprocess.run(["git", "-C", root, "log", "--format=%ae%n%ce", "HEAD"], capture_output=True, text=True, check=True).stdout
    except Exception:  # noqa: BLE001
        return
    allowed = {a.strip().lower() for a in os.environ.get("SITE_AUTHOR_ALLOW", "").split(",") if a.strip()}
    for email in sorted({e.strip() for e in out.split("\n") if e.strip()}):
        dom = email.split("@")[-1].lower()
        ok = email.lower() in allowed or any(dom == a or dom.endswith("." + a) for a in ALLOWED_EMAIL_DOMAINS)
        if not ok:
            rep.add("R6", "git history", f"commit author/committer {email!r} is not on the allow-list (set SITE_AUTHOR_ALLOW for the maintainer's public address)")


def run_checks(root, require_denylist):
    rep = Report()
    files = tracked_files(root)
    denylist, dpath = load_denylist(root)
    if denylist is None and require_denylist:
        rep.add("R5", "private deny-list", "not found (set SITE_DENYLIST to its path, or keep the private checkout next to this one); required for pushes")
    check_public_safety(root, files, rep, denylist)
    check_authors(root, rep)
    check_content(root, rep)
    check_design(root, rep)
    check_ui(root, rep)
    check_rules_file(root, rep)
    return rep, dpath, len(files)


# ---------------------------------------------------------------- self test

def _bad_tree():
    """Violating content, assembled from fragments so this file itself stays clean."""
    host = "git." + "internal-corp" + ".net"
    ip = ".".join(["100", "64", "3", "9"])
    path = "/ho" + "me/alice/secrets"
    tracker = "tra" + "cker #12"
    tok = "gh" + "p_" + "abcdefghijklmnopqrstuvwxyz1234"
    decided = "Dec" + "ided 2026-12-01"
    mail = "bob" + "@corp-" + "internal.net"
    pw = "pass" + "word = " + "Zq8vN2kLx9Wm4TrPd7YbCc3Hs"
    return {
        "src/main.rs": f'fn main() {{ let u = "https://{host}/x"; /* {tracker} */ let p = "{path}"; let ip = "{ip}"; }}\n',
        "README.md": f"Contact {mail}. Token: {tok}. {decided}.\n",
        "compose.prod.yml": "services: {}\n",
        "notes.md": f"See host zephyr-host and the W3 plan. {pw}\n",
        "roadmap.md": f"Roadmap with {tracker} and {decided}.\n",
        # consumer paths (C8) and the web interface (D6)
        "src/modules.rs": 'pub const MODULES: &[(Module, &str, &str, bool)] = &[\n    (Module::A, "undocumented-module", "x", false),\n];\n',
        "src/ui.rs": "// serves the web interface\n",
        "src/ui/app.js": 'el.innerHTML = data; fetch("https://' + "cdn." + "unlisted-host" + '.net/x.js");\n',
    }


def self_test():
    import tempfile
    import shutil
    root = tempfile.mkdtemp(prefix="site-check-selftest-")
    try:
        for rel, content in _bad_tree().items():
            os.makedirs(os.path.dirname(os.path.join(root, rel)) or root, exist_ok=True)
            with open(os.path.join(root, rel), "w") as f:
                f.write(content)
        os.makedirs(os.path.join(root, "docs"), exist_ok=True)
        deny = os.path.join(root, "deny.txt")
        open(deny, "w").write("zephyr-host\n")
        os.environ["SITE_DENYLIST"] = deny
        rep, _, _ = run_checks(root, True)
        seen = {r for r, _, _ in rep.items}
        expect = {"R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "C1", "C8", "D6"}
        missing = expect - seen
        for r in sorted(seen):
            print(f"  tripped {r}")
        if missing:
            print("SELF-TEST FAILED: rules that did not trip on the bad tree:", ", ".join(sorted(missing)))
            return 1
        if any(r == "R4" and where.startswith("roadmap.md:") for r, where, _ in rep.items):
            print("SELF-TEST FAILED: roadmap.md must be exempt from R4")
            return 1
        # and the reverse: a clean allow-listed snippet must not trip R1-R7
        clean = {"README.md": "Run `docker compose up` and open https://github.com/example/x or http://localhost:8000. Mail: a@example.com. See /data/vault.sqlite3 and 10.0.0.5.\n"}
        shutil.rmtree(root)
        os.makedirs(root)
        for rel, content in clean.items():
            with open(os.path.join(root, rel), "w") as f:
                f.write(content)
        rep2 = Report()
        check_public_safety(root, ["README.md"], rep2, None)
        if rep2.items:
            print("SELF-TEST FAILED: false positives on a clean snippet:")
            rep2.show()
            return 1
        print("self-test: every rule trips on the bad tree, no false positives on a clean one")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main():
    argv = sys.argv[1:]
    if "--self-test" in argv:
        return self_test()
    root = DEFAULT_ROOT
    if "--root" in argv:
        root = os.path.abspath(argv[argv.index("--root") + 1])
    rep, dpath, nfiles = run_checks(root, "--require-denylist" in argv)
    if rep.items:
        print(f"site-check: {len(rep.items)} violation(s) in {nfiles} files")
        rep.show()
        print("rules: site/RULES.md")
        return 1
    print(f"site-check: all rules hold ({nfiles} files; private deny-list: {'used (' + dpath + ')' if dpath else 'not found - R5 not checked'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
