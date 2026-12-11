#!/usr/bin/env python3
"""Build the rustyMind site: site/ (sources) + the code -> docs/ (GitHub Pages).

    python3 tools/build_site.py            # write docs/
    python3 tools/build_site.py --check    # build in memory, fail if docs/ differs

Standard library only. Hand-written pages are Markdown in site/pages/; the reference
pages are GENERATED from the code (site/RULES.md, rule C1):

  reference-tools.html    <- #[tool(...)] blocks + their parameter structs in src/mcp.rs,
                             src/admin.rs, src/dist.rs, src/agentcfg.rs and src/agentcfg_write.rs, grouped by the module tables in src/modules.rs
  reference-cli.html      <- the //! headers of src/bin/rmvault.rs and src/bin/rmctl.rs
  reference-settings.html <- the KEYS table in src/settings.rs
  reference-config.html   <- .env.example (variables, defaults, the comments above them)

Nothing here fetches anything: the output has no external requests (rule D1).
"""
import html
import os
import re
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "site")
OUT = os.path.join(ROOT, "docs")


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


def version():
    m = re.search(r'^version\s*=\s*"([^"]+)"', read("Cargo.toml"), re.M)
    return m.group(1)


# ------------------------------------------------------------------ Markdown

def esc(s):
    return html.escape(s, quote=False)


def slug(text):
    t = re.sub(r"<[^>]+>", "", text)
    t = re.sub(r"[^a-z0-9]+", "-", html.unescape(t).lower()).strip("-")
    return t or "section"


def inline(s):
    """Inline Markdown: `code`, **bold**, *em*, [text](url). Input is raw text."""
    out = []
    pos = 0
    for m in re.finditer(r"`([^`]+)`", s):
        out.append(_inline_plain(s[pos:m.start()]))
        out.append("<code>" + esc(m.group(1)) + "</code>")
        pos = m.end()
    out.append(_inline_plain(s[pos:]))
    return "".join(out)


def _inline_plain(s):
    s = esc(s)
    s = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", lambda m: '<a href="%s">%s</a>' % (m.group(2), m.group(1)), s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?!\w)", r"<em>\1</em>", s)
    return s


def markdown(text):
    """Block Markdown: headings, paragraphs, lists, fenced code, tables, blockquotes,
    and raw HTML blocks wrapped in <!-- html --> ... <!-- /html -->."""
    lines = text.split("\n")
    out = []
    i = 0
    seen = {}

    def heading_id(t):
        base = slug(t)
        n = seen.get(base, 0)
        seen[base] = n + 1
        return base if n == 0 else f"{base}-{n}"

    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if line.strip() == "<!-- html -->":
            i += 1
            buf = []
            while i < len(lines) and lines[i].strip() != "<!-- /html -->":
                buf.append(lines[i])
                i += 1
            i += 1
            out.append("\n".join(buf))
            continue
        m = re.match(r"^(```+)\s*(\w*)\s*$", line)
        if m:
            fence, lang = m.groups()
            i += 1
            buf = []
            while i < len(lines) and not lines[i].startswith(fence):
                buf.append(lines[i])
                i += 1
            i += 1
            cls = f' class="lang-{lang}"' if lang else ""
            out.append(f"<pre{cls}><code>{esc(chr(10).join(buf))}</code></pre>")
            continue
        m = re.match(r"^(#{1,4})\s+(.*)$", line)
        if m:
            level = len(m.group(1))
            title = m.group(2).strip()
            hid = heading_id(title)
            if level == 1:
                out.append(f'<h1 id="{hid}">{inline(title)}</h1>')
            else:
                out.append(f'<h{level} id="{hid}"><a class="anchor" href="#{hid}" aria-label="Link to this section">#</a>{inline(title)}</h{level}>')
            i += 1
            continue
        if line.lstrip().startswith("|") and i + 1 < len(lines) and re.match(r"^\s*\|[\s:|-]+\|\s*$", lines[i + 1]):
            head = [c.strip() for c in line.strip().strip("|").split("|")]
            i += 2
            rows = []
            while i < len(lines) and lines[i].lstrip().startswith("|"):
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            t = ["<div class=\"table-wrap\"><table><thead><tr>"]
            t += [f"<th scope=\"col\">{inline(c)}</th>" for c in head]
            t.append("</tr></thead><tbody>")
            for r in rows:
                t.append("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>")
            t.append("</tbody></table></div>")
            out.append("".join(t))
            continue
        if re.match(r"^\s*([-*]|\d+\.)\s+", line):
            ordered = bool(re.match(r"^\s*\d+\.\s+", line))
            items = []
            while i < len(lines) and re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]):
                item = re.sub(r"^\s*([-*]|\d+\.)\s+", "", lines[i])
                i += 1
                while i < len(lines) and lines[i].startswith("  ") and not re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]) and lines[i].strip():
                    item += " " + lines[i].strip()
                    i += 1
                items.append(item)
            tag = "ol" if ordered else "ul"
            out.append(f"<{tag}>" + "".join(f"<li>{inline(x)}</li>" for x in items) + f"</{tag}>")
            continue
        if line.startswith(">"):
            buf = []
            while i < len(lines) and lines[i].startswith(">"):
                buf.append(lines[i].lstrip(">").strip())
                i += 1
            out.append("<blockquote><p>" + inline(" ".join(buf)) + "</p></blockquote>")
            continue
        buf = [line.strip()]
        i += 1
        while i < len(lines) and lines[i].strip() and not re.match(r"^(#{1,4}\s|```|\s*([-*]|\d+\.)\s+|>|\||<!--)", lines[i]):
            buf.append(lines[i].strip())
            i += 1
        out.append("<p>" + inline(" ".join(buf)) + "</p>")
    return "\n".join(out)


# ------------------------------------------------------------------ front matter

def split_front(text):
    m = re.match(r"^---\n(.*?)\n---\n(.*)$", text, re.S)
    if not m:
        raise SystemExit("page without front matter")
    meta = {}
    for ln in m.group(1).split("\n"):
        if ":" in ln:
            k, v = ln.split(":", 1)
            meta[k.strip()] = v.strip().strip('"')
    return meta, m.group(2)


# ------------------------------------------------------------------ generated reference

def doc_comment_of_fields(struct_src):
    """[(field, type, doc, optional)] for a params struct body. A field is optional when
    its type is Option<..> or it carries #[serde(default)]."""
    fields = []
    doc = []
    default = False
    for ln in struct_src.split("\n"):
        t = ln.strip()
        if t.startswith("///"):
            doc.append(t[3:].strip())
        elif t.startswith("#[serde") and "default" in t:
            default = True
        elif t.startswith("#["):
            continue
        else:
            m = re.match(r"^pub\s+(\w+)\s*:\s*(.+?),$", t)
            if m:
                name, typ = m.groups()
                optional = typ.startswith("Option<") or default
                typ = re.sub(r"^Option<(.+)>$", r"\1", typ)
                fields.append((name, typ, " ".join(doc), optional))
                doc = []
                default = False
            elif t:
                doc, default = [], False
    return fields


def parse_tools():
    s = read("src", "mcp.rs") + "\n" + read("src", "admin.rs") + "\n" + read("src", "dist.rs") + "\n" + read("src", "agentcfg.rs") + "\n" + read("src", "agentcfg_write.rs")
    structs = {}
    for m in re.finditer(r"pub struct (\w+)\s*\{(.*?)\n\}", s, re.S):
        structs[m.group(1)] = m.group(2)
    tools = []
    for m in re.finditer(r'#\[tool\(\s*description\s*=\s*"((?:[^"\\]|\\.)*)"\s*,?\s*\)\]\s*(?:pub(?:\([^)]*\))?\s+)?async fn (\w+)\((.*?)\)\s*->', s, re.S):
        desc, name, args = m.groups()
        desc = desc.replace('\\"', '"').replace("\\n", " ")
        p = re.search(r"Parameters<(\w+)>", args)
        fields = []
        if p and p.group(1) in structs:
            fields = doc_comment_of_fields(structs[p.group(1)])
        tools.append((name, desc, fields))
    return tools


def parse_modules():
    """[(variant, name, description, admin_only)] from the MODULES table in src/modules.rs."""
    s = read("src", "modules.rs")
    m = re.search(r"pub const MODULES:[^=]*=\s*&\[(.*?)\n\];", s, re.S)
    if not m:
        raise SystemExit("MODULES table not found in src/modules.rs")
    out = []
    for t in re.finditer(r'\(\s*Module::(\w+),\s*"([^"]+)",\s*"((?:[^"\\]|\\.)*)",\s*(true|false),?\s*\)', m.group(1)):
        out.append((t.group(1), t.group(2), t.group(3).replace('\\"', '"'), t.group(4) == "true"))
    if not out:
        raise SystemExit("no modules parsed from src/modules.rs")
    return out


def parse_tool_modules():
    """[(tool, module variant)] in table order from TOOL_MODULES in src/modules.rs."""
    s = read("src", "modules.rs")
    m = re.search(r"pub const TOOL_MODULES:[^=]*=\s*&\[(.*?)\n\];", s, re.S)
    if not m:
        raise SystemExit("TOOL_MODULES table not found in src/modules.rs")
    return re.findall(r'\(\s*"(\w+)",\s*Module::(\w+)\s*\)', m.group(1))


def reference_tools():
    tools = {t[0]: t for t in parse_tools()}
    modules = parse_modules()
    tool_modules = parse_tool_modules()
    mapped = {t for t, _ in tool_modules}
    missing = sorted(set(tools) - mapped)
    if missing:
        raise SystemExit("tools without a module in TOOL_MODULES (src/modules.rs): " + ", ".join(missing))
    unknown = sorted(mapped - set(tools))
    if unknown:
        raise SystemExit("TOOL_MODULES lists tools that do not exist: " + ", ".join(unknown))
    out = ["# MCP tools and modules", "",
           "Generated from `src/mcp.rs`, `src/admin.rs` and the tables in `src/modules.rs`. "
           "Tools are grouped into **modules**. A module can be switched off for the whole "
           "instance (`MODULES`), served on its own endpoint (`/mcp/<module>`), and granted or "
           "withheld per user (`modules` in the users registry). What a tool may touch also "
           "depends on the user's scopes (see [Security model](security.html)). "
           "[Modules and clients](modules.html) explains how to combine them.", "",
           "## Modules", "",
           "| Module | Endpoint | Admin only | Tools | What it does |", "|---|---|---|---|---|"]
    for var, name, desc, admin in modules:
        names = [t for t, v in tool_modules if v == var]
        out.append(f"| `{name}` | `/mcp/{name}` | {'yes' if admin else 'no'} | {len(names)} | {desc.replace('|', '/')} |")
    out += ["", "The endpoint `/mcp` serves every module that is enabled and that the caller may use. "
            "Modules marked \"admin only\" additionally require a user with `admin` set. "
            "Host restrictions: `vault` and `mirror` follow `VAULT_HOSTS`, `admin` follows "
            "`ADMIN_HOSTS` (and `VAULT_HOSTS` when that is empty); an empty list means every "
            "allowed host.", ""]
    for var, name, desc, admin in modules:
        out += [f"## Module {name}", "", desc, ""]
        for t, v in tool_modules:
            if v != var:
                continue
            _, tdesc, fields = tools[t]
            out += [f"### {t}", "", tdesc, ""]
            if fields:
                out += ["| Parameter | Type | Description |", "|---|---|---|"]
                for fname, ftype, fdoc, optional in fields:
                    req = "optional" if optional else "required"
                    out.append(f"| `{fname}` | `{ftype}` ({req}) | {fdoc.replace('|', '/') or '-'} |")
                out.append("")
            else:
                out += ["No parameters.", ""]
    return "\n".join(out), sorted(tools)


def reference_settings():
    """The run-time settings table, from the KEYS list in src/settings.rs."""
    src = read("src", "settings.rs")
    rows = re.findall(r'^\s*key\("([A-Z_]+)",\s*Kind::(\w+),\s*(true|false),\s*"([^"]*)",\s*"((?:[^"\\]|\\.)*)"\s*\),?$', src, re.M)
    if not rows:
        raise SystemExit("no settings found in src/settings.rs - the KEYS table moved, update tools/build_site.py")
    out = ["# Settings reference", "",
           "Generated from `src/settings.rs`. These are the settings an operator can change while the "
           "service runs, with `rmctl config set`, the Settings page of the [web GUI](gui.html) or the "
           "`admin_setting_set` tool. How it works is on [Change settings at run time](settings.html). "
           "Every other variable is plumbing or a secret and stays in the environment; see the "
           "[configuration reference](reference-config.html).", "",
           "| Setting | Type | Needs restart | Default | What it does |", "|---|---|---|---|---|"]
    for name, kind, restart, default, doc in rows:
        d = f"`{default}`" if default else "*(empty)*"
        out.append(f"| `{name}` | {kind.lower()} | {'yes' if restart == 'true' else 'no'} | {d} | {doc.replace('|', '/')} |")
    return "\n".join(out), [r[0] for r in rows]


def cli_header(path):
    lines = []
    for ln in read(*path.split("/")).split("\n"):
        if ln.startswith("//!"):
            lines.append(ln[3:][1:] if ln[3:4] == " " else ln[3:])
        else:
            break
    return "\n".join(lines).strip("\n")


def reference_cli():
    out = ["# CLI reference", "",
           "Generated from the header comments of `src/bin/rmvault.rs` and `src/bin/rmctl.rs`. "
           "Both read `RUSTYMIND_URL` and `RUSTYMIND_TOKEN`; values and tokens are never taken "
           "from the command line, only from stdin or a token file.", "",
           "## rmvault", "", "The vault client: store, read, version and deliver secrets.", "",
           "```text", cli_header("src/bin/rmvault.rs"), "```", "",
           "## rmctl", "", "The manual client for every MCP tool: knowledge-base search and writes, vault, mirrors.", "",
           "```text", cli_header("src/bin/rmctl.rs"), "```"]
    return "\n".join(out)


def parse_env_example():
    """[(section, [(var, default, comment)])] from .env.example."""
    sections = []
    cur = None
    comment = []
    for ln in read(".env.example").split("\n"):
        m = re.match(r"^# --- (.*?) ---\s*$", ln)
        if m:
            cur = (m.group(1), [])
            sections.append(cur)
            comment = []
            continue
        if ln.startswith("#"):
            comment.append(ln[1:].strip())
            continue
        m = re.match(r"^([A-Z][A-Z0-9_]*)=(.*)$", ln)
        if m and cur is not None:
            cur[1].append((m.group(1), m.group(2), " ".join(comment)))
            comment = []
        elif not ln.strip():
            comment = []
    return sections


def reference_config():
    out = ["# Configuration reference", "",
           "Generated from `.env.example`, which lists every variable the service reads. "
           "Values shown are the defaults of the example file; secrets are empty and must be "
           "set in your own `.env` (mode 600), never committed.", ""]
    names = []
    for title, rows in parse_env_example():
        out += [f"## {title}", "", "| Variable | Default | Description |", "|---|---|---|"]
        for var, default, comment in rows:
            names.append(var)
            d = f"`{default}`" if default else "*(empty)*"
            out.append(f"| `{var}` | {d} | {comment.replace('|', '/') or '-'} |")
        out.append("")
    return "\n".join(out), names


# ------------------------------------------------------------------ page template

NAV_GROUPS = [("Start", "start"), ("Use", "use"), ("Operate", "operate"), ("Reference", "reference")]


def page_html(meta, body_html, pages, current):
    ver = version()
    title = meta["title"]
    full_title = "rustyMind" if current == "index.html" else f"{title} - rustyMind"
    desc = meta.get("description", "rustyMind: one memory and one secret store for your agents and servers.")
    nav = []
    for gtitle, gkey in NAV_GROUPS:
        items = sorted([p for p in pages if p["meta"].get("nav") == gkey], key=lambda p: int(p["meta"].get("order", "50")))
        if not items:
            continue
        nav.append(f'<div class="nav-group"><p class="nav-title">{html.escape(gtitle)}</p><ul>')
        for p in items:
            cur = ' aria-current="page"' if p["out"] == current else ""
            nav.append(f'<li><a href="{p["out"]}"{cur}>{html.escape(p["meta"]["title"])}</a></li>')
        nav.append("</ul></div>")
    landing = current == "index.html"
    shell = "landing" if landing else "doc"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(full_title)}</title>
<meta name="description" content="{html.escape(desc)}">
<meta name="color-scheme" content="light dark">
<link rel="icon" href="assets/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="assets/site.css">
</head>
<body class="{shell}">
<a class="skip" href="#main">Skip to content</a>
<header class="top">
  <a class="brand" href="index.html" aria-label="rustyMind home"><img src="assets/logo.svg" alt="" width="28" height="28"><span>rustyMind</span></a>
  <nav class="top-nav" aria-label="Primary"><a href="quickstart.html">Quickstart</a><a href="security.html">Security</a><a href="reference-tools.html">Reference</a><a href="https://github.com/handtrixx/rustyMind">GitHub</a></nav>
</header>
<div class="layout">
<nav class="side" aria-label="Documentation">
{''.join(nav)}
</nav>
<main id="main">
{body_html}
</main>
</div>
<footer class="foot"><p>rustyMind {ver}. MIT licensed. <a href="changelog.html">Changelog</a>. This site is generated from the repository by <code>tools/build_site.py</code>.</p></footer>
</body>
</html>
"""


# ------------------------------------------------------------------ build

def build():
    """Return {relative path: bytes} for docs/."""
    files = {}
    pages = []
    pdir = os.path.join(SRC, "pages")
    for fn in sorted(os.listdir(pdir)):
        if not fn.endswith(".md"):
            continue
        meta, body = split_front(read("site", "pages", fn))
        body = body.replace("{{version}}", version())
        out = "index.html" if fn == "index.md" else fn[:-3] + ".html"
        pages.append({"meta": meta, "md": body, "out": out})

    ref_tools, _ = reference_tools()
    ref_cfg, _ = reference_config()
    generated = [
        ({"title": "MCP tools and modules", "nav": "reference", "order": "10", "description": "Every module and MCP tool rustyMind exposes, generated from the source."}, ref_tools, "reference-tools.html"),
        ({"title": "CLI", "nav": "reference", "order": "20", "description": "rmvault and rmctl command reference, generated from the source."}, reference_cli(), "reference-cli.html"),
        ({"title": "Settings", "nav": "reference", "order": "25", "description": "The settings that can be changed while rustyMind runs, generated from the source."}, reference_settings()[0], "reference-settings.html"),
        ({"title": "Configuration", "nav": "reference", "order": "30", "description": "Every environment variable rustyMind reads, generated from .env.example."}, ref_cfg, "reference-config.html"),
    ]
    for meta, md, out in generated:
        pages.append({"meta": meta, "md": md, "out": out})

    changelog = read("CHANGELOG.md")
    pages.append({"meta": {"title": "Changelog", "nav": "reference", "order": "90", "description": "What changed in each rustyMind release."},
                  "md": changelog.replace("# Changelog\n", "# Changelog\n", 1), "out": "changelog.html"})

    for p in pages:
        body_html = markdown(p["md"])
        files[p["out"]] = page_html(p["meta"], body_html, pages, p["out"]).encode("utf-8")

    adir = os.path.join(SRC, "assets")
    for fn in sorted(os.listdir(adir)):
        with open(os.path.join(adir, fn), "rb") as f:
            files["assets/" + fn] = f.read()
    files[".nojekyll"] = b""
    return files


def main():
    check = "--check" in sys.argv
    files = build()
    if check:
        bad = []
        for rel, data in files.items():
            p = os.path.join(OUT, rel)
            if not os.path.exists(p) or open(p, "rb").read() != data:
                bad.append(rel)
        existing = set()
        for dp, _, fns in os.walk(OUT):
            for fn in fns:
                existing.add(os.path.relpath(os.path.join(dp, fn), OUT))
        stale = sorted(existing - set(files))
        if bad or stale:
            print("docs/ is out of date with site/ and the code - run: ./run site")
            for b in bad:
                print("  differs/missing:", b)
            for s_ in stale:
                print("  stale file:", s_)
            return 1
        print(f"docs/ is up to date ({len(files)} files)")
        return 0
    if os.path.isdir(OUT):
        shutil.rmtree(OUT)
    for rel, data in files.items():
        p = os.path.join(OUT, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
    print(f"wrote {len(files)} files to docs/ (version {version()})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
