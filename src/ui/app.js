/* rustyMind web interface. No framework, no build step, no external requests.
   Rules this file follows (the server's Content-Security-Policy enforces them):
   - data from the server is never turned into HTML: nodes are built with h() and text
     goes through textContent, so a page or a secret cannot inject markup;
   - no inline handlers or inline styles; events are attached with addEventListener;
   - the token lives in sessionStorage only and is sent as a bearer header, never a cookie.
   Everything here calls the same REST door (/v1/tools, /v1/vault, /v1/modules) that CI
   and scripts use, so the interface can never do anything the API cannot. */
"use strict";

const TOKEN_KEY = "rustymind.token";
const state = { token: null, session: null, oidc: false, modules: [], me: null, route: "dashboard" };
const signedInNow = () => !!(state.token || state.session);

// ---------------------------------------------------------------- DOM helpers

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v === null || v === undefined) continue;
    if (k === "class") el.className = v;
    else if (k === "on") for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    else if (k === "text") el.textContent = v;
    else if (k in el && k !== "list") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
const $ = (sel, root) => (root || document).querySelector(sel);
function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }

function toast(msg, isError) {
  let box = $("#toasts");
  if (!box) { box = h("div", { id: "toasts", role: "status", "aria-live": "polite" }); document.body.append(box); }
  const t = h("div", { class: "toast" + (isError ? " error" : "") }, msg);
  box.append(t);
  setTimeout(() => t.remove(), isError ? 8000 : 3500);
}

async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast("Copied"); }
  catch { toast("Copy failed: select the text and copy it by hand", true); }
}

function confirmDialog(title, body, actionLabel, danger) {
  return new Promise((resolve) => {
    const dlg = h("dialog", {},
      h("h2", { text: title }), h("p", { text: body }),
      h("div", { class: "row" },
        h("button", { class: danger ? "danger" : "primary", on: { click: () => { dlg.close("yes"); } } }, actionLabel),
        h("button", { on: { click: () => dlg.close("no") } }, "Cancel")));
    dlg.addEventListener("close", () => { const yes = dlg.returnValue === "yes"; dlg.remove(); resolve(yes); });
    document.body.append(dlg);
    dlg.showModal();
  });
}

function download(name, bytes, type) {
  const url = URL.createObjectURL(new Blob([bytes], { type: type || "application/octet-stream" }));
  const a = h("a", { href: url, download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ---------------------------------------------------------------- API

class ApiError extends Error { constructor(status, message, body) { super(message); this.status = status; this.body = body; } }

async function api(path, body, method) {
  const verb = method || (body === undefined ? "GET" : "POST");
  const opts = { method: verb, headers: {} };
  if (state.token) opts.headers.Authorization = "Bearer " + state.token;
  else if (state.session && verb !== "GET") opts.headers["X-RM-CSRF"] = state.session.csrf;
  if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
  let res;
  try { res = await fetch(path, opts); }
  catch (e) { throw new ApiError(0, "Cannot reach the server: " + e.message); }
  const text = await res.text();
  let data; try { data = text ? JSON.parse(text) : {}; } catch { data = { text }; }
  if (res.status === 401 && data.reauth && state.session) {
    // A risky action after the step-up window: authenticate again at the identity provider.
    location.href = "/auth/login?reauth=1&return=" + encodeURIComponent("/ui/" + (location.hash || ""));
    throw new ApiError(401, "Please sign in again to do this; redirecting to your identity provider.");
  }
  if (res.status === 401 && state.session) {
    state.session = null; state.signedIn = false; state.modules = []; render();
    throw new ApiError(401, "Your session ended. Sign in again.");
  }
  if (res.status === 401) {
    // During sign-in the form reports the failure itself; a 401 later means the token
    // stopped working (rotated or removed), so return to the sign-in page.
    if (state.signedIn) { sessionStorage.removeItem(TOKEN_KEY); state.token = null; state.signedIn = false; render(); }
    throw new ApiError(401, "The token was rejected. Check it and try again.");
  }
  if (!res.ok) throw new ApiError(res.status, data.error || res.statusText, data);
  return data;
}
const tool = (name, args) => api("/v1/tools/" + name, args || {});

async function run(label, fn) {
  try { return await fn(); }
  catch (e) { toast((label ? label + ": " : "") + e.message, true); return undefined; }
}

const b64 = {
  enc: (u8) => { let s = ""; u8.forEach((b) => { s += String.fromCharCode(b); }); return btoa(s); },
  dec: (s) => Uint8Array.from(atob(s.trim()), (c) => c.charCodeAt(0)),
};

// ---------------------------------------------------------------- shell

const PAGES = [
  { id: "dashboard", label: "Dashboard", module: null },
  { id: "kb", label: "Knowledge base", module: "kb-read" },
  { id: "vault", label: "Vault", module: "vault" },
  { id: "files", label: "Files", module: "dist" },
  { id: "rules", label: "Rules", module: "agent-config" },
  { id: "skills", label: "Skills", module: "agent-config" },
  { id: "users", label: "Users", module: "admin" },
  { id: "audit", label: "Audit", module: "admin" },
  { id: "settings", label: "Settings", module: "admin" },
  { id: "tools", label: "Tools", module: null },
];

function usable(moduleName) {
  if (!moduleName) return true;
  const m = state.modules.find((x) => x.name === moduleName);
  return !!(m && m.enabled && m.usable);
}

function routeFromHash() {
  const id = (location.hash || "#dashboard").slice(1).split("/")[0];
  return PAGES.some((p) => p.id === id) ? id : "dashboard";
}

function shell(content) {
  const nav = h("nav", { "aria-label": "Sections" },
    PAGES.filter((p) => usable(p.module)).map((p) =>
      h("a", { href: "#" + p.id, "aria-current": p.id === state.route ? "page" : false }, p.label)));
  return h("div", { class: "shell" },
    h("aside", { class: "side" },
      h("div", { class: "brand" }, h("img", { src: "/ui/favicon.svg", alt: "" }), "rustyMind"),
      nav,
      h("div", { class: "who" }, "Signed in as ", h("strong", { text: state.me || "?" }),
        h("div", {}, h("button", { class: "link", on: { click: signOut } }, "Sign out")))),
    h("main", { id: "main" }, content));
}

async function signOut() {
  if (state.session) { try { await api("/auth/logout", {}); } catch { /* the session is gone either way */ } }
  sessionStorage.removeItem(TOKEN_KEY); state.token = null; state.session = null; state.signedIn = false; state.modules = []; render();
}

async function render() {
  const app = clear($("#app"));
  if (!signedInNow()) { app.append(loginView()); return; }
  state.route = routeFromHash();
  const holder = h("div", {}, h("p", { class: "muted", text: "Loading..." }));
  clear(app).append(shell(holder));
  const view = VIEWS[state.route];
  if (!usable(PAGES.find((p) => p.id === state.route).module)) {
    holder.replaceChildren(h("div", { class: "notice warn" }, "Your user cannot use this section."));
    return;
  }
  try { holder.replaceChildren(await view()); }
  catch (e) { holder.replaceChildren(h("div", { class: "notice error", text: e.message })); }
}

// ---------------------------------------------------------------- login

function loginView() {
  const input = h("input", { type: "password", id: "tok", autocomplete: "off", spellcheck: false, required: true });
  const err = h("div", { role: "alert" });
  const form = h("form", { class: "login", on: { submit: async (ev) => {
    ev.preventDefault();
    state.token = input.value.trim();
    try {
      const r = await api("/v1/modules");
      state.modules = r.modules;
      state.signedIn = true;
      sessionStorage.setItem(TOKEN_KEY, state.token);
      await loadMe();
      location.hash = "#dashboard";
      render();
    } catch (e) { state.token = null; clear(err).append(h("p", { class: "notice error", text: e.message })); }
  } } },
    h("h1", { text: "rustyMind" }),
    state.oidc
      ? h("p", { class: "sub" }, "Sign in with your identity provider. An API token also works.")
      : h("p", { class: "sub" }, "Sign in with an API token from the users registry. It stays in this browser tab only and is sent as a bearer header."),
    state.oidc ? h("p", {}, h("a", { class: "button primary", id: "oidc-login", href: "/auth/login?return=" + encodeURIComponent("/ui/") }, "Sign in with your identity provider")) : null,
    err,
    h("div", { class: "field" }, h("label", { for: "tok" }, "API token"), input),
    h("button", { class: state.oidc ? "" : "primary", type: "submit" }, "Sign in with a token"));
  setTimeout(() => input.focus(), 0);
  return form;
}

async function loadMe() {
  const me = await api("/v1/me");
  state.me = me.name;
  state.admin = me.admin;
  state.writeRepos = me.write_repos || [];
}

// ---------------------------------------------------------------- dashboard

async function dashboardView() {
  const [st] = await Promise.all([usable("kb-read") ? tool("semantic_status") : Promise.resolve(null)]);
  const out = h("div", {}, h("h1", { text: "Dashboard" }), h("p", { class: "sub", text: "What this server offers you and how it is doing." }));
  if (st) {
    out.append(h("div", { class: "cards" },
      card("Pages indexed", st.documents), card("Chunks", st.chunks ?? "-"),
      card("Last sync", st.last_sync ? st.last_sync.replace("T", " ").slice(0, 19) : "never"),
      card("Sync error", st.last_error ? "yes" : "none")));
    if (st.last_error) out.append(h("div", { class: "notice error", text: st.last_error }));
  }
  out.append(h("h2", { text: "Modules" }),
    h("div", { class: "tablewrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Module", "What it does", "Status", "Tools"].map((c) => h("th", { scope: "col" }, c)))),
      h("tbody", {}, state.modules.map((m) => h("tr", {},
        h("td", {}, h("code", { text: m.name })), h("td", { text: m.description }),
        h("td", {}, !m.enabled ? h("span", { class: "chip off" }, "disabled on this server")
          : m.usable ? h("span", { class: "chip ok" }, "available to you") : h("span", { class: "chip warn" }, "not for your user")),
        h("td", { text: String(m.tools.length) })))))));
  if (st && st.clients && st.clients.length) {
    out.append(h("h2", { text: "Recent clients" }), clientsTable(st));
  }
  return out;
}
function card(k, v) { return h("div", { class: "card" }, h("div", { class: "k", text: k }), h("div", { class: "v", text: String(v) })); }
function clientsTable(st) {
  const seen = new Set(st.clients.map((c) => c.name));
  return h("div", {}, h("div", { class: "tablewrap" }, h("table", {},
    h("thead", {}, h("tr", {}, ["User", "Last seen", "Requests", "Last address", "Client"].map((c) => h("th", { scope: "col" }, c)))),
    h("tbody", {}, st.clients.map((c) => h("tr", {},
      h("td", { text: c.name }), h("td", { class: "mono small", text: c.last_seen.replace("T", " ").slice(0, 19) }),
      h("td", { text: String(c.requests) }), h("td", { class: "mono small", text: c.last_ip }),
      h("td", { class: "small muted", text: c.last_agent }))))) ),
    (st.clients_never_seen || []).length ? h("p", { class: "small muted" }, "Never seen since tracking started: ", (st.clients_never_seen).join(", ")) : null);
}

// ---------------------------------------------------------------- knowledge base

async function kbView() {
  const results = h("div", { "aria-live": "polite" });
  const q = h("input", { type: "search", id: "q", placeholder: "Search by meaning, for example: how do we rotate the database password" });
  const mode = h("select", { id: "mode", "aria-label": "Search type" },
    h("option", { value: "semantic" }, "Meaning"), h("option", { value: "grep" }, "Exact (regex)"));
  const arch = h("input", { type: "checkbox", id: "arch" });
  const go = async () => {
    if (!q.value.trim()) return;
    clear(results).append(h("p", { class: "muted", text: "Searching..." }));
    await run("Search", async () => {
      if (mode.value === "semantic") {
        const r = await tool("semantic_search", { query: q.value, limit: 8, include_archived: arch.checked });
        clear(results).append(...(r.results.length ? r.results.map(hitCard) : [h("p", { class: "muted", text: "No matches." })]));
      } else {
        const r = await tool("kb_grep", { pattern: q.value, ignore_case: true, include_archived: arch.checked });
        clear(results).append(
          h("p", { class: "small muted", text: r.matches.length + " match(es) in " + r.pages_searched + " pages" + (r.truncated ? " (truncated)" : "") }),
          ...r.matches.map((m) => h("div", { class: "hit" },
            h("h3", {}, h("a", { href: "#kb/" + encodeURIComponent(m.id), on: { click: (e) => { e.preventDefault(); openPage(m.id); } } }, m.title)),
            h("p", { class: "mono small", text: "line " + m.line + ": " + m.text }))));
      }
    });
  };
  q.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });

  const pageBox = h("div", {});
  async function openPage(id) {
    await run("Read page", async () => {
      const r = await tool("kb_read_page", { doc_id: id });
      clear(pageBox).append(
        h("h2", { text: id.split(":").slice(2).join(":") }),
        h("div", { class: "row" },
          usable("kb-write") ? h("button", { on: { click: () => editPage(id, r.text) } }, "Edit") : null,
          usable("kb-write") ? h("button", { class: "danger", on: { click: () => archivePage(id) } }, "Archive") : null),
        h("pre", { text: r.text }));
      pageBox.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }
  function hitCard(r) {
    return h("div", { class: "hit" },
      h("h3", {}, h("a", { href: "#kb/" + encodeURIComponent(r.id), on: { click: (e) => { e.preventDefault(); openPage(r.id); } } }, r.heading || r.id)),
      h("div", { class: "small muted" }, r.collection, " . score ", String(r.score), " . ", (r.matched_by || []).join(" + ")),
      h("p", { text: r.snippet }));
  }
  const repoOf = (id) => (id.split(":")[1] || "");
  async function editPage(id, text) {
    const slug = (id.split("/").pop() || "").replace(/\.md$/, "");
    const body = h("textarea", { id: "body", rows: 16 });
    body.value = text.split("\n").slice(text.split("\n").findIndex((l) => l.trim() === "") + 1).join("\n");
    const dlg = h("dialog", {}, h("h2", { text: "Edit page " + slug }),
      h("p", { class: "small muted" }, "Replaces the body of the page. Header fields are kept. The change is scanned for secrets and committed by the write point."),
      h("div", { class: "field" }, h("label", { for: "body" }, "Body"), body),
      h("div", { class: "row" },
        h("button", { class: "primary", on: { click: async () => {
          const ok = await run("Update", async () => { await tool("kb_update", { id: slug, body: body.value, repo: repoOf(id) }); return true; });
          if (ok) { dlg.close(); toast("Page updated"); } } } }, "Save"),
        h("button", { on: { click: () => dlg.close() } }, "Cancel")));
    dlg.addEventListener("close", () => dlg.remove());
    document.body.append(dlg); dlg.showModal();
  }
  async function archivePage(id) {
    const slug = (id.split("/").pop() || "").replace(/\.md$/, "");
    if (!(await confirmDialog("Archive page?", "Archived pages stay in git but are hidden from search and listings. " + slug, "Archive", true))) return;
    await run("Archive", async () => { await tool("kb_archive", { id: slug, repo: repoOf(id) }); toast("Archived"); });
  }
  function newPage() {
    const f = { id: h("input", { type: "text", id: "nid", placeholder: "kebab-case-id" }), title: h("input", { type: "text", id: "ntitle" }),
      imp: h("select", { id: "nimp" }, ["medium", "low", "high", "critical"].map((v) => h("option", { value: v }, v))),
      repo: h("select", { id: "nrepo" }, (state.writeRepos || []).map((v) => h("option", { value: v }, v))),
      tags: h("input", { type: "text", id: "ntags", placeholder: "comma, separated" }), summary: h("input", { type: "text", id: "nsum" }), body: h("textarea", { id: "nbody", rows: 12 }) };
    const dlg = h("dialog", {}, h("h2", { text: "New page" }),
      ...[...((state.writeRepos || []).length > 1 ? [["Repository", "nrepo", f.repo]] : []), ["Id", "nid", f.id], ["Title", "ntitle", f.title], ["Importance", "nimp", f.imp], ["Tags", "ntags", f.tags], ["Summary", "nsum", f.summary], ["Body", "nbody", f.body]]
        .map(([l, id, el]) => h("div", { class: "field" }, h("label", { for: id }, l), el)),
      h("div", { class: "row" },
        h("button", { class: "primary", on: { click: async () => {
          const ok = await run("Create", async () => { await tool("kb_new", { id: f.id.value, title: f.title.value, body: f.body.value, importance: f.imp.value, tags: f.tags.value, summary: f.summary.value, origin: "user", repo: (state.writeRepos || []).length > 1 ? f.repo.value : undefined }); return true; });
          if (ok) { dlg.close(); toast("Page created"); } } } }, "Create"),
        h("button", { on: { click: () => dlg.close() } }, "Cancel")));
    dlg.addEventListener("close", () => dlg.remove());
    document.body.append(dlg); dlg.showModal();
  }

  return h("div", {}, h("h1", { text: "Knowledge base" }),
    h("p", { class: "sub", text: "Search the pages you may read. Meaning search finds related text; exact search matches a pattern line by line." }),
    h("div", { class: "row" }, h("div", { class: "grow" }, h("label", { for: "q" }, "Search"), q),
      h("div", {}, h("label", { for: "mode" }, "Type"), mode),
      h("div", {}, h("label", { class: "check" }, arch, "Include archived")),
      h("div", {}, h("button", { class: "primary", on: { click: go } }, "Search")),
      usable("kb-write") ? h("div", {}, h("button", { on: { click: newPage } }, "New page")) : null),
    results, pageBox);
}

// ---------------------------------------------------------------- vault

async function vaultView() {
  const ns = h("input", { type: "text", id: "ns", placeholder: "namespace, for example proj-web", "aria-label": "Namespace" });
  const out = h("div", {});
  const admin = usable("admin");
  async function load(name) {
    if (!name) return;
    location.hash = "#vault/" + encodeURIComponent(name);
    clear(out).append(h("p", { class: "muted", text: "Loading..." }));
    try {
      const r = await tool("vault_list", { namespace: name, include_retired: true });
      clear(out).append(h("div", { class: "row" },
        h("h2", { text: name }),
        h("button", { on: { click: () => entryDialog(name) } }, "New entry"),
        admin ? h("button", { on: { click: () => grantDialog(name) } }, "Share") : null),
        r.entries.length ? entriesTable(name, r.entries) : h("p", { class: "muted", text: "No entries in this namespace." }));
    } catch (e) {
      if (e.status === 403 && /no access/i.test(e.message)) {
        // A namespace that does not exist yet reads as "no access" on purpose (strict fetch);
        // saving a first entry creates it when the caller is allowed to.
        clear(out).append(h("div", { class: "row" }, h("h2", { text: name }),
          h("button", { on: { click: () => entryDialog(name) } }, "New entry")),
          h("p", { class: "muted" }, "This namespace does not exist yet, or you cannot read it. Saving a first entry creates it when you are allowed to."));
      } else { clear(out).append(h("div", { class: "notice error", text: e.message })); }
    }
  }
  function entriesTable(name, entries) {
    return h("div", { class: "tablewrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Key", "Version", "Tags", "Updated", ""].map((c) => h("th", { scope: "col" }, c)))),
      h("tbody", {}, entries.map((e) => h("tr", {},
        h("td", {}, h("code", { text: e.key }), e.meta && e.meta.kind === "file" ? h("span", { class: "chip" }, "file") : null,
          e.meta && e.meta.status === "retired" ? h("span", { class: "chip warn" }, "retired") : null),
        h("td", { text: "v" + e.version }),
        h("td", {}, ((e.meta && e.meta.tags) || []).map((t) => h("span", { class: "chip", text: t }))),
        h("td", { class: "small muted", text: (e.updated || "").replace("T", " ").slice(0, 19) + " by " + e.updated_by }),
        h("td", { class: "actions" },
          h("button", { on: { click: () => reveal(name, e) } }, e.meta && e.meta.kind === "file" ? "Download" : "Show"), " ",
          h("button", { on: { click: () => historyDialog(name, e.key) } }, "History"), " ",
          h("button", { class: "danger", on: { click: () => remove(name, e.key) } }, "Delete")))))));
  }
  async function reveal(name, e) {
    await run("Read", async () => {
      const r = await tool("vault_get", { namespace: name, key: e.key });
      if (r.meta && r.meta.kind === "file") { download(r.meta.file_name || e.key, b64.dec(r.value), "application/octet-stream"); toast("Downloaded " + (r.meta.file_name || e.key)); return; }
      const pre = h("pre", { text: r.value });
      const dlg = h("dialog", {}, h("h2", { text: name + " / " + e.key }),
        h("p", { class: "small muted" }, "Version " + r.version + ", fingerprint ", h("code", { text: r.fp }), ". This window closes itself after 30 seconds."),
        pre, h("div", { class: "row" },
          h("button", { on: { click: () => copy(r.value) } }, "Copy"), h("button", { class: "primary", on: { click: () => dlg.close() } }, "Close")));
      const timer = setTimeout(() => dlg.close(), 30000);
      dlg.addEventListener("close", () => { clearTimeout(timer); pre.textContent = ""; dlg.remove(); });
      document.body.append(dlg); dlg.showModal();
    });
  }
  async function remove(name, key) {
    if (!(await confirmDialog("Delete entry?", name + " / " + key + " is deleted. Its last state stays in the history and can be restored.", "Delete", true))) return;
    await run("Delete", async () => { await tool("vault_delete", { namespace: name, key }); toast("Deleted"); await load(name); });
  }
  function entryDialog(name) {
    const key = h("input", { type: "text", id: "ek" }), val = h("textarea", { id: "ev" }), file = h("input", { type: "file", id: "ef" });
    const tags = h("input", { type: "text", id: "et", placeholder: "comma, separated" }), cons = h("input", { type: "text", id: "ec", placeholder: "who uses it" });
    const dlg = h("dialog", {}, h("h2", { text: "New or changed entry in " + name }),
      h("div", { class: "field" }, h("label", { for: "ek" }, "Key"), key),
      h("div", { class: "field" }, h("label", { for: "ev" }, "Value"), val),
      h("div", { class: "field" }, h("label", { for: "ef" }, "Or a file (stored as a file entry, up to 1 MiB)"), file),
      h("div", { class: "field" }, h("label", { for: "et" }, "Tags"), tags),
      h("div", { class: "field" }, h("label", { for: "ec" }, "Consumers (plaintext note, never put secrets here)"), cons),
      h("div", { class: "row" },
        h("button", { class: "primary", on: { click: async () => {
          const meta = {}; const t = tags.value.split(",").map((x) => x.trim()).filter(Boolean); if (t.length) meta.tags = t;
          const c = cons.value.split(",").map((x) => x.trim()).filter(Boolean); if (c.length) meta.consumers = c;
          let value = val.value;
          if (file.files && file.files[0]) {
            value = b64.enc(new Uint8Array(await file.files[0].arrayBuffer()));
            meta.kind = "file"; meta.file_name = file.files[0].name; meta.file_mode = "0600";
          }
          if (!key.value.trim() || !value) { toast("Key and value are required", true); return; }
          const ok = await run("Save", async () => { const r = await tool("vault_put", { namespace: name, key: key.value.trim(), value, meta: Object.keys(meta).length ? meta : undefined }); toast("Saved as version " + r.version); return true; });
          if (ok) { dlg.close(); await load(name); } } } }, "Save"),
        h("button", { on: { click: () => dlg.close() } }, "Cancel")));
    dlg.addEventListener("close", () => { val.value = ""; dlg.remove(); });
    document.body.append(dlg); dlg.showModal();
  }
  async function historyDialog(name, key) {
    await run("History", async () => {
      const r = await tool("vault_history", { namespace: name, key });
      const dlg = h("dialog", {}, h("h2", { text: "History of " + key }),
        h("p", { class: "small muted" }, "The number is a fingerprint of the value, never the value. Restoring makes a version current as a new version."),
        h("div", { class: "tablewrap" }, h("table", {},
          h("thead", {}, h("tr", {}, ["Version", "State", "Fingerprint", "When", ""].map((c) => h("th", { scope: "col" }, c)))),
          h("tbody", {}, r.versions.map((v) => h("tr", {},
            h("td", { text: "v" + v.version }), h("td", {}, h("span", { class: "chip" + (v.state === "current" ? " ok" : "") }, v.state)),
            h("td", { class: "mono small", text: v.fp }), h("td", { class: "small muted", text: (v.saved || "").replace("T", " ").slice(0, 19) + " by " + v.saved_by }),
            h("td", { class: "actions" }, v.state === "current" ? null : h("button", { on: { click: async () => {
              const ok = await run("Restore", async () => { const x = await tool("vault_restore", { namespace: name, key, version: v.version }); toast("Restored as version " + x.version); return true; });
              if (ok) { dlg.close(); await load(name); } } } }, "Restore"))))))),
        h("div", { class: "row" }, h("button", { class: "primary", on: { click: () => dlg.close() } }, "Close")));
      dlg.addEventListener("close", () => dlg.remove());
      document.body.append(dlg); dlg.showModal();
    });
  }
  function grantDialog(name) {
    const user = h("input", { type: "text", id: "gu", placeholder: "user name" });
    const dlg = h("dialog", {}, h("h2", { text: "Share " + name }),
      h("p", { class: "small muted" }, "Admin only. The namespace key is wrapped for the user's token; revoke removes it again."),
      h("div", { class: "field" }, h("label", { for: "gu" }, "User"), user),
      h("div", { class: "row" },
        h("button", { class: "primary", on: { click: async () => { const ok = await run("Grant", async () => { await tool("vault_grant", { namespace: name, user: user.value.trim() }); toast("Granted"); return true; }); if (ok) dlg.close(); } } }, "Grant"),
        h("button", { class: "danger", on: { click: async () => { const ok = await run("Revoke", async () => { const r = await tool("vault_revoke", { namespace: name, user: user.value.trim() }); toast(r.revoked ? "Revoked" : "Nothing to revoke"); return true; }); if (ok) dlg.close(); } } }, "Revoke"),
        h("button", { on: { click: () => dlg.close() } }, "Cancel")));
    dlg.addEventListener("close", () => dlg.remove());
    document.body.append(dlg); dlg.showModal();
  }

  const view = h("div", {}, h("h1", { text: "Vault" }),
    h("p", { class: "sub", text: "Secrets live in namespaces. Open one to see its entries, their versions and who can use it. Values are hidden until you ask." }),
    h("div", { class: "row" }, h("div", { class: "grow" }, h("label", { for: "ns" }, "Namespace"), ns),
      h("div", {}, h("button", { class: "primary", on: { click: () => load(ns.value.trim()) } }, "Open"))),
    out);
  ns.addEventListener("keydown", (e) => { if (e.key === "Enter") load(ns.value.trim()); });
  const wanted = decodeURIComponent((location.hash.split("/")[1] || "")) || state.me || "";
  if (wanted) { ns.value = wanted; setTimeout(() => load(wanted), 0); }
  else if (admin) {
    // Admins can see every namespace through the user list: offer the users' own namespaces.
    out.append(h("p", { class: "small muted" }, "Open a namespace by name. Each user has one named like themselves."));
  }
  return view;
}

// ---------------------------------------------------------------- files (dist)

async function filesView() {
  const r = await tool("dist_list");
  const detail = h("div", { "aria-live": "polite" });
  const out = h("div", {}, h("h1", { text: "Files" }),
    h("p", { class: "sub", text: "File bundles this server hands out to hosts: skills, rules and configuration templates from git. A host syncs one with rmctl sync." }));
  if (!r.bundles.length) {
    out.append(h("p", { class: "muted", text: "No bundles are available to your user." }));
    return out;
  }
  async function show(name) {
    await run("Manifest", async () => {
      const m = await tool("dist_manifest", { bundle: name });
      clear(detail).append(h("h2", { text: name + ", revision " + m.revision }),
        h("p", { class: "small muted" }, "On a host: ", h("code", { text: "rmctl sync " + name + " --to <directory>" })),
        h("div", { class: "tablewrap" }, h("table", {},
          h("thead", {}, h("tr", {}, ["File", "Size", "Mode", "sha256"].map((c) => h("th", { scope: "col" }, c)))),
          h("tbody", {}, m.files.map((f) => h("tr", {},
            h("td", {}, h("code", { text: f.path })), h("td", { text: String(f.size) }), h("td", { class: "mono small", text: f.mode }),
            h("td", { class: "mono small", text: f.sha256.slice(0, 12) })))))),
        ...m.skipped.map((k) => h("div", { class: "notice warn", text: "Not served: " + k.path + " (" + k.reason + ")" })));
    });
  }
  out.append(h("div", { class: "tablewrap" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Bundle", "Repository", "Path", "Files", "Bytes", "Revision", ""].map((c) => h("th", { scope: "col" }, c)))),
    h("tbody", {}, r.bundles.map((b) => h("tr", {},
      h("td", {}, h("strong", { text: b.name })), h("td", { class: "small", text: b.repo }), h("td", { class: "small", text: b.path || "(whole repository)" }),
      b.error ? h("td", { colspan: "3" }, h("span", { class: "chip off", text: b.error })) : h("td", { text: String(b.files) }),
      b.error ? null : h("td", { text: String(b.bytes) }), b.error ? null : h("td", {}, h("code", { text: b.revision })),
      h("td", { class: "actions" }, b.error ? null : h("button", { on: { click: () => show(b.name) } }, "Show files"))))))),
    detail);
  return out;
}

// ---------------------------------------------------------------- rules and host notes (agent-config)

async function rulesView() {
  const canWrite = usable("agent-config-write");
  const r = await tool("rules_get", { json: true });
  const out = h("div", {}, h("h1", { text: "Rules" }),
    h("p", { class: "sub", text: "The rules every agent is told to follow: the shared rules plus a note per host. Agents fetch them with rules_get, so a saved change is live at once." }));
  if (r.stale) out.append(h("div", { class: "notice warn", text: "The configuration repository cannot be reached; this is the last good copy." }));
  const rendered = h("pre", { class: "codeblock", id: "rendered" });
  const size = h("div", { class: "small muted", id: "rendered-size" });
  async function preview(host) {
    const x = await run("Preview", () => tool("rules_get", { json: true, host: host || undefined }));
    if (!x) return;
    rendered.textContent = x.rendered;
    const n = new TextEncoder().encode(x.rendered).length;
    clear(size).append(n + " bytes rendered" + (host ? " for " + host : "") + (n > 12000 ? " - over the 12k budget agents are advised to stay under: move detail into skills" : ""));
  }
  if (r.can_edit) {
    const shared = h("textarea", { id: "shared-rules", rows: 18, spellcheck: false, class: "codearea", "aria-label": "Shared rules" });
    shared.value = r.shared || "";
    out.append(h("h2", { text: "Shared rules" }), shared,
      h("div", { class: "row" }, canWrite ? h("button", { class: "primary", id: "save-shared", on: { click: async () => {
        const x = await run("Save", () => tool("rules_set", { text: shared.value }));
        if (x) { toast("Shared rules saved"); preview(hostSel.value); }
      } } }, "Save shared rules") : h("span", { class: "muted small", text: "Your user may read but not change the rules." })));
    const hostSel = h("select", { id: "host-pick", "aria-label": "Host" }, h("option", { value: "" }, "(choose a host)"), ...r.hosts_with_note.map((x) => h("option", { value: x, text: x })));
    const hostName = h("input", { type: "text", id: "host-new", placeholder: "or a new host name" });
    const note = h("textarea", { id: "host-note", rows: 10, spellcheck: false, class: "codearea", "aria-label": "Host note" });
    hostSel.addEventListener("change", () => { note.value = r.notes[hostSel.value] || ""; hostName.value = ""; if (hostSel.value) preview(hostSel.value); });
    out.append(h("h2", { text: "Host notes" }), h("div", { class: "row" }, hostSel, hostName), note,
      h("div", { class: "row" }, canWrite ? h("button", { class: "primary", id: "save-note", on: { click: async () => {
        const host = (hostName.value.trim() || hostSel.value);
        if (!host) { toast("Choose a host or type a new name", true); return; }
        const x = await run("Save", () => tool("host_note_set", { host, text: note.value }));
        if (x) { toast("Note for " + host + (x.created ? " created" : " saved")); render(); }
      } } }, "Save note") : null,
        h("button", { on: { click: () => preview(hostName.value.trim() || hostSel.value) } }, "Preview as this host")));
  } else {
    out.append(h("p", { class: "muted", text: "Only an admin edits the rules. This is what your token receives:" }));
  }
  out.append(h("h2", { text: "What an agent receives" }), size, rendered);
  rendered.textContent = r.rendered;
  const n0 = new TextEncoder().encode(r.rendered).length;
  size.append(n0 + " bytes rendered" + (r.host ? " for " + r.host : " (no host)") + (n0 > 12000 ? " - over the 12k budget agents are advised to stay under: move detail into skills" : ""));
  return out;
}

// ---------------------------------------------------------------- skills (agent-config)

async function skillsView() {
  const canWrite = usable("agent-config-write");
  const r = await tool("skill", { json: true });
  const detail = h("div", { "aria-live": "polite", id: "skill-detail" });
  const out = h("div", {}, h("h1", { text: "Skills" }),
    h("p", { class: "sub", text: "Short procedures agents load when a request matches. The list below is what the skill tool tells each agent; a skill's description is its trigger, so it starts with \"Use when\"." }));
  if (r.stale) out.append(h("div", { class: "notice warn", text: "The configuration repository cannot be reached; this is the last good copy." }));
  const audienceChip = (s) => (s.audience.length ? h("span", { class: "chip" }, "for " + s.audience.join(", ")) : h("span", { class: "chip ok" }, "everyone"));
  async function show(name) {
    const s = await run("Skill", () => tool("skill", { name, json: true }));
    if (!s) return;
    clear(detail).append(h("div", {}, h("h2", {}, h("code", { text: s.name }), " ", audienceChip(s)),
      h("p", { class: "small", text: s.description }),
      s.hosts.length ? h("p", { class: "small muted", text: "Listed on hosts: " + s.hosts.join(", ") }) : null,
      h("pre", { class: "codeblock", text: s.body }),
      s.files.length ? h("div", {}, h("h3", { text: "Reference files" }), h("div", { class: "tablewrap" }, h("table", {},
        h("tbody", {}, s.files.map((f) => h("tr", {}, h("td", {}, h("code", { text: f.path })), h("td", { class: "small", text: f.size + " bytes" }),
          h("td", { class: "actions" }, h("button", { on: { click: async () => {
            const x = await run("File", () => tool("skill_file", { name: s.name, path: f.path }));
            if (x) showFile(s.name, f.path, x.text);
          } } }, "View"), canWrite ? h("button", { on: { click: async () => {
            const x = await run("File", () => tool("skill_file", { name: s.name, path: f.path }));
            if (x) fileDialog(s.name, f.path, x.text);
          } } }, "Edit") : null))))))) : null,
      canWrite ? h("div", { class: "row" },
        h("button", { on: { click: () => skillDialog(s) } }, "Edit skill"),
        h("button", { on: { click: () => fileDialog(s.name, "", "") } }, "Add a reference file"),
        h("button", { class: "danger", on: { click: () => archive(s.name) } }, "Archive")) : null));
  }
  function showFile(name, path, text) {
    const dlg = h("dialog", {}, h("h2", {}, h("code", { text: name + "/" + path })), h("pre", { class: "codeblock", text: text }),
      h("div", { class: "row" }, h("button", { on: { click: () => dlg.close() } }, "Close")));
    dlg.addEventListener("close", () => dlg.remove());
    document.body.append(dlg); dlg.showModal();
  }
  function fileDialog(name, path, text) {
    const p = h("input", { type: "text", id: "sf-path", value: path, disabled: !!path, placeholder: "references/notes.md" });
    const c = h("textarea", { id: "sf-content", rows: 14, spellcheck: false, class: "codearea" });
    c.value = text;
    const dlg = h("dialog", {}, h("h2", { text: (path ? "Edit " : "Add a file to ") + name }),
      h("div", { class: "field" }, h("label", { for: "sf-path" }, "Path inside the skill"), p),
      h("div", { class: "field" }, h("label", { for: "sf-content" }, "Text"), c),
      h("div", { class: "row" },
        h("button", { class: "primary", on: { click: async () => {
          const x = await run("Save", () => tool("skill_file_put", { name, path: p.value.trim(), content: c.value }));
          if (x) { dlg.close(); toast("File saved"); render(); }
        } } }, "Save"),
        h("button", { on: { click: () => dlg.close() } }, "Cancel")));
    dlg.addEventListener("close", () => dlg.remove());
    document.body.append(dlg); dlg.showModal();
  }
  function skillDialog(s) {
    const f = {
      name: h("input", { type: "text", id: "sk-name", value: s ? s.name : "", disabled: !!s, placeholder: "backup-health" }),
      desc: h("textarea", { id: "sk-desc", rows: 3, placeholder: "Use when ..." }),
      body: h("textarea", { id: "sk-body", rows: 16, spellcheck: false, class: "codearea" }),
      aud: h("input", { type: "text", id: "sk-aud", value: s ? s.audience.join(", ") : "", placeholder: "empty = everyone" }),
      hosts: h("input", { type: "text", id: "sk-hosts", value: s ? s.hosts.join(", ") : "", placeholder: "empty = every host" }),
    };
    f.desc.value = s ? s.description : ""; f.body.value = s ? s.body : "";
    const split = (v) => v.split(",").map((x) => x.trim()).filter(Boolean);
    const dlg = h("dialog", {}, h("h2", { text: s ? "Edit " + s.name : "New skill" }),
      h("div", { class: "field" }, h("label", { for: "sk-name" }, "Name (letters, digits, - and _)"), f.name),
      h("div", { class: "field" }, h("label", { for: "sk-desc" }, "Description: when does it apply? (starts with \"Use when\")"), f.desc),
      h("div", { class: "field" }, h("label", { for: "sk-body" }, "Instructions (markdown)"), f.body),
      state.admin ? h("div", { class: "field" }, h("label", { for: "sk-aud" }, "Audience (user names; empty = everyone)"), f.aud) : h("p", { class: "small muted", text: "This skill is private to you. An admin publishes shared skills." }),
      h("div", { class: "field" }, h("label", { for: "sk-hosts" }, "Only list on these hosts"), f.hosts),
      h("div", { class: "row" },
        h("button", { class: "primary", on: { click: async () => {
          const body = { name: f.name.value.trim(), description: f.desc.value, body: f.body.value, hosts: split(f.hosts.value) };
          if (state.admin) body.audience = split(f.aud.value);
          const x = await run("Save", () => tool("skill_put", body));
          if (x) { dlg.close(); toast("Skill " + (x.created ? "created" : "saved")); render(); }
        } } }, "Save"),
        h("button", { on: { click: () => dlg.close() } }, "Cancel")));
    dlg.addEventListener("close", () => dlg.remove());
    document.body.append(dlg); dlg.showModal();
  }
  function archive(name) {
    const reason = h("input", { type: "text", id: "sk-reason", placeholder: "why (replaced by x, no longer needed, ...)" });
    const dlg = h("dialog", {}, h("h2", { text: "Archive " + name + "?" }),
      h("p", { text: "It stays in git with its history, but agents no longer see it." }),
      h("div", { class: "field" }, h("label", { for: "sk-reason" }, "Reason"), reason),
      h("div", { class: "row" },
        h("button", { class: "danger", on: { click: async () => {
          const x = await run("Archive", () => tool("skill_archive", { name, reason: reason.value }));
          if (x) { dlg.close(); toast(name + " archived"); render(); }
        } } }, "Archive"),
        h("button", { on: { click: () => dlg.close() } }, "Cancel")));
    dlg.addEventListener("close", () => dlg.remove());
    document.body.append(dlg); dlg.showModal();
  }
  if (canWrite) out.append(h("div", { class: "row" }, h("button", { class: "primary", id: "new-skill", on: { click: () => skillDialog(null) } }, "New skill")));
  if (!r.skills.length) out.append(h("p", { class: "muted", text: "No skills are available to your user." }));
  else out.append(h("div", { class: "tablewrap" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Skill", "Trigger", "Audience", "Files", ""].map((c) => h("th", { scope: "col" }, c)))),
    h("tbody", {}, r.skills.map((s) => h("tr", {},
      h("td", {}, h("strong", { text: s.name })), h("td", { class: "small", text: s.description }), h("td", {}, audienceChip(s)), h("td", { text: String(s.files) }),
      h("td", { class: "actions" }, h("button", { on: { click: () => show(s.name) } }, "Show"))))))));
  out.append(detail);
  return out;
}

// ---------------------------------------------------------------- users (admin)

let pendingToken = null; // a freshly issued token stays on screen until the user says it is stored

async function usersView() {
  const [r, el] = await Promise.all([tool("admin_users"), tool("admin_elevations")]);
  const elevByUser = new Map(el.elevations.map((e) => [e.user, e]));
  const out = h("div", {}, h("h1", { text: "Users" }),
    h("p", { class: "sub", text: "Everyone who can call this server: people, agents, servers and pipelines. Each has its own token, scopes and modules." }));
  if (!r.writable) out.append(h("div", { class: "notice warn" }, "The users registry is mounted read-only, so changes made here are refused. Mount the file read-write to manage users from the service, or edit it by hand and use tools/ops/rotate-token.py to rotate."));
  const secret = h("div", {});
  const paint = () => {
    clear(secret);
    if (!pendingToken) return;
    const t = pendingToken;
    secret.append(h("div", { class: "secretbox", role: "alert" },
      h("strong", { text: t.title }), h("div", { text: "User " + t.name + ". Store it now: it is not shown again." }),
      h("code", { text: t.token }), h("div", { class: "row" },
        h("button", { on: { click: () => copy(t.token) } }, "Copy"),
        h("button", { on: { click: () => { pendingToken = null; paint(); } } }, "I have stored it"))));
  };
  out.append(secret, h("div", { class: "row" }, h("button", { class: "primary", on: { click: () => userDialog(null) } }, "New user")));
  if (el.elevations.length) out.append(h("div", { class: "notice", role: "status", id: "elevations" },
    h("strong", { text: "Elevations in force" }),
    ...el.elevations.map((e) => h("div", { class: "row" },
      h("span", {}, h("code", { text: e.user }), " until " + e.until_iso.replace("T", " ").slice(0, 16) + " UTC, granted by " + e.granted_by + (e.note ? ": " + e.note : "")),
      h("button", { on: { click: () => endElevation(e.user) } }, "End now")))));
  out.append(
    h("div", { class: "tablewrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Name", "Role", "Modules", "Read scope", "Write scope", "Bundles", "Host", "Sign-in", "Token", ""].map((c) => h("th", { scope: "col" }, c)))),
      h("tbody", {}, r.users.map((u) => h("tr", {},
        h("td", {}, h("strong", { text: u.name })), h("td", {}, u.admin ? h("span", { class: "chip ok" }, "admin") : u.operator ? h("span", { class: "chip" }, "operator") : "-", elevByUser.has(u.name) ? h("span", { class: "chip warn" }, "elevated") : null),
        h("td", {}, u.modules.length ? u.modules.map((m) => h("span", { class: "chip", text: m })) : h("span", { class: "muted small" }, "all")),
        h("td", { class: "small", text: u.collections.length ? u.collections.join(", ") : "all repositories" }),
        h("td", { class: "small", text: u.write_repos.length ? u.write_repos.join(", ") : "none" }),
        h("td", { class: "small", text: u.bundles.length ? u.bundles.join(", ") : "all" }),
        h("td", { class: "small", text: u.host || "-" }),
        h("td", { class: "small", text: u.oidc.length ? u.oidc.join(", ") : "token only" }),
        h("td", {}, h("code", { text: u.token_fp })),
        h("td", { class: "actions" }, h("button", { on: { click: () => userDialog(u) } }, "Edit"), " ",
          (u.admin || u.operator) ? h("button", { on: { click: () => elevateDialog(u) } }, "Elevate") : null, " ",
          h("button", { on: { click: () => rotate(u.name) } }, "Rotate token"), " ",
          h("button", { class: "danger", on: { click: () => del(u.name) } }, "Delete"))))))));
  paint();
  function showToken(title, name, token) {
    pendingToken = { title, name, token };
    paint();
    secret.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  async function rotate(name) {
    if (!(await confirmDialog("Rotate token?", "A new token is issued for " + name + " and the old one stops working. Their vault namespaces stay readable.", "Rotate", false))) return;
    await run("Rotate", async () => { const x = await tool("admin_user_rotate", { name }); pendingToken = { title: "New token", name, token: x.token }; if (x.warning) toast(x.warning); render(); });
  }
  async function del(name) {
    if (!(await confirmDialog("Delete user?", name + " is removed. You take over their vault namespaces, so nothing is orphaned.", "Delete", true))) return;
    await run("Delete", async () => { const x = await tool("admin_user_delete", { name }); toast("Deleted; took over " + x.namespaces_taken_over.length + " namespace(s)"); render(); });
  }
  async function endElevation(user) {
    await run("End elevation", async () => { await tool("admin_elevate_end", { user }); toast("Elevation of " + user + " ended"); render(); });
  }
  function elevateDialog(u) {
    const minutes = h("input", { type: "number", id: "em", min: "1", max: "720", value: "30" });
    const note = h("input", { type: "text", id: "en", placeholder: "why, for the audit log" });
    const dlg = h("dialog", {}, h("h2", { text: "Elevate " + u.name }),
      h("p", { class: "small muted", text: "For this long the user's token may change users, scopes and everyday settings. It may not change admin or operator flags, sign-in settings, rotate or delete users, or grant elevations." }),
      h("div", { class: "field" }, h("label", { for: "em" }, "Minutes (1 to 720)"), minutes),
      h("div", { class: "field" }, h("label", { for: "en" }, "Note"), note),
      h("div", { class: "row" },
        h("button", { class: "primary", on: { click: async () => {
          const x = await run("Elevate", () => tool("admin_elevate", { user: u.name, minutes: parseInt(minutes.value, 10), note: note.value.trim() || undefined }));
          if (x) { dlg.close(); toast(u.name + " elevated until " + x.until_iso.replace("T", " ").slice(0, 16) + " UTC"); render(); }
        } } }, "Grant"),
        h("button", { on: { click: () => dlg.close() } }, "Cancel")));
    dlg.addEventListener("close", () => dlg.remove());
    document.body.append(dlg); dlg.showModal();
  }
  function userDialog(u) {
    const f = {
      name: h("input", { type: "text", id: "un", value: u ? u.name : "", disabled: !!u }),
      admin: h("input", { type: "checkbox", id: "ua", checked: u ? u.admin : false }),
      operator: h("input", { type: "checkbox", id: "uop", checked: u ? u.operator : false }),
      cols: h("input", { type: "text", id: "uc", value: u ? u.collections.join(", ") : "", placeholder: "empty = all repositories" }),
      writes: h("input", { type: "text", id: "uw", value: u ? u.write_repos.join(", ") : "", placeholder: "empty = none" }),
      bundles: h("input", { type: "text", id: "ub", value: u ? u.bundles.join(", ") : "", placeholder: "empty = every bundle" }),
      oidc: h("input", { type: "text", id: "uo", value: u ? u.oidc.join(", ") : "", placeholder: "sub:<subject>, email:<address>" }),
      host: h("input", { type: "text", id: "uh", value: u ? (u.host || "") : "", placeholder: "for example laptop; empty = not bound to a host" }),
    };
    const mods = state.modules.map((m) => ({ m, box: h("input", { type: "checkbox", id: "um-" + m.name, checked: u ? u.modules.includes(m.name) : false }) }));
    const split = (s) => s.split(",").map((x) => x.trim()).filter(Boolean);
    const dlg = h("dialog", {}, h("h2", { text: u ? "Edit " + u.name : "New user" }),
      h("div", { class: "field" }, h("label", { for: "un" }, "Name"), f.name),
      h("div", { class: "field" }, h("label", { class: "check" }, f.admin, "Admin (full read scope, vault grants, admin tools)")),
      h("div", { class: "field" }, h("label", { class: "check" }, f.operator, "Operator (reads the admin module; changes only while elevated)")),
      h("div", { class: "field" }, h("label", { for: "uc" }, "Read scope (repositories)"), f.cols),
      h("div", { class: "field" }, h("label", { for: "uw" }, "Write scope (repositories)"), f.writes),
      h("div", { class: "field" }, h("label", { for: "ub" }, "File bundles (dist module)"), f.bundles),
      h("div", { class: "field" }, h("label", { for: "uo" }, "OIDC identities that may sign in as this user"), f.oidc),
      h("div", { class: "field" }, h("label", { for: "uh" }, "Host this token belongs to (selects the host note of the agent rules)"), f.host),
      h("fieldset", {}, h("legend", { text: "Modules" }), h("p", { class: "small muted" }, "Tick the modules this user may use. Nothing ticked means every enabled module."),
        ...mods.map(({ m, box }) => h("div", { class: "field" }, h("label", { class: "check", for: "um-" + m.name }, box, h("span", {}, h("code", { text: m.name }), " " + m.description))))),
      h("div", { class: "row" },
        h("button", { class: "primary", on: { click: async () => {
          const body = { name: f.name.value.trim(), admin: f.admin.checked, operator: f.operator.checked, collections: split(f.cols.value), write_repos: split(f.writes.value), bundles: split(f.bundles.value), oidc: split(f.oidc.value), host: f.host.value.trim(), modules: mods.filter((x) => x.box.checked).map((x) => x.m.name) };
          const x = await run("Save", () => tool("admin_user_set", body));
          if (x) {
            dlg.close();
            if (x.token) pendingToken = { title: "User created", name: x.name, token: x.token }; else toast("Saved");
            render(); // the token box is repainted from pendingToken, so the refresh cannot remove it
          } } } }, "Save"),
        h("button", { on: { click: () => dlg.close() } }, "Cancel")));
    dlg.addEventListener("close", () => dlg.remove());
    document.body.append(dlg); dlg.showModal();
  }
  return out;
}

// ---------------------------------------------------------------- audit (admin)

async function auditView() {
  const who = h("input", { type: "text", id: "aw", placeholder: "any user" }), act = h("input", { type: "text", id: "aa", placeholder: "any action" });
  const body = h("div", {});
  async function load() {
    await run("Audit", async () => {
      const r = await tool("admin_audit", { limit: 200, principal: who.value.trim() || undefined, action: act.value.trim() || undefined });
      clear(body).append(h("div", { class: "tablewrap" }, h("table", {},
        h("thead", {}, h("tr", {}, ["When", "Area", "User", "Action", "Namespace", "Target"].map((c) => h("th", { scope: "col" }, c)))),
        h("tbody", {}, r.rows.map((x) => h("tr", {},
          h("td", { class: "mono small", text: x.ts.replace("T", " ").slice(0, 19) }), h("td", { text: x.kind }), h("td", { text: x.principal }),
          h("td", {}, h("code", { text: x.action })), h("td", { text: x.namespace }), h("td", { text: x.target })))))));
    });
  }
  setTimeout(load, 0);
  return h("div", {}, h("h1", { text: "Audit" }),
    h("p", { class: "sub", text: "Who did what, newest first. Rows name users, actions and entries; values and tokens are never recorded." }),
    h("div", { class: "row" }, h("div", {}, h("label", { for: "aw" }, "User"), who), h("div", {}, h("label", { for: "aa" }, "Action"), act),
      h("div", {}, h("button", { class: "primary", on: { click: load } }, "Filter"))), body);
}

// ---------------------------------------------------------------- settings (admin)

async function settingsView() {
  const [cfg, st] = await Promise.all([tool("admin_config"), tool("admin_settings")]);
  const editable = new Set(st.settings.map((x) => x.name));
  const banner = h("div", {});
  const out = h("div", {}, h("h1", { text: "Settings" }),
    h("p", { class: "sub" }, "What this server does, changed here or with rmctl config. A change is checked as a whole, saved in the settings file (", h("code", { text: st.file }), ") and applies at once, unless the row says it needs a restart."),
    banner);
  if (!st.writable) out.append(h("div", { class: "notice warn" }, "The settings file cannot be written, so changes made here are refused. Make its directory writable, or edit the file by hand."));
  const paintBanner = (pending) => {
    clear(banner);
    if (pending.length) banner.append(h("div", { class: "notice warn", role: "status" }, "A restart is needed for: " + pending.join(", ") + "."));
  };
  paintBanner(st.pending_restart);
  const rows = st.settings.map((x) => {
    let input;
    if (x.kind === "bool") input = h("input", { type: "checkbox", id: "set-" + x.name, checked: x.value === "true", "aria-label": x.name });
    else if (x.kind === "int") input = h("input", { type: "number", min: "0", id: "set-" + x.name, value: x.value, "aria-label": x.name });
    else input = h("input", { type: "text", id: "set-" + x.name, value: x.value, placeholder: x.kind === "list" ? "comma separated" : "", "aria-label": x.name });
    const sourceChip = h("span", { class: "chip" + (x.source === "file" ? " ok" : "") , text: x.source });
    const read = () => (x.kind === "bool" ? String(input.checked) : input.value);
    const save = async () => {
      const r = await run("Save", () => tool("admin_setting_set", { key: x.name, value: read() }));
      if (r) { toast(x.name + " saved" + (r.restart_required ? " (restart needed)" : "")); render(); }
    };
    const reset = async () => {
      const r = await run("Reset", () => tool("admin_setting_unset", { key: x.name }));
      if (r) { toast(x.name + " reset"); render(); }
    };
    return h("tr", {},
      h("td", {}, h("code", { text: x.name }), x.session_only ? h("span", { class: "chip", title: "Decides who gets in: changing it needs a signed-in administrator session, an elevation is not enough" }, "session only") : null, x.pending_restart ? h("span", { class: "chip warn" }, "restart pending") : (x.restart ? h("span", { class: "chip" }, "restart") : null), h("div", { class: "small muted", text: x.doc })),
      h("td", {}, input),
      h("td", {}, sourceChip, x.source === "file" ? null : h("div", { class: "small muted", text: "default: " + (x.default || "(empty)") })),
      h("td", { class: "actions" }, h("button", { class: "primary", on: { click: save } }, "Save"), " ",
        x.source === "file" ? h("button", { on: { click: reset } }, "Reset") : null));
  });
  out.append(h("div", { class: "tablewrap" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Setting", "Value", "From", ""].map((c) => h("th", { scope: "col" }, c)))),
    h("tbody", {}, rows))));
  const rt = cfg.runtime || {};
  out.append(h("h2", { text: "Running as" }),
    h("p", { class: "sub", id: "runtime" }, "User " + rt.uid + ", group " + rt.gid + ", time zone " + (rt.tz || "UTC") + " (UTC" + rt.utc_offset + "), local time " + String(rt.local_time || "").replace("T", " ").slice(0, 19) + ". Set with PUID, PGID, TZ and UMASK in the container environment; see Operations."));
  out.append(h("h2", { text: "Everything else" }),
    h("p", { class: "sub" }, "The rest of the configuration comes from the environment (deployment plumbing and secrets) and is read-only here. Secrets show only whether they are set. Version " + cfg.version + "."),
    h("div", { class: "tablewrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Variable", "Value"].map((c) => h("th", { scope: "col" }, c)))),
      h("tbody", {}, cfg.variables.filter((v) => !editable.has(v.name)).map((v) => h("tr", {},
        h("td", {}, h("code", { text: v.name })),
        h("td", {}, v.secret ? h("span", { class: "chip" + (v.set ? " ok" : " off") }, v.set ? "set" : "not set") : h("span", { class: "mono small", text: v.value === "" ? "(empty)" : v.value }))))))));
  return out;
}

// ---------------------------------------------------------------- tools (generic runner)

function schemaProps(t) {
  const s = t.inputSchema || t.input_schema || {};
  return { props: s.properties || {}, required: new Set(s.required || []) };
}
function fieldFor(name, spec, required) {
  const types = Array.isArray(spec.type) ? spec.type.filter((x) => x !== "null") : [spec.type];
  const type = types[0] || "string";
  const id = "f-" + name;
  let input;
  if (type === "boolean") input = h("input", { type: "checkbox", id });
  else if (type === "integer" || type === "number") input = h("input", { type: "number", id });
  else if (type === "array") input = h("input", { type: "text", id, placeholder: "comma separated" });
  else if (type === "object" || (!spec.type && spec.$ref) || spec.anyOf) input = h("textarea", { id, placeholder: "JSON" });
  else input = h("input", { type: "text", id });
  const read = () => {
    if (type === "boolean") return input.checked ? true : undefined;
    const v = input.value.trim();
    if (v === "") return undefined;
    if (type === "integer") return parseInt(v, 10);
    if (type === "number") return parseFloat(v);
    if (type === "array") return v.split(",").map((x) => x.trim()).filter(Boolean);
    if (type === "object" || spec.anyOf || spec.$ref) { try { return JSON.parse(v); } catch { throw new Error(name + ": not valid JSON"); } }
    return input.value;
  };
  return { el: h("div", { class: "field" }, h("label", { for: id }, name + (required ? " *" : "")), input, spec.description ? h("div", { class: "small muted", text: spec.description }) : null), read };
}

async function toolsView() {
  const r = await api("/v1/tools");
  const byModule = {};
  r.tools.forEach((t) => { (byModule[t.module] = byModule[t.module] || []).push(t); });
  const form = h("div", {}), result = h("div", {});
    function pick(t) {
    const { props, required } = schemaProps(t);
    // required fields first, then the optional ones (the schema lists them alphabetically)
    const names = Object.keys(props).sort((a, b) => (required.has(b) ? 1 : 0) - (required.has(a) ? 1 : 0));
    const fields = names.map((n) => fieldFor(n, props[n], required.has(n)));
    clear(form).append(h("h2", {}, h("code", { text: t.name })), h("p", { class: "sub", text: t.description }),
      ...fields.map((f) => f.el),
      h("div", { class: "row" }, h("button", { class: "primary", on: { click: async () => {
        const args = {};
        try { names.forEach((n, i) => { const v = fields[i].read(); if (v !== undefined) args[n] = v; }); }
        catch (e) { toast(e.message, true); return; }
        clear(result).append(h("p", { class: "muted", text: "Running..." }));
        try { const out = await tool(t.name, args); clear(result).append(h("h2", { text: "Result" }), h("pre", { text: JSON.stringify(out, null, 2) })); }
        catch (e) { clear(result).append(h("div", { class: "notice error", text: e.status + " " + e.message })); }
      } } }, "Run"), h("button", { on: { click: () => {
        const args = {};
        try { names.forEach((n, i) => { const v = fields[i].read(); if (v !== undefined) args[n] = v; }); }
        catch (e) { toast(e.message, true); return; }
        copy("curl -s -X POST -H \"Authorization: Bearer $RUSTYMIND_TOKEN\" -H \"Content-Type: application/json\" -d '" + JSON.stringify(args).replace(/'/g, "'\\''") + "' " + location.origin + "/v1/tools/" + t.name);
      } } }, "Copy as curl")));
  }
  return h("div", { class: "split" },
    h("div", {}, h("h1", { text: "Tools" }), h("p", { class: "small muted" }, "Every tool you may use, generated from its schema. This page is why no feature is out of reach."),
      ...Object.entries(byModule).map(([m, ts]) => h("div", {}, h("h2", { text: m }), h("div", { class: "list" },
        ts.map((t) => h("button", { "aria-current": "false", on: { click: (e) => { document.querySelectorAll(".list button").forEach((b) => b.setAttribute("aria-current", "false")); e.currentTarget.setAttribute("aria-current", "true"); pick(t); } } }, t.name)))))),
    h("div", {}, form, result));
}

const VIEWS = { dashboard: dashboardView, kb: kbView, vault: vaultView, files: filesView, rules: rulesView, skills: skillsView, users: usersView, audit: auditView, settings: settingsView, tools: toolsView };

// ---------------------------------------------------------------- start

window.addEventListener("hashchange", () => { if (signedInNow()) render(); });
(async function start() {
  try {
    const st = await (await fetch("/auth/status")).json();
    state.oidc = !!st.oidc;
    if (st.session) {
      state.session = st.session;
      try { const r = await api("/v1/modules"); state.modules = r.modules; state.signedIn = true; await loadMe(); }
      catch { state.session = null; state.signedIn = false; }
    }
  } catch { /* no OIDC endpoint: token sign-in only */ }
  const saved = sessionStorage.getItem(TOKEN_KEY);
  if (saved && !state.session) {
    state.token = saved;
    try { const r = await api("/v1/modules"); state.modules = r.modules; state.signedIn = true; await loadMe(); }
    catch { state.token = null; state.signedIn = false; sessionStorage.removeItem(TOKEN_KEY); }
  }
  render();
})();
