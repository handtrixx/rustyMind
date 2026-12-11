//! rmvault - CLI client for the rustyMind vault REST API.
//!
//! Usage: rmvault [--url URL] [--token TOKEN | --token-file PATH] <command> ...
//!
//!   list [ns]                         entries (ns/key, version, tags)
//!   get <ns> <key>                    the value (file entries: the decoded bytes)
//!   put <ns> <key> [options]          value on stdin or --from-file PATH
//!       --no-mirror                   keep it out of the Vaultwarden mirror
//!       --tag T (repeatable)  --status active|retired  --consumer C (repeatable)
//!       --note TEXT           --trim  (strip ONE trailing newline from stdin)
//!       --file NAME [--mode 0600]     store as a FILE entry (value = base64 of the
//!                                     content, materialised as NAME by `fetch`)
//!   delete <ns> <key>
//!   history <ns> <key>                versions (state, fingerprint, who/when)
//!   restore <ns> <key> <version>      make an older version current (as a new one)
//!   fp <ns> <key>                     12-hex fingerprint of the current value
//!   fetch --ns a,b [--tag T] [--prefix P] [--retired]
//!         [--env-out PATH] [--files-dir DIR] [--skip-files]
//!                                     write the namespaces' text entries as a
//!                                     docker-compose-safe env file and file entries
//!                                     as files (mode 0600 from creation, atomic)
//!   import --ns NS --env-file PATH [--tag T]... [--consumer C]... [--status S] [--only K,K]
//!          [--dry-run]            create/update one entry per KEY=value of a dotenv file;
//!                                 empty values are refused, every entry is verified by
//!                                 fingerprint after writing, --dry-run shows the plan
//!                                 (key names only) and writes nothing
//!   diff-env --ns a,b --env-file PATH [--tag T] [--prefix P]
//!                                     compare a project .env with the vault BY KEY NAME
//!                                     (same / differs / missing / only-in-file; never
//!                                     values; exit 3 on any difference) - the check
//!                                     before and after migrating a project
//!   exec  --ns a,b [--tag T] [--prefix P] [--files-dir DIR] [--skip-files] -- CMD ARGS...
//!                                     run CMD with the entries in its environment
//!   render --template FILE --out FILE [--mode 0600]
//!                                     fill {{vault:NS/KEY}} (or {{vault:NS/KEY|json}}
//!                                     for JSON-string escaping) into a copy of FILE
//!   rewrap stage <user>               new token on stdin; wraps the user's keys for it
//!   rewrap commit <user> | rewrap abort <user>
//!
//! Env: RUSTYMIND_URL (default http://127.0.0.1:8000), RUSTYMIND_TOKEN or
//! RUSTYMIND_TOKEN_FILE. Values and tokens never go on argv. `fetch` and `exec` are
//! STRICT: a namespace you cannot read, or an entry that does not decrypt, is an
//! error and nothing is written - a deploy must not start with half its secrets.

use base64::Engine;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitCode;

// ---------------------------------------------------------------- arguments

#[derive(Default)]
struct Opts {
    url: Option<String>,
    token: Option<String>,
    token_file: Option<String>,
    no_mirror: bool,
    trim: bool,
    retired: bool,
    skip_files: bool,
    tags: Vec<String>,
    consumers: Vec<String>,
    status: Option<String>,
    note: Option<String>,
    file_name: Option<String>,
    mode: Option<String>,
    from_file: Option<String>,
    ns: Option<String>,
    tag: Option<String>,
    prefix: Option<String>,
    env_out: Option<String>,
    files_dir: Option<String>,
    template: Option<String>,
    out: Option<String>,
    env_file: Option<String>,
    dry_run: bool,
    only: Option<String>,
    command: Vec<String>,
    after_dashes: Vec<String>,
}

fn parse_args() -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut it = std::env::args().skip(1);
    let need = |it: &mut std::iter::Skip<std::env::Args>, flag: &str| -> Result<String, String> {
        it.next().ok_or_else(|| format!("{flag} needs a value"))
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "--" => {
                o.after_dashes = it.by_ref().collect();
                break;
            }
            "--url" => o.url = Some(need(&mut it, "--url")?),
            "--token" => o.token = Some(need(&mut it, "--token")?),
            "--token-file" => o.token_file = Some(need(&mut it, "--token-file")?),
            "--no-mirror" => o.no_mirror = true,
            "--trim" => o.trim = true,
            "--retired" => o.retired = true,
            "--skip-files" => o.skip_files = true,
            "--tag" => {
                let v = need(&mut it, "--tag")?;
                if matches!(
                    o.command.first().map(String::as_str),
                    Some("put" | "import")
                ) {
                    o.tags.push(v);
                } else {
                    o.tag = Some(v);
                }
            }
            "--consumer" => o.consumers.push(need(&mut it, "--consumer")?),
            "--status" => o.status = Some(need(&mut it, "--status")?),
            "--note" => o.note = Some(need(&mut it, "--note")?),
            "--file" => o.file_name = Some(need(&mut it, "--file")?),
            "--mode" => o.mode = Some(need(&mut it, "--mode")?),
            "--from-file" => o.from_file = Some(need(&mut it, "--from-file")?),
            "--ns" => o.ns = Some(need(&mut it, "--ns")?),
            "--prefix" => o.prefix = Some(need(&mut it, "--prefix")?),
            "--env-out" => o.env_out = Some(need(&mut it, "--env-out")?),
            "--files-dir" => o.files_dir = Some(need(&mut it, "--files-dir")?),
            "--template" => o.template = Some(need(&mut it, "--template")?),
            "--env-file" => o.env_file = Some(need(&mut it, "--env-file")?),
            "--dry-run" => o.dry_run = true,
            "--only" => o.only = Some(need(&mut it, "--only")?),
            "--out" => o.out = Some(need(&mut it, "--out")?),
            "-h" | "--help" => {
                eprintln!("{}", USAGE.trim());
                std::process::exit(0);
            }
            _ => o.command.push(a),
        }
    }
    Ok(o)
}

const USAGE: &str = "
rmvault [--url URL] [--token TOKEN | --token-file PATH] <command>
  list [ns] | get <ns> <key> | put <ns> <key> [--no-mirror] [--tag T]... [--status S]
  [--consumer C]... [--note N] [--trim] [--file NAME [--mode 0600]] [--from-file PATH]
  | delete <ns> <key> | history <ns> <key> | restore <ns> <key> <version> | fp <ns> <key>
  | fetch --ns a,b [--tag T] [--prefix P] [--retired] [--env-out PATH] [--files-dir DIR] [--skip-files]
  | import --ns NS --env-file PATH [--tag T]... [--consumer C]... [--status S] [--only K,K] [--dry-run]
  | diff-env --ns a,b --env-file PATH [--tag T] [--prefix P]
  | exec --ns a,b [--tag T] [--prefix P] [--files-dir DIR] [--skip-files] -- CMD ARGS...
  | render --template FILE --out FILE [--mode 0600]
  | rewrap stage <user> (new token on stdin) | rewrap commit <user> | rewrap abort <user>
";

// ---------------------------------------------------------------- HTTP

struct Api {
    client: reqwest::Client,
    url: String,
    auth: String,
}

impl Api {
    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, String> {
        let mut req = self
            .client
            .request(method, format!("{}{path}", self.url))
            .header("Authorization", &self.auth)
            .header("User-Agent", "rmvault/1")
            .query(query);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if status.is_success() {
            return serde_json::from_str(&text).map_err(|e| format!("bad response: {e}"));
        }
        // The server answers {"error": "..."}; show that instead of a bare status.
        let detail = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_string))
            .unwrap_or_else(|| text.chars().take(200).collect());
        Err(format!("{} {}", status.as_u16(), detail))
    }

    async fn entries(&self, q: &[(&str, String)]) -> Result<Vec<serde_json::Value>, String> {
        let v = self
            .call(reqwest::Method::GET, "/v1/vault/entries", q, None)
            .await?;
        Ok(v["entries"].as_array().cloned().unwrap_or_default())
    }
}

// ---------------------------------------------------------------- helpers

fn read_stdin_bytes() -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    std::io::stdin()
        .read_to_end(&mut buf)
        .map_err(|e| format!("reading stdin: {e}"))?;
    Ok(buf)
}

fn valid_env_name(k: &str) -> bool {
    let mut c = k.chars();
    matches!(c.next(), Some(ch) if ch.is_ascii_alphabetic() || ch == '_')
        && c.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

/// docker-compose dotenv encoding: double-quoted with `\\ \" \$ \n \r \t` escapes.
/// Verified exact against `docker compose` v5.8 (runtime environment) for `$`,
/// quotes, `#`, `=`, spaces, unicode and multi-line values.
fn dotenv_encode(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 2);
    out.push('"');
    for ch in v.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("\\$"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Atomically write a file that is created with `mode` from the start (no window
/// in which it is readable by others): temp file in the same directory + rename.
fn write_secret_file(path: &std::path::Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    use std::io::Write;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("bad path {}", path.display()))?;
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| format!("create {}: {e}", tmp.display()))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("rename to {}: {e}", path.display())
    })
}

fn parse_mode(m: Option<&str>) -> Result<u32, String> {
    match m {
        None => Ok(0o600),
        Some(s) => u32::from_str_radix(s, 8)
            .ok()
            .filter(|v| *v <= 0o7777)
            .ok_or_else(|| format!("bad mode {s:?} (octal like 0600)")),
    }
}

fn decode_file_value(entry: &serde_json::Value) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(entry["value"].as_str().unwrap_or("").trim())
        .map_err(|e| {
            format!(
                "{}/{}: file value is not valid base64: {e}",
                entry["namespace"].as_str().unwrap_or(""),
                entry["key"].as_str().unwrap_or("")
            )
        })
}

fn query_for_fetch(o: &Opts) -> Result<Vec<(&'static str, String)>, String> {
    let ns =
        o.ns.clone()
            .filter(|n| !n.is_empty())
            .ok_or("--ns a,b is required")?;
    let mut q = vec![("ns", ns)];
    if let Some(t) = &o.tag {
        q.push(("tag", t.clone()));
    }
    if let Some(p) = &o.prefix {
        q.push(("prefix", p.clone()));
    }
    if o.retired {
        q.push(("retired", "1".to_string()));
    }
    Ok(q)
}

/// Fetched entries, split by how they are delivered.
#[derive(Default)]
struct Split {
    /// text entries with valid env names, in --ns order (later namespace wins)
    env: Vec<(String, String)>,
    /// kind=file entries
    files: Vec<serde_json::Value>,
    /// keys that are not valid env variable names (ns/key)
    skipped: Vec<String>,
    /// "KEY: ns overrides other-ns" notes
    overrides: Vec<String>,
}

/// Split fetched entries into env pairs and file entries; reports skipped keys
/// and overrides (names only, never values).
fn split_entries(entries: &[serde_json::Value], ns_order: &str) -> Split {
    let order: Vec<&str> = ns_order.split(',').map(str::trim).collect();
    let mut sorted: Vec<&serde_json::Value> = entries.iter().collect();
    sorted.sort_by_key(|e| {
        order
            .iter()
            .position(|n| Some(*n) == e["namespace"].as_str())
            .unwrap_or(usize::MAX)
    });
    let mut out = Split::default();
    let mut origin: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for e in sorted {
        let ns = e["namespace"].as_str().unwrap_or("").to_string();
        let key = e["key"].as_str().unwrap_or("").to_string();
        if e["meta"]["kind"].as_str() == Some("file") {
            out.files.push(e.clone());
            continue;
        }
        if !valid_env_name(&key) {
            out.skipped.push(format!("{ns}/{key}"));
            continue;
        }
        let value = e["value"].as_str().unwrap_or("").to_string();
        if let Some(prev) = origin.insert(key.clone(), ns.clone()) {
            out.overrides.push(format!("{key}: {ns} overrides {prev}"));
            out.env.retain(|(k, _)| k != &key);
        }
        out.env.push((key, value));
    }
    out
}

fn materialise_files(files: &[serde_json::Value], dir: &str) -> Result<usize, String> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("create {dir}: {e}"))?;
    let mut seen: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for f in files {
        let name = f["meta"]["file_name"].as_str().unwrap_or("");
        let label = format!(
            "{}/{}",
            f["namespace"].as_str().unwrap_or(""),
            f["key"].as_str().unwrap_or("")
        );
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(format!("{label}: unsafe or missing file_name {name:?}"));
        }
        if let Some(prev) = seen.insert(name.to_string(), label.clone()) {
            return Err(format!(
                "{label} and {prev} both want the file name {name:?}"
            ));
        }
        let mode = parse_mode(f["meta"]["file_mode"].as_str())?;
        let bytes = decode_file_value(f)?;
        write_secret_file(&std::path::Path::new(dir).join(name), &bytes, mode)?;
    }
    Ok(files.len())
}

/// Parse a dotenv file the way docker compose reads it, for COMPARISON only: `#`
/// comments, optional `export `, unquoted values (inline ` #` comment stripped,
/// trimmed), single-quoted (literal) and double-quoted (`\\ \" \$ \n \r \t`
/// escapes) values; double-quoted values may span lines. Variable interpolation is
/// not expanded - a `$` stays a `$`.
fn parse_dotenv(text: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        if chars[i] == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        let ks = i;
        while i < chars.len() && chars[i] != '=' && chars[i] != '\n' {
            i += 1;
        }
        if i >= chars.len() || chars[i] != '=' {
            continue; // not a KEY=value line
        }
        let mut key: String = chars[ks..i].iter().collect::<String>().trim().to_string();
        if let Some(rest) = key.strip_prefix("export ") {
            key = rest.trim().to_string();
        }
        i += 1; // '='
        while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
            i += 1;
        }
        let mut value = String::new();
        match chars.get(i) {
            Some('\'') => {
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    value.push(chars[i]);
                    i += 1;
                }
                i += 1;
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            Some('"') => {
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 1;
                        match chars[i] {
                            'n' => value.push('\n'),
                            'r' => value.push('\r'),
                            't' => value.push('\t'),
                            c => value.push(c),
                        }
                    } else {
                        value.push(chars[i]);
                    }
                    i += 1;
                }
                i += 1;
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            _ => {
                let vs = i;
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                let raw: String = chars[vs..i].iter().collect();
                let cut = raw.find(" #").unwrap_or(raw.len());
                value = raw[..cut].trim().to_string();
            }
        }
        if !key.is_empty() {
            out.push((key, value));
        }
    }
    out
}

/// Compare a project .env with the vault selection BY KEY NAME; values never leave
/// this function. Returns (report, all_same).
fn diff_env(file: &[(String, String)], vault: &[(String, String)]) -> (String, bool) {
    let f: std::collections::BTreeMap<&str, &str> =
        file.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let v: std::collections::BTreeMap<&str, &str> = vault
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let mut lines = Vec::new();
    let (mut same, mut bad) = (0, 0);
    let keys: std::collections::BTreeSet<&str> = f.keys().chain(v.keys()).copied().collect();
    for k in keys {
        match (f.get(k), v.get(k)) {
            (Some(a), Some(b)) if a == b => same += 1,
            (Some(_), Some(_)) => {
                bad += 1;
                lines.push(format!("DIFFERS         {k}"));
            }
            (None, Some(_)) => {
                bad += 1;
                lines.push(format!("missing-in-file {k}"));
            }
            (Some(_), None) => {
                bad += 1;
                lines.push(format!("only-in-file    {k}"));
            }
            (None, None) => {}
        }
    }
    lines.push(format!("{same} same, {bad} different"));
    (lines.join("\n"), bad == 0)
}

// ---------------------------------------------------------------- commands

type Out = Result<String, String>;

async fn cmd_list(api: &Api, args: &[String]) -> Out {
    let mut q = Vec::new();
    if let Some(ns) = args.first() {
        q.push(("ns", ns.clone()));
    }
    let entries = api.entries(&q).await?;
    let mut lines: Vec<String> = entries
        .iter()
        .map(|e| {
            let tags = e["meta"]["tags"]
                .as_array()
                .map(|t| {
                    t.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            let kind = if e["meta"]["kind"].as_str() == Some("file") {
                " [file]"
            } else {
                ""
            };
            let retired = if e["meta"]["status"].as_str() == Some("retired") {
                " [retired]"
            } else {
                ""
            };
            format!(
                "{}/{}{kind}{retired}{}",
                e["namespace"].as_str().unwrap_or(""),
                e["key"].as_str().unwrap_or(""),
                if tags.is_empty() {
                    String::new()
                } else {
                    format!("  tags={tags}")
                }
            )
        })
        .collect();
    lines.sort();
    Ok(if lines.is_empty() {
        "(no entries)".to_string()
    } else {
        lines.join("\n")
    })
}

async fn fetch_one(api: &Api, ns: &str, key: &str) -> Result<serde_json::Value, String> {
    let q = [
        ("ns", ns.to_string()),
        ("prefix", key.to_string()),
        ("retired", "1".to_string()),
    ];
    api.entries(&q)
        .await?
        .into_iter()
        .find(|e| e["key"].as_str() == Some(key))
        .ok_or_else(|| format!("no entry {ns}/{key} (or no access)"))
}

async fn cmd_get(api: &Api, args: &[String]) -> Out {
    let (ns, key) = two(args, "get <namespace> <key>")?;
    let e = fetch_one(api, &ns, &key).await?;
    if e["meta"]["kind"].as_str() == Some("file") {
        use std::io::Write;
        let bytes = decode_file_value(&e)?;
        std::io::stdout()
            .write_all(&bytes)
            .map_err(|er| er.to_string())?;
        return Ok(String::new());
    }
    Ok(e["value"].as_str().unwrap_or("").to_string())
}

fn two(args: &[String], usage: &str) -> Result<(String, String), String> {
    match (args.first(), args.get(1)) {
        (Some(a), Some(b)) => Ok((a.clone(), b.clone())),
        _ => Err(format!("usage: rmvault {usage}")),
    }
}

async fn cmd_put(api: &Api, o: &Opts, args: &[String]) -> Out {
    let (ns, key) = two(
        args,
        "put <namespace> <key> [options]  (value on stdin or --from-file)",
    )?;
    let mut bytes = match &o.from_file {
        Some(p) => std::fs::read(p).map_err(|e| format!("read {p}: {e}"))?,
        None => read_stdin_bytes()?,
    };
    if o.trim && bytes.ends_with(b"\n") {
        bytes.pop();
    }
    if bytes.is_empty() {
        return Err("refusing to store an empty value (check the command feeding stdin)".into());
    }
    let is_file = o.file_name.is_some();
    let value = if is_file {
        base64::engine::general_purpose::STANDARD.encode(&bytes)
    } else {
        String::from_utf8(bytes).map_err(|_| "value is not UTF-8; store it with --file NAME")?
    };
    let mut meta = serde_json::Map::new();
    if is_file {
        meta.insert("kind".into(), "file".into());
        meta.insert("file_name".into(), o.file_name.clone().into());
        meta.insert(
            "file_mode".into(),
            o.mode.clone().unwrap_or("0600".into()).into(),
        );
    }
    if !o.tags.is_empty() {
        meta.insert("tags".into(), o.tags.clone().into());
    }
    if let Some(s) = &o.status {
        meta.insert("status".into(), s.clone().into());
    }
    if !o.consumers.is_empty() {
        meta.insert("consumers".into(), o.consumers.clone().into());
    }
    if let Some(n) = &o.note {
        meta.insert("note".into(), n.clone().into());
    }
    let mut body = serde_json::json!({
        "namespace": ns, "key": key, "value": value, "no_mirror": o.no_mirror
    });
    if !meta.is_empty() {
        body["meta"] = serde_json::Value::Object(meta);
    }
    let v = api
        .call(reqwest::Method::POST, "/v1/vault/entry", &[], Some(body))
        .await?;
    Ok(format!(
        "ok: stored {ns}/{key}{}{} (version {})",
        if o.no_mirror { " (no_mirror)" } else { "" },
        if is_file { " (file)" } else { "" },
        v["version"]
    ))
}

async fn cmd_delete(api: &Api, args: &[String]) -> Out {
    let (ns, key) = two(args, "delete <namespace> <key>")?;
    let v = api
        .call(
            reqwest::Method::DELETE,
            "/v1/vault/entry",
            &[],
            Some(serde_json::json!({"namespace": ns, "key": key})),
        )
        .await?;
    Ok(format!("ok: deleted={}", v["deleted"]))
}

async fn cmd_history(api: &Api, args: &[String]) -> Out {
    let (ns, key) = two(args, "history <namespace> <key>")?;
    let v = api
        .call(
            reqwest::Method::GET,
            "/v1/vault/history",
            &[("ns", ns.clone()), ("key", key.clone())],
            None,
        )
        .await?;
    let mut lines = vec![format!("{ns}/{key}")];
    for h in v["versions"].as_array().cloned().unwrap_or_default() {
        lines.push(format!(
            "  v{:<3} {:<9} fp={}  {}  by {}",
            h["version"],
            h["state"].as_str().unwrap_or(""),
            h["fp"].as_str().unwrap_or(""),
            h["saved"].as_str().unwrap_or(""),
            h["saved_by"].as_str().unwrap_or("")
        ));
    }
    if lines.len() == 1 {
        lines.push("  (no versions)".into());
    }
    Ok(lines.join("\n"))
}

async fn cmd_restore(api: &Api, args: &[String]) -> Out {
    let (ns, key) = two(args, "restore <namespace> <key> <version>")?;
    let version: i64 = args
        .get(2)
        .and_then(|v| v.trim_start_matches('v').parse().ok())
        .ok_or("usage: rmvault restore <namespace> <key> <version>")?;
    let v = api
        .call(
            reqwest::Method::POST,
            "/v1/vault/restore",
            &[],
            Some(serde_json::json!({"namespace": ns, "key": key, "version": version})),
        )
        .await?;
    Ok(format!(
        "ok: restored v{version} of {ns}/{key} as version {}",
        v["version"]
    ))
}

async fn cmd_fp(api: &Api, args: &[String]) -> Out {
    let (ns, key) = two(args, "fp <namespace> <key>")?;
    let e = fetch_one(api, &ns, &key).await?;
    Ok(e["fp"].as_str().unwrap_or("").to_string())
}

async fn cmd_fetch(api: &Api, o: &Opts) -> Out {
    let q = query_for_fetch(o)?;
    let entries = api.entries(&q).await?;
    let Split {
        env,
        files,
        skipped,
        overrides,
    } = split_entries(&entries, o.ns.as_deref().unwrap_or(""));
    if !files.is_empty() && o.files_dir.is_none() && !o.skip_files {
        return Err(format!(
            "{} file entr{} in the selection - pass --files-dir DIR (or --skip-files)",
            files.len(),
            if files.len() == 1 { "y" } else { "ies" }
        ));
    }
    for s in &overrides {
        eprintln!("warning: {s}");
    }
    for s in &skipped {
        eprintln!("note: {s} is not a valid env variable name - skipped");
    }
    let mut summary = Vec::new();
    if o.env_out.as_deref() == Some("-") {
        let mut text = String::new();
        for (k, v) in &env {
            text.push_str(&format!("{k}={}\n", dotenv_encode(v)));
        }
        print!("{text}");
        return Ok(String::new());
    }
    if let Some(path) = &o.env_out {
        let mut text = format!(
            "# generated by rmvault fetch (ns {}) - do not edit, do not commit\n",
            o.ns.as_deref().unwrap_or("")
        );
        for (k, v) in &env {
            text.push_str(&format!("{k}={}\n", dotenv_encode(v)));
        }
        write_secret_file(std::path::Path::new(path), text.as_bytes(), 0o600)?;
        summary.push(format!("{} env entries -> {path} (0600)", env.len()));
    }
    if let Some(dir) = &o.files_dir {
        let n = materialise_files(&files, dir)?;
        summary.push(format!("{n} files -> {dir}/"));
    }
    if summary.is_empty() {
        return Err("nothing to do: pass --env-out PATH and/or --files-dir DIR".into());
    }
    Ok(format!("ok: {}", summary.join(", ")))
}

/// The plan for one imported key, decided before anything is written.
#[derive(Debug, PartialEq)]
enum ImportAction {
    Create,
    Update,
    Same,
    Refuse(&'static str),
}

fn plan_import(
    entries: &[(String, String)],
    existing_fp: &std::collections::HashMap<String, String>,
) -> Vec<(String, ImportAction)> {
    entries
        .iter()
        .map(|(k, v)| {
            let action = if v.is_empty() {
                ImportAction::Refuse("empty value")
            } else if !valid_env_name(k) {
                ImportAction::Refuse("not a valid env variable name")
            } else {
                match existing_fp.get(k) {
                    None => ImportAction::Create,
                    Some(fp) if *fp == fingerprint(v) => ImportAction::Same,
                    Some(_) => ImportAction::Update,
                }
            };
            (k.clone(), action)
        })
        .collect()
}

/// First 12 hex characters of SHA-256 (the server's fingerprint format).
fn fingerprint(v: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(&Sha256::digest(v.as_bytes())[..6])
}

async fn cmd_import(api: &Api, o: &Opts) -> Out {
    let ns =
        o.ns.clone()
            .filter(|n| !n.is_empty())
            .ok_or("--ns NS is required")?;
    anyhow_like(!ns.contains(','), "import takes one namespace")?;
    let path = o.env_file.as_deref().ok_or("--env-file PATH is required")?;
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    let mut entries = parse_dotenv(&text);
    if let Some(only) = &o.only {
        let keep: Vec<&str> = only.split(',').map(str::trim).collect();
        entries.retain(|(k, _)| keep.contains(&k.as_str()));
    }
    // later duplicates win, as in a dotenv file
    let mut seen = std::collections::HashSet::new();
    entries.reverse();
    entries.retain(|(k, _)| seen.insert(k.clone()));
    entries.reverse();
    if entries.is_empty() {
        return Err("no KEY=value entries found".into());
    }
    // what is there already (fingerprints only; a namespace that does not exist yet is fine)
    let existing: std::collections::HashMap<String, String> = match api
        .entries(&[("ns", ns.clone()), ("retired", "1".into())])
        .await
    {
        Ok(es) => es
            .iter()
            .filter_map(|e| {
                Some((
                    e["key"].as_str()?.to_string(),
                    e["fp"].as_str()?.to_string(),
                ))
            })
            .collect(),
        Err(e) if e.contains("403") || e.contains("no access") => Default::default(),
        Err(e) => return Err(e),
    };
    let plan = plan_import(&entries, &existing);
    let count = |f: fn(&ImportAction) -> bool| plan.iter().filter(|(_, a)| f(a)).count();
    let mut lines: Vec<String> = plan
        .iter()
        .map(|(k, a)| match a {
            ImportAction::Create => format!("  create   {k}"),
            ImportAction::Update => format!("  update   {k}"),
            ImportAction::Same => format!("  same     {k}"),
            ImportAction::Refuse(why) => format!("  REFUSED  {k}  ({why})"),
        })
        .collect();
    lines.push(format!(
        "{} create, {} update, {} same, {} refused",
        count(|a| *a == ImportAction::Create),
        count(|a| *a == ImportAction::Update),
        count(|a| *a == ImportAction::Same),
        count(|a| matches!(a, ImportAction::Refuse(_)))
    ));
    if count(|a| matches!(a, ImportAction::Refuse(_))) > 0 {
        return Err(format!("nothing written.\n{}", lines.join("\n")));
    }
    if o.dry_run {
        return Ok(format!("dry run, nothing written:\n{}", lines.join("\n")));
    }
    let mut meta = serde_json::Map::new();
    if !o.tags.is_empty() {
        meta.insert("tags".into(), o.tags.clone().into());
    }
    if !o.consumers.is_empty() {
        meta.insert("consumers".into(), o.consumers.clone().into());
    }
    if let Some(st) = &o.status {
        meta.insert("status".into(), st.clone().into());
    }
    let mut written = 0;
    for ((key, value), (_, action)) in entries.iter().zip(plan.iter()) {
        if *action == ImportAction::Same && meta.is_empty() {
            continue;
        }
        let mut body = serde_json::json!({"namespace": ns, "key": key, "value": value, "no_mirror": o.no_mirror});
        if !meta.is_empty() {
            body["meta"] = serde_json::Value::Object(meta.clone());
        }
        api.call(reqwest::Method::POST, "/v1/vault/entry", &[], Some(body))
            .await?;
        written += 1;
    }
    // verify every entry against its source by fingerprint; nothing is trusted from "ok: true"
    let after = api
        .entries(&[("ns", ns.clone()), ("retired", "1".into())])
        .await?;
    let got: std::collections::HashMap<String, String> = after
        .iter()
        .filter_map(|e| {
            Some((
                e["key"].as_str()?.to_string(),
                e["fp"].as_str()?.to_string(),
            ))
        })
        .collect();
    let bad: Vec<&str> = entries
        .iter()
        .filter(|(k, v)| got.get(k) != Some(&fingerprint(v)))
        .map(|(k, _)| k.as_str())
        .collect();
    if !bad.is_empty() {
        return Err(format!("VERIFY FAILED for: {}", bad.join(", ")));
    }
    lines.push(format!(
        "verified {} entries by fingerprint ({written} written)",
        entries.len()
    ));
    Ok(lines.join("\n"))
}

fn anyhow_like(cond: bool, msg: &str) -> Result<(), String> {
    if cond {
        Ok(())
    } else {
        Err(msg.to_string())
    }
}

async fn cmd_diff_env(api: &Api, o: &Opts) -> Result<(String, bool), String> {
    let path = o.env_file.as_deref().ok_or("--env-file PATH is required")?;
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    let q = query_for_fetch(o)?;
    let entries = api.entries(&q).await?;
    let sp = split_entries(&entries, o.ns.as_deref().unwrap_or(""));
    Ok(diff_env(&parse_dotenv(&text), &sp.env))
}

async fn cmd_exec(api: &Api, o: &Opts) -> Result<std::convert::Infallible, String> {
    use std::os::unix::process::CommandExt;
    if o.after_dashes.is_empty() {
        return Err("usage: rmvault exec --ns a,b -- CMD ARGS...".into());
    }
    let q = query_for_fetch(o)?;
    let entries = api.entries(&q).await?;
    let Split {
        env,
        files,
        skipped,
        overrides,
    } = split_entries(&entries, o.ns.as_deref().unwrap_or(""));
    if !files.is_empty() && o.files_dir.is_none() && !o.skip_files {
        return Err(
            "file entries in the selection - pass --files-dir DIR (or --skip-files)".into(),
        );
    }
    for s in overrides {
        eprintln!("warning: {s}");
    }
    for s in skipped {
        eprintln!("note: {s} is not a valid env variable name - skipped");
    }
    if let Some(dir) = &o.files_dir {
        materialise_files(&files, dir)?;
    }
    let mut cmd = std::process::Command::new(&o.after_dashes[0]);
    cmd.args(&o.after_dashes[1..]);
    for (k, v) in env {
        cmd.env(k, v);
    }
    // exec replaces this process: signals and the exit status are the command's own.
    let err = cmd.exec();
    Err(format!("exec {}: {err}", o.after_dashes[0]))
}

fn json_escape(v: &str) -> String {
    let quoted = serde_json::to_string(v).unwrap_or_default();
    quoted[1..quoted.len().saturating_sub(1)].to_string()
}

/// Find `{{vault:NS/KEY}}` / `{{vault:NS/KEY|json}}` placeholders: (start, end, ns, key, json).
fn placeholders(text: &str) -> Vec<(usize, usize, String, String, bool)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(rel) = text[pos..].find("{{vault:") {
        let start = pos + rel;
        let Some(end_rel) = text[start..].find("}}") else {
            break;
        };
        let end = start + end_rel + 2;
        let inner = &text[start + 8..end - 2];
        let (path, json) = match inner.strip_suffix("|json") {
            Some(p) => (p, true),
            None => (inner, false),
        };
        if let Some((ns, key)) = path.trim().split_once('/') {
            out.push((start, end, ns.to_string(), key.to_string(), json));
        }
        pos = end;
    }
    out
}

async fn cmd_render(api: &Api, o: &Opts) -> Out {
    let tpl_path = o.template.as_deref().ok_or("--template FILE is required")?;
    let out_path = o.out.as_deref().ok_or("--out FILE is required")?;
    let mode = parse_mode(o.mode.as_deref())?;
    let text = std::fs::read_to_string(tpl_path).map_err(|e| format!("read {tpl_path}: {e}"))?;
    let found = placeholders(&text);
    if found.is_empty() {
        return Err(format!(
            "{tpl_path}: no {{{{vault:NS/KEY}}}} placeholders found"
        ));
    }
    let mut namespaces: Vec<String> = found.iter().map(|f| f.2.clone()).collect();
    namespaces.sort();
    namespaces.dedup();
    let entries = api
        .entries(&[("ns", namespaces.join(",")), ("retired", "1".into())])
        .await?;
    let mut missing = Vec::new();
    let mut result = String::with_capacity(text.len());
    let mut last = 0;
    for (start, end, ns, key, json) in &found {
        result.push_str(&text[last..*start]);
        let value = entries
            .iter()
            .find(|e| e["namespace"].as_str() == Some(ns) && e["key"].as_str() == Some(key))
            .and_then(|e| {
                if e["meta"]["kind"].as_str() == Some("file") {
                    None
                } else {
                    e["value"].as_str()
                }
            });
        match value {
            Some(v) => result.push_str(&if *json { json_escape(v) } else { v.to_string() }),
            None => missing.push(format!("{ns}/{key}")),
        }
        last = *end;
    }
    result.push_str(&text[last..]);
    if !missing.is_empty() {
        return Err(format!(
            "nothing written - missing or file-type entries: {}",
            missing.join(", ")
        ));
    }
    write_secret_file(std::path::Path::new(out_path), result.as_bytes(), mode)?;
    Ok(format!(
        "ok: rendered {} placeholder(s) -> {out_path} ({mode:o})",
        found.len()
    ))
}

async fn cmd_rewrap(api: &Api, args: &[String]) -> Out {
    let (action, user) = two(args, "rewrap stage|commit|abort <user>")?;
    let mut body = serde_json::json!({"user": user, "action": action});
    if action == "stage" {
        let raw = read_stdin_bytes()?;
        let tok = String::from_utf8(raw)
            .map_err(|_| "token is not UTF-8")?
            .trim()
            .to_string();
        if tok.is_empty() {
            return Err("stage reads the NEW token from stdin".into());
        }
        body["new_token"] = tok.into();
    }
    let v = api
        .call(reqwest::Method::POST, "/v1/vault/rewrap", &[], Some(body))
        .await?;
    let list = |k: &str| {
        v[k].as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default()
    };
    Ok(match action.as_str() {
        "abort" => format!("ok: dropped {} staged key(s)", v["dropped"]),
        _ => format!(
            "ok: {action}: namespaces=[{}] failed/pending=[{}]",
            list("namespaces"),
            list("failed")
        ),
    })
}

// ---------------------------------------------------------------- main

#[tokio::main]
async fn main() -> ExitCode {
    let o = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let url = o
        .url
        .clone()
        .or_else(|| std::env::var("RUSTYMIND_URL").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8000".to_string())
        .trim_end_matches('/')
        .to_string();
    let token = match resolve_token(&o) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let api = Api {
        client: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .unwrap(),
        url,
        auth: format!("Bearer {token}"),
    };
    let mut words = o.command.iter().cloned();
    let Some(command) = words.next() else {
        eprintln!("{}", USAGE.trim());
        return ExitCode::FAILURE;
    };
    let args: Vec<String> = words.collect();

    if command == "exec" {
        return match cmd_exec(&api, &o).await {
            Ok(never) => match never {},
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        };
    }

    if command == "diff-env" {
        return match cmd_diff_env(&api, &o).await {
            Ok((report, same)) => {
                println!("{report}");
                if same {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(3)
                }
            }
            Err(e) => {
                println!("error: {e}");
                ExitCode::FAILURE
            }
        };
    }

    let result = match command.as_str() {
        "list" => cmd_list(&api, &args).await,
        "get" => cmd_get(&api, &args).await,
        "put" => cmd_put(&api, &o, &args).await,
        "delete" => cmd_delete(&api, &args).await,
        "history" => cmd_history(&api, &args).await,
        "restore" => cmd_restore(&api, &args).await,
        "fp" => cmd_fp(&api, &args).await,
        "fetch" => cmd_fetch(&api, &o).await,
        "render" => cmd_render(&api, &o).await,
        "import" => cmd_import(&api, &o).await,
        "rewrap" => cmd_rewrap(&api, &args).await,
        other => Err(format!("unknown command {other:?}")),
    };
    match result {
        Ok(out) => {
            if !out.is_empty() {
                println!("{out}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn resolve_token(o: &Opts) -> Result<String, String> {
    if let Some(t) = o.token.clone().filter(|t| !t.is_empty()) {
        return Ok(t);
    }
    let file = o
        .token_file
        .clone()
        .or_else(|| std::env::var("RUSTYMIND_TOKEN_FILE").ok())
        .filter(|f| !f.is_empty());
    if let Some(f) = file {
        let t = std::fs::read_to_string(&f).map_err(|e| format!("token file {f}: {e}"))?;
        let t = t.trim().to_string();
        if t.is_empty() {
            return Err(format!("token file {f} is empty"));
        }
        return Ok(t);
    }
    match std::env::var("RUSTYMIND_TOKEN") {
        Ok(t) if !t.is_empty() => Ok(t),
        _ => Err("no token: --token-file, RUSTYMIND_TOKEN_FILE, RUSTYMIND_TOKEN or --token".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_names() {
        assert!(valid_env_name("GITEA_TOKEN"));
        assert!(valid_env_name("_x1"));
        assert!(!valid_env_name("1abc"));
        assert!(!valid_env_name("gitea/token"));
        assert!(!valid_env_name(""));
        assert!(!valid_env_name("A-B"));
    }

    #[test]
    fn dotenv_encoding_escapes_what_compose_interprets() {
        assert_eq!(dotenv_encode("plain"), "\"plain\"");
        assert_eq!(dotenv_encode("pa$$word"), "\"pa\\$\\$word\"");
        assert_eq!(dotenv_encode("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(dotenv_encode("a\\b"), "\"a\\\\b\"");
        assert_eq!(dotenv_encode("l1\nl2\t\r"), "\"l1\\nl2\\t\\r\"");
        assert_eq!(dotenv_encode("it's #x=y"), "\"it's #x=y\"");
    }

    #[test]
    fn placeholder_parsing() {
        let t = r#"{"a":"{{vault:zed-thinkpad/GATEWAY_KEY}}","b":"{{vault:ns/some key|json}}","c":"{{notvault}}"}"#;
        let p = placeholders(t);
        assert_eq!(p.len(), 2);
        assert_eq!(
            (p[0].2.as_str(), p[0].3.as_str(), p[0].4),
            ("zed-thinkpad", "GATEWAY_KEY", false)
        );
        assert_eq!(
            (p[1].2.as_str(), p[1].3.as_str(), p[1].4),
            ("ns", "some key", true)
        );
        assert_eq!(&t[p[0].0..p[0].1], "{{vault:zed-thinkpad/GATEWAY_KEY}}");
    }

    #[test]
    fn json_escaping_for_templates() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn later_namespace_overrides_and_is_reported() {
        let e = |ns: &str, k: &str, v: &str| serde_json::json!({"namespace": ns, "key": k, "value": v, "meta": {}});
        let entries = vec![
            e("proj", "KEY", "proj-value"),
            e("global", "KEY", "global-value"),
            e("global", "OTHER", "o"),
        ];
        let sp = split_entries(&entries, "global,proj");
        assert!(sp.files.is_empty() && sp.skipped.is_empty());
        assert_eq!(
            sp.env.iter().find(|(k, _)| k == "KEY").unwrap().1,
            "proj-value"
        );
        assert_eq!(sp.env.len(), 2);
        assert_eq!(sp.overrides, vec!["KEY: proj overrides global".to_string()]);
    }

    #[test]
    fn files_and_odd_keys_are_separated() {
        let entries = vec![
            serde_json::json!({"namespace":"n","key":"jwt","value":"aGk=","meta":{"kind":"file","file_name":"jwt-secret"}}),
            serde_json::json!({"namespace":"n","key":"gitea/token","value":"x","meta":{}}),
            serde_json::json!({"namespace":"n","key":"OK","value":"y","meta":{}}),
        ];
        let sp = split_entries(&entries, "n");
        assert_eq!(sp.env, vec![("OK".to_string(), "y".to_string())]);
        assert_eq!(sp.files.len(), 1);
        assert_eq!(sp.skipped, vec!["n/gitea/token".to_string()]);
    }

    #[test]
    fn secret_files_are_created_private_and_atomic() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("rmvault-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.env");
        write_secret_file(&p, b"A=1\n", 0o600).unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // overwrite replaces atomically and keeps the mode
        write_secret_file(&p, b"A=2\n", 0o600).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"A=2\n");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "no temp files left behind");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn dotenv_parse_matches_compose_rules() {
        let text = "# comment\nPLAIN=abc\nexport EXP=1\nSPACED=  a b  # trailing\nSQ='it''s'\nQ=\"a\\\"b $x \\\\ \\n\"\nML=\"l1\\nl2\"\nEMPTY=\nbadline\n";
        let m: std::collections::HashMap<String, String> = parse_dotenv(text).into_iter().collect();
        assert_eq!(m["PLAIN"], "abc");
        assert_eq!(m["EXP"], "1");
        assert_eq!(m["SPACED"], "a b");
        assert_eq!(m["Q"], "a\"b $x \\ \n");
        assert_eq!(m["ML"], "l1\nl2");
        assert_eq!(m["EMPTY"], "");
        assert!(!m.contains_key("badline"));
    }

    #[test]
    fn dotenv_roundtrips_our_own_encoder() {
        for v in [
            "plain",
            "pa$$word",
            "say \"hi\"",
            "a\\b",
            "l1\nl2\r\tx",
            "it's #x=y",
            "  spaced  ",
        ] {
            let text = format!("K={}\n", dotenv_encode(v));
            assert_eq!(
                parse_dotenv(&text),
                vec![("K".to_string(), v.to_string())],
                "{v:?}"
            );
        }
    }

    #[test]
    fn diff_reports_names_never_values() {
        let file = vec![
            ("A".to_string(), "same".to_string()),
            ("B".to_string(), "file-secret".to_string()),
            ("ONLY_F".to_string(), "x".to_string()),
        ];
        let vault = vec![
            ("A".to_string(), "same".to_string()),
            ("B".to_string(), "vault-secret".to_string()),
            ("ONLY_V".to_string(), "y".to_string()),
        ];
        let (report, same) = diff_env(&file, &vault);
        assert!(!same);
        assert!(report.contains("DIFFERS         B"));
        assert!(report.contains("missing-in-file ONLY_V"));
        assert!(report.contains("only-in-file    ONLY_F"));
        assert!(report.contains("1 same, 3 different"));
        assert!(!report.contains("secret"), "values must never appear");
        assert!(diff_env(&file[..1], &vault[..1]).1);
    }

    #[test]
    fn import_plan_refuses_empty_and_detects_changes() {
        let entries = vec![
            ("NEW".to_string(), "v".to_string()),
            ("SAME".to_string(), "same-value".to_string()),
            ("CHANGED".to_string(), "new-value".to_string()),
            ("EMPTY".to_string(), String::new()),
            ("bad-name".to_string(), "x".to_string()),
        ];
        let mut existing = std::collections::HashMap::new();
        existing.insert("SAME".to_string(), fingerprint("same-value"));
        existing.insert("CHANGED".to_string(), fingerprint("old-value"));
        let plan: Vec<_> = plan_import(&entries, &existing)
            .into_iter()
            .map(|(_, a)| a)
            .collect();
        assert_eq!(
            plan,
            vec![
                ImportAction::Create,
                ImportAction::Same,
                ImportAction::Update,
                ImportAction::Refuse("empty value"),
                ImportAction::Refuse("not a valid env variable name"),
            ]
        );
    }

    #[test]
    fn fingerprint_matches_the_server_format() {
        // sha256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        assert_eq!(fingerprint("abc"), "ba7816bf8f01");
    }

    #[test]
    fn mode_parsing() {
        assert_eq!(parse_mode(None).unwrap(), 0o600);
        assert_eq!(parse_mode(Some("0640")).unwrap(), 0o640);
        assert!(parse_mode(Some("999")).is_err());
        assert!(parse_mode(Some("abc")).is_err());
    }
}
