//! rmctl - manual client for rustyMind: every operation, on demand, from a shell.
//!
//! Speaks the SAME MCP tool surface the agents use (tools/call over streamable
//! HTTP), so what you run here is exactly what the agents run - no second
//! code path to drift. Auth and scopes are enforced server-side exactly as for
//! any other client.
//!
//! Usage:
//!   rmctl [--url URL] [--token TOKEN] <command> [args...]
//!
//! Env: RUSTYMIND_URL (default http://127.0.0.1:8000; behind a reverse proxy use its
//! URL, e.g. https://kb.example.com), RUSTYMIND_TOKEN (required: a token from the users
//! registry).
//!
//! Bodies for new/update/scan come from --body, --body-file, or stdin (piped);
//! vault values ALWAYS come from stdin (never argv - argv leaks into ps/history).
//!
//! Commands:
//!   me | modules | tools [--module M]
//!   call <tool> [--json OBJ | --arg key=value ...] [--module M]   (any tool; JSON on stdin when piped)
//!   status
//!   search <query> [--collection C] [--limit N] [--include-archived] [--json]
//!   memories [--min-importance M] [--tag T] [--include-archived] [--json]
//!   read <doc_id> [--section S]
//!   browse [collection] [--prefix P]
//!   stub --host H [--out FILE] [--force]   (the fixed AGENTS.md that tells an agent to fetch its rules; replaces only a stub or a rendered rules file)
//!   rules [--host H] | host-note [--host H]   (the agent rules rendered for a host; the host's note alone)
//!   skills | skill <name> [--file PATH [--offset N]]   (the skills you may use; one skill; one of its reference files)
//!   new <id> --title T (--body B | --body-file F | stdin) [--importance I] [--tags T] [--summary S] [--origin O] [--repo R]
//!   update <id> [--title T] [--body B | --body-file F | stdin] [--append] [--importance I] [--tags T] [--summary S] [--repo R]
//!   archive <id> --superseded-by X [--repo R]
//!   scan [--body T | --body-file F | stdin]
//!   cleanup | grep <pattern> [--collection C] [-i] [--max N] [--include-archived]
//!   users | users set <name> [--admin|--no-admin] [--operator|--no-operator] [--host H] [--collections a,b] [--write-repos a,b] [--modules m,n] [--bundles b,c] [--oidc sub:X,email:Y]
//!   users rotate <name> | users delete <name>
//!   elevate list | elevate <user> --minutes N [--note T] | elevate end [<user>]   (time-boxed change rights for an operator)
//!   audit [--limit N] [--user U] [--action A] | config
//!   config list | config get <KEY> | config set <KEY> <VALUE> | config unset <KEY>   (run-time settings, kept in the settings file)
//!   vault history <ns> <key> | vault restore <ns> <key> <version> | vault rewrap stage|commit|abort <user>
//!   vault list [ns] | vault get <ns> <key> | vault put <ns> <key> [--no-mirror] (stdin)
//!   vault delete <ns> <key> | vault grant <ns> <user> | vault revoke <ns> <user>
//!   mirror vault [--dry-run] | mirror kb [--dry-run] [--repo R]
//!   bundles [<bundle>]   (the file bundles you may sync; with a name: its manifest)
//!   sync <bundle> --to DIR [--dry-run] [--delete]   (materialise a bundle: sha256-verified, atomic)

use serde_json::{json, Value};
use std::io::{IsTerminal, Read};
use std::process::ExitCode;
use std::time::Duration;

fn usage() {
    // The module doc above is the source of truth; this is the shell-facing copy.
    print!(
        r#"rmctl - rustyMind manual client

  rmctl [--url URL] [--token TOKEN] <command> [args...]

read:   status | tools | search <query> [--collection C] [--limit N]
        [--include-archived] [--json] | memories [--min-importance M] [--tag T]
        [--include-archived] [--json] | read <doc_id> [--section S] | browse
        [collection] [--prefix P]
rules:  stub --host H [--out FILE] [--force] | rules [--host H] | host-note [--host H] | skills | skill <name> [--file PATH [--offset N]]
write:  new <id> --title T (--body B | --body-file F | stdin) [--importance I]
        [--tags T] [--summary S] [--origin O]
        | update <id> [same body flags] [--append] [--importance I] [--tags T]
        [--summary S] | archive <id> --superseded-by X | scan [--body T |
        --body-file F | stdin] | cleanup
vault:  vault list [ns] | vault get <ns> <key> | vault put <ns> <key>
        [--no-mirror] (value on stdin) | vault delete <ns> <key> | vault grant
        <ns> <user> | vault revoke <ns> <user>
mirror: mirror vault [--dry-run] | mirror kb [--dry-run] [--repo R]
files:  bundles [<bundle>] | sync <bundle> --to DIR [--dry-run] [--delete]
more:   me | modules | tools [--module M] | grep <pattern> [-i] [--collection C] [--max N]
        call <tool> [--json OBJ | --arg key=value ...] [--module M]  (any tool)
        users | users set <name> [--admin|--no-admin] [--operator|--no-operator] [--host H] [--collections a,b] [--write-repos a,b]
        [--modules m,n] [--bundles b,c] [--oidc sub:X,email:Y] | users rotate <name> | users delete <name> | audit [--limit N]
        [--user U] [--action A] | config | config list|get <KEY>|set <KEY> <VALUE>|unset <KEY>
        | elevate list | elevate <user> --minutes N [--note T] | elevate end [<user>]
        | vault history <ns> <key> | vault restore <ns> <key> <version> | vault rewrap stage|commit|abort <user>

env:    RUSTYMIND_URL (default http://127.0.0.1:8000), RUSTYMIND_TOKEN (required)
"#
    );
}

// --- tiny flag helpers (house style: no clap dependency) ----------------------

/// Remove `--flag value` or `--flag=value` from args; returns the value.
fn extract(args: &mut Vec<String>, flag: &str) -> Option<String> {
    if let Some(pos) = args.iter().position(|a| a == flag) {
        args.remove(pos);
        // The value (if any) now sits at the position the flag vacated.
        if pos < args.len() {
            Some(args.remove(pos))
        } else {
            Some(String::new())
        }
    } else {
        let prefix = format!("{flag}=");
        let pos = args.iter().position(|a| a.starts_with(&prefix))?;
        let a = args.remove(pos);
        Some(
            a.split_once('=')
                .map(|(_, v)| v.to_string())
                .unwrap_or_default(),
        )
    }
}

/// Remove a boolean flag if present.
fn has_flag(args: &mut Vec<String>, flag: &str) -> bool {
    if let Some(pos) = args.iter().position(|a| a == flag) {
        args.remove(pos);
        true
    } else {
        false
    }
}

/// The first positional (non-flag) argument.
fn positional(args: &mut Vec<String>) -> Option<String> {
    let pos = args.iter().position(|a| !a.starts_with('-'))?;
    Some(args.remove(pos))
}

/// Body text from --body, --body-file, or piped stdin (NOT from a terminal -
/// that would hang; a terminal means "no body given").
fn resolve_body(args: &mut Vec<String>) -> Result<Option<String>, String> {
    let inline = extract(args, "--body");
    let file = extract(args, "--body-file");
    match (inline, file) {
        (Some(b), None) => Ok(Some(b)),
        (None, Some(f)) => std::fs::read_to_string(&f)
            .map(Some)
            .map_err(|e| format!("cannot read --body-file {f}: {e}")),
        (None, None) => {
            if std::io::stdin().is_terminal() {
                Ok(None)
            } else {
                let mut s = String::new();
                std::io::stdin()
                    .read_to_string(&mut s)
                    .map_err(|e| format!("stdin read: {e}"))?;
                Ok(Some(s))
            }
        }
        (Some(_), Some(_)) => Err("--body and --body-file are mutually exclusive".into()),
    }
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect::<String>() + if s.chars().count() > n { "..." } else { "" }
}

// --- MCP transport -------------------------------------------------------------

/// Raw JSON-RPC result object (transport + rpc errors checked). Used for
/// tools/list as well as tools/call - the content extraction lives in
/// mcp_call, because tools/list has no content array.
async fn mcp_result(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    mcp_result_at(client, url, "/mcp", token, method, params).await
}

/// Same, against a specific endpoint: `/mcp` (every module) or `/mcp/<module>`.
async fn mcp_result_at(
    client: &reqwest::Client,
    url: &str,
    path: &str,
    token: &str,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let resp = client
        .post(format!("{url}{path}"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
        .send()
        .await
        .map_err(|e| format!("request to {url}{path}: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("HTTP {status}: {}", truncate(&text, 300)));
    }
    // json_response mode answers with one JSON object; tolerate SSE frames too.
    let payload = if text.trim_start().starts_with('{') {
        text.clone()
    } else {
        text.lines()
            .filter_map(|l| l.strip_prefix("data: "))
            .next()
            .unwrap_or(&text)
            .to_string()
    };
    let v: Value = serde_json::from_str(&payload)
        .map_err(|e| format!("unparsable response ({}): {}", truncate(&text, 120), e))?;
    if let Some(err) = v.get("error") {
        return Err(err.to_string());
    }
    v.get("result")
        .cloned()
        .ok_or("no result in response".into())
}

/// tools/call wrapper: the tool's content text, parsed as JSON when possible.
async fn mcp_call(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    name: &str,
    arguments: Value,
) -> Result<Value, String> {
    let result = mcp_result(
        client,
        url,
        token,
        "tools/call",
        json!({"name": name, "arguments": arguments}),
    )
    .await?;
    let text_of = |r: &Value| -> Option<String> {
        r.get("content")?
            .as_array()?
            .iter()
            .find(|c| c.get("type").and_then(Value::as_str) == Some("text"))
            .and_then(|c| c.get("text").and_then(Value::as_str).map(str::to_string))
    };
    if result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(text_of(&result).unwrap_or_else(|| "tool error".into()));
    }
    // Tools answer with a JSON string; parse it for structured handling.
    let value = text_of(&result)
        .map(|t| serde_json::from_str(&t).unwrap_or(Value::String(t)))
        .unwrap_or(Value::Null);
    // The server reports tool-level failures as {"error": "..."} in the content (not only
    // through isError), so a script must see a non-zero exit for them too.
    if let Some(msg) = value.get("error").and_then(Value::as_str) {
        return Err(msg.to_string());
    }
    Ok(value)
}

/// A GET against the REST door (`/v1/...`) with the bearer token.
async fn rest_get(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    path: &str,
) -> Result<Value, String> {
    let resp = client
        .get(format!("{url}{path}"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .map_err(|e| format!("request to {url}{path}: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        let detail = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_string))
            .unwrap_or_else(|| truncate(&text, 200));
        return Err(format!("HTTP {status}: {detail}"));
    }
    serde_json::from_str(&text).map_err(|e| format!("bad response: {e}"))
}

/// A freshly issued token is printed ONCE, on its own line, to stdout; everything else
/// goes to stderr, so `TOKEN=$(rmctl users set ci --modules vault)` captures only the token.
fn print_issued_token(v: &Value) {
    if let Some(t) = v["token"].as_str() {
        eprintln!(
            "user {}: token issued once, store it now",
            v["name"].as_str().unwrap_or("")
        );
        println!("{t}");
    } else {
        emit(v);
    }
}

fn emit(v: &Value) {
    match v {
        Value::String(s) => println!("{s}"),
        other => println!(
            "{}",
            serde_json::to_string_pretty(other).unwrap_or_else(|_| other.to_string())
        ),
    }
}

/// Render a semantic_search result compactly; --json falls back to pretty JSON.
fn emit_search(v: &Value, as_json: bool) {
    if as_json {
        emit(v);
        return;
    }
    let results = v.get("results").and_then(Value::as_array);
    match results {
        Some(rows) if !rows.is_empty() => {
            for r in rows {
                let score = r.get("score").and_then(Value::as_f64).unwrap_or(0.0);
                println!(
                    "{score:.4}  {}\t{}",
                    r.get("id").and_then(Value::as_str).unwrap_or("?"),
                    r.get("title").and_then(Value::as_str).unwrap_or("")
                );
                if let Some(snip) = r.get("snippet").and_then(Value::as_str) {
                    println!(
                        "        {}",
                        truncate(snip.replace('\n', " ").as_str(), 110)
                    );
                }
            }
            if let Some(hidden) = v.get("hidden").and_then(Value::as_i64) {
                if hidden > 0 {
                    println!("({hidden} archived/superseded hidden - --include-archived)");
                }
            }
        }
        _ => emit(v),
    }
}

// --- commands -------------------------------------------------------------------

async fn run(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    cmd: &str,
    mut args: Vec<String>,
) -> Result<(), String> {
    // A macro, not a closure: a closure whose returned future borrows its
    // reference argument trips the borrow checker ("lifetime may not live long
    // enough"); macro expansion is inline and has no such problem.
    macro_rules! call {
        ($name:expr, $args:expr $(,)?) => {
            mcp_call(client, url, token, $name, $args)
        };
    }

    match cmd {
        "help" | "-h" | "--help" => {
            usage();
            Ok(())
        }
        "tools" => {
            let path = match extract(&mut args, "--module") {
                Some(m) => format!("/mcp/{m}"),
                None => "/mcp".to_string(),
            };
            let v = mcp_result_at(client, url, &path, token, "tools/list", json!({})).await?;
            let names: Vec<&str> = v
                .get("tools")
                .and_then(Value::as_array)
                .map(|ts| {
                    ts.iter()
                        .filter_map(|t| t.get("name").and_then(Value::as_str))
                        .collect()
                })
                .unwrap_or_default();
            println!("{}", names.join("\n"));
            Ok(())
        }
        "status" => {
            emit(&call!("semantic_status", json!({})).await?);
            Ok(())
        }
        "search" => {
            let query = positional(&mut args).ok_or("usage: rmctl search <query> [...]")?;
            let as_json = has_flag(&mut args, "--json");
            let a = json!({
                "query": query,
                "collection": extract(&mut args, "--collection"),
                // the server param is Option<i64> - send a number, not a string
                "limit": extract(&mut args, "--limit").and_then(|l| l.parse::<i64>().ok()),
                "include_archived": if has_flag(&mut args, "--include-archived") { json!(true) } else { Value::Null },
            });
            let out = call!("semantic_search", a).await?;
            emit_search(&out, as_json);
            finish(&args)
        }
        "memories" => {
            let as_json = has_flag(&mut args, "--json");
            let a = json!({
                "min_importance": extract(&mut args, "--min-importance"),
                "tag": extract(&mut args, "--tag"),
                "include_archived": if has_flag(&mut args, "--include-archived") { json!(true) } else { Value::Null },
            });
            let out = call!("list_memories", a).await?;
            emit_search(&out, as_json);
            finish(&args)
        }
        "read" => {
            let doc_id = positional(&mut args).ok_or("usage: rmctl read <doc_id> [--section S]")?;
            let a = json!({"doc_id": doc_id, "section": extract(&mut args, "--section")});
            emit(&call!("kb_read_page", a).await?);
            Ok(())
        }
        "stub" => {
            let host = extract(&mut args, "--host")
                .ok_or("usage: rmctl stub --host H [--out FILE] [--force]")?;
            let out = extract(&mut args, "--out");
            let force = has_flag(&mut args, "--force");
            finish(&args)?;
            let text = stub_text(&host);
            match out {
                None => print!("{text}"),
                Some(path) => {
                    // Replace only what is ours: an earlier stub or a rendered rules file.
                    if let Ok(old) = std::fs::read_to_string(&path) {
                        if !force
                            && !(old.starts_with(STUB_MARK) || old.starts_with("<!-- generated"))
                        {
                            return Err(format!("{path} exists and is not a stub or a rendered rules file; use --force to replace it"));
                        }
                    }
                    let tmp = format!("{path}.tmp");
                    std::fs::write(&tmp, &text).map_err(|e| format!("write {tmp}: {e}"))?;
                    std::fs::rename(&tmp, &path).map_err(|e| format!("replace {path}: {e}"))?;
                    println!("wrote {path} ({} bytes)", text.len());
                }
            }
            Ok(())
        }
        "rules" => {
            let a = json!({"host": extract(&mut args, "--host")});
            finish(&args)?;
            emit(&call!("rules_get", a).await?);
            Ok(())
        }
        "host-note" => {
            let a = json!({"host": extract(&mut args, "--host")});
            finish(&args)?;
            emit(&call!("host_note_get", a).await?);
            Ok(())
        }
        "skills" => {
            finish(&args)?;
            emit(&call!("skill", json!({})).await?);
            Ok(())
        }
        "skill" => {
            let name = positional(&mut args)
                .ok_or("usage: rmctl skill <name> [--file PATH [--offset N]]")?;
            let file = extract(&mut args, "--file");
            let offset = extract(&mut args, "--offset").and_then(|v| v.parse::<u64>().ok());
            finish(&args)?;
            match file {
                Some(path) => emit(
                    &call!(
                        "skill_file",
                        json!({"name": name, "path": path, "offset": offset})
                    )
                    .await?,
                ),
                None => emit(&call!("skill", json!({"name": name})).await?),
            }
            Ok(())
        }
        "browse" => {
            let collection = positional(&mut args);
            let a = json!({"collection": collection, "prefix": extract(&mut args, "--prefix")});
            emit(&call!("kb_browse", a).await?);
            Ok(())
        }
        "new" => {
            let id = positional(&mut args).ok_or(
                "usage: rmctl new <id> --title T (--body B | --body-file F | stdin) [...]",
            )?;
            let title = extract(&mut args, "--title").ok_or("--title is required")?;
            let body = resolve_body(&mut args)?
                .ok_or("no body: give --body, --body-file, or pipe stdin")?;
            let a = json!({
                "id": id, "title": title, "body": body,
                "importance": extract(&mut args, "--importance"),
                "tags": extract(&mut args, "--tags"),
                "summary": extract(&mut args, "--summary"),
                "origin": extract(&mut args, "--origin"),
                "repo": extract(&mut args, "--repo"),
            });
            emit(&call!("kb_new", a).await?);
            Ok(())
        }
        "update" => {
            let id = positional(&mut args).ok_or("usage: rmctl update <id> [--title T] [--body B | --body-file F | stdin] [--append] [...]")?;
            let append = has_flag(&mut args, "--append");
            let body = resolve_body(&mut args)?;
            let a = json!({
                "id": id,
                "title": extract(&mut args, "--title"),
                "body": body,
                "append": append,
                "importance": extract(&mut args, "--importance"),
                "tags": extract(&mut args, "--tags"),
                "summary": extract(&mut args, "--summary"),
                "repo": extract(&mut args, "--repo"),
            });
            emit(&call!("kb_update", a).await?);
            Ok(())
        }
        "archive" => {
            let id = positional(&mut args).ok_or("usage: rmctl archive <id> --superseded-by X")?;
            let superseded_by =
                extract(&mut args, "--superseded-by").ok_or("--superseded-by is required")?;
            let repo = extract(&mut args, "--repo");
            emit(
                &call!(
                    "kb_archive",
                    json!({"id": id, "superseded_by": superseded_by, "repo": repo}),
                )
                .await?,
            );
            Ok(())
        }
        "scan" => {
            let text = resolve_body(&mut args)?
                .ok_or("no text: give --body, --body-file, or pipe stdin")?;
            emit(&call!("kb_scan", json!({"text": text})).await?);
            Ok(())
        }
        "cleanup" => {
            emit(&call!("kb_cleanup_report", json!({})).await?);
            Ok(())
        }
        "me" => {
            emit(&rest_get(client, url, token, "/v1/me").await?);
            Ok(())
        }
        "modules" => {
            let v = rest_get(client, url, token, "/v1/modules").await?;
            for m in v["modules"].as_array().cloned().unwrap_or_default() {
                let state = if m["enabled"] != true {
                    "disabled"
                } else if m["usable"] == true {
                    "yes"
                } else {
                    "not for you"
                };
                println!(
                    "{:<10} {:<12} {} tools  {}",
                    m["name"].as_str().unwrap_or(""),
                    state,
                    m["tools"].as_array().map(|t| t.len()).unwrap_or(0),
                    m["description"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        "call" => {
            let tool = positional(&mut args)
                .ok_or("usage: rmctl call <tool> [--json OBJ | --arg key=value ...]")?;
            let module = extract(&mut args, "--module");
            let mut obj = match extract(&mut args, "--json") {
                Some(j) => serde_json::from_str::<Value>(&j).map_err(|e| format!("--json: {e}"))?,
                None if !std::io::stdin().is_terminal() && !args.iter().any(|a| a == "--arg") => {
                    let mut text = String::new();
                    std::io::stdin()
                        .read_to_string(&mut text)
                        .map_err(|e| format!("stdin: {e}"))?;
                    if text.trim().is_empty() {
                        json!({})
                    } else {
                        serde_json::from_str(&text).map_err(|e| format!("stdin JSON: {e}"))?
                    }
                }
                None => json!({}),
            };
            while let Some(kv) = extract(&mut args, "--arg") {
                let (k, v) = kv.split_once('=').ok_or("--arg needs key=value")?;
                // numbers and booleans are passed as such; everything else is a string
                let value = serde_json::from_str::<Value>(v)
                    .ok()
                    .filter(|x| x.is_number() || x.is_boolean())
                    .unwrap_or_else(|| Value::String(v.to_string()));
                obj.as_object_mut()
                    .ok_or("arguments must be a JSON object")?
                    .insert(k.to_string(), value);
            }
            finish(&args)?;
            let path = module
                .map(|m| format!("/mcp/{m}"))
                .unwrap_or_else(|| "/mcp".to_string());
            let result = mcp_result_at(
                client,
                url,
                &path,
                token,
                "tools/call",
                json!({"name": tool, "arguments": obj}),
            )
            .await?;
            let text = result["content"]
                .as_array()
                .and_then(|c| {
                    c.iter()
                        .find_map(|x| x["text"].as_str().map(str::to_string))
                })
                .unwrap_or_default();
            let parsed = serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text));
            let failed = result["isError"] == true || parsed.get("error").is_some();
            emit(&parsed);
            if failed {
                Err("the tool reported an error".into())
            } else {
                Ok(())
            }
        }
        "grep" => {
            let pattern = positional(&mut args).ok_or(
                "usage: rmctl grep <pattern> [-i] [--collection C] [--max N] [--include-archived]",
            )?;
            let ignore = has_flag(&mut args, "-i");
            let archived = has_flag(&mut args, "--include-archived");
            let coll = extract(&mut args, "--collection");
            let max = extract(&mut args, "--max").and_then(|m| m.parse::<u64>().ok());
            finish(&args)?;
            let v = call!("kb_grep", json!({"pattern": pattern, "ignore_case": ignore, "include_archived": archived, "collection": coll, "max_matches": max})).await?;
            for m in v["matches"].as_array().cloned().unwrap_or_default() {
                println!(
                    "{}:{}: {}",
                    m["id"].as_str().unwrap_or("?"),
                    m["line"],
                    m["text"].as_str().unwrap_or("")
                );
            }
            if v["truncated"] == true {
                eprintln!("(truncated: raise --max)");
            }
            Ok(())
        }
        "users" => {
            let sub = positional(&mut args).unwrap_or_else(|| "list".to_string());
            match sub.as_str() {
                "list" => {
                    let v = call!("admin_users", json!({})).await?;
                    if v["writable"] != true {
                        eprintln!("note: the users registry is read-only; changes are refused");
                    }
                    for u in v["users"].as_array().cloned().unwrap_or_default() {
                        let list = |k: &str, empty: &str| {
                            let a: Vec<String> = u[k]
                                .as_array()
                                .map(|x| {
                                    x.iter()
                                        .filter_map(|y| y.as_str().map(str::to_string))
                                        .collect()
                                })
                                .unwrap_or_default();
                            if a.is_empty() {
                                empty.to_string()
                            } else {
                                a.join(",")
                            }
                        };
                        println!(
                            "{:<20} {:<6} fp={}  modules={}  read={}  write={}  bundles={}  oidc={}  host={}",
                            u["name"].as_str().unwrap_or(""),
                            if u["admin"] == true {
                                "admin"
                            } else if u["operator"] == true {
                                "oper"
                            } else {
                                "-"
                            },
                            u["token_fp"].as_str().unwrap_or(""),
                            list("modules", "all"),
                            list("collections", "all"),
                            list("write_repos", "none"),
                            list("bundles", "all"),
                            list("oidc", "-"),
                            u["host"].as_str().filter(|h| !h.is_empty()).unwrap_or("-")
                        );
                    }
                    Ok(())
                }
                "set" => {
                    let name =
                        positional(&mut args).ok_or("usage: rmctl users set <name> [options]")?;
                    let mut body = json!({"name": name});
                    if has_flag(&mut args, "--admin") {
                        body["admin"] = json!(true);
                    }
                    if has_flag(&mut args, "--no-admin") {
                        body["admin"] = json!(false);
                    }
                    if has_flag(&mut args, "--operator") {
                        body["operator"] = json!(true);
                    }
                    if has_flag(&mut args, "--no-operator") {
                        body["operator"] = json!(false);
                    }
                    if let Some(h) = extract(&mut args, "--host") {
                        body["host"] = json!(h);
                    }
                    for (flag, key) in [
                        ("--collections", "collections"),
                        ("--write-repos", "write_repos"),
                        ("--modules", "modules"),
                        ("--bundles", "bundles"),
                        ("--oidc", "oidc"),
                    ] {
                        if let Some(v) = extract(&mut args, flag) {
                            body[key] = json!(v
                                .split(',')
                                .map(str::trim)
                                .filter(|x| !x.is_empty())
                                .collect::<Vec<_>>());
                        }
                    }
                    finish(&args)?;
                    let v = call!("admin_user_set", body).await?;
                    print_issued_token(&v);
                    Ok(())
                }
                "rotate" => {
                    let name = positional(&mut args).ok_or("usage: rmctl users rotate <name>")?;
                    finish(&args)?;
                    let v = call!("admin_user_rotate", json!({"name": name})).await?;
                    print_issued_token(&v);
                    Ok(())
                }
                "delete" => {
                    let name = positional(&mut args).ok_or("usage: rmctl users delete <name>")?;
                    finish(&args)?;
                    emit(&call!("admin_user_delete", json!({"name": name})).await?);
                    Ok(())
                }
                other => Err(format!(
                    "unknown users subcommand {other:?} (list|set|rotate|delete)"
                )),
            }
        }
        "elevate" => {
            let first = args.first().cloned().unwrap_or_else(|| "list".into());
            match first.as_str() {
                "list" => {
                    positional(&mut args);
                    finish(&args)?;
                    let v = call!("admin_elevations", json!({})).await?;
                    let rows = v["elevations"].as_array().cloned().unwrap_or_default();
                    if rows.is_empty() {
                        println!("no elevations in force");
                    }
                    for r in rows {
                        println!(
                            "{:<20} until {}  granted by {}  {}",
                            r["user"].as_str().unwrap_or(""),
                            r["until_iso"].as_str().unwrap_or(""),
                            r["granted_by"].as_str().unwrap_or(""),
                            r["note"].as_str().unwrap_or("")
                        );
                    }
                    Ok(())
                }
                "end" => {
                    positional(&mut args);
                    let user = positional(&mut args);
                    finish(&args)?;
                    emit(&call!("admin_elevate_end", json!({"user": user})).await?);
                    Ok(())
                }
                _ => {
                    let user = positional(&mut args)
                        .ok_or("usage: rmctl elevate <user> --minutes N [--note T]")?;
                    let minutes = extract(&mut args, "--minutes")
                        .and_then(|v| v.parse::<u64>().ok())
                        .ok_or("elevate needs --minutes N (1-720)")?;
                    let note = extract(&mut args, "--note");
                    finish(&args)?;
                    emit(
                        &call!(
                            "admin_elevate",
                            json!({"user": user, "minutes": minutes, "note": note})
                        )
                        .await?,
                    );
                    Ok(())
                }
            }
        }
        "audit" => {
            let limit = extract(&mut args, "--limit").and_then(|v| v.parse::<u64>().ok());
            let user = extract(&mut args, "--user");
            let action = extract(&mut args, "--action");
            finish(&args)?;
            let v = call!(
                "admin_audit",
                json!({"limit": limit, "principal": user, "action": action})
            )
            .await?;
            for r in v["rows"].as_array().cloned().unwrap_or_default() {
                println!(
                    "{}  {:<5} {:<14} {:<16} {} {}",
                    r["ts"].as_str().unwrap_or(""),
                    r["kind"].as_str().unwrap_or(""),
                    r["principal"].as_str().unwrap_or(""),
                    r["action"].as_str().unwrap_or(""),
                    r["namespace"].as_str().unwrap_or(""),
                    r["target"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        "config"
            if args
                .first()
                .is_some_and(|a| matches!(a.as_str(), "list" | "get" | "set" | "unset")) =>
        {
            let sub = positional(&mut args).unwrap_or_default();
            match sub.as_str() {
                "list" => {
                    finish(&args)?;
                    let v = call!("admin_settings", json!({})).await?;
                    println!(
                        "settings file: {} (writable: {})",
                        v["file"].as_str().unwrap_or("?"),
                        v["writable"]
                    );
                    for s in v["settings"].as_array().cloned().unwrap_or_default() {
                        println!(
                            "{:<28} {:<7} {}{}  {}",
                            s["name"].as_str().unwrap_or(""),
                            s["source"].as_str().unwrap_or(""),
                            if s["restart"] == true {
                                "[restart] "
                            } else {
                                ""
                            },
                            if s["pending_restart"] == true {
                                "[RESTART PENDING] "
                            } else {
                                ""
                            },
                            s["value"].as_str().unwrap_or("")
                        );
                    }
                    Ok(())
                }
                "get" => {
                    let key = positional(&mut args).ok_or("usage: rmctl config get <KEY>")?;
                    finish(&args)?;
                    let v = call!("admin_settings", json!({})).await?;
                    let found = v["settings"]
                        .as_array()
                        .and_then(|a| a.iter().find(|s| s["name"] == key.as_str()).cloned())
                        .ok_or_else(|| {
                            format!("{key} is not an editable setting (rmctl config list)")
                        })?;
                    println!("{}", found["value"].as_str().unwrap_or(""));
                    Ok(())
                }
                "set" => {
                    let key =
                        positional(&mut args).ok_or("usage: rmctl config set <KEY> <VALUE>")?;
                    // The value is the next argument as given (it may be empty, or start with '-').
                    let value = if args.is_empty() {
                        return Err("usage: rmctl config set <KEY> <VALUE>".into());
                    } else {
                        args.remove(0)
                    };
                    finish(&args)?;
                    let v = call!("admin_setting_set", json!({"key": key, "value": value})).await?;
                    println!(
                        "{} saved{}",
                        key,
                        if v["restart_required"] == true {
                            " - a restart is needed for it to take effect"
                        } else {
                            ""
                        }
                    );
                    Ok(())
                }
                _ => {
                    let key = positional(&mut args).ok_or("usage: rmctl config unset <KEY>")?;
                    finish(&args)?;
                    let v = call!("admin_setting_unset", json!({"key": key})).await?;
                    println!(
                        "{} removed from the settings file{}",
                        key,
                        if v["restart_required"] == true {
                            " - a restart is needed for it to take effect"
                        } else {
                            ""
                        }
                    );
                    Ok(())
                }
            }
        }
        "config" => {
            let v = call!("admin_config", json!({})).await?;
            println!(
                "rustyMind {} (registry writable: {})",
                v["version"].as_str().unwrap_or("?"),
                v["registry_writable"]
            );
            for c in v["variables"].as_array().cloned().unwrap_or_default() {
                println!(
                    "{:<36} {}",
                    c["name"].as_str().unwrap_or(""),
                    c["value"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        "vault" => {
            let sub = positional(&mut args)
                .ok_or("usage: rmctl vault list|get|put|delete|grant|revoke ...")?;
            match sub.as_str() {
                "list" => {
                    let ns = positional(&mut args);
                    let a = json!({"namespace": ns});
                    emit(&call!("vault_list", a).await?);
                    Ok(())
                }
                "get" => {
                    let (ns, key) = vault_pair(&mut args)?;
                    emit(&call!("vault_get", json!({"namespace": ns, "key": key})).await?);
                    Ok(())
                }
                "put" => {
                    let (ns, key) = vault_pair(&mut args)?;
                    let no_mirror = has_flag(&mut args, "--no-mirror");
                    let mut value = String::new();
                    std::io::stdin()
                        .read_to_string(&mut value)
                        .map_err(|e| format!("value on stdin: {e}"))?;
                    if value.is_empty() {
                        return Err("empty value on stdin - refuse (pipe the secret, e.g. printf '%s' \"$S\" | rmctl vault put ...)".into());
                    }
                    emit(&call!("vault_put", json!({"namespace": ns, "key": key, "value": value, "no_mirror": no_mirror})).await?);
                    Ok(())
                }
                "delete" => {
                    let (ns, key) = vault_pair(&mut args)?;
                    emit(&call!("vault_delete", json!({"namespace": ns, "key": key})).await?);
                    Ok(())
                }
                "grant" => {
                    let (ns, user) = vault_pair(&mut args)?;
                    emit(&call!("vault_grant", json!({"namespace": ns, "user": user})).await?);
                    Ok(())
                }
                "revoke" => {
                    let (ns, user) = vault_pair(&mut args)?;
                    emit(&call!("vault_revoke", json!({"namespace": ns, "user": user})).await?);
                    Ok(())
                }
                "history" => {
                    let (ns, key) = vault_pair(&mut args)?;
                    finish(&args)?;
                    emit(&call!("vault_history", json!({"namespace": ns, "key": key})).await?);
                    Ok(())
                }
                "restore" => {
                    let (ns, key) = vault_pair(&mut args)?;
                    let version = positional(&mut args).and_then(|v| v.trim_start_matches('v').parse::<i64>().ok()).ok_or("usage: rmctl vault restore <ns> <key> <version>")?;
                    finish(&args)?;
                    emit(&call!("vault_restore", json!({"namespace": ns, "key": key, "version": version})).await?);
                    Ok(())
                }
                "rewrap" => {
                    let action = positional(&mut args).ok_or("usage: rmctl vault rewrap stage|commit|abort <user>")?;
                    let user = positional(&mut args).ok_or("usage: rmctl vault rewrap stage|commit|abort <user>")?;
                    let new_token = if action == "stage" {
                        let mut t = String::new();
                        std::io::stdin().read_to_string(&mut t).map_err(|e| format!("stdin: {e}"))?;
                        Some(t.trim().to_string()).filter(|t| !t.is_empty())
                    } else { None };
                    finish(&args)?;
                    emit(&call!("vault_rewrap", json!({"user": user, "action": action, "new_token": new_token})).await?);
                    Ok(())
                }
                other => Err(format!(
                    "unknown vault subcommand {other:?} (list|get|put|delete|grant|revoke|history|restore|rewrap)"
                )),
            }
        }
        "mirror" => {
            let sub = positional(&mut args)
                .ok_or("usage: rmctl mirror vault|kb [--dry-run] [--repo R]")?;
            let dry = has_flag(&mut args, "--dry-run");
            match sub.as_str() {
                "vault" => {
                    emit(&call!("vault_mirror", json!({"dry_run": dry})).await?);
                    Ok(())
                }
                "kb" => {
                    emit(
                        &call!(
                            "kb_mirror",
                            json!({"dry_run": dry, "repo": extract(&mut args, "--repo")}),
                        )
                        .await?,
                    );
                    Ok(())
                }
                other => Err(format!("unknown mirror target {other:?} (vault|kb)")),
            }
        }
        "bundles" => {
            match positional(&mut args) {
                Some(b) => emit(&call!("dist_manifest", json!({"bundle": b})).await?),
                None => emit(&call!("dist_list", json!({})).await?),
            }
            finish(&args)?;
            Ok(())
        }
        "sync" => {
            let bundle = positional(&mut args)
                .ok_or("usage: rmctl sync <bundle> --to DIR [--dry-run] [--delete]")?;
            let to = extract(&mut args, "--to").ok_or("sync needs --to DIR")?;
            let dry = has_flag(&mut args, "--dry-run");
            let delete = has_flag(&mut args, "--delete");
            finish(&args)?;
            let manifest = call!("dist_manifest", json!({"bundle": bundle})).await?;
            let files = parse_manifest(&manifest)?;
            let dir = std::path::PathBuf::from(&to);
            let state = SyncState::load(&dir, &bundle)?;
            let mut updated = 0usize;
            let mut unchanged = 0usize;
            for f in &files {
                if !dry && local_matches(&dir, f) {
                    unchanged += 1;
                    continue;
                }
                if dry {
                    if local_matches(&dir, f) {
                        unchanged += 1;
                    } else {
                        println!("would update {}", f.path);
                        updated += 1;
                    }
                    continue;
                }
                let got = call!("dist_get", json!({"bundle": bundle, "path": f.path})).await?;
                let data = decode_content(&got)?;
                write_file_atomic(&dir, f, &data)?;
                println!("updated {}", f.path);
                updated += 1;
            }
            let keep: std::collections::BTreeSet<&str> =
                files.iter().map(|f| f.path.as_str()).collect();
            let stale: Vec<String> = state
                .files
                .keys()
                .filter(|p| !keep.contains(p.as_str()))
                .cloned()
                .collect();
            let mut removed = 0usize;
            for p in &stale {
                if delete && !dry {
                    remove_tracked(&dir, p)?;
                    println!("removed {p}");
                    removed += 1;
                } else if delete {
                    println!("would remove {p}");
                } else {
                    println!("stale (kept, use --delete): {p}");
                }
            }
            if !dry {
                let mut next = SyncState {
                    revision: manifest["revision"].as_str().unwrap_or("").to_string(),
                    ..Default::default()
                };
                for f in &files {
                    next.files.insert(f.path.clone(), f.sha256.clone());
                }
                if !delete {
                    for p in &stale {
                        if let Some(h) = state.files.get(p) {
                            next.files.insert(p.clone(), h.clone());
                        }
                    }
                }
                next.save(&dir, &bundle)?;
            }
            for sk in manifest["skipped"].as_array().cloned().unwrap_or_default() {
                eprintln!(
                    "skipped by the server: {} ({})",
                    sk["path"].as_str().unwrap_or(""),
                    sk["reason"].as_str().unwrap_or("")
                );
            }
            println!(
                "bundle {bundle} revision {}: {updated} {}, {unchanged} unchanged, {removed} removed",
                manifest["revision"].as_str().unwrap_or("?"),
                if dry { "to update" } else { "updated" }
            );
            Ok(())
        }
        other => Err(format!("unknown command {other:?} - rmctl help")),
    }
}

// --- sync: verified, atomic materialisation of a bundle ------------------------------

#[derive(Debug, Clone)]
struct ManifestFile {
    path: String,
    size: u64,
    sha256: String,
    mode: u32,
}

/// Same rule as the server: relative, `/`-separated, no `.`/`..`/empty component.
fn safe_rel_path(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && !p.contains('\\')
        && !p.contains('\0')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// Validate the manifest BEFORE anything is written: a hostile or broken server must not
/// be able to name a path outside the target directory or an odd mode.
fn parse_manifest(v: &Value) -> Result<Vec<ManifestFile>, String> {
    let mut out = Vec::new();
    for f in v["files"].as_array().ok_or("manifest has no files list")? {
        let path = f["path"].as_str().unwrap_or("").to_string();
        if !safe_rel_path(&path) {
            return Err(format!(
                "manifest names an unsafe path {path:?}; nothing written"
            ));
        }
        let sha = f["sha256"].as_str().unwrap_or("").to_string();
        if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!(
                "manifest has a bad sha256 for {path}; nothing written"
            ));
        }
        let mode = match f["mode"].as_str() {
            Some("0755") => 0o755,
            Some("0644") => 0o644,
            other => {
                return Err(format!(
                    "manifest has an unsupported mode {other:?} for {path}"
                ))
            }
        };
        out.push(ManifestFile {
            path,
            size: f["size"].as_u64().unwrap_or(0),
            sha256: sha,
            mode,
        });
    }
    Ok(out)
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(data))
}

fn decode_content(got: &Value) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let content = got["content"]
        .as_str()
        .ok_or("dist_get returned no content")?;
    match got["encoding"].as_str() {
        Some("utf8") => Ok(content.as_bytes().to_vec()),
        Some("base64") => base64::engine::general_purpose::STANDARD
            .decode(content)
            .map_err(|e| format!("bad base64 from the server: {e}")),
        other => Err(format!("unknown encoding {other:?}")),
    }
}

/// Is the local file already exactly what the manifest says (regular file, hash, mode)?
fn local_matches(dir: &std::path::Path, f: &ManifestFile) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(&f.path);
    let Ok(meta) = std::fs::symlink_metadata(&p) else {
        return false;
    };
    if !meta.is_file() || meta.len() != f.size {
        return false;
    }
    let exec = meta.permissions().mode() & 0o111 != 0;
    if exec != (f.mode == 0o755) {
        return false;
    }
    std::fs::read(&p)
        .map(|d| sha256_hex(&d) == f.sha256)
        .unwrap_or(false)
}

/// Create the parent directories of `rel` under `dir`, refusing to pass through a symlink
/// (a symlinked directory could redirect the write outside `dir`).
fn ensure_parent(dir: &std::path::Path, rel: &str) -> Result<std::path::PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let mut cur = dir.to_path_buf();
    let parts: Vec<&str> = rel.split('/').collect();
    for part in &parts[..parts.len() - 1] {
        cur.push(part);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!(
                    "{} is a symlink; refusing to write through it",
                    cur.display()
                ))
            }
            Ok(m) if !m.is_dir() => {
                return Err(format!("{} exists and is not a directory", cur.display()))
            }
            Ok(_) => {}
            Err(_) => {
                std::fs::create_dir(&cur).map_err(|e| format!("create {}: {e}", cur.display()))?
            }
        }
    }
    Ok(cur.join(parts[parts.len() - 1]))
}

/// Verify, then write via a temporary file in the same directory and rename: a reader never
/// sees a half-written file, and a hash mismatch writes nothing.
fn write_file_atomic(dir: &std::path::Path, f: &ManifestFile, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if sha256_hex(data) != f.sha256 {
        return Err(format!(
            "{}: content does not match its sha256; nothing written",
            f.path
        ));
    }
    let target = ensure_parent(dir, &f.path)?;
    if let Ok(m) = std::fs::symlink_metadata(&target) {
        if !m.is_file() {
            return Err(format!(
                "{} exists and is not a regular file",
                target.display()
            ));
        }
    }
    let tmp = target.with_file_name(format!(".rmsync-tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let res = (|| -> std::io::Result<()> {
        let mut fh = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(f.mode)
            .open(&tmp)?;
        fh.write_all(data)?;
        fh.sync_all()?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(f.mode))?;
        std::fs::rename(&tmp, &target)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write {}: {e}", target.display()));
    }
    Ok(())
}

/// Remove a file this tool wrote earlier, and prune directories that became empty.
fn remove_tracked(dir: &std::path::Path, rel: &str) -> Result<(), String> {
    if !safe_rel_path(rel) {
        return Err(format!("state file names an unsafe path {rel:?}"));
    }
    let p = dir.join(rel);
    match std::fs::symlink_metadata(&p) {
        Ok(m) if m.is_file() => {
            std::fs::remove_file(&p).map_err(|e| format!("remove {}: {e}", p.display()))?
        }
        Ok(_) => {
            return Err(format!(
                "{} is not a regular file; not removing",
                p.display()
            ))
        }
        Err(_) => return Ok(()),
    }
    let mut cur = p.parent().map(|x| x.to_path_buf());
    while let Some(d) = cur {
        if d == dir || !d.starts_with(dir) || std::fs::remove_dir(&d).is_err() {
            break;
        }
        cur = d.parent().map(|x| x.to_path_buf());
    }
    Ok(())
}

/// What a previous sync wrote: only these files may be deleted later, never anything else.
#[derive(Debug, Default)]
struct SyncState {
    revision: String,
    files: std::collections::BTreeMap<String, String>,
}

impl SyncState {
    fn path(dir: &std::path::Path, bundle: &str) -> std::path::PathBuf {
        dir.join(format!(".rmsync-{bundle}.json"))
    }

    fn load(dir: &std::path::Path, bundle: &str) -> Result<SyncState, String> {
        let p = Self::path(dir, bundle);
        let Ok(text) = std::fs::read_to_string(&p) else {
            return Ok(SyncState::default());
        };
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
        let mut st = SyncState {
            revision: v["revision"].as_str().unwrap_or("").to_string(),
            ..Default::default()
        };
        for (k, h) in v["files"].as_object().cloned().unwrap_or_default() {
            st.files.insert(k, h.as_str().unwrap_or("").to_string());
        }
        Ok(st)
    }

    fn save(&self, dir: &std::path::Path, bundle: &str) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let p = Self::path(dir, bundle);
        let tmp = p.with_extension("json.tmp");
        let body =
            serde_json::to_string_pretty(&json!({"revision": self.revision, "files": self.files}))
                .map_err(|e| e.to_string())?;
        std::fs::write(&tmp, body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &p).map_err(|e| format!("write {}: {e}", p.display()))
    }
}

fn vault_pair(args: &mut Vec<String>) -> Result<(String, String), String> {
    let (a, b) = (positional(args), positional(args));
    match (a, b) {
        (Some(a), Some(b)) => Ok((a, b)),
        _ => Err("usage: rmctl vault <subcommand> <namespace> <second>".into()),
    }
}

/// Leftover args after a command consumed its flags = usage error.
/// First line of every stub, so a later `rmctl stub --out` knows the file is its own.
const STUB_MARK: &str = "# Agent rules";

/// The only agent-rules file a client needs locally: it never changes (it names the host and
/// says where the rules are), so nothing has to be kept in step. The wording was checked against
/// the local models with every tool of the gateway present.
fn stub_text(host: &str) -> String {
    format!(
        "{STUB_MARK}\n\nThis host is **{host}**.\n\nAt the start of every session, before you do anything else, call the MCP tool whose name ends in `rules_get` with `{{\"host\": \"{host}\"}}` and follow what it returns: it holds this host's full rules.\nSkills: the MCP tool whose name ends in `skill` lists the available skills in its description. When a request matches one, load it first (call it with the skill's name) and follow it.\nIf rustyMind cannot be reached, say so and continue with care.\n"
    )
}

fn finish(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(format!("unused args: {}", args.join(" ")))
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let url_flag = extract(&mut args, "--url");
    let token_flag = extract(&mut args, "--token");

    let url = url_flag
        .or_else(|| std::env::var("RUSTYMIND_URL").ok())
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:8000".to_string())
        .trim_end_matches('/')
        .to_string();
    let token = match token_flag.or_else(|| std::env::var("RUSTYMIND_TOKEN").ok()) {
        Some(t) if !t.trim().is_empty() => t,
        _ => {
            eprintln!("no token: --token or RUSTYMIND_TOKEN (a users.json token)");
            return ExitCode::FAILURE;
        }
    };

    let cmd = match args.first() {
        Some(c) => c.clone(),
        None => {
            usage();
            return ExitCode::SUCCESS;
        }
    };
    args.remove(0);

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("http client: {e}");
            return ExitCode::FAILURE;
        }
    };

    match run(&client, &url, &token, &cmd, args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_stub_names_the_host_and_the_tool_and_marks_itself() {
        let t = stub_text("laptop");
        assert!(t.starts_with(STUB_MARK));
        assert!(t.contains("**laptop**") && t.contains(r#"{"host": "laptop"}"#));
        assert!(t.contains("ends in `rules_get`") && t.contains("ends in `skill`"));
        assert!(t.len() < 1200, "the stub stays small: {}", t.len());
    }

    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("rmctl-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn mf(path: &str, data: &[u8], mode: u32) -> ManifestFile {
        ManifestFile {
            path: path.into(),
            size: data.len() as u64,
            sha256: sha256_hex(data),
            mode,
        }
    }

    #[test]
    fn manifest_with_a_hostile_path_or_mode_is_refused_before_any_write() {
        let good = json!({"files": [{"path": "a/b.md", "size": 1, "sha256": "a".repeat(64), "mode": "0644"}]});
        assert_eq!(parse_manifest(&good).unwrap().len(), 1);
        for (path, mode) in [
            ("../x", "0644"),
            ("/etc/passwd", "0644"),
            ("a//b", "0644"),
            ("ok", "4755"),
        ] {
            let v = json!({"files": [{"path": path, "size": 1, "sha256": "a".repeat(64), "mode": mode}]});
            assert!(parse_manifest(&v).is_err(), "{path} {mode}");
        }
        let bad_hash =
            json!({"files": [{"path": "ok", "size": 1, "sha256": "zz", "mode": "0644"}]});
        assert!(parse_manifest(&bad_hash).is_err());
    }

    #[test]
    fn atomic_write_sets_the_mode_and_a_tampered_file_writes_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("write");
        let f = mf("skill/run.sh", b"#!/bin/sh\n", 0o755);
        write_file_atomic(&d, &f, b"#!/bin/sh\n").unwrap();
        let meta = std::fs::metadata(d.join("skill/run.sh")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o755);
        assert!(local_matches(&d, &f));
        // wrong content: refused, the good file stays
        assert!(write_file_atomic(&d, &f, b"evil").is_err());
        assert_eq!(
            std::fs::read(d.join("skill/run.sh")).unwrap(),
            b"#!/bin/sh\n"
        );
        // no temp files left behind
        let leftovers: Vec<_> = std::fs::read_dir(d.join("skill"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".rmsync-tmp"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_symlinked_directory_cannot_redirect_a_write() {
        let d = scratch("symlink");
        let outside = scratch("outside");
        std::os::unix::fs::symlink(&outside, d.join("link")).unwrap();
        let f = mf("link/pwn.txt", b"x", 0o644);
        assert!(write_file_atomic(&d, &f, b"x")
            .unwrap_err()
            .contains("symlink"));
        assert!(!outside.join("pwn.txt").exists());
        // an existing symlink at the file's own path is refused as well
        std::os::unix::fs::symlink(outside.join("target"), d.join("file.txt")).unwrap();
        assert!(write_file_atomic(&d, &mf("file.txt", b"x", 0o644), b"x").is_err());
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn only_tracked_files_are_removed_and_empty_directories_pruned() {
        let d = scratch("remove");
        write_file_atomic(&d, &mf("a/b/c.txt", b"1", 0o644), b"1").unwrap();
        std::fs::write(d.join("a/keep.txt"), "mine").unwrap();
        remove_tracked(&d, "a/b/c.txt").unwrap();
        assert!(!d.join("a/b").exists(), "empty directory is pruned");
        assert!(d.join("a/keep.txt").exists(), "untracked file stays");
        assert!(remove_tracked(&d, "../escape").is_err());
        let mut st = SyncState {
            revision: "r1".into(),
            ..Default::default()
        };
        st.files.insert("a/keep.txt".into(), "h".into());
        st.save(&d, "skills").unwrap();
        let back = SyncState::load(&d, "skills").unwrap();
        assert_eq!(back.revision, "r1");
        assert_eq!(back.files.len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tool_errors_are_detected_in_the_content() {
        let v = json!({"error": "refusing to remove the user you are authenticated as"});
        assert_eq!(
            v.get("error").and_then(Value::as_str).map(str::to_string),
            Some("refusing to remove the user you are authenticated as".to_string())
        );
        assert!(json!({"ok": true}).get("error").is_none());
    }

    #[test]
    fn call_arguments_are_typed() {
        let v = serde_json::from_str::<Value>("42")
            .ok()
            .filter(|x| x.is_number() || x.is_boolean());
        assert_eq!(v, Some(json!(42)));
        assert!(serde_json::from_str::<Value>("\"text\"")
            .ok()
            .filter(|x| x.is_number() || x.is_boolean())
            .is_none());
        assert!(
            serde_json::from_str::<Value>("[1]")
                .ok()
                .filter(|x| x.is_number() || x.is_boolean())
                .is_none(),
            "arrays stay strings (use --json)"
        );
    }

    #[test]
    fn flag_extraction() {
        let mut a = vec!["--title".into(), "T".into(), "x".into(), "--limit=5".into()];
        assert_eq!(extract(&mut a, "--title").as_deref(), Some("T"));
        assert_eq!(extract(&mut a, "--limit").as_deref(), Some("5"));
        assert_eq!(a, vec!["x"]);
        assert!(!has_flag(&mut a, "--append"));
        assert!(!has_flag(&mut a, "--x"));
        // trailing flag with no value -> empty string, not a panic
        let mut b = vec!["--body".to_string()];
        assert_eq!(extract(&mut b, "--body").as_deref(), Some(""));
    }

    #[test]
    fn positional_takes_first_non_flag() {
        let mut a = vec!["--json".into(), "the query".into(), "tail".into()];
        assert_eq!(positional(&mut a).as_deref(), Some("the query"));
        assert_eq!(a, vec!["--json", "tail"]);
    }

    #[test]
    fn vault_pair_needs_two() {
        let mut a = vec!["alice".into(), "gitea/token".into()];
        assert_eq!(
            vault_pair(&mut a).unwrap(),
            ("alice".into(), "gitea/token".into())
        );
        let mut b = vec!["only".into()];
        assert!(vault_pair(&mut b).is_err());
    }
}
