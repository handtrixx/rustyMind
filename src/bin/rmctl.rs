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
//!   new <id> --title T (--body B | --body-file F | stdin) [--importance I] [--tags T] [--summary S] [--origin O]
//!   update <id> [--title T] [--body B | --body-file F | stdin] [--append] [--importance I] [--tags T] [--summary S]
//!   archive <id> --superseded-by X
//!   scan [--body T | --body-file F | stdin]
//!   cleanup | grep <pattern> [--collection C] [-i] [--max N] [--include-archived]
//!   users | users set <name> [--admin|--no-admin] [--collections a,b] [--write-repos a,b] [--modules m,n]
//!   users rotate <name> | users delete <name>
//!   audit [--limit N] [--user U] [--action A] | config
//!   vault history <ns> <key> | vault restore <ns> <key> <version> | vault rewrap stage|commit|abort <user>
//!   vault list [ns] | vault get <ns> <key> | vault put <ns> <key> [--no-mirror] (stdin)
//!   vault delete <ns> <key> | vault grant <ns> <user> | vault revoke <ns> <user>
//!   mirror vault [--dry-run] | mirror kb [--dry-run] [--repo R]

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
write:  new <id> --title T (--body B | --body-file F | stdin) [--importance I]
        [--tags T] [--summary S] [--origin O]
        | update <id> [same body flags] [--append] [--importance I] [--tags T]
        [--summary S] | archive <id> --superseded-by X | scan [--body T |
        --body-file F | stdin] | cleanup
vault:  vault list [ns] | vault get <ns> <key> | vault put <ns> <key>
        [--no-mirror] (value on stdin) | vault delete <ns> <key> | vault grant
        <ns> <user> | vault revoke <ns> <user>
mirror: mirror vault [--dry-run] | mirror kb [--dry-run] [--repo R]
more:   me | modules | tools [--module M] | grep <pattern> [-i] [--collection C] [--max N]
        call <tool> [--json OBJ | --arg key=value ...] [--module M]  (any tool)
        users | users set <name> [--admin|--no-admin] [--collections a,b] [--write-repos a,b]
        [--modules m,n] | users rotate <name> | users delete <name> | audit [--limit N]
        [--user U] [--action A] | config | vault history <ns> <key> | vault restore <ns>
        <key> <version> | vault rewrap stage|commit|abort <user>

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
            });
            emit(&call!("kb_update", a).await?);
            Ok(())
        }
        "archive" => {
            let id = positional(&mut args).ok_or("usage: rmctl archive <id> --superseded-by X")?;
            let superseded_by =
                extract(&mut args, "--superseded-by").ok_or("--superseded-by is required")?;
            emit(
                &call!(
                    "kb_archive",
                    json!({"id": id, "superseded_by": superseded_by}),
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
                            "{:<20} {:<6} fp={}  modules={}  read={}  write={}",
                            u["name"].as_str().unwrap_or(""),
                            if u["admin"] == true { "admin" } else { "-" },
                            u["token_fp"].as_str().unwrap_or(""),
                            list("modules", "all"),
                            list("collections", "all"),
                            list("write_repos", "none")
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
                    for (flag, key) in [
                        ("--collections", "collections"),
                        ("--write-repos", "write_repos"),
                        ("--modules", "modules"),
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
        other => Err(format!("unknown command {other:?} - rmctl help")),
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
    use super::*;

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
