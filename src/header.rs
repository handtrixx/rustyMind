//! Memory-header parsing: the `* **key:** value` block kb pages carry.
//!
//! Port of the shared parse in the kb CLI (`bin/kb header_of`) and the index sidecar
//! (`store.set_header_meta`): a value is either backtick-wrapped (`` `x` ``) or free
//! text up to the next field marker or the end of the line/window. Both the per-line
//! and the one-line header shapes must work.
//!
//! The Python original uses a lookahead the Rust regex crate cannot express; this port
//! finds marker positions and cuts values between them, then trims the whitespace/bullet
//! suffix the Python lookahead would have consumed. Behaviour difference (documented,
//! deliberate superset): Python drops a free-text value whose next line is NOT a field
//! marker; this port keeps it. For the header fields the kb CLI writes (all present,
//! adjacent) both behave identically.

use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

/// Window scanned for header fields (chars), same as the sidecar's 1500 / the CLI's 2000.
const WINDOW_CHARS: usize = 2000;

fn marker_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\*\*([\w-]+):\*\* ").unwrap())
}

/// Trim the suffix the Python lookahead consumed before the next marker:
/// whitespace, an optional `-`/`*` bullet plus its whitespace, more whitespace.
fn strip_marker_suffix(v: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\s*(?:[-*]\s+)?\s*$").unwrap());
    re.replace(v, "").to_string()
}

/// The Python lookahead the regex crate cannot express, applied at the position where
/// a free-text value stopped: whitespace, an optional `-`/`*` bullet, then either the
/// next field marker or the end of the window (`\z`; Python's `$` also allows one
/// trailing newline, which `\s*` already covers).
fn lookahead_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*(?:[-*]\s+)?(?:\*\*[\w-]+:\*\*|\z)").unwrap())
}

/// Parse every `**key:** value` field in the first WINDOW_CHARS of `text`.
/// Returns the fields under their original key names (e.g. "kb-id", "superseded-by").
///
/// STRICT PARITY with the Python `_FIELD` regex (sidecar + kb CLI), including its
/// quirk: a free-text value must be followed (across whitespace and an optional bullet)
/// by the next field marker or the end of the window - so the LAST free-text field of a
/// header block is DROPPED when page body follows it. Verified against CPython's `re`
/// as in the original line-based parser. Backtick-wrapped values need no lookahead and are always captured.
pub fn header_fields(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let window: String = text.chars().take(WINDOW_CHARS).collect();
    let markers: Vec<(usize, usize, String)> = marker_re()
        .captures_iter(&window)
        .map(|caps| {
            let m = caps.get(0).unwrap();
            let key = caps.get(1).unwrap().as_str().to_string();
            (m.start(), m.end(), key)
        })
        .collect();

    for (i, (_start, end, key)) in markers.iter().enumerate() {
        let region_end = markers
            .get(i + 1)
            .map(|(next_start, _, _)| *next_start)
            .unwrap_or(window.len());
        let region = &window[*end..region_end];

        // Backtick-wrapped value: up to the closing backtick (no lookahead needed).
        // An unterminated backtick falls through to the free-text path, like the
        // Python alternation does.
        let mut captured: Option<String> = None;
        if let Some(rest) = region.strip_prefix('`') {
            if let Some(pos) = rest.find('`') {
                captured = Some(rest[..pos].to_string());
            }
        }
        if captured.is_none() {
            // Free text: cannot cross a newline. If the value stops at a newline, the
            // lookahead must succeed there (next marker or end of window) or the whole
            // field is dropped.
            match region.find('\n') {
                None => {
                    // Region ends at the next marker (same line) or at the window end:
                    // strip the whitespace/bullet suffix the lookahead would consume.
                    captured = Some(strip_marker_suffix(region));
                }
                Some(p) => {
                    if lookahead_re().is_match(&region[p..]) {
                        captured = Some(region[..p].to_string());
                    }
                }
            }
        }
        if let Some(value) = captured {
            let value = value
                .trim()
                .trim_matches('`')
                .trim_matches('*')
                .trim()
                .to_string();
            if !value.is_empty() {
                out.entry(key.clone()).or_insert(value);
            }
        }
    }
    out
}

/// The sidecar's key mapping (store.set_header_meta): kb-id -> kbid etc.
pub fn to_index_fields(fields: &HashMap<String, String>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (k, v) in [
        ("kb-id", "kbid"),
        ("importance", "importance"),
        ("tags", "tags"),
        ("summary", "summary"),
        ("superseded-by", "superseded"),
        ("origin", "origin"),
    ] {
        if let Some(val) = fields.get(k) {
            out.insert(k.to_string(), val.clone());
            out.insert(v.to_string(), val.clone());
        }
    }
    out
}

/// `title:` from the `--- ... ---` front matter, else the first `# ` heading, else `fallback`.
pub fn title_of(text: &str, fallback: &str) -> String {
    static FM: OnceLock<Regex> = OnceLock::new();
    let fm = FM.get_or_init(|| Regex::new(r"(?s)^---\s*\n(.*?)\n---").unwrap());
    if let Some(caps) = fm.captures(text) {
        for line in caps[1].lines() {
            if let Some((key, value)) = line.split_once(':') {
                if key.trim() == "title" && !value.trim().is_empty() {
                    return value
                        .trim()
                        .trim_matches('"')
                        .trim_matches('\'')
                        .to_string();
                }
            }
        }
    }
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# ") {
            return rest.trim().to_string();
        }
    }
    fallback.to_string()
}

/// Body without the leading `--- ... ---` block, then without the header bullets.
/// Port of the kb CLI `strip_front_matter`.
pub fn strip_front_matter(text: &str) -> String {
    static FM: OnceLock<Regex> = OnceLock::new();
    let fm = FM.get_or_init(|| Regex::new(r"(?s)^---.*?\n---\s*").unwrap());
    let after_fm = fm.replace(text, "").to_string();
    static BULLETS: OnceLock<Regex> = OnceLock::new();
    let bullets =
        BULLETS.get_or_init(|| Regex::new(r"(?s)^\s*(?:\*\s+\*\*[\w-]+:\*\*[^\n]*\n)+").unwrap());
    bullets.replace(&after_fm, "").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_line_header() {
        let text = "\
---
title: T
---
* **kb-id:** `example-host`
* **importance:** high
* **tags:** alpha, ai
* **summary:** Some page
* **origin:** agent-run

Body here.
";
        let f = header_fields(text);
        assert_eq!(f["kb-id"], "example-host");
        assert_eq!(f["importance"], "high");
        assert_eq!(f["tags"], "alpha, ai");
        assert_eq!(f["summary"], "Some page");
        // Parity quirk (verified against CPython): the LAST free-text field of the
        // block is dropped when body text follows - Python's lookahead cannot cross
        // the newline. "origin" is absent here exactly as in the sidecar.
        assert!(!f.contains_key("origin"));
    }

    #[test]
    fn one_line_header() {
        let text =
            "* **kb-id:** `x` * **importance:** medium * **summary:** one-liner page\n\nbody";
        let f = header_fields(text);
        assert_eq!(f["kb-id"], "x");
        assert_eq!(f["importance"], "medium");
        // Same quirk: "summary" is the last free-text field, body follows -> dropped
        // (Python parity; the sidecar behaves identically today).
        assert!(!f.contains_key("summary"));
    }

    #[test]
    fn strip_front_matter_removes_block_and_bullets() {
        let text = "---\ntitle: T\ntags:\n  - a\n---\n* **kb-id:** `t`\n* **origin:** agent-run\n\nReal body\n";
        assert_eq!(strip_front_matter(text).trim(), "Real body");
    }

    #[test]
    fn title_front_matter_then_heading_then_fallback() {
        assert_eq!(
            title_of("---\ntitle: \"Quoted Title\"\n---\n", "fb"),
            "Quoted Title"
        );
        assert_eq!(title_of("# Heading Title\n", "fb"), "Heading Title");
        assert_eq!(title_of("no title here", "fb"), "fb");
    }

    #[test]
    fn superseded_by_maps() {
        let text = "* **kb-id:** `a` * **superseded-by:** `b`\n";
        let f = header_fields(text);
        let m = to_index_fields(&f);
        assert_eq!(m["superseded"], "b");
    }
}
