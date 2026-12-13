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
//! marker; this port keeps it. The drop was re-introduced as a "parity quirk" (the last
//! free-text field of a header was lost when body text followed) and removed again on
//! 2026-12-13 because it silently ate the `summary` of every page whose header ended
//! with it. Free-text values are kept up to the end of the line.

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

/// Parse every `**key:** value` field in the first WINDOW_CHARS of `text`.
/// Returns the fields under their original key names (e.g. "kb-id", "superseded-by").
///
/// Free-text values are captured up to the end of their line. The Python-parity
/// "drop the last field" quirk was removed on 2026-12-13: it silently ate the summary
/// of every page whose header ended with it. Backtick-wrapped values are always captured.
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
                    captured = Some(region[..p].to_string());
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
/// YAML block scalars (`>`, `>-`, `>+`, `|`, `|-`, `|+`) are folded: the indented
/// continuation lines become the title (spaces for `>`, newlines for `|`). An empty
/// block scalar falls through like a missing title.
pub fn title_of(text: &str, fallback: &str) -> String {
    static FM: OnceLock<Regex> = OnceLock::new();
    let fm = FM.get_or_init(|| Regex::new(r"(?s)^---\s*\n(.*?)\n---").unwrap());
    if let Some(caps) = fm.captures(text) {
        let mut lines = caps[1].lines().peekable();
        while let Some(line) = lines.next() {
            if let Some((key, value)) = line.split_once(':') {
                if key.trim() != "title" {
                    continue;
                }
                let value = value.trim();
                if value.starts_with('>') || value.starts_with('|') {
                    let mut parts: Vec<String> = Vec::new();
                    while let Some(next) = lines.peek() {
                        let trimmed = next.trim_start();
                        if trimmed.is_empty() || next.starts_with(' ') || next.starts_with('\t') {
                            if !trimmed.is_empty() {
                                parts.push(trimmed.to_string());
                            }
                            lines.next();
                        } else {
                            break;
                        }
                    }
                    if !parts.is_empty() {
                        let sep = if value.starts_with('|') { "\n" } else { " " };
                        return parts.join(sep).trim().to_string();
                    }
                    continue;
                }
                if !value.is_empty() {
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

/// Remove all *page furniture* from a page: the leading front-matter block, every
/// header bullet group (both `*` and `-` styles) and front-matter-style leftover
/// blocks (Wiki.js/Outline migration artefacts) sitting in the body - all outside
/// code fences. Everything else stays byte-identical. Re-saving a messy legacy page
/// through the write path therefore produces exactly one canonical header block.
pub fn strip_page_furniture(text: &str) -> String {
    static HEADER: OnceLock<Regex> = OnceLock::new();
    let header = HEADER.get_or_init(|| Regex::new(r"^\s*[-*]\s+\*\*[\w-]+:\*\*").unwrap());
    static FENCE: OnceLock<Regex> = OnceLock::new();
    let fence = FENCE.get_or_init(|| Regex::new(r"^\s*(?:```|~~~)").unwrap());
    static FMKEY: OnceLock<Regex> = OnceLock::new();
    let fmkey = FMKEY.get_or_init(|| {
        Regex::new(r"^(?:title|tags|published|date|editor|dateCreated|description|slug|draft)\s*:")
            .unwrap()
    });

    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = Vec::new();
    let mut infence = false;
    let mut i = 0;

    // Leading front matter: the file must open with ---, skip to its closing ---.
    if lines.first().map(|l| l.trim()) == Some("---") {
        let mut j = 1;
        while j < lines.len() && lines[j].trim() != "---" {
            j += 1;
        }
        i = if j < lines.len() { j + 1 } else { lines.len() };
    }

    while i < lines.len() {
        let l = lines[i];
        if fence.is_match(l) {
            infence = !infence;
            out.push(l.to_string());
            i += 1;
            continue;
        }
        if infence {
            out.push(l.to_string());
            i += 1;
            continue;
        }
        if header.is_match(l) {
            while i < lines.len() && header.is_match(lines[i]) {
                i += 1;
            }
            continue;
        }
        if l.trim() == "---" {
            // Leftover front-matter block? The first non-blank line after the opener
            // must be a front-matter key and a closing --- must follow within 30 lines;
            // everything between must be a front-matter key, indented or blank.
            let mut j = i + 1;
            let mut saw_key = false;
            let mut bad = false;
            while j < lines.len() && j <= i + 30 {
                let trimmed = lines[j].trim();
                if trimmed == "---" {
                    break;
                }
                if !saw_key {
                    if trimmed.is_empty() {
                        j += 1;
                        continue;
                    }
                    if fmkey.is_match(trimmed) {
                        saw_key = true;
                    } else {
                        bad = true;
                        break;
                    }
                } else if !(trimmed.is_empty()
                    || lines[j].starts_with(' ')
                    || lines[j].starts_with('\t')
                    || fmkey.is_match(trimmed))
                {
                    bad = true;
                    break;
                }
                j += 1;
            }
            if saw_key && !bad && j < lines.len() && lines[j].trim() == "---" {
                i = j + 1;
                continue;
            }
        }
        out.push(l.to_string());
        i += 1;
    }

    let mut res = out.join("\n");
    if text.ends_with('\n') && !res.is_empty() {
        res.push('\n');
    }
    res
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
        // The last free-text field is kept (the Python-parity drop was removed
        // 2026-12-13: it silently ate summaries).
        assert_eq!(f["origin"], "agent-run");
    }

    #[test]
    fn one_line_header() {
        let text =
            "* **kb-id:** `x` * **importance:** medium * **summary:** one-liner page\n\nbody";
        let f = header_fields(text);
        assert_eq!(f["kb-id"], "x");
        assert_eq!(f["importance"], "medium");
        // "summary" is the last field but is kept (the drop was removed 2026-12-13).
        assert_eq!(f["summary"], "one-liner page");
    }

    #[test]
    fn furniture_removes_both_bullet_styles_and_leftovers() {
        let text = "---\ntitle: T\ntags:\n  - a\n---\n* **kb-id:** `t`\n* **summary:** one\n\n- **kb-id:** `t`\n- **summary:** old\n\n---\ntitle: T\n---\n\nReal body\n";
        assert_eq!(strip_page_furniture(text).trim(), "Real body");
    }

    #[test]
    fn furniture_keeps_code_fences_and_horizontal_rules() {
        let text = "* **kb-id:** `t`\n\n---\n\n```\n* **kb-id:** `in-fence`\n---\ntitle: x\n---\n```\n\nBody\n";
        let out = strip_page_furniture(text);
        assert!(out.contains("in-fence"));
        assert!(out.contains("---"));
        assert!(out.contains("Body"));
        assert!(!out.contains("`t`"));
    }

    #[test]
    fn title_folded_block_scalar() {
        let text = "---\ntitle: >-\n  Archive: The Unified KB/OpenClaw/Zed\n  memory architecture\ndescription: >-\n  x\n---\n";
        assert_eq!(
            title_of(text, "fb"),
            "Archive: The Unified KB/OpenClaw/Zed memory architecture"
        );
    }

    #[test]
    fn title_empty_block_scalar_falls_through() {
        assert_eq!(
            title_of("---\ntitle: >-\n---\n# Heading\n", "fb"),
            "Heading"
        );
        assert_eq!(title_of("---\ntitle: >-\n---\n", "fb"), "fb");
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
