//! Secret scan: port of the kb CLI `secret_finding` (bin/kb).
//! Mentioning a key name or the word "token" is fine; only value-shaped text counts.
//! Write tools refuse content with findings; `kb_scan` exposes the same check.

use regex::Regex;
use std::sync::OnceLock;

const SECRET_WORD: &str =
    r"(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)";

fn format_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"BEGIN [A-Z ]*PRIVATE KEY|\bxox[baprs]-[A-Za-z0-9-]{10,}|\bsk-[A-Za-z0-9_-]{16,}|\bghp_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bAKIA[0-9A-Z]{16}\b|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
        .unwrap()
    })
}

fn assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // The Python original ends with a negative lookahead; the regex crate has no
        // look-around, so the run is captured greedily and `assign_boundary_ok` applies
        // the same rule in code (greedy + means the next char is never a run char).
        Regex::new(&format!(
            r#"(?i)\b{word}[\"'`]?\s*[:=]\s*[\"'`]?([A-Za-z0-9_+=-]+)"#,
            word = SECRET_WORD
        ))
        .unwrap()
    })
}

/// The lookahead's excluded set: a value followed by any of these is not a finding.
fn assign_boundary_ok(line: &str, end: usize) -> bool {
    match line.as_bytes().get(end) {
        Some(b) => {
            !matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'+' | b'=' | b'/' | b'.' | b'(' | b'-')
        }
        None => true,
    }
}

fn env_assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Same no-lookaround port as assign_re; boundary checked in code.
        Regex::new(
            r#"\b[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|PW)(?:_[A-Z0-9_]+)?\b[\"'`]?\s*[:=]\s*[\"'`]?([A-Za-z0-9_+=/.-]+)"#,
        )
        .unwrap()
    })
}

fn blob_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Lookbehind/aheads are unsupported by the regex crate; emulate the boundaries
        // with a manual check on the captured run (see `blob_isolated`).
        Regex::new(r"([0-9a-fA-F]{32,}|[A-Za-z0-9_+-]{32,}={0,2})").unwrap()
    })
}

fn word_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(&format!(r"(?i:\b{word}\b)|\b[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASS|PW)(?:_[A-Z0-9_]+)?\b", word = SECRET_WORD)).unwrap()
    })
}

/// The blob regex in Python has lookarounds excluding path/url characters around the
/// run; emulate by requiring the characters before/after (when present) to not be in
/// [A-Za-z0-9+/_.-].
fn blob_isolated(line: &str, m: regex::Match) -> bool {
    let bytes = line.as_bytes();
    let before_ok = m.start() == 0
        || !matches!(bytes[m.start() - 1], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'_' | b'.' | b'-');
    let after_ok = m.end() == line.len()
        || !matches!(bytes[m.end()], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'_' | b'-');
    before_ok && after_ok
}

fn looks_random(value: &str) -> bool {
    static HEX: OnceLock<Regex> = OnceLock::new();
    let hex = HEX.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{32,}$").unwrap());
    if hex.is_match(value) {
        return true;
    }
    value.contains(|c: char| c.is_lowercase() && c.is_alphabetic())
        && value.contains(|c: char| c.is_uppercase() && c.is_alphabetic())
        && value.chars().any(|c| c.is_numeric())
}

#[allow(dead_code)]
fn _unused() {}

/// Why this line looks like it holds a secret value, or None. Never include the line
/// itself in findings output (same discipline as the CLI: "(line not shown)").
pub fn secret_finding(line: &str) -> Option<&'static str> {
    if format_re().is_match(line) {
        return Some("credential format");
    }
    for rx in [assign_re(), env_assign_re()] {
        for caps in rx.captures_iter(line) {
            let Some(m) = caps.get(1) else { continue };
            let value = m.as_str();
            if value.len() < 10 || !assign_boundary_ok(line, m.end()) {
                continue;
            }
            if value.contains(|c: char| c.is_alphabetic())
                && value.contains(|c: char| c.is_numeric())
                && !value.starts_with('/')
            {
                return Some("credential word assigned a literal value");
            }
        }
    }
    if word_re().is_match(line) {
        for caps in blob_re().captures_iter(line) {
            let m = caps.get(0).unwrap();
            // Same as the CLI: the random check sees the run including its optional
            // `=` padding (a pure-hex run with `=` padding is NOT random there).
            if blob_isolated(line, m) && looks_random(&caps[1]) {
                return Some("credential word next to a long random string");
            }
        }
    }
    None
}

/// Scan whole content; returns findings as (line_number, reason). Line content is
/// never returned.
pub fn scan_text(text: &str) -> Vec<(usize, &'static str)> {
    text.lines()
        .enumerate()
        .filter_map(|(i, line)| secret_finding(line).map(|why| (i + 1, why)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_formats() {
        assert!(secret_finding("key: -----BEGIN OPENSSH PRIVATE KEY-----").is_some());
        assert!(secret_finding("tok ghp_abcdefghijklmnopqrstuvwxyz1234").is_some());
        assert!(secret_finding("sk-abcdefghijklmnopqrstuvwxyz").is_some());
        assert!(secret_finding("AKIAABCDEFGHIJKLMNOP").is_some());
        assert!(secret_finding("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U").is_some());
    }

    #[test]
    fn assignments_need_mixed_value() {
        // Value-shaped (letters AND digits, >=10 chars): finding.
        assert!(secret_finding("password = hunter2abc123xyz").is_some());
        assert!(secret_finding("GITEA_TOKEN=abcdef123456789").is_some());
        // Prose / key names only: no finding.
        assert_eq!(secret_finding("the token lives in agent.env"), None);
        assert_eq!(secret_finding("KB_SEARCH_TOKEN is set"), None);
        assert_eq!(secret_finding("api_key: $GATEWAY_KEY_APP"), None);
        assert_eq!(secret_finding("password: <placeholder>"), None);
    }

    #[test]
    fn random_blob_near_credential_word() {
        assert!(secret_finding("token abcdef0123456789abcdef0123456789 here").is_some());
        // A path is not a secret blob.
        assert_eq!(secret_finding("secret /srv/app/.env holds it"), None);
    }

    #[test]
    fn scan_text_numbers_lines() {
        let text = "fine line\npassword = hunter2abc123xyz\nalso fine\n";
        let f = scan_text(text);
        assert_eq!(f, vec![(2, "credential word assigned a literal value")]);
    }
}
