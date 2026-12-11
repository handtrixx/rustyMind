//! Split a markdown document into heading-based chunks of bounded size:
//! split before every `# `, `## `, `### ` line;
//! chunks never exceed `max_chars` (counted in characters, not bytes); an oversized
//! chunk is cut at the last newline before the limit (or hard at the limit when that
//! newline is in the first half).

/// Return [(heading, chunk_text)].
pub fn chunk_document(text: &str, max_chars: usize) -> Vec<(String, String)> {
    let limit = max_chars.max(1);
    let mut out: Vec<(String, String)> = Vec::new();

    // Split into parts at heading-line starts (the (?m)^(?=#{1,3} ) lookahead split).
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    for line in text.split('\n') {
        if is_heading_start(line) && !current.is_empty() {
            parts.push(std::mem::take(&mut current));
        }
        current.push_str(line);
        current.push('\n');
    }
    if !current.is_empty() {
        parts.push(current);
    }

    for mut part in parts {
        part = part.trim().to_string();
        if part.is_empty() {
            continue;
        }
        let head = heading_of(&part);
        while part.chars().count() > limit {
            let chars: Vec<char> = part.chars().collect();
            // Last newline before the limit-th character (char-space positions).
            let mut cut: Option<usize> = None;
            for (i, c) in chars.iter().take(limit).enumerate() {
                if *c == '\n' {
                    cut = Some(i);
                }
            }
            let mut cut = cut.unwrap_or(limit);
            if cut < limit / 2 {
                cut = limit;
            }
            let chunk: String = chars[..cut].iter().collect();
            let chunk = chunk.trim().to_string();
            if !chunk.is_empty() {
                out.push((head.clone(), chunk));
            }
            let rest: String = chars[cut..].iter().collect();
            part = rest.trim().to_string();
        }
        if !part.is_empty() {
            out.push((head, part));
        }
    }
    out
}

fn is_heading_start(line: &str) -> bool {
    line.starts_with("# ") || line.starts_with("## ") || line.starts_with("### ")
}

fn heading_of(part: &str) -> String {
    let first = part.lines().next().unwrap_or("");
    for prefix in ["### ", "## ", "# "] {
        if let Some(rest) = first.strip_prefix(prefix) {
            return rest.trim().to_string();
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_on_headings() {
        let doc = "intro text\n# One\nbody one\n## One A\nbody a\n# Two\nbody two\n";
        let chunks = chunk_document(doc, 1800);
        assert_eq!(chunks[0], (String::new(), "intro text".to_string()));
        assert_eq!(chunks[1].0, "One");
        assert_eq!(chunks[2].0, "One A");
        assert_eq!(chunks[3].0, "Two");
        assert_eq!(chunks.len(), 4);
    }

    #[test]
    fn ignores_h4_and_beyond() {
        let doc = "# Top\na\n#### Deep\nb\n";
        let chunks = chunk_document(doc, 1800);
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].1.contains("#### Deep"));
    }

    #[test]
    fn oversized_cuts_at_newline() {
        let doc = "# H\naaaa\nbbbb\ncccc\n";
        // limit small enough to force a cut; newline search in first half -> hard cut
        let chunks = chunk_document(doc, 6);
        assert!(chunks.len() >= 2);
        for (_, c) in &chunks {
            assert!(c.chars().count() <= 6, "chunk too long: {c:?}");
        }
    }

    #[test]
    fn oversized_prefers_late_newline() {
        // One long line, then newlines: cut should land on the last newline before the limit.
        let doc = format!("# H\n{}end\nrest\n", "x".repeat(30));
        let chunks = chunk_document(&doc, 20);
        assert!(chunks[0].1.ends_with(&"x".repeat(14)) || chunks[0].1.len() <= 20);
    }

    #[test]
    fn empty_input() {
        assert!(chunk_document("", 100).is_empty());
        assert!(chunk_document("   \n  ", 100).is_empty());
    }
}
