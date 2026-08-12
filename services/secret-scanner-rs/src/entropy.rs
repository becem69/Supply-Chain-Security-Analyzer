/// Computes Shannon entropy (bits per character) of a string. Random
/// secrets (API keys, tokens) tend to have high entropy; English
/// prose, code identifiers, and config keys tend to have low entropy.
/// This is a heuristic, not a certainty — it's meant to catch secrets
/// that don't match any known pattern rule, at the cost of some
/// false positives on things like hashes or minified code.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }

    let mut counts = std::collections::HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0u32) += 1;
    }

    let len = s.chars().count() as f64;
    counts
        .values()
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// A candidate high-entropy string flagged for review.
pub struct EntropyMatch {
    pub value: String,
    pub entropy: f64,
}

/// Scans a line for quoted string literals that look like they could be
/// secrets: long enough, high enough entropy, and assigned to a
/// suspicious-sounding variable name nearby (key, token, secret, etc.)
/// to reduce false positives from things like long English sentences
/// or lorem-ipsum test fixtures.
pub fn scan_line_for_entropy(line: &str) -> Vec<EntropyMatch> {
    const MIN_LENGTH: usize = 20;
    const ENTROPY_THRESHOLD: f64 = 4.0; // bits/char; random base64/hex clears this easily

    let suspicious_context = line.to_lowercase();
    let has_suspicious_keyword = ["key", "token", "secret", "password", "api", "auth", "credential"]
        .iter()
        .any(|kw| suspicious_context.contains(kw));

    if !has_suspicious_keyword {
        return Vec::new(); // require contextual signal to keep noise down
    }

    let mut matches = Vec::new();
    for quoted in extract_quoted_strings(line) {
        if quoted.len() < MIN_LENGTH {
            continue;
        }
        let entropy = shannon_entropy(&quoted);
        if entropy >= ENTROPY_THRESHOLD {
            matches.push(EntropyMatch { value: quoted, entropy });
        }
    }
    matches
}

/// Extracts substrings between single or double quotes.
fn extract_quoted_strings(line: &str) -> Vec<String> {
    let mut results = Vec::new();
    for quote_char in ['"', '\''] {
        let parts: Vec<&str> = line.split(quote_char).collect();
        // Odd-indexed parts (1, 3, 5...) are inside quotes when split on the delimiter.
        let mut i = 1;
        while i < parts.len() {
            results.push(parts[i].to_string());
            i += 2;
        }
    }
    results
}
