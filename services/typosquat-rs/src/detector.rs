use strsim::{levenshtein, jaro_winkler};
use unicode_normalization::UnicodeNormalization;

use crate::popular_packages::POPULAR_PACKAGES;

#[derive(Debug, Clone)]
pub struct Finding {
    pub suspected_target: String,
    pub reason: String,
    pub similarity_score: f64,
}

/// Analyzes a single package name against the known-popular list and
/// returns every suspicious match found, across all detection strategies.
pub fn analyze(package_name: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let normalized = normalize_for_comparison(package_name);

    for &popular in POPULAR_PACKAGES {
        if popular == package_name {
            continue; // exact match to a known-good package, not suspicious
        }

        // 1. Levenshtein edit distance — catches single-character typos
        // ("expres", "expresss", "expresa").
        let edit_distance = levenshtein(package_name, popular);
        if edit_distance > 0 && edit_distance <= max_allowed_distance(popular.len()) {
            findings.push(Finding {
                suspected_target: popular.to_string(),
                reason: "levenshtein".to_string(),
                similarity_score: 1.0 - (edit_distance as f64 / popular.len().max(1) as f64),
            });
            continue; // one finding per target is enough; avoid noisy duplicates
        }

        // 2. Phonetic / fuzzy similarity via Jaro-Winkler — catches
        // near-misses Levenshtein alone might score too low
        // (e.g. "loadash" vs "lodash").
        let jw_score = jaro_winkler(package_name, popular);
        if jw_score > 0.92 && package_name != popular {
            findings.push(Finding {
                suspected_target: popular.to_string(),
                reason: "phonetic".to_string(),
                similarity_score: jw_score,
            });
            continue;
        }

        // 3. Homograph detection — normalize both strings (fold
        // known-confusable characters to a canonical form) and compare.
        let popular_normalized = normalize_for_comparison(popular);
        if normalized == popular_normalized && package_name != popular {
            findings.push(Finding {
                suspected_target: popular.to_string(),
                reason: "homograph".to_string(),
                similarity_score: 1.0,
            });
        }
    }

    findings
}

/// Scales the allowed edit distance with target length — a 1-character
/// difference on a 4-letter package name ("axios" -> "axos") is far more
/// suspicious than the same distance on a 15-letter name.
fn max_allowed_distance(target_len: usize) -> usize {
    match target_len {
        0..=4 => 1,
        5..=8 => 2,
        _ => 3,
    }
}

/// Folds visually-confusable characters to a canonical form (NFC
/// normalization plus manual homoglyph substitution) so that "expreSS"
/// vs "expre0s" style tricks are comparable.
fn normalize_for_comparison(s: &str) -> String {
    let nfc: String = s.nfc().collect();
    nfc.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '5' => 's',
            '3' => 'e',
            _ => c,
        })
        .collect::<String>()
        .to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_levenshtein_typo() {
        let findings = analyze("expres");
        assert!(findings.iter().any(|f| f.suspected_target == "express" && f.reason == "levenshtein"));
    }

    #[test]
    fn detects_homograph_zero_for_o() {
        let findings = analyze("l0dash");
        assert!(findings.iter().any(|f| f.suspected_target == "lodash"));
    }

    #[test]
    fn exact_match_is_not_suspicious() {
        let findings = analyze("express");
        assert!(findings.is_empty());
    }

    #[test]
    fn unrelated_name_has_no_findings() {
        let findings = analyze("my-completely-unrelated-internal-package");
        assert!(findings.is_empty());
    }
}
