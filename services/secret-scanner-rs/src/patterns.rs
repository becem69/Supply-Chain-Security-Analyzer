use once_cell::sync::Lazy;
use regex::Regex;

/// A single secret-detection rule: a name, the pattern that matches it,
/// and a severity used for prioritization in reports.
pub struct Rule {
    pub id: &'static str,
    pub severity: &'static str,
    pub pattern: Regex,
}

/// Known secret formats. Patterns are deliberately specific (not broad
/// catch-alls) to keep false-positive rate low — a security tool that
/// cries wolf on every base64 string gets its output ignored.
pub static RULES: Lazy<Vec<Rule>> = Lazy::new(|| {
    vec![
        Rule {
            id: "aws-access-key-id",
            severity: "critical",
            pattern: Regex::new(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
        },
        Rule {
            id: "aws-secret-access-key",
            severity: "critical",
            pattern: Regex::new(r#"(?i)aws(.{0,20})?(secret|access)?.{0,20}?['"][0-9a-zA-Z/+]{40}['"]"#).unwrap(),
        },
        Rule {
            id: "github-personal-access-token",
            severity: "critical",
            pattern: Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b").unwrap(),
        },
        Rule {
            id: "slack-token",
            severity: "high",
            pattern: Regex::new(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b").unwrap(),
        },
        Rule {
            id: "generic-private-key",
            severity: "critical",
            pattern: Regex::new(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----").unwrap(),
        },
        Rule {
            id: "google-api-key",
            severity: "high",
            pattern: Regex::new(r"\bAIza[0-9A-Za-z\-_]{35}\b").unwrap(),
        },
        Rule {
            id: "stripe-api-key",
            severity: "critical",
            pattern: Regex::new(r"\b(sk|rk)_(live|test)_[0-9a-zA-Z]{24,}\b").unwrap(),
        },
        Rule {
            id: "generic-bearer-token",
            severity: "medium",
            pattern: Regex::new(r#"(?i)bearer\s+[a-z0-9\-_.=]{20,}"#).unwrap(),
        },
        Rule {
            id: "hardcoded-password-assignment",
            severity: "medium",
            pattern: Regex::new(r#"(?i)(password|passwd|pwd)\s*[:=]\s*['"][^'"\s]{6,}['"]"#).unwrap(),
        },
        Rule {
            id: "jwt-token",
            severity: "medium",
            pattern: Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b").unwrap(),
        },
    ]
});

/// A single match found by pattern scanning within one line of content.
pub struct PatternMatch {
    pub rule_id: &'static str,
    pub severity: &'static str,
    pub matched_text: String,
}

/// Runs every known rule against a single line and returns all matches.
/// Operating line-by-line (not whole-file regex) keeps line numbers
/// trivial to compute and avoids catastrophic backtracking risk on
/// very large single-file blobs.
pub fn scan_line(line: &str) -> Vec<PatternMatch> {
    let mut matches = Vec::new();
    for rule in RULES.iter() {
        if let Some(m) = rule.pattern.find(line) {
            matches.push(PatternMatch {
                rule_id: rule.id,
                severity: rule.severity,
                matched_text: m.as_str().to_string(),
            });
        }
    }
    matches
}

/// Masks a matched secret for safe display: keeps a small prefix/suffix
/// for identification purposes, replaces the rest with asterisks. Never
/// return the raw matched text anywhere in output.
pub fn redact(secret: &str) -> String {
    let len = secret.chars().count();
    if len <= 8 {
        return "*".repeat(len);
    }
    let prefix: String = secret.chars().take(4).collect();
    let suffix: String = secret.chars().skip(len - 4).collect();
    format!("{}{}{}", prefix, "*".repeat(len - 8), suffix)
}
