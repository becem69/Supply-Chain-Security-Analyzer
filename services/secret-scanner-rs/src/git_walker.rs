use git2::{DiffFormat, Repository};
use std::path::Path;

use crate::entropy::scan_line_for_entropy;
use crate::patterns::{redact, scan_line};

pub struct Finding {
    pub line_number: usize,
    pub rule_id: String,
    pub severity: String,
    pub redacted_match: String,
    pub entropy_score: Option<f64>, // Some(x) only for entropy-based findings
}

pub struct HistoryFinding {
    pub finding: Finding,
    pub file_path: String,
    pub commit_hash: String,
    pub commit_summary: String,
}

pub struct WorkingTreeFinding {
    pub finding: Finding,
    pub file_path: String,
}

/// Runs both detection strategies against a single line and returns
/// normalized findings. Shared by both working-tree and history scanning
/// so the two paths can never drift in behavior.
fn scan_single_line(line: &str, line_number: usize) -> Vec<Finding> {
    let mut findings = Vec::new();

    for m in scan_line(line) {
        findings.push(Finding {
            line_number,
            rule_id: m.rule_id.to_string(),
            severity: m.severity.to_string(),
            redacted_match: redact(&m.matched_text),
            entropy_score: None,
        });
    }

    for m in scan_line_for_entropy(line) {
        findings.push(Finding {
            line_number,
            rule_id: "high-entropy-string".to_string(),
            severity: "medium".to_string(),
            redacted_match: redact(&m.value),
            entropy_score: Some(m.entropy),
        });
    }

    findings
}

/// Scans every text file currently on disk in the working tree.
/// This intentionally does NOT use git at all — it's a plain
/// filesystem walk, so it also works on non-git directories.
pub fn scan_working_tree(repo_path: &Path) -> Result<Vec<WorkingTreeFinding>, std::io::Error> {
    let mut results = Vec::new();
    walk_dir(repo_path, repo_path, &mut results)?;
    Ok(results)
}

fn walk_dir(
    base: &Path,
    dir: &Path,
    results: &mut Vec<WorkingTreeFinding>,
) -> Result<(), std::io::Error> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_name = entry.file_name();
        let file_name_str = file_name.to_string_lossy();

        // Skip common noise directories — not a security control, just
        // avoids wasting time scanning generated/vendored content.
        if file_name_str == ".git" || file_name_str == "node_modules" || file_name_str == "target" {
            continue;
        }

        if path.is_dir() {
            walk_dir(base, &path, results)?;
        } else if path.is_file() {
            // Skip binary/huge files defensively — reading an arbitrary
            // multi-GB file into memory as a String would be a DoS risk
            // against our own scanner on a malicious/oversized repo.
            if let Ok(metadata) = entry.metadata() {
                if metadata.len() > 5 * 1024 * 1024 {
                    continue; // 5MB cap per file
                }
            }

            if let Ok(content) = std::fs::read_to_string(&path) {
                let rel_path = path
                    .strip_prefix(base)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .to_string();

                for (idx, line) in content.lines().enumerate() {
                    for finding in scan_single_line(line, idx + 1) {
                        results.push(WorkingTreeFinding {
                            finding,
                            file_path: rel_path.clone(),
                        });
                    }
                }
            }
            // Non-UTF8 files (binaries) fail read_to_string and are
            // silently skipped — intentional, not an error condition.
        }
    }
    Ok(())
}

/// Walks full commit history, scanning only added lines in each
/// commit's diff. Uses git2's DiffLine::new_lineno() directly, which
/// gives the true line number of each added line in the post-commit
/// file — no manual hunk-header parsing needed, and no risk of the
/// line number drifting from reality.
pub fn scan_history(repo_path: &Path) -> Result<(Vec<HistoryFinding>, usize), git2::Error> {
    let repo = Repository::open(repo_path)?;
    let mut revwalk = repo.revwalk()?;
    revwalk.push_head()?;

    let mut results = Vec::new();
    let mut commit_count = 0;

    for oid_result in revwalk {
        let oid = oid_result?;
        let commit = repo.find_commit(oid)?;
        commit_count += 1;

        let tree = commit.tree()?;
        let parent_tree = if commit.parent_count() > 0 {
            Some(commit.parent(0)?.tree()?)
        } else {
            None
        };

        let diff = repo.diff_tree_to_tree(parent_tree.as_ref(), Some(&tree), None)?;

        // Collect (file_path, line_number, content) for every added
        // line first, since the diff callback can't easily push into
        // `results` directly due to borrow rules around `commit`.
        let mut added_lines: Vec<(String, usize, String)> = Vec::new();

        diff.print(DiffFormat::Patch, |delta, _hunk, line| {
            // Only interested in added lines — a secret still matters
            // forever once committed, even if later removed; the
            // commit that *removed* it isn't itself the leak point.
            if line.origin() != '+' {
                return true;
            }

            let file_path = delta
                .new_file()
                .path()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();

            // new_lineno() is the real, authoritative line number of
            // this added line in the file as it exists in this commit.
            let line_number = match line.new_lineno() {
                Some(n) => n as usize,
                None => return true, // context/removed lines have no new_lineno
            };

            if let Ok(content) = std::str::from_utf8(line.content()) {
                added_lines.push((file_path, line_number, content.trim_end().to_string()));
            }

            true
        })?;

        for (file_path, line_number, content) in added_lines {
            for finding in scan_single_line(&content, line_number) {
                results.push(HistoryFinding {
                    finding,
                    file_path: file_path.clone(),
                    commit_hash: commit.id().to_string(),
                    commit_summary: commit.summary().unwrap_or("").to_string(),
                });
            }
        }
    }

    Ok((results, commit_count))
}
