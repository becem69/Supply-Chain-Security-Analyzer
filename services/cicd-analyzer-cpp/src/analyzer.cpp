#include "analyzer.h"
#include "rules.h"

#include <ryml.hpp>
#include <ryml_std.hpp>

#include <filesystem>
#include <fstream>
#include <sstream>
#include <iostream>

namespace fs = std::filesystem;

namespace cicd_analyzer {

namespace {

// Reads a file's full contents. Returns empty string (not an error) on
// failure — a single unreadable workflow file shouldn't abort the scan.
std::string read_file(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        return "";
    }
    std::ostringstream ss;
    ss << file.rdbuf();
    return ss.str();
}

// Checks a single "run:" step's shell content against every known rule
// and appends any matches to results.
void check_run_content(const std::string& content,
                        const std::string& file_path,
                        std::vector<Finding>& results) {
    for (const auto& rule : cicd_rules::run_step_rules()) {
        if (std::regex_search(content, rule.pattern)) {
            results.push_back(Finding{
                file_path,
                rule.id,
                rule.severity,
                rule.description,
                0 // line_hint: not tracked at this stage — YAML step
                  // content doesn't map cleanly back to source line
                  // numbers without additional bookkeeping during parse
            });
        }
    }
}

// Checks whether a third-party action reference ("uses: owner/repo@ref")
// is pinned to a mutable ref (branch/tag name) rather than a full commit
// SHA. Mutable refs are a supply-chain risk: the action's code can
// change without the workflow file itself changing.
void check_action_pinning(const std::string& uses_value,
                           const std::string& file_path,
                           std::vector<Finding>& results) {
    auto at_pos = uses_value.find('@');
    if (at_pos == std::string::npos) {
        return; // local action reference, not a remote "owner/repo@ref"
    }
    std::string ref = uses_value.substr(at_pos + 1);

    // A full git commit SHA is 40 hex characters. Anything shorter or
    // containing non-hex characters is a mutable tag/branch reference.
    bool is_full_sha = ref.size() == 40 &&
        std::all_of(ref.begin(), ref.end(), [](unsigned char c) {
            return std::isxdigit(c);
        });

    if (!is_full_sha) {
        results.push_back(Finding{
            file_path,
            "unpinned-action-reference",
            "medium",
            "Third-party action '" + uses_value + "' is pinned to a mutable ref ('" + ref +
                "') rather than a full commit SHA — the action's behavior can change without this workflow file changing",
            0
        });
    }
}

// Checks for the well-known pull_request_target + PR-head-checkout
// vulnerability pattern: pull_request_target grants access to repo
// secrets, and if the workflow also checks out the PR's own (attacker-
// controlled) code and runs it, that's a secrets-exfiltration path.
void check_pull_request_target_risk(ryml::ConstNodeRef root,
                                     const std::string& file_path,
                                     std::vector<Finding>& results) {
    if (!root.has_child("on")) {
        return;
    }
    auto on_node = root["on"];

    bool uses_pr_target = false;
    if (on_node.is_map() && on_node.has_child("pull_request_target")) {
        uses_pr_target = true;
    } else if (on_node.is_seq()) {
        for (const auto& item : on_node.children()) {
            if (item.has_val() && item.val() == "pull_request_target") {
                uses_pr_target = true;
            }
        }
    } else if (on_node.has_val() && on_node.val() == "pull_request_target") {
        uses_pr_target = true;
    }

    if (!uses_pr_target) {
        return;
    }

    // Heuristic: does any checkout step reference the PR head ref?
    // This is intentionally a broad string search across the raw
    // structure rather than a precise AST walk, since workflow
    // structure (jobs -> steps -> with -> ref) varies quite a bit.
    std::ostringstream dump;
    dump << root;
    std::string full_text = dump.str();

    if (full_text.find("github.event.pull_request.head") != std::string::npos) {
        results.push_back(Finding{
            file_path,
            "pull-request-target-with-head-checkout",
            "critical",
            "Workflow triggers on 'pull_request_target' (which grants access to repository secrets) and appears to check out the pull request's own head ref — this allows a malicious PR to execute arbitrary code with access to secrets",
            0
        });
    }
}

// Recursively walks a YAML node looking for "run:" scalar values
// (shell script content in GitHub Actions steps) and "uses:" values
// (action references), applying the relevant checks to each.
void walk_node(ryml::ConstNodeRef node,
               const std::string& file_path,
               std::vector<Finding>& results) {
    if (node.is_map()) {
        for (const auto& child : node.children()) {
            if (child.has_key()) {
                std::string key(child.key().str, child.key().len);
                if (key == "run" && child.has_val()) {
                    std::string content(child.val().str, child.val().len);
                    check_run_content(content, file_path, results);
                } else if (key == "uses" && child.has_val()) {
                    std::string value(child.val().str, child.val().len);
                    check_action_pinning(value, file_path, results);
                }
            }
            walk_node(child, file_path, results);
        }
    } else if (node.is_seq()) {
        for (const auto& child : node.children()) {
            walk_node(child, file_path, results);
        }
    }
}

bool is_workflow_file(const fs::path& path) {
    auto ext = path.extension().string();
    return ext == ".yml" || ext == ".yaml";
}

} // namespace

AnalyzeResult analyze_repo(const std::string& repo_path) {
    AnalyzeResult result;

    fs::path workflows_dir = fs::path(repo_path) / ".github" / "workflows";
    if (!fs::exists(workflows_dir) || !fs::is_directory(workflows_dir)) {
        return result; // no GitHub Actions workflows present — not an error
    }

    for (const auto& entry : fs::directory_iterator(workflows_dir)) {
        if (!entry.is_regular_file() || !is_workflow_file(entry.path())) {
            continue;
        }

        std::string content = read_file(entry.path());
        if (content.empty()) {
            continue;
        }

        // Defensive cap: skip pathologically large workflow files
        // rather than risk excessive parse time on malicious/huge input.
        if (content.size() > 2 * 1024 * 1024) {
            continue;
        }

        std::string rel_path = fs::relative(entry.path(), repo_path).string();

        try {
            ryml::Tree tree = ryml::parse_in_arena(ryml::to_csubstr(content));
            ryml::ConstNodeRef root = tree.crootref();

            walk_node(root, rel_path, result.findings);
            check_pull_request_target_risk(root, rel_path, result.findings);

            result.workflows_scanned++;
        } catch (const std::exception& e) {
            // Malformed YAML shouldn't crash the whole scan — report
            // and move to the next file.
            std::cerr << "warning: failed to parse " << rel_path << ": " << e.what() << "\n";
        }
    }

    return result;
}

} // namespace cicd_analyzer
