#pragma once

#include <regex>
#include <string>
#include <vector>

namespace cicd_rules {

struct Rule {
    std::string id;
    std::string severity;
    std::string description;
    std::regex pattern;
};

// GitHub Actions-specific suspicious patterns in `run:` step content.
// Patterns are deliberately specific to keep false-positive rate low —
// the same design principle used in the Rust secret scanner.
inline const std::vector<Rule>& run_step_rules() {
    static const std::vector<Rule> rules = {
        {
            "curl-pipe-to-shell",
            "high",
            "Downloads and executes a remote script directly (curl|bash pattern) — code integrity depends entirely on the remote host",
            std::regex(R"((curl|wget)\s+[^\|]*\|\s*(bash|sh|zsh))", std::regex::icase)
        },
        {
            "base64-decode-execute",
            "critical",
            "Decodes and executes base64-encoded content — a common obfuscation technique for hiding malicious commands from casual review",
            std::regex(R"(base64\s+(-d|--decode)[^\|]*\|\s*(bash|sh))", std::regex::icase)
        },
        {
            "reverse-shell-pattern",
            "critical",
            "Contains a pattern consistent with a reverse shell (network socket redirected to a shell)",
            std::regex(R"((/dev/tcp/|nc\s+-e\s|bash\s+-i\s+>&\s*/dev/tcp))", std::regex::icase)
        },
        {
            "curl-exfiltration",
            "high",
            "Sends data to an external endpoint via curl/wget within a workflow step — potential secret exfiltration if combined with access to secrets context",
            std::regex(R"((curl|wget)\s+.*(-d|--data|-X\s*POST))", std::regex::icase)
        },
    };
    return rules;
}

} // namespace cicd_rules
