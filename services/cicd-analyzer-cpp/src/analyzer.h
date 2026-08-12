#pragma once

#include <string>
#include <vector>

namespace cicd_analyzer {

struct Finding {
    std::string file_path;
    std::string rule_id;
    std::string severity;
    std::string description;
    int line_hint = 0;
};

struct AnalyzeResult {
    std::vector<Finding> findings;
    int workflows_scanned = 0;
};

// Walks repo_path looking for GitHub Actions workflow files
// (.github/workflows/*.yml, *.yaml) and analyzes each one.
AnalyzeResult analyze_repo(const std::string& repo_path);

} // namespace cicd_analyzer
