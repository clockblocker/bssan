#pragma once

#include <optional>
#include <string>
#include <vector>

#include "bssan/model/report_types.hpp"

namespace bssan {

struct RegressionReportOptions {
    std::optional<std::string> base_variant;
    std::optional<std::string> cand_variant;
    std::optional<std::string> compiler;
    std::string objective = "balanced";  // "balanced", "wall", "size"
    StatThresholds thresholds;
    bool require_improvement = false;
    bool forbid_unexpected_rebuilds = true;
    bool allow_inconclusive = false;
    int top_recommendations = 8;
    std::optional<RuntimeAbInput> runtime_ab;
    double max_runtime_regression_pct = 2.0;
};

// Build versioned machine-readable regression report (`schema_version = 1`, `report_schema_version = "1.0"`).
// Exit codes encoded in `decision.exit_code`: 0=pass/improve, 1=regress, 2=error, 3=inconclusive.
RegressionReport build_regression_report(
    const std::vector<ParsedArtifact>& matrix_inputs,
    const ParsedArtifact* rebuild_input = nullptr,
    const ParsedArtifact* dup_input = nullptr,
    const ParsedArtifact* trace_input = nullptr,
    const ParsedArtifact* diff_input = nullptr,
    const std::vector<ParsedArtifact>& extra_artifacts = {},
    const std::vector<ReportError>& initial_errors = {},
    const RegressionReportOptions& opts = {});

// Format human-readable or Markdown summary of a RegressionReport.
std::string format_regression_report(const RegressionReport& report, bool markdown = false);

}  // namespace bssan
