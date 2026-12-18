#pragma once

#include <optional>
#include <string>
#include <vector>

#include "bssan/model/report_types.hpp"

namespace bssan {

struct RecommendOptions {
    std::optional<std::string> base_variant;
    std::optional<std::string> cand_variant;
    std::optional<std::string> compiler;
    StatThresholds thresholds;
    int top_n = 10;
    std::optional<RuntimeProfileSummary> runtime_profile;
    double hot_threshold_pct = 5.0;
    double cold_threshold_pct = 0.5;
};

// Generate ranked evidence-backed recommendations from any mix of parsed BSSan artifacts.
AdviseReport generate_recommendations(
    const std::vector<ParsedArtifact>& artifacts,
    const MatrixConfidenceReport* precomputed_matrix = nullptr,
    const RecommendOptions& opts = {});

// Format human-readable or Markdown recommendations report.
std::string format_recommendations_report(const AdviseReport& report, bool markdown = false);

}  // namespace bssan
