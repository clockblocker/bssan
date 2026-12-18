#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "bssan/model/report_types.hpp"
#include "bssan/model/runtime_types.hpp"

namespace bssan {

// Parse folded stacks (`a;b;c 42`), `perf report --stdio`, or `perf script` stack output.
RuntimeProfileSummary parse_runtime_profile(std::string_view text, std::string_view source_path);

// Correlate runtime profile symbols with compile-time artifacts (`dup`, `trace`) to classify
// hot (protect inline), warm, and cold (prioritize extraction/outlining) symbols.
std::vector<ColdHotCorrelationRow> correlate_runtime_with_compile(
    const RuntimeProfileSummary& profile,
    const std::vector<ParsedArtifact>& artifacts,
    double hot_threshold_pct = 5.0,
    double cold_threshold_pct = 0.5);

// Statistically evaluate an ABBA runtime benchmark input using `compare_metric_samples`
// (paired ABBA / Welch / Mann-Whitney / min_samples guard) for `bssan report --runtime-ab`.
RuntimeGateSummary evaluate_runtime_ab_gate(
    const RuntimeAbInput& input,
    const StatThresholds& thresholds = {},
    double max_runtime_regression_pct = 2.0);

}  // namespace bssan
