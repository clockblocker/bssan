#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "bssan/model/diff_types.hpp"

namespace bssan {

struct MultiDiffOptions {
    std::vector<std::string> headers_filter;
    std::size_t top_n = 15;
    std::vector<std::string> finding_filter;
};

std::optional<std::string> canonicalize_banned_key(std::string_view raw);

std::vector<std::string> derive_diff_labels(
    const std::vector<std::string>& paths,
    const std::vector<std::string>& explicit_labels,
    std::string& err);

MultiDiffReport compute_multi_diff(
    const std::vector<DiffSnapshotInput>& snapshots,
    const std::vector<std::string>& labels,
    const MultiDiffOptions& opts = {});

std::vector<std::string> evaluate_diff_regressions(
    const MultiDiffReport& diff_data,
    double max_regression_pct = 0.0);

std::string format_multi_diff_report(
    const MultiDiffReport& diff_data,
    bool markdown = false,
    std::size_t top_n = 15);

}  // namespace bssan
