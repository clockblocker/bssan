#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "bssan/model/churn_types.hpp"

namespace bssan {

struct GitFileChurnStat {
    std::string path;
    int64_t commits = 0;
    double recency_weighted_commits = 0.0;
    int64_t lines_added = 0;
    int64_t lines_deleted = 0;
    int64_t cochange_sum = 0;
};

struct GitChurnLogSummary {
    int64_t commits_analyzed = 0;
    std::map<std::string, GitFileChurnStat> files;
};

struct ChurnOptions {
    std::optional<std::filesystem::path> repo_dir;
    std::optional<std::string> since;
    int max_commits = 500;
    int parallelism_j = 0;  // 0 = auto detect (or fallback 4)
    double half_life_days = 30.0;
    std::optional<double> base_cache_hit_rate;  // optional [0,1] global compiler cache hit rate
    int measure_top = 0;  // optional: measure top N files in isolated sandbox
    int top_n = 20;
    std::string ninja_bin = "ninja";
    std::string git_bin = "git";
    double timeout_s = 120.0;
};

// Parse `git log --format=@@@%ct --numstat` output (pure, testable without git subprocess).
GitChurnLogSummary parse_git_log_numstat(
    std::string_view text,
    int64_t now_epoch_s,
    double half_life_days = 30.0);

// Estimate parallel incremental wall time (ms) via dependency-constrained DAG list scheduling
// over `affected_nodes` with `jobs` workers, using `hist_ms` durations (ms).
// Returns std::nullopt if no affected node has a historical duration.
std::optional<double> estimate_dag_wall_ms(
    const std::set<std::string>& affected_nodes,
    const std::map<std::string, std::set<std::string>>& forward_graph,
    const std::map<std::string, int64_t>& hist_ms,
    int jobs);

// Analyze Git churn joined with Ninja reverse dependency fanout and historical/measured latency.
ChurnReport analyze_git_churn(
    const std::filesystem::path& build_dir,
    const ChurnOptions& opts = {});

std::string format_churn_report(const ChurnReport& rep, bool markdown = false, int top_n = 15);

}  // namespace bssan
