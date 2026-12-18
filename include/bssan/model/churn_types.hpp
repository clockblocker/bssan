#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

struct ChurnFileEntry {
    std::string path;
    std::string kind;  // "header", "source", "build", "other"
    int64_t commits = 0;
    double recency_weighted_commits = 0.0;
    int64_t lines_added = 0;
    int64_t lines_deleted = 0;
    int64_t affected_tus = 0;
    int64_t affected_links = 0;
    int64_t affected_total_targets = 0;
    int64_t total_tus = 0;
    double blast_radius_pct = 0.0;
    double cache_miss_likelihood = 1.0;
    std::optional<double> est_inc_wall_ms;
    std::optional<double> est_inc_cpu_ms;
    double timing_coverage_pct = 0.0;
    std::optional<double> developer_wait_score_ms;
    std::optional<double> recency_developer_wait_ms;
    std::optional<double> total_compiler_cpu_ms;
    std::string evidence_kind = "estimated_from_ninja_log";
    std::optional<double> measured_inc_wall_ms;
    std::optional<int64_t> measured_recompiles;
    std::vector<std::string> sample_affected_tus;
};

struct ChurnReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "churn";
    bool ok = true;
    std::string error;
    std::string build_dir;
    std::string repo_dir;
    std::string since = "all";
    int parallelism_j = 4;
    bool is_shallow_clone = false;
    int64_t git_commits_analyzed = 0;
    int64_t total_tus = 0;
    int64_t total_targets = 0;
    double overall_timing_coverage_pct = 0.0;
    std::string evidence_kind = "estimated_from_ninja_log";
    std::vector<std::string> notes;
    std::vector<ChurnFileEntry> ranked_by_developer_wait;
    std::vector<ChurnFileEntry> ranked_by_compiler_cpu;
    std::vector<ChurnFileEntry> ranked_by_raw_commits;
};

}  // namespace bssan
