#include "bssan/io/churn_json.hpp"

#include <rfl/Present.hpp>
#include <rfl/json.hpp>

namespace bssan {

namespace detail_churn_io {

template <class T>
using Nullable = rfl::Present<std::optional<T>>;

struct WireChurnFileEntry {
    std::string path;
    std::string kind;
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
    Nullable<double> est_inc_wall_ms;
    Nullable<double> est_inc_cpu_ms;
    double timing_coverage_pct = 0.0;
    Nullable<double> developer_wait_score_ms;
    Nullable<double> recency_developer_wait_ms;
    Nullable<double> total_compiler_cpu_ms;
    std::string evidence_kind;
    Nullable<double> measured_inc_wall_ms;
    Nullable<int64_t> measured_recompiles;
    std::vector<std::string> sample_affected_tus;
};

struct WireChurnReport {
    int schema_version = 1;
    std::string tool;
    std::string subcommand;
    bool ok = true;
    std::string error;
    std::string build_dir;
    std::string repo_dir;
    std::string since;
    int parallelism_j = 4;
    bool is_shallow_clone = false;
    int64_t git_commits_analyzed = 0;
    int64_t total_tus = 0;
    int64_t total_targets = 0;
    double overall_timing_coverage_pct = 0.0;
    std::string evidence_kind;
    std::vector<std::string> notes;
    std::vector<WireChurnFileEntry> ranked_by_developer_wait;
    std::vector<WireChurnFileEntry> ranked_by_compiler_cpu;
    std::vector<WireChurnFileEntry> ranked_by_raw_commits;
};

WireChurnFileEntry to_wire(const ChurnFileEntry& e) {
    WireChurnFileEntry w;
    w.path = e.path;
    w.kind = e.kind;
    w.commits = e.commits;
    w.recency_weighted_commits = e.recency_weighted_commits;
    w.lines_added = e.lines_added;
    w.lines_deleted = e.lines_deleted;
    w.affected_tus = e.affected_tus;
    w.affected_links = e.affected_links;
    w.affected_total_targets = e.affected_total_targets;
    w.total_tus = e.total_tus;
    w.blast_radius_pct = e.blast_radius_pct;
    w.cache_miss_likelihood = e.cache_miss_likelihood;
    w.est_inc_wall_ms = e.est_inc_wall_ms;
    w.est_inc_cpu_ms = e.est_inc_cpu_ms;
    w.timing_coverage_pct = e.timing_coverage_pct;
    w.developer_wait_score_ms = e.developer_wait_score_ms;
    w.recency_developer_wait_ms = e.recency_developer_wait_ms;
    w.total_compiler_cpu_ms = e.total_compiler_cpu_ms;
    w.evidence_kind = e.evidence_kind;
    w.measured_inc_wall_ms = e.measured_inc_wall_ms;
    w.measured_recompiles = e.measured_recompiles;
    w.sample_affected_tus = e.sample_affected_tus;
    return w;
}

}  // namespace detail_churn_io

std::string write_churn_report_json(const ChurnReport& rep, bool pretty) {
    detail_churn_io::WireChurnReport w;
    w.schema_version = rep.schema_version;
    w.tool = rep.tool;
    w.subcommand = rep.subcommand;
    w.ok = rep.ok;
    w.error = rep.error;
    w.build_dir = rep.build_dir;
    w.repo_dir = rep.repo_dir;
    w.since = rep.since;
    w.parallelism_j = rep.parallelism_j;
    w.is_shallow_clone = rep.is_shallow_clone;
    w.git_commits_analyzed = rep.git_commits_analyzed;
    w.total_tus = rep.total_tus;
    w.total_targets = rep.total_targets;
    w.overall_timing_coverage_pct = rep.overall_timing_coverage_pct;
    w.evidence_kind = rep.evidence_kind;
    w.notes = rep.notes;
    for (const auto& e : rep.ranked_by_developer_wait) w.ranked_by_developer_wait.push_back(detail_churn_io::to_wire(e));
    for (const auto& e : rep.ranked_by_compiler_cpu) w.ranked_by_compiler_cpu.push_back(detail_churn_io::to_wire(e));
    for (const auto& e : rep.ranked_by_raw_commits) w.ranked_by_raw_commits.push_back(detail_churn_io::to_wire(e));
    if (pretty) return rfl::json::write(w, rfl::json::pretty);
    return rfl::json::write(w);
}

}  // namespace bssan
