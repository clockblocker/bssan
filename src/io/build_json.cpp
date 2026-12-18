#include "bssan/io/build_json.hpp"

#include <rfl/Omittable.hpp>
#include <rfl/Present.hpp>
#include <rfl/json.hpp>

namespace bssan {

namespace detail_build_io {

template <class T>
using Nullable = rfl::Present<std::optional<T>>;

struct WireDirBucket {
    std::string directory;
    int64_t count = 0;
    int64_t cpu_ms = 0;
    double pct_cpu = 0.0;
    int64_t max_ms = 0;
};

struct WireTgtBucket {
    std::string target;
    int64_t count = 0;
    int64_t cpu_ms = 0;
    double pct_cpu = 0.0;
    int64_t max_ms = 0;
};

struct WireNinjaBuildReport {
    int schema_version = 1;
    std::string tool;
    std::string subcommand;
    std::string label;
    std::string log_path;
    int ninja_log_version = 0;
    int runs_detected = 0;
    int selected_run_index = 0;
    bool all_runs = false;
    Nullable<std::string> filter;
    int64_t tu_count = 0;
    int64_t pch_count = 0;
    int64_t link_count = 0;
    int64_t other_count = 0;
    int64_t total_targets = 0;
    int64_t wall_ms = 0;
    int64_t total_cpu_ms = 0;
    int64_t compile_cpu_ms = 0;
    int64_t pch_cpu_ms = 0;
    int64_t link_cpu_ms = 0;
    int64_t other_cpu_ms = 0;
    double effective_parallelism = 0.0;
    int peak_concurrency = 0;
    int64_t idle_tail_ms = 0;
    double p50_ms = 0.0;
    double p90_ms = 0.0;
    double p99_ms = 0.0;
    Nullable<NinjaMaxTu> max_tu;
    std::vector<NinjaTopTu> top_tus;
    std::vector<WireDirBucket> by_directory;
    std::vector<WireTgtBucket> by_target;
    std::vector<NinjaEvent> events;
    rfl::Omittable<NinjaBuildComparison> comparison;
};

}  // namespace detail_build_io

std::string write_ninja_build_json(const NinjaBuildAnalysis& a,
                                   const NinjaBuildComparison* vs,
                                   bool pretty) {
    detail_build_io::WireNinjaBuildReport w;
    w.schema_version = a.schema_version;
    w.tool = a.tool;
    w.subcommand = a.subcommand;
    w.label = a.label;
    w.log_path = a.log_path;
    w.ninja_log_version = a.ninja_log_version;
    w.runs_detected = a.runs_detected;
    w.selected_run_index = a.selected_run_index;
    w.all_runs = a.all_runs;
    w.filter = a.filter;
    w.tu_count = a.tu_count;
    w.pch_count = a.pch_count;
    w.link_count = a.link_count;
    w.other_count = a.other_count;
    w.total_targets = a.total_targets;
    w.wall_ms = a.wall_ms;
    w.total_cpu_ms = a.total_cpu_ms;
    w.compile_cpu_ms = a.compile_cpu_ms;
    w.pch_cpu_ms = a.pch_cpu_ms;
    w.link_cpu_ms = a.link_cpu_ms;
    w.other_cpu_ms = a.other_cpu_ms;
    w.effective_parallelism = a.effective_parallelism;
    w.peak_concurrency = a.peak_concurrency;
    w.idle_tail_ms = a.idle_tail_ms;
    w.p50_ms = a.p50_ms;
    w.p90_ms = a.p90_ms;
    w.p99_ms = a.p99_ms;
    w.max_tu = a.max_tu;
    w.top_tus = a.top_tus;
    for (const auto& d : a.by_directory) w.by_directory.push_back({d.name, d.count, d.cpu_ms, d.pct_cpu, d.max_ms});
    for (const auto& t : a.by_target) w.by_target.push_back({t.name, t.count, t.cpu_ms, t.pct_cpu, t.max_ms});
    w.events = a.events;
    if (vs) w.comparison = *vs;

    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write(w, flags);
}

}  // namespace bssan
