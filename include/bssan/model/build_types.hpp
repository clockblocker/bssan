#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

struct NinjaEvent {
    std::string output;
    std::string display_name;
    std::string source_rel;
    std::string target;
    std::string directory;
    std::string kind;  // "compile", "pch", "link", "other"
    int64_t start_ms = 0;
    int64_t end_ms = 0;
    int64_t dur_ms = 0;
    int64_t rel_start_ms = 0;
    int64_t rel_end_ms = 0;
    int64_t mtime = 0;
    std::string cmd_hash;
    int lane = 0;
};

struct NinjaMaxTu {
    std::string display_name;
    std::string source_rel;
    std::string output;
    std::string target;
    std::string directory;
    std::string kind;
    int64_t dur_ms = 0;
    int64_t rel_start_ms = 0;
    int64_t rel_end_ms = 0;
    int lane = 0;
};

struct NinjaTopTu {
    std::string display_name;
    std::string source_rel;
    std::string output;
    std::string target;
    std::string directory;
    std::string kind;
    int64_t dur_ms = 0;
    double pct_total_cpu = 0.0;
    double pct_compile_cpu = 0.0;
    int64_t rel_start_ms = 0;
    int64_t rel_end_ms = 0;
    int lane = 0;
};

struct NinjaGroupBucket {
    std::string name;  // directory or target
    int64_t count = 0;
    int64_t cpu_ms = 0;
    double pct_cpu = 0.0;
    int64_t max_ms = 0;
};

struct NinjaBuildAnalysis {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "build";
    bool ok = false;
    std::string error;
    std::string label;
    std::string log_path;
    int ninja_log_version = 0;
    int runs_detected = 0;
    int selected_run_index = 0;
    bool all_runs = false;
    std::optional<std::string> filter;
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
    std::optional<NinjaMaxTu> max_tu;
    std::vector<NinjaTopTu> top_tus;
    std::vector<NinjaGroupBucket> by_directory;
    std::vector<NinjaGroupBucket> by_target;
    std::vector<NinjaEvent> events;
};

struct NinjaTuDelta {
    std::string display_name;
    std::string source_rel;
    std::string kind;
    int64_t before_ms = 0;
    int64_t after_ms = 0;
    int64_t delta_ms = 0;
    std::optional<double> delta_pct;
};

struct NinjaBuildComparison {
    std::string before_label;
    std::string after_label;
    int64_t before_wall_ms = 0;
    int64_t after_wall_ms = 0;
    int64_t delta_wall_ms = 0;
    std::optional<double> delta_wall_pct;
    int64_t before_total_cpu_ms = 0;
    int64_t after_total_cpu_ms = 0;
    int64_t delta_total_cpu_ms = 0;
    std::optional<double> delta_total_cpu_pct;
    int64_t before_compile_cpu_ms = 0;
    int64_t after_compile_cpu_ms = 0;
    int64_t delta_compile_cpu_ms = 0;
    std::optional<double> delta_compile_cpu_pct;
    std::vector<NinjaTuDelta> slowest_regressions;
    std::vector<NinjaTuDelta> biggest_wins;
    std::vector<std::string> added_tus;
    std::vector<std::string> removed_tus;
};

}  // namespace bssan
