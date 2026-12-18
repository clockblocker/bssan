#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

struct RebuildPredictedItem {
    std::string output;
    std::string display_name;
    std::string target;
    std::string directory;
    std::string source_rel;
    std::string kind;
    std::vector<std::string> dependency_chain;
    std::optional<int64_t> estimated_ms;
};

struct RebuildPredictedSummary {
    int64_t total_targets = 0;
    int64_t compile_count = 0;
    int64_t pch_count = 0;
    int64_t link_count = 0;
    int64_t other_count = 0;
    std::optional<int64_t> estimated_cpu_ms;
    double estimated_coverage_pct = 100.0;
    std::vector<RebuildPredictedItem> targets;
};

struct RebuildPlannedSummary {
    int64_t step_count = 0;
    std::vector<std::string> explain_outputs;
    std::map<std::string, std::vector<std::string>> explain;
};

struct RebuildActualItem {
    std::string output;
    std::string display_name;
    std::string target;
    std::string directory;
    std::string source_rel;
    std::string kind;
    int64_t start_ms = 0;
    int64_t end_ms = 0;
    int64_t dur_ms = 0;
    int64_t mtime = 0;
    std::string cmd_hash;
    bool in_predicted_fanout = false;
    std::vector<std::string> dependency_chain;
    std::vector<std::string> explain;
};

struct RebuildActualSummary {
    bool ok = false;
    bool timed_out = false;
    int returncode = 0;
    std::string error;
    double wall_ms = 0.0;
    int64_t total_rebuilt = 0;
    int64_t compile_count = 0;
    int64_t pch_count = 0;
    int64_t link_count = 0;
    int64_t other_count = 0;
    int64_t total_cpu_ms = 0;
    int64_t compile_cpu_ms = 0;
    int64_t pch_cpu_ms = 0;
    int64_t link_cpu_ms = 0;
    int64_t other_cpu_ms = 0;
    std::vector<RebuildActualItem> recompiles;
    std::vector<RebuildActualItem> relinks;
    std::vector<RebuildActualItem> pch_rebuilds;
    std::vector<RebuildActualItem> other_rebuilds;
    std::vector<RebuildActualItem> targets;
};

struct RebuildUnexpectedItem {
    std::string output;
    std::string display_name;
    std::string target;
    std::string kind;
    std::optional<int64_t> dur_ms;
    std::vector<std::string> reasons;
    std::vector<std::string> dependency_chain;
    std::vector<std::string> explain;
};

struct RebuildUnpredictedItem {
    std::string output;
    std::string display_name;
    std::string target;
    std::string kind;
    int64_t dur_ms = 0;
    std::vector<std::string> explain;
    std::string reason;
};

struct RebuildSkippedItem {
    std::string output;
    std::string display_name;
    std::string target;
    std::string kind;
    std::string reason;
};

struct RebuildPolicyViolation {
    std::string code;
    int64_t limit = 0;
    int64_t actual = 0;
    std::string message;
};

// Matches Python `bssan rebuild --json` schema.
struct RebuildReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "rebuild";
    bool ok = true;
    std::string error;
    std::string mode;  // "dry_run", "sandbox_copy", "sandbox_cmake_reconfigure", "sandbox_configure_cmd", "in_place_restore"
    bool working_tree_modified = false;
    std::string source_dir;
    std::string build_dir;
    std::vector<std::string> targets;
    std::vector<std::string> edited_files;
    RebuildPredictedSummary predicted;
    std::optional<RebuildPlannedSummary> planned;
    std::optional<RebuildActualSummary> actual;
    std::vector<RebuildUnexpectedItem> unexpected_rebuilds;
    std::vector<RebuildUnpredictedItem> unpredicted_rebuilds;
    std::vector<RebuildSkippedItem> skipped_from_predicted;
    std::vector<RebuildPolicyViolation> policy_violations;
    bool passed = false;
    std::vector<std::string> limitations;
};

}  // namespace bssan
