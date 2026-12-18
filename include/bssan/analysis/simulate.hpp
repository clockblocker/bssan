#pragma once

#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "bssan/model/simulate_types.hpp"

namespace bssan {

struct SimDagOutput {
    double wall_ms = 0.0;
    double total_cpu_ms = 0.0;
    double effective_parallelism = 0.0;
    std::vector<SimCriticalNode> nodes;
    std::vector<std::string> critical_path;
};

struct SplitTuScenarioSpec {
    std::string target_match;  // output or substring (empty = auto-pick longest-pole compile TU)
    int shards_k = 2;
    double parse_overhead_ms = 200.0;
};

struct PchScenarioSpec {
    double pch_build_ms = 1200.0;
    double per_tu_savings_ms = 350.0;
    double min_tu_dur_ms = 400.0;
};

struct HeaderExtractScenarioSpec {
    std::string header_path;
    double per_tu_savings_ms = 250.0;
};

struct SimulateOptions {
    int parallelism_j = 0;  // 0 = auto
    std::vector<SplitTuScenarioSpec> split_specs;
    std::optional<PchScenarioSpec> pch_spec;
    std::optional<HeaderExtractScenarioSpec> header_extract_spec;
    std::optional<std::filesystem::path> validate_against_build_dir;
    std::string ninja_bin = "ninja";
    double timeout_s = 120.0;
};

// Pure P-worker DAG list scheduler computing makespan, critical path, and slack per node.
SimDagOutput simulate_dag_schedule(
    const std::set<std::string>& nodes,
    const std::map<std::string, std::set<std::string>>& forward_graph,
    const std::map<std::string, double>& dur_ms,
    int jobs);

// Model splitting a long-pole TU of duration D into k parallel TUs of duration (D/k + parse_overhead_ms).
SimScenarioResult simulate_split_tu_whatif(
    const std::set<std::string>& nodes,
    const std::map<std::string, std::set<std::string>>& forward_graph,
    const std::map<std::string, double>& dur_ms,
    int jobs,
    const SimDagOutput& baseline,
    const SplitTuScenarioSpec& spec);

// Model introducing a shared PCH node feeding all eligible compile TUs.
SimScenarioResult simulate_pch_whatif(
    const std::set<std::string>& nodes,
    const std::map<std::string, std::set<std::string>>& forward_graph,
    const std::map<std::string, double>& dur_ms,
    int jobs,
    const SimDagOutput& baseline,
    const PchScenarioSpec& spec);

// Model extracting/decoupling a header across a known set of affected compile nodes.
SimScenarioResult simulate_header_extract_whatif(
    const std::set<std::string>& nodes,
    const std::map<std::string, std::set<std::string>>& forward_graph,
    const std::map<std::string, double>& dur_ms,
    int jobs,
    const SimDagOutput& baseline,
    const std::string& header_label,
    const std::set<std::string>& affected_nodes,
    double per_tu_savings_ms);

// Full build-dir critical-path simulation & optional A/B validation.
SimulateReport analyze_ninja_simulation(
    const std::filesystem::path& build_dir,
    const SimulateOptions& opts = {});

std::string format_simulate_report(const SimulateReport& rep, bool markdown = false);

}  // namespace bssan
