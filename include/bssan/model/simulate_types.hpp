#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

struct SimCriticalNode {
    std::string output;
    std::string display_name;
    std::string kind;
    double start_ms = 0.0;
    double end_ms = 0.0;
    double dur_ms = 0.0;
    double slack_ms = 0.0;
    bool on_critical_path = false;
};

struct SimScenarioResult {
    std::string name;
    std::string evidence_kind = "estimated_simulation";
    int parallelism_j = 4;
    double wall_ms = 0.0;
    double total_cpu_ms = 0.0;
    double delta_wall_ms = 0.0;
    double delta_wall_pct = 0.0;
    double delta_cpu_ms = 0.0;
    double effective_parallelism = 0.0;
    std::vector<std::string> critical_path;
    std::vector<std::string> assumptions;
};

struct SimValidationResult {
    std::string actual_build_dir;
    double predicted_wall_ms = 0.0;
    double actual_wall_ms = 0.0;
    double error_ms = 0.0;
    double error_pct = 0.0;
};

struct SimulateReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "simulate";
    bool ok = true;
    std::string error;
    std::string evidence_kind = "estimated_simulation";
    std::string build_dir;
    int parallelism_j = 4;
    int64_t total_nodes = 0;
    double timing_coverage_pct = 0.0;
    SimScenarioResult baseline;
    std::vector<SimCriticalNode> critical_path_nodes;
    std::vector<SimScenarioResult> scenarios;
    std::optional<SimValidationResult> validation;
    std::vector<std::string> assumptions;
};

}  // namespace bssan
