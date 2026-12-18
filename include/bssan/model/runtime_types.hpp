#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

struct RuntimeProfileSymbol {
    std::string symbol;
    std::string family;
    double self_samples = 0.0;
    double inclusive_samples = 0.0;
    double self_pct = 0.0;
    double inclusive_pct = 0.0;
};

struct RuntimeProfileSummary {
    std::string source_path;
    std::string format;  // "folded", "perf_report", "perf_script"
    double total_samples = 0.0;
    std::vector<RuntimeProfileSymbol> symbols;
};

struct ColdHotCorrelationRow {
    std::string symbol;
    std::string family;
    std::string classification;  // "hot", "warm", "cold"
    double runtime_self_pct = 0.0;
    double runtime_inclusive_pct = 0.0;
    std::optional<double> compile_ms;
    std::optional<int64_t> elf_bytes;
    std::string recommendation_action;  // "extract_cold_code", "protect_hot_inline", "monitor"
    double score = 0.0;
};

struct RuntimeAbBenchmarkInput {
    std::string name = "benchmark";
    std::string unit = "ns";
    bool higher_is_better = false;
    bool paired = true;
    std::vector<double> base_samples;
    std::vector<double> cand_samples;
};

struct RuntimeAbInput {
    std::string source_path;
    std::string unit = "ns";
    bool higher_is_better = false;
    bool paired = true;
    std::vector<RuntimeAbBenchmarkInput> benchmarks;
};

struct RuntimeBenchmarkGateResult {
    std::string name;
    std::string unit = "ns";
    bool higher_is_better = false;
    int n_base = 0;
    int n_cand = 0;
    std::optional<double> base_median;
    std::optional<double> cand_median;
    std::optional<double> delta_median_pct;  // positive = slower when !higher_is_better
    std::string classification;
    std::string sub_status;
    std::string confidence;
    bool regressed = false;
    bool inconclusive = false;
};

struct RuntimeGateSummary {
    std::string source_path;
    bool passed = true;
    bool has_regression = false;
    bool has_inconclusive = false;
    double max_regression_pct = 2.0;
    std::vector<RuntimeBenchmarkGateResult> benchmarks;
};

}  // namespace bssan
