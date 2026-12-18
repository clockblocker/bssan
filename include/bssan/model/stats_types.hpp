#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

// =============================================================================
// Input DTOs for `bssan matrix` JSON reports (e.g. lib-l1-ab.json)
// =============================================================================

struct MatrixVariant {
    std::string label;
    std::optional<std::string> spec;
    std::optional<std::string> rev;
    std::optional<std::string> backend;
};

struct MatrixRow {
    std::string tu;
    std::string variant;
    std::string compiler;
    bool ok = false;
    std::optional<bool> timed_out;
    std::optional<std::string> status;
    std::optional<std::string> error;
    std::optional<double> wall_s;
    std::optional<double> user_s;
    std::optional<double> sys_s;
    std::optional<double> rss_mb;
    std::optional<int64_t> obj_bytes;
    std::optional<std::string> strip_tool;
    std::optional<int64_t> stripped_obj_bytes;
    std::optional<std::map<std::string, int64_t>> sections;
    std::optional<int64_t> text_bytes;
    std::optional<int64_t> strtab_bytes;
    std::optional<int64_t> debug_bytes;
    std::optional<int64_t> ast_alloc_bytes;
    std::optional<int64_t> class_tpl_specs;
    std::optional<int64_t> template_spec_types;
    std::optional<int64_t> subst_tpl_parm_types;
    std::optional<int64_t> max_cfg_blocks;
    std::optional<int64_t> max_instantiation_depth;
    std::optional<double> fe_ms;
    std::optional<double> be_ms;
    std::optional<double> exec_ms;
    std::optional<int> rounds;
    std::optional<std::vector<double>> wall_samples_s;
    std::optional<std::vector<double>> rss_samples_mb;
};

struct MatrixReport {
    std::optional<int> schema_version;
    std::optional<std::string> tool;
    std::optional<std::string> subcommand;
    std::optional<bool> preflight_failed;
    std::vector<MatrixVariant> variants;
    std::vector<std::string> compilers;
    std::vector<std::string> tus;
    std::optional<int> rounds;
    std::optional<std::string> cache_state;
    std::optional<std::string> host_telemetry_mode;
    std::vector<MatrixRow> rows;
};

// =============================================================================
// Statistical Confidence & Cross-Run Replication DTOs (matching stats.py)
// =============================================================================

struct StatThresholds {
    int min_samples = 5;
    double alpha = 0.05;
    double practical_wall_pct = 2.0;
    double practical_size_pct = 1.0;
    double practical_rss_pct = 3.0;
    double max_wall_regression_pct = 2.0;
    double max_size_regression_pct = 1.0;
    double max_rss_regression_pct = 5.0;
    double max_cv_pct = 5.0;
    double max_baseline_drift_pct = 5.0;
    double max_rerun_discrepancy_pct = 3.0;
};

struct SampleSummary {
    int n = 0;
    std::vector<double> samples;
    std::optional<double> median;
    std::optional<double> mean;
    std::optional<double> sd;
    std::optional<double> mad;
    std::optional<double> iqr;
    std::optional<double> cv_pct;
    std::optional<double> min;
    std::optional<double> max;
    std::optional<double> spread_pct;
    bool monotonic_drift = false;
};

struct EffectSizes {
    std::optional<double> hodges_lehmann;
    std::optional<double> hodges_lehmann_pct;
    std::optional<double> cliffs_delta;
    std::optional<double> hedges_g;
    std::optional<bool> ranges_overlap;
};

struct WelchTestResult {
    std::optional<double> t_stat;
    std::optional<bool> zero_variance;
    std::optional<double> df;
    std::optional<double> p_value;
    std::optional<double> ci_low;
    std::optional<double> ci_high;
    std::optional<double> ci_low_pct;
    std::optional<double> ci_high_pct;
};

struct MannWhitneyResult {
    std::optional<double> u_stat;
    std::optional<double> p_value;
    std::string method = "unavailable";
    std::optional<double> min_achievable_p;
};

struct PairedTestResult {
    int n_pairs = 0;
    std::optional<double> t_stat;
    std::optional<bool> zero_variance;
    std::optional<int> df;
    std::optional<double> p_value;
    std::optional<double> perm_p_value;
    std::optional<double> perm_min_achievable_p;
    std::optional<double> ci_low;
    std::optional<double> ci_high;
    std::optional<double> ci_low_pct;
    std::optional<double> ci_high_pct;
};

struct StochasticPerRunSummary {
    int run_index = 0;
    int n_base = 0;
    int n_cand = 0;
    std::optional<double> base_median;
    std::optional<double> cand_median;
    std::optional<double> delta_median_pct;
    std::optional<double> noise_floor_pct;
    std::string classification;
    std::string sub_status;
    std::vector<double> base_samples;
    std::vector<double> cand_samples;
};

struct StochasticCrossRun {
    int run_count = 0;
    bool replicated = false;
    bool vanished_gain = false;
    bool vanished_regression = false;
    bool inconsistent_runs = false;
    std::optional<double> baseline_drift_pct;
    std::optional<double> delta_discrepancy_pct;
    std::optional<double> mean_run_delta_pct;
    std::optional<double> normalized_pooled_delta_pct;
    std::optional<double> normalized_pooled_ci_low_pct;
    std::optional<double> normalized_pooled_ci_high_pct;
    std::vector<StochasticPerRunSummary> per_run;
    std::vector<std::string> reasons;
};

struct StochasticComparison {
    std::string metric;
    std::string kind = "stochastic";
    std::string unit;
    SampleSummary base;
    SampleSummary cand;
    bool paired = false;
    std::optional<double> delta_median;
    std::optional<double> delta_median_pct;
    std::optional<double> delta_mean;
    std::optional<double> delta_mean_pct;
    std::optional<double> noise_floor_pct;
    EffectSizes effect_sizes;
    WelchTestResult welch;
    MannWhitneyResult mann_whitney;
    std::optional<PairedTestResult> paired_test;
    std::string classification = "missing";
    std::string sub_status = "missing_samples";
    std::string confidence = "none";
    bool noisy = true;
    std::vector<std::string> reasons;
    int run_count = 1;
    std::optional<double> normalized_pooled_delta_pct;
    std::optional<double> normalized_pooled_p_value;
    std::optional<StochasticCrossRun> cross_run;
};

struct DeterministicPerRunSummary {
    int run_index = 0;
    std::optional<int64_t> base;
    std::optional<int64_t> cand;
    std::optional<int64_t> delta;
    std::optional<double> delta_pct;
};

struct DeterministicCrossRun {
    int run_count = 0;
    bool replicated = false;
    bool exact_match = false;
    std::vector<DeterministicPerRunSummary> per_run;
};

struct DeterministicComparison {
    std::string metric;
    std::string kind = "deterministic";
    std::string unit = "bytes";
    std::optional<int64_t> base;
    std::optional<int64_t> cand;
    std::optional<int64_t> delta;
    std::optional<double> delta_pct;
    std::string classification = "missing";
    std::string sub_status = "missing_value";
    std::string confidence = "none";
    bool noisy = false;
    std::vector<std::string> reasons;
    int run_count = 1;
    std::optional<DeterministicCrossRun> cross_run;
};

struct ComparabilityIssue {
    std::string code;
    int run_index = 0;
    std::optional<std::string> expected;
    std::optional<std::string> actual;
    std::string message;
};

struct ResolvedRunMeta {
    int run_index = 0;
    std::string base_variant;
    std::string cand_variant;
    std::string base_rev;
    std::string cand_rev;
    std::string base_spec;
    std::string cand_spec;
    std::string compiler;
};

struct ComparabilityCheck {
    bool comparable = false;
    std::vector<ComparabilityIssue> issues;
    std::vector<ResolvedRunMeta> runs;
};

struct FailedCellInfo {
    int run_index = 0;
    std::string compiler;
    std::string tu;
    std::string variant;
    std::string status;
    std::string error;
};

struct TuCostSnapshot {
    std::string tu;
    std::optional<double> wall_s;
    std::optional<int64_t> stripped_obj_bytes;
    std::optional<int64_t> obj_bytes;
    std::optional<int64_t> text_bytes;
    std::optional<int64_t> strtab_bytes;
};

struct TuAccounting {
    std::vector<std::string> shared_tus;
    std::vector<TuCostSnapshot> added_tus;
    std::vector<TuCostSnapshot> removed_tus;
    std::vector<std::string> failed_tus;
    int base_tu_count = 0;
    int cand_tu_count = 0;
    bool moved_cost_detected = false;
    std::optional<double> shared_only_wall_delta_pct;
    std::optional<double> net_total_wall_delta_pct;
    std::optional<double> moved_wall_offset_pp;
    std::optional<double> shared_only_stripped_obj_delta_pct;
    std::optional<double> net_total_stripped_obj_delta_pct;
};

struct PerTuMetrics {
    std::optional<StochasticComparison> wall_s;
    std::optional<StochasticComparison> rss_mb;
    std::optional<DeterministicComparison> stripped_obj_bytes;
    std::optional<DeterministicComparison> obj_bytes;
    std::optional<DeterministicComparison> text_bytes;
    std::optional<DeterministicComparison> strtab_bytes;
};

struct PerTuConfidence {
    std::string tu;
    std::string compiler;
    std::string status;  // "comparable", "added", "removed", "failed", "missing"
    PerTuMetrics metrics;
    std::string verdict;  // "improve", "regress", "inconclusive", "pass", "error", "info"
    std::optional<TuCostSnapshot> base_cost;
    std::optional<TuCostSnapshot> cand_cost;
};

struct AggregateMetrics {
    StochasticComparison wall_s;
    StochasticComparison max_rss_mb;
    std::optional<DeterministicComparison> stripped_obj_bytes;
    std::optional<DeterministicComparison> obj_bytes;
    std::optional<DeterministicComparison> text_bytes;
    std::optional<DeterministicComparison> strtab_bytes;
};

struct AggregateConfidence {
    std::string compiler;
    std::string base_variant;
    std::string cand_variant;
    std::string base_rev;
    std::string cand_rev;
    int tu_count_base = 0;
    int tu_count_cand = 0;
    AggregateMetrics metrics;
};

struct MatrixConfidenceReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "stats";
    bool comparable = false;
    ComparabilityCheck comparability;
    std::optional<std::string> compiler;
    std::optional<std::string> base_variant;
    std::optional<std::string> cand_variant;
    std::optional<std::string> base_rev;
    std::optional<std::string> cand_rev;
    int run_count = 0;
    std::optional<TuAccounting> tu_accounting;
    std::vector<PerTuConfidence> per_tu;
    std::optional<AggregateConfidence> aggregate;
    std::vector<FailedCellInfo> failed_cells;
    StatThresholds thresholds;
};

}  // namespace bssan
