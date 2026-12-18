#pragma once

#include <optional>
#include <string>
#include <vector>

#include "bssan/model/stats_types.hpp"

namespace bssan {

// Exact probability distributions (zero external dependencies).
double regularized_incomplete_beta(double x, double a, double b);
double student_t_two_sided_p(double t_stat, double df);
double student_t_critical(double alpha, double df);
double normal_two_sided_p(double z_stat);

// Non-parametric & parametric inference tests.
MannWhitneyResult mann_whitney_u_test(const std::vector<double>& base,
                                      const std::vector<double>& cand);
WelchTestResult welch_t_test_and_ci(const std::vector<double>& base,
                                    const std::vector<double>& cand,
                                    double alpha = 0.05);
PairedTestResult paired_t_test_and_ci(const std::vector<double>& base,
                                      const std::vector<double>& cand,
                                      double alpha = 0.05);

// Descriptive stats & effect sizes.
SampleSummary summarize_samples(const std::vector<double>& samples);
EffectSizes compute_effect_sizes(const std::vector<double>& base,
                                 const std::vector<double>& cand);

// Single-run stochastic and deterministic comparisons (lower is better).
StochasticComparison compare_stochastic_samples(
    const std::vector<double>& base_samples,
    const std::vector<double>& cand_samples,
    const std::string& metric = "wall_s",
    const std::string& unit = "s",
    bool paired = false,
    const StatThresholds& thresholds = {},
    std::optional<double> practical_pct = std::nullopt,
    std::optional<double> max_regression_pct = std::nullopt);

DeterministicComparison compare_deterministic_metric(
    std::optional<int64_t> base_val,
    std::optional<int64_t> cand_val,
    const std::string& metric,
    const std::string& unit = "bytes",
    const StatThresholds& thresholds = {},
    bool comparable = true,
    const std::optional<std::string>& incomparable_reason = std::nullopt);

// Comparability & multi-run replication across 1..N `bssan matrix` reports.
ComparabilityCheck check_runs_comparability(
    const std::vector<MatrixReport>& reports,
    const std::optional<std::string>& base_variant = std::nullopt,
    const std::optional<std::string>& cand_variant = std::nullopt,
    const std::optional<std::string>& compiler = std::nullopt);

MatrixConfidenceReport analyze_matrix_confidence(
    const std::vector<MatrixReport>& reports,
    const std::optional<std::string>& base_variant = std::nullopt,
    const std::optional<std::string>& cand_variant = std::nullopt,
    const std::optional<std::string>& compiler = std::nullopt,
    const StatThresholds& thresholds = {});

}  // namespace bssan
