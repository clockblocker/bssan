#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "bssan/model/build_types.hpp"
#include "bssan/model/churn_types.hpp"
#include "bssan/model/dup_types.hpp"
#include "bssan/model/rebuild_types.hpp"
#include "bssan/model/runtime_types.hpp"
#include "bssan/model/stats_types.hpp"
#include "bssan/model/trace_types.hpp"

namespace bssan {

struct RecommendationTargets {
    std::vector<std::string> files;
    std::vector<std::string> headers;
    std::vector<std::string> symbols;
    std::vector<std::string> families;
    std::vector<std::string> source_locations;
};

struct MeasuredObservation {
    std::string source;
    std::string metric;
    std::optional<double> value;
    std::optional<std::string> value_text;
    std::string unit;
    std::string context;
};

struct NextAbTest {
    std::string command;
    std::string success_criteria;
    std::string falsification_criteria;
};

struct Recommendation {
    std::string id;
    std::string category;
    int priority_rank = 0;
    double priority_score = 0.0;
    double impact_score = 0.0;
    std::string title;
    std::string evidence_kind = "measured";
    std::string confidence;  // "high", "medium", "low"
    std::string confidence_rationale;
    RecommendationTargets targets;
    std::vector<MeasuredObservation> measured_observations;
    std::string hypothesis;
    std::vector<std::string> limitations;
    std::vector<std::string> guardrails;
    NextAbTest next_ab_test;
};

struct AdviseSource {
    std::string source;
    std::string subcommand;
};

struct AdviseReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "advise";
    std::vector<AdviseSource> sources;
    int total_recommendations = 0;
    std::vector<Recommendation> recommendations;
};

// Lightweight input summaries for generic artifact ingestion in `advise`/`report`.
struct TraceSourceRow {
    std::string header;
    double inclusive_ms = 0.0;
};

struct TraceArtifactSummary {
    std::string tu;
    std::string label;
    std::map<std::string, double> totals_ms;
    std::vector<OptFunctionFamilyRow> top_opt_function_families;
    std::vector<FamilySelfRow> top_families_by_self_time;
    std::vector<TraceSourceRow> top_sources;
    std::vector<Pass3Smell> smells;
};

struct ScanCutEdgeSummary {
    std::string header;
    int64_t exclusive_pp_loc = 0;
    int64_t affected_headers = 0;
};

struct ScanFindingSummary {
    std::string file;
    int line = 0;
    std::string check;
    std::string message;
};

struct ScanArtifactSummary {
    std::vector<ScanCutEdgeSummary> cut_edge_ranking;
    std::vector<ScanFindingSummary> findings;
};

struct DiffArtifactSummary {
    std::vector<std::string> regressions;
};

struct ParsedArtifact {
    std::string label;
    std::string path;
    std::string subcommand = "unknown";
    std::optional<std::string> sha256;
    std::optional<MatrixReport> matrix;
    std::optional<DupReport> dup;
    std::optional<RebuildReport> rebuild;
    std::optional<TraceArtifactSummary> trace;
    std::optional<NinjaBuildAnalysis> build;
    std::optional<ChurnReport> churn;
    std::optional<ScanArtifactSummary> scan;
    std::optional<DiffArtifactSummary> diff;
};

// =============================================================================
// Versioned Machine-Readable Regression Report (`bssan report`, schema 1.0)
// =============================================================================

inline constexpr int kExitPass = 0;
inline constexpr int kExitRegress = 1;
inline constexpr int kExitError = 2;
inline constexpr int kExitInconclusive = 3;

struct ReportError {
    std::string code;
    std::string message;
    std::string source;
};

struct DecisionReason {
    std::string code;
    std::string severity;  // "error", "blocking", "warning", "info"
    std::string scope;
    std::string subject;
    std::string message;
};

struct ReportDecision {
    std::string verdict;  // "pass", "improve", "regress", "inconclusive", "error"
    std::string action;   // "accept", "reject", "fix_error", "remeasure"
    int exit_code = kExitError;
    bool improved = false;
    bool confirmed_wall_improvement = false;
    bool confirmed_size_improvement = false;
    std::vector<DecisionReason> reasons;
    std::string summary;
};

struct ReportInputVariantInfo {
    std::string label;
    std::optional<std::string> rev;
    std::optional<std::string> spec;
};

struct ReportInputRecord {
    std::string path;
    std::string subcommand;
    std::optional<std::string> sha256;
    std::vector<ReportInputVariantInfo> variants;
};

struct ReportPlatformInfo {
    std::string system;
    std::string release;
    std::string machine;
    int cpu_count = 0;
};

struct ReportMethodology {
    std::vector<std::string> stochastic_metrics;
    std::vector<std::string> deterministic_metrics;
    double confidence_level = 0.95;
    double alpha = 0.05;
    int min_samples_for_confidence = 5;
    std::vector<std::string> statistical_tests;
    std::map<std::string, std::string> exit_codes;
};

struct ReportReproducibility {
    std::string generated_at_utc;
    std::string bssan_version;
    std::string engine = "bssan-native";
    std::string reflect_cpp_branch;
    std::string reflect_cpp_sha;
    std::string llvm_version;
    ReportPlatformInfo platform;
    std::string objective;
    std::vector<ReportInputRecord> inputs;
    ComparabilityCheck comparability;
    ReportMethodology methodology;
};

struct ReportThresholdsOut {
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
    std::string objective = "balanced";
    bool require_improvement = false;
    bool forbid_unexpected_rebuilds = true;
    bool allow_inconclusive = false;
};

struct ReportRebuildSummary {
    std::string mode;
    bool working_tree_modified = false;
    std::vector<std::string> edited_files;
    RebuildPredictedSummary predicted;
    std::optional<RebuildActualSummary> actual;
    std::vector<RebuildUnexpectedItem> unexpected_rebuilds;
    std::vector<RebuildPolicyViolation> policy_violations;
    bool passed = false;
};

struct ReportDupSummary {
    DupSummary summary;
    std::vector<DupRepeatedSpecialization> top_repeated_specializations;
    std::vector<DupRepeatedFamily> top_repeated_families;
    int64_t unavailable_count = 0;
};

struct RegressionReport {
    int schema_version = 1;
    std::string report_schema_version = "1.0";
    std::string tool = "bssan";
    std::string subcommand = "report";
    ReportDecision decision;
    ReportReproducibility reproducibility;
    ReportThresholdsOut thresholds;
    std::optional<TuAccounting> tu_accounting;
    std::optional<AggregateConfidence> aggregate;
    std::vector<PerTuConfidence> per_file;
    std::optional<StochasticCrossRun> cross_run;
    std::optional<ReportRebuildSummary> incremental_rebuild;
    std::optional<ReportDupSummary> duplication;
    std::optional<RuntimeGateSummary> runtime_gate;
    std::vector<Recommendation> recommendations;
    std::vector<ReportError> errors;
};

}  // namespace bssan
