#include "bssan/io/report_json.hpp"

#include <rfl/Generic.hpp>
#include <rfl/NoOptionals.hpp>
#include <rfl/json.hpp>

#include <cmath>

namespace bssan {

namespace detail_report_io {

struct WireMeasuredObservation {
    std::string source;
    std::string metric;
    rfl::Generic value;
    std::string unit;
    std::string context;
};

struct WireRecommendation {
    std::string id;
    std::string category;
    int priority_rank = 0;
    double priority_score = 0.0;
    double impact_score = 0.0;
    std::string title;
    std::string evidence_kind;
    std::string confidence;
    std::string confidence_rationale;
    RecommendationTargets targets;
    std::vector<WireMeasuredObservation> measured_observations;
    std::string hypothesis;
    std::vector<std::string> limitations;
    std::vector<std::string> guardrails;
    NextAbTest next_ab_test;
};

struct WireAdviseReport {
    int schema_version = 1;
    std::string tool;
    std::string subcommand;
    std::vector<AdviseSource> sources;
    int total_recommendations = 0;
    std::vector<WireRecommendation> recommendations;
};

struct WireRegressionReport {
    int schema_version = 1;
    std::string report_schema_version;
    std::string tool;
    std::string subcommand;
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
    std::vector<WireRecommendation> recommendations;
    std::vector<ReportError> errors;
};

WireMeasuredObservation to_wire_obs(const MeasuredObservation& ob) {
    WireMeasuredObservation w;
    w.source = ob.source;
    w.metric = ob.metric;
    if (ob.value_text.has_value()) {
        w.value = rfl::Generic(*ob.value_text);
    } else if (ob.value.has_value() && std::isfinite(*ob.value)) {
        const double v = *ob.value;
        if (std::fabs(v - std::round(v)) < 1e-9 && std::fabs(v) < 1e15) {
            w.value = rfl::Generic(static_cast<int64_t>(std::llround(v)));
        } else {
            w.value = rfl::Generic(v);
        }
    } else {
        w.value = rfl::Generic();  // null
    }
    w.unit = ob.unit;
    w.context = ob.context;
    return w;
}

WireRecommendation to_wire_rec(const Recommendation& r) {
    WireRecommendation w;
    w.id = r.id;
    w.category = r.category;
    w.priority_rank = r.priority_rank;
    w.priority_score = r.priority_score;
    w.impact_score = r.impact_score;
    w.title = r.title;
    w.evidence_kind = r.evidence_kind;
    w.confidence = r.confidence;
    w.confidence_rationale = r.confidence_rationale;
    w.targets = r.targets;
    w.measured_observations.reserve(r.measured_observations.size());
    for (const auto& ob : r.measured_observations) {
        w.measured_observations.push_back(to_wire_obs(ob));
    }
    w.hypothesis = r.hypothesis;
    w.limitations = r.limitations;
    w.guardrails = r.guardrails;
    w.next_ab_test = r.next_ab_test;
    return w;
}

}  // namespace detail_report_io

std::string write_advise_report_json(const AdviseReport& report, bool pretty) {
    detail_report_io::WireAdviseReport w;
    w.schema_version = report.schema_version;
    w.tool = report.tool;
    w.subcommand = report.subcommand;
    w.sources = report.sources;
    w.total_recommendations = report.total_recommendations;
    w.recommendations.reserve(report.recommendations.size());
    for (const auto& r : report.recommendations) {
        w.recommendations.push_back(detail_report_io::to_wire_rec(r));
    }
    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write<rfl::NoOptionals>(w, flags);
}

std::string write_regression_report_json(const RegressionReport& report, bool pretty) {
    detail_report_io::WireRegressionReport w;
    w.schema_version = report.schema_version;
    w.report_schema_version = report.report_schema_version;
    w.tool = report.tool;
    w.subcommand = report.subcommand;
    w.decision = report.decision;
    w.reproducibility = report.reproducibility;
    w.thresholds = report.thresholds;
    w.tu_accounting = report.tu_accounting;
    w.aggregate = report.aggregate;
    w.per_file = report.per_file;
    w.cross_run = report.cross_run;
    w.incremental_rebuild = report.incremental_rebuild;
    w.duplication = report.duplication;
    w.runtime_gate = report.runtime_gate;
    w.recommendations.reserve(report.recommendations.size());
    for (const auto& r : report.recommendations) {
        w.recommendations.push_back(detail_report_io::to_wire_rec(r));
    }
    w.errors = report.errors;
    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write<rfl::NoOptionals>(w, flags);
}

}  // namespace bssan
