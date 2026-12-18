#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "bssan/model/object_types.hpp"
#include "bssan/model/opt_remarks_types.hpp"
#include "bssan/model/process_types.hpp"

namespace bssan {

// Compact in-memory representation of a single Clang -ftime-trace event.
struct RawTraceEvent {
    std::string name;
    std::string ph;
    std::string detail;
    int64_t pid = 0;
    int64_t tid = 0;
    std::string id_key;  // stringified id (int or string) for async Source pairing
    double ts_us = 0.0;
    double dur_us = 0.0;
    bool has_ph = false;
    bool has_ts = false;
    bool has_dur = false;
};

struct RawTraceDocument {
    bool ok = false;
    std::string error;
    std::vector<RawTraceEvent> events;
};

struct TracePhaseRow {
    std::string phase;
    double ms = 0.0;
    double pct = 0.0;
};

struct TemplateByTimeRow {
    std::string kind;
    std::string name;
    std::string full_name;
    int64_t count = 0;
    double total_ms = 0.0;
    double max_ms = 0.0;
};

struct TemplateByCountRow {
    std::string kind;
    std::string name;
    int64_t count = 0;
    double total_ms = 0.0;
};

struct FamilySelfRow {
    std::string kind;
    std::string family;
    std::string full_family;
    int64_t count = 0;
    double self_ms = 0.0;
    double pct = 0.0;
};

struct FamilyInclusiveRow {
    std::string kind;
    std::string family;
    std::string full_family;
    int64_t outer_count = 0;
    int64_t total_count = 0;
    double inclusive_ms = 0.0;
    double pct = 0.0;
};

struct FamilyCountRow {
    std::string kind;
    std::string family;
    int64_t count = 0;
    double self_ms = 0.0;
    double inclusive_ms = 0.0;
};

struct OptFunctionRow {
    std::string symbol;
    std::string demangled;
    std::string full_demangled;
    int64_t count = 0;
    double total_ms = 0.0;
    double max_ms = 0.0;
    double pct = 0.0;
};

struct OptFunctionFamilyRow {
    std::string family;
    std::string full_family;
    int64_t count = 0;
    double total_ms = 0.0;
    double pct = 0.0;
};

struct RunPassRow {
    std::string name;
    std::string full_name;
    int64_t count = 0;
    double total_ms = 0.0;
    double max_ms = 0.0;
    double pct = 0.0;
};

struct CodegenFunctionRow {
    std::string name;
    int64_t count = 0;
    double total_ms = 0.0;
    double max_ms = 0.0;
    double pct = 0.0;
};

struct ParsedHeaderRow {
    std::string file;
    int64_t count = 0;
    double total_ms = 0.0;
    double self_ms = 0.0;
    double pct = 0.0;
};

struct ParsedHeaderSelfRow {
    std::string file;
    int64_t count = 0;
    double self_ms = 0.0;
    double total_ms = 0.0;
    double pct = 0.0;
};

struct SmellFamilyRow {
    std::string kind;
    std::string family;
    int64_t count = 0;
    double self_ms = 0.0;
    double inclusive_ms = 0.0;
};

struct SmellEvidence {
    std::vector<SmellFamilyRow> fast_path;
    std::vector<SmellFamilyRow> fallback_path;
    std::vector<SmellFamilyRow> std_tuple;
    std::vector<SmellFamilyRow> lambda_closures;
};

struct Pass3Smell {
    std::string id;
    std::string severity = "warning";
    std::string summary;
    // Structured key details kept flat and serializable cleanly.
    std::optional<double> fallback_tax_ms;
    std::optional<int64_t> fallback_count;
    std::optional<double> backend_pct;
    std::optional<double> backend_ms;
    std::optional<double> execute_compiler_ms;
    std::optional<int64_t> obj_bytes;
    std::optional<int64_t> debug_bytes;
    std::optional<double> debug_pct;
    std::optional<int64_t> max_cfg_blocks;
    std::optional<int64_t> count;
    std::optional<double> self_ms;
    std::optional<double> inclusive_ms;
    std::vector<std::string> families;
};

struct AstStats {
    bool populated = false;
    std::optional<int64_t> ast_alloc_bytes;
    std::optional<int64_t> ast_used_bytes;
    std::optional<int64_t> class_tpl_specs;
    std::optional<int64_t> template_spec_types;
    std::optional<int64_t> subst_tpl_parm_types;
    std::optional<int64_t> decls_total;
    std::optional<int64_t> stmts_total;
    std::optional<int64_t> max_cfg_blocks;
    std::optional<int64_t> pp_macros_expanded;
    std::optional<int64_t> headers_tracked;
    std::optional<int64_t> unique_identifiers;
};

// Matches Python `parse_time_trace` output schema.
struct TraceAnalysis {
    bool populated = false;
    std::map<std::string, double> totals_ms;
    bool frontend_backend_overlap = false;
    std::vector<TracePhaseRow> phase_breakdown;
    int64_t trace_instantiation_events = 0;
    int64_t max_instantiation_depth = 0;
    std::vector<std::string> deepest_chain;
    std::vector<TemplateByTimeRow> top_templates_by_time;
    std::vector<TemplateByCountRow> top_templates_by_count;
    std::vector<FamilySelfRow> top_families_by_self_time;
    std::vector<FamilyInclusiveRow> top_families_by_inclusive_time;
    std::vector<FamilyCountRow> top_families_by_count;
    std::vector<OptFunctionRow> top_opt_functions;
    std::vector<OptFunctionFamilyRow> top_opt_function_families;
    std::vector<RunPassRow> top_run_passes;
    std::vector<CodegenFunctionRow> top_codegen_functions;
    std::vector<ParsedHeaderRow> top_parsed_headers;
    std::vector<ParsedHeaderSelfRow> top_parsed_headers_by_self_time;
    SmellEvidence smell_evidence;
};

// Matches Python `compare_trace_families` row schema.
struct FamilyDiffRow {
    std::string kind;
    std::string family;
    std::string unit;  // "ms" or "bytes"
    std::optional<double> before;
    std::optional<double> after;
    std::optional<int64_t> before_cnt;
    std::optional<int64_t> after_cnt;
    std::optional<double> delta;
    std::optional<double> pct;
};

struct FamilyDiffs {
    std::vector<FamilyDiffRow> self;
    std::vector<FamilyDiffRow> inclusive;
    std::vector<FamilyDiffRow> optimizer;
    std::optional<std::vector<FamilyDiffRow>> elf;
};

// Matches Python `attribute_families` metric & row schema.
struct AttributionMetric {
    std::string family;
    std::string unit;  // "ms" or "bytes"
    std::optional<double> before;
    std::optional<double> after;
    std::optional<double> delta;
    std::optional<int64_t> before_cnt;
    std::optional<int64_t> after_cnt;
    std::optional<double> before_avg;
    std::optional<double> after_avg;
    std::optional<double> avg_delta;
};

struct AttributionRow {
    std::string family;
    std::string kind;
    std::string match;  // "exact", "normalized", "ambiguous", "unmatched"
    std::optional<std::string> related_to;
    std::optional<AttributionMetric> self;
    std::optional<AttributionMetric> inclusive;
    std::optional<AttributionMetric> optimizer;
    std::optional<AttributionMetric> elf;
};

// Matches Python `bssan trace --json -` schema.
struct TraceReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "trace";
    std::string mode = "trace_json";  // "trace_json" or "tu"
    std::string input;
    std::string label;
    bool ok = false;
    bool timed_out = false;
    std::string error;
    std::optional<std::string> saved_trace;
    std::optional<std::string> preset;
    std::optional<int> granularity_us;
    std::optional<TimingMetrics> timing;
    AstStats ast_stats;
    TraceAnalysis trace;
    ObjectSummary object;
    std::vector<Pass3Smell> smells;
    std::optional<std::vector<AttributionRow>> family_attribution;
    std::optional<FamilyDiffs> family_diffs;
    std::optional<OptRemarksSummary> opt_remarks;
    // Optional baseline report when `--vs` is used.
    std::optional<std::string> before_label;
    std::optional<TraceAnalysis> before_trace;
    std::optional<ObjectSummary> before_object;
    std::optional<TimingMetrics> before_timing;
    std::optional<AstStats> before_ast_stats;
};

}  // namespace bssan
