#include "bssan/io/trace_json.hpp"

#include <rfl/Omittable.hpp>
#include <rfl/Present.hpp>
#include <rfl/json.hpp>

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

namespace detail_trace_writer_io {

template <class T>
using Nullable = rfl::Present<std::optional<T>>;

struct WireSmellDetails {
    rfl::Omittable<double> fallback_tax_ms;
    rfl::Omittable<int64_t> fallback_count;
    rfl::Omittable<double> backend_pct;
    rfl::Omittable<double> backend_ms;
    rfl::Omittable<double> execute_compiler_ms;
    rfl::Omittable<int64_t> obj_bytes;
    rfl::Omittable<int64_t> debug_bytes;
    rfl::Omittable<double> debug_pct;
    rfl::Omittable<int64_t> max_cfg_blocks;
    rfl::Omittable<int64_t> count;
    rfl::Omittable<double> self_ms;
    rfl::Omittable<double> inclusive_ms;
    rfl::Omittable<std::vector<std::string>> families;
};

struct WirePass3Smell {
    std::string id;
    std::string severity;
    std::string summary;
    WireSmellDetails details;
};

struct WireAstStats {
    rfl::Omittable<int64_t> ast_alloc_bytes;
    rfl::Omittable<int64_t> ast_used_bytes;
    rfl::Omittable<int64_t> class_tpl_specs;
    rfl::Omittable<int64_t> template_spec_types;
    rfl::Omittable<int64_t> subst_tpl_parm_types;
    rfl::Omittable<int64_t> decls_total;
    rfl::Omittable<int64_t> stmts_total;
    rfl::Omittable<int64_t> max_cfg_blocks;
    rfl::Omittable<int64_t> pp_macros_expanded;
    rfl::Omittable<int64_t> headers_tracked;
    rfl::Omittable<int64_t> unique_identifiers;
};

struct WireObjectSummary {
    rfl::Omittable<int64_t> obj_bytes;
    rfl::Omittable<std::map<std::string, int64_t>> sections;
    rfl::Omittable<int64_t> defined_symbols;
    rfl::Omittable<int64_t> code_symbols;
    rfl::Omittable<int64_t> data_symbols;
    rfl::Omittable<int64_t> total_code_bytes;
    rfl::Omittable<int64_t> unique_code_bytes;
    rfl::Omittable<int64_t> code_alias_overlap_bytes;
    rfl::Omittable<int64_t> total_data_bytes;
    rfl::Omittable<int64_t> total_named_symbol_bytes;
    rfl::Omittable<int64_t> text_padding_or_unnamed_bytes;
    rfl::Omittable<int64_t> total_mangled_name_bytes;
    rfl::Omittable<int64_t> max_mangled_name_len;
    rfl::Omittable<std::string> longest_mangled_symbol;
    rfl::Omittable<std::vector<ObjectTopSymbol>> top_symbols;
    rfl::Omittable<std::vector<QuadraticSymbolFamily>> top_quadratic_symbol_families;
    rfl::Omittable<std::vector<CodeSymbolFamily>> top_code_symbol_families;
    rfl::Omittable<std::vector<DataSymbolFamily>> top_data_symbol_families;
};

struct WireTraceAnalysis {
    rfl::Omittable<std::map<std::string, double>> totals_ms;
    rfl::Omittable<bool> frontend_backend_overlap;
    rfl::Omittable<std::vector<TracePhaseRow>> phase_breakdown;
    rfl::Omittable<int64_t> trace_instantiation_events;
    rfl::Omittable<int64_t> max_instantiation_depth;
    rfl::Omittable<std::vector<std::string>> deepest_chain;
    rfl::Omittable<std::vector<TemplateByTimeRow>> top_templates_by_time;
    rfl::Omittable<std::vector<TemplateByCountRow>> top_templates_by_count;
    rfl::Omittable<std::vector<FamilySelfRow>> top_families_by_self_time;
    rfl::Omittable<std::vector<FamilyInclusiveRow>> top_families_by_inclusive_time;
    rfl::Omittable<std::vector<FamilyCountRow>> top_families_by_count;
    rfl::Omittable<std::vector<OptFunctionRow>> top_opt_functions;
    rfl::Omittable<std::vector<OptFunctionFamilyRow>> top_opt_function_families;
    rfl::Omittable<std::vector<RunPassRow>> top_run_passes;
    rfl::Omittable<std::vector<CodegenFunctionRow>> top_codegen_functions;
    rfl::Omittable<std::vector<ParsedHeaderRow>> top_parsed_headers;
    rfl::Omittable<std::vector<ParsedHeaderSelfRow>> top_parsed_headers_by_self_time;
    rfl::Omittable<SmellEvidence> smell_evidence;
};

struct WireFamilyDiffRow {
    std::string kind;
    std::string family;
    std::string unit;
    Nullable<double> before;
    Nullable<double> after;
    Nullable<int64_t> before_cnt;
    Nullable<int64_t> after_cnt;
    Nullable<double> delta;
    Nullable<double> pct;
};

struct WireFamilyDiffs {
    std::vector<WireFamilyDiffRow> self;
    std::vector<WireFamilyDiffRow> inclusive;
    std::vector<WireFamilyDiffRow> optimizer;
    rfl::Omittable<std::vector<WireFamilyDiffRow>> elf;
};

struct WireAttributionMetric {
    std::string family;
    std::string unit;
    Nullable<double> before;
    Nullable<double> after;
    Nullable<double> delta;
    Nullable<int64_t> before_cnt;
    Nullable<int64_t> after_cnt;
    Nullable<double> before_avg;
    Nullable<double> after_avg;
    Nullable<double> avg_delta;
};

struct WireAttributionRow {
    std::string family;
    std::string kind;
    std::string match;
    Nullable<std::string> related_to;
    Nullable<WireAttributionMetric> self;
    Nullable<WireAttributionMetric> inclusive;
    Nullable<WireAttributionMetric> optimizer;
    Nullable<WireAttributionMetric> elf;
};

struct WireTimingMetrics {
    rfl::Omittable<Nullable<double>> rss_mb;
    rfl::Omittable<Nullable<double>> wall_s;
    rfl::Omittable<Nullable<double>> user_s;
    rfl::Omittable<Nullable<double>> sys_s;
    rfl::Omittable<bool> timed_out;
};

struct WireTraceReport {
    int schema_version = 1;
    std::string tool;
    std::string subcommand;
    std::string mode;
    std::string input;
    std::string label;
    bool ok = false;
    bool timed_out = false;
    std::string error;
    rfl::Omittable<Nullable<std::string>> saved_trace;
    rfl::Omittable<std::string> preset;
    rfl::Omittable<int> granularity_us;
    WireTimingMetrics timing;
    WireAstStats ast_stats;
    WireTraceAnalysis trace;
    WireObjectSummary object;
    std::vector<WirePass3Smell> smells;
    rfl::Omittable<WireFamilyDiffs> family_diffs;
    rfl::Omittable<std::vector<WireAttributionRow>> family_attribution;
    rfl::Omittable<OptRemarksSummary> opt_remarks;
};

WireFamilyDiffRow to_wire_diff_row(const FamilyDiffRow& r) {
    return {r.kind, r.family, r.unit, r.before, r.after, r.before_cnt, r.after_cnt, r.delta, r.pct};
}

std::vector<WireFamilyDiffRow> to_wire_diff_rows(const std::vector<FamilyDiffRow>& rows) {
    std::vector<WireFamilyDiffRow> out;
    out.reserve(rows.size());
    for (const auto& r : rows) out.push_back(to_wire_diff_row(r));
    return out;
}

std::optional<WireAttributionMetric> to_wire_attr_metric(const std::optional<AttributionMetric>& m) {
    if (!m.has_value()) return std::nullopt;
    return WireAttributionMetric{
        m->family, m->unit, m->before, m->after, m->delta,
        m->before_cnt, m->after_cnt, m->before_avg, m->after_avg, m->avg_delta,
    };
}

std::vector<WireAttributionRow> to_wire_attr_rows(const std::vector<AttributionRow>& rows) {
    std::vector<WireAttributionRow> out;
    out.reserve(rows.size());
    for (const auto& r : rows) {
        out.push_back({
            r.family, r.kind, r.match, r.related_to,
            to_wire_attr_metric(r.self),
            to_wire_attr_metric(r.inclusive),
            to_wire_attr_metric(r.optimizer),
            to_wire_attr_metric(r.elf),
        });
    }
    return out;
}

WireAstStats to_wire_ast(const AstStats& a) {
    WireAstStats w;
    if (!a.populated) return w;
    if (a.ast_alloc_bytes) w.ast_alloc_bytes = *a.ast_alloc_bytes;
    if (a.ast_used_bytes) w.ast_used_bytes = *a.ast_used_bytes;
    if (a.class_tpl_specs) w.class_tpl_specs = *a.class_tpl_specs;
    if (a.template_spec_types) w.template_spec_types = *a.template_spec_types;
    if (a.subst_tpl_parm_types) w.subst_tpl_parm_types = *a.subst_tpl_parm_types;
    if (a.decls_total) w.decls_total = *a.decls_total;
    if (a.stmts_total) w.stmts_total = *a.stmts_total;
    if (a.max_cfg_blocks) w.max_cfg_blocks = *a.max_cfg_blocks;
    if (a.pp_macros_expanded) w.pp_macros_expanded = *a.pp_macros_expanded;
    if (a.headers_tracked) w.headers_tracked = *a.headers_tracked;
    if (a.unique_identifiers) w.unique_identifiers = *a.unique_identifiers;
    return w;
}

WireObjectSummary to_wire_obj(const ObjectSummary& o) {
    WireObjectSummary w;
    if (!o.populated) return w;
    w.obj_bytes = o.obj_bytes;
    w.sections = o.sections;
    w.defined_symbols = o.defined_symbols;
    w.code_symbols = o.code_symbols;
    w.data_symbols = o.data_symbols;
    w.total_code_bytes = o.total_code_bytes;
    w.unique_code_bytes = o.unique_code_bytes;
    w.code_alias_overlap_bytes = o.code_alias_overlap_bytes;
    w.total_data_bytes = o.total_data_bytes;
    w.total_named_symbol_bytes = o.total_named_symbol_bytes;
    w.text_padding_or_unnamed_bytes = o.text_padding_or_unnamed_bytes;
    w.total_mangled_name_bytes = o.total_mangled_name_bytes;
    w.max_mangled_name_len = o.max_mangled_name_len;
    w.longest_mangled_symbol = o.longest_mangled_symbol;
    w.top_symbols = o.top_symbols;
    w.top_quadratic_symbol_families = o.top_quadratic_symbol_families;
    w.top_code_symbol_families = o.top_code_symbol_families;
    if (!o.top_data_symbol_families.empty()) {
        w.top_data_symbol_families = o.top_data_symbol_families;
    }
    return w;
}

WireTraceAnalysis to_wire_trace(const TraceAnalysis& t) {
    WireTraceAnalysis w;
    if (!t.populated) return w;
    w.totals_ms = t.totals_ms;
    w.frontend_backend_overlap = t.frontend_backend_overlap;
    w.phase_breakdown = t.phase_breakdown;
    w.trace_instantiation_events = t.trace_instantiation_events;
    w.max_instantiation_depth = t.max_instantiation_depth;
    w.deepest_chain = t.deepest_chain;
    w.top_templates_by_time = t.top_templates_by_time;
    w.top_templates_by_count = t.top_templates_by_count;
    w.top_families_by_self_time = t.top_families_by_self_time;
    w.top_families_by_inclusive_time = t.top_families_by_inclusive_time;
    w.top_families_by_count = t.top_families_by_count;
    w.top_opt_functions = t.top_opt_functions;
    w.top_opt_function_families = t.top_opt_function_families;
    w.top_run_passes = t.top_run_passes;
    w.top_codegen_functions = t.top_codegen_functions;
    w.top_parsed_headers = t.top_parsed_headers;
    w.top_parsed_headers_by_self_time = t.top_parsed_headers_by_self_time;
    w.smell_evidence = t.smell_evidence;
    return w;
}

}  // namespace detail_trace_writer_io

using namespace detail_trace_writer_io;

std::string write_trace_report_json(const TraceReport& rep, bool pretty) {
    WireTraceReport w;
    w.schema_version = rep.schema_version;
    w.tool = rep.tool;
    w.subcommand = rep.subcommand;
    w.mode = rep.mode;
    w.input = rep.input;
    w.label = rep.label;
    w.ok = rep.ok;
    w.timed_out = rep.timed_out;
    w.error = rep.error;
    if (rep.mode == "tu") {
        w.saved_trace = rep.saved_trace;
        if (rep.preset) w.preset = *rep.preset;
        if (rep.granularity_us) w.granularity_us = *rep.granularity_us;
    }
    if (rep.timing.has_value()) {
        w.timing.rss_mb = rep.timing->rss_mb;
        w.timing.wall_s = rep.timing->wall_s;
        w.timing.user_s = rep.timing->user_s;
        w.timing.sys_s = rep.timing->sys_s;
        w.timing.timed_out = rep.timing->timed_out;
    }
    w.ast_stats = to_wire_ast(rep.ast_stats);
    w.trace = to_wire_trace(rep.trace);
    w.object = to_wire_obj(rep.object);

    w.smells.reserve(rep.smells.size());
    for (const auto& sm : rep.smells) {
        WirePass3Smell ws;
        ws.id = sm.id;
        ws.severity = sm.severity;
        ws.summary = sm.summary;
        if (sm.fallback_tax_ms) ws.details.fallback_tax_ms = *sm.fallback_tax_ms;
        if (sm.fallback_count) ws.details.fallback_count = *sm.fallback_count;
        if (sm.backend_pct) ws.details.backend_pct = *sm.backend_pct;
        if (sm.backend_ms) ws.details.backend_ms = *sm.backend_ms;
        if (sm.execute_compiler_ms) ws.details.execute_compiler_ms = *sm.execute_compiler_ms;
        if (sm.obj_bytes) ws.details.obj_bytes = *sm.obj_bytes;
        if (sm.debug_bytes) ws.details.debug_bytes = *sm.debug_bytes;
        if (sm.debug_pct) ws.details.debug_pct = *sm.debug_pct;
        if (sm.max_cfg_blocks) ws.details.max_cfg_blocks = *sm.max_cfg_blocks;
        if (sm.count) ws.details.count = *sm.count;
        if (sm.self_ms) ws.details.self_ms = *sm.self_ms;
        if (sm.inclusive_ms) ws.details.inclusive_ms = *sm.inclusive_ms;
        if (!sm.families.empty()) ws.details.families = sm.families;
        w.smells.push_back(std::move(ws));
    }

    if (rep.family_diffs.has_value()) {
        WireFamilyDiffs fd;
        fd.self = to_wire_diff_rows(rep.family_diffs->self);
        fd.inclusive = to_wire_diff_rows(rep.family_diffs->inclusive);
        fd.optimizer = to_wire_diff_rows(rep.family_diffs->optimizer);
        if (rep.family_diffs->elf.has_value()) fd.elf = to_wire_diff_rows(*rep.family_diffs->elf);
        w.family_diffs = std::move(fd);
    }
    if (rep.family_attribution.has_value()) {
        w.family_attribution = to_wire_attr_rows(*rep.family_attribution);
    }
    if (rep.opt_remarks.has_value()) {
        w.opt_remarks = *rep.opt_remarks;
    }

    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write(w, flags);
}

}  // namespace bssan
