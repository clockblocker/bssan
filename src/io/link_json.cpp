#include "bssan/io/link_json.hpp"

#include <rfl/Present.hpp>
#include <rfl/json.hpp>

namespace bssan {

namespace detail_link_io {

template <class T>
using Nullable = rfl::Present<std::optional<T>>;

struct WireLinkAuditSummary {
    int64_t input_objects_inspected = 0;
    int64_t archive_members_inspected = 0;
    int64_t total_emitted_bytes = 0;
    int64_t total_comdat_folded_bytes = 0;
    int64_t total_gc_discarded_bytes = 0;
    int64_t total_icf_folded_bytes = 0;
    int64_t total_linked_surviving_bytes = 0;
    int64_t gc_section_count = 0;
    int64_t icf_group_count = 0;
    int64_t icf_folded_section_count = 0;
    int64_t why_extract_count = 0;
    int64_t cref_symbol_count = 0;
    Nullable<double> total_link_ms;
};

struct WireLinkAuditReport {
    int schema_version = 1;
    std::string tool;
    std::string subcommand;
    bool ok = true;
    std::string error;
    std::string binary_path;
    WireLinkAuditSummary summary;
    Nullable<LinkTimeSummary> link_time;
    std::vector<SymbolLinkLifecycle> symbol_lifecycle;
    std::vector<WhyExtractEntry> why_extract;
    std::vector<GcSectionEntry> gc_sections;
    std::vector<IcfGroupEntry> icf_groups;
    std::vector<CrefEntry> cref;
    std::vector<std::string> notes;
};

}  // namespace detail_link_io

std::string write_link_audit_report_json(const LinkAuditReport& rep, bool pretty) {
    detail_link_io::WireLinkAuditReport w;
    w.schema_version = rep.schema_version;
    w.tool = rep.tool;
    w.subcommand = rep.subcommand;
    w.ok = rep.ok;
    w.error = rep.error;
    w.binary_path = rep.binary_path;
    w.summary.input_objects_inspected = rep.summary.input_objects_inspected;
    w.summary.archive_members_inspected = rep.summary.archive_members_inspected;
    w.summary.total_emitted_bytes = rep.summary.total_emitted_bytes;
    w.summary.total_comdat_folded_bytes = rep.summary.total_comdat_folded_bytes;
    w.summary.total_gc_discarded_bytes = rep.summary.total_gc_discarded_bytes;
    w.summary.total_icf_folded_bytes = rep.summary.total_icf_folded_bytes;
    w.summary.total_linked_surviving_bytes = rep.summary.total_linked_surviving_bytes;
    w.summary.gc_section_count = rep.summary.gc_section_count;
    w.summary.icf_group_count = rep.summary.icf_group_count;
    w.summary.icf_folded_section_count = rep.summary.icf_folded_section_count;
    w.summary.why_extract_count = rep.summary.why_extract_count;
    w.summary.cref_symbol_count = rep.summary.cref_symbol_count;
    w.summary.total_link_ms = rep.summary.total_link_ms;
    w.link_time = rep.link_time;
    w.symbol_lifecycle = rep.symbol_lifecycle;
    w.why_extract = rep.why_extract;
    w.gc_sections = rep.gc_sections;
    w.icf_groups = rep.icf_groups;
    w.cref = rep.cref;
    w.notes = rep.notes;
    if (pretty) return rfl::json::write(w, rfl::json::pretty);
    return rfl::json::write(w);
}

}  // namespace bssan
