#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

struct LinkTimePhase {
    std::string name;
    int64_t count = 0;
    double total_ms = 0.0;
    double pct_of_link = 0.0;
    double max_ms = 0.0;
};

struct LinkTimeInputFile {
    std::string file;
    double total_ms = 0.0;
    int64_t count = 0;
};

struct LinkTimeSummary {
    std::string trace_path;
    double total_link_ms = 0.0;
    std::vector<LinkTimePhase> phases;
    std::vector<LinkTimeInputFile> top_input_files;
};

struct WhyExtractEntry {
    std::string reference;
    std::string extracted;
    std::string symbol;
    std::string demangled_symbol;
};

struct GcSectionEntry {
    std::string object;
    std::string section;
};

struct IcfFoldedMember {
    std::string object;
    std::string section;
};

struct IcfGroupEntry {
    std::string kept_object;
    std::string kept_section;
    std::vector<IcfFoldedMember> folded;
};

struct LinkMapEntry {
    uint64_t vma = 0;
    uint64_t size = 0;
    std::string out_section;
    std::string input_file;
    std::string input_section;
    std::string symbol;
};

struct CrefEntry {
    std::string symbol;
    std::string demangled_symbol;
    std::string defining_file;
    std::vector<std::string> referencing_files;
};

struct SymbolLinkLifecycle {
    std::string mangled_name;
    std::string demangled_name;
    std::string family;
    int64_t input_instance_count = 0;
    int64_t archive_member_count = 0;
    int64_t emitted_bytes = 0;
    int64_t comdat_folded_bytes = 0;
    int64_t gc_discarded_bytes = 0;
    int64_t icf_folded_bytes = 0;
    int64_t linked_surviving_bytes = 0;
    int64_t linked_instance_count = 0;
    std::string disposition;  // "surviving", "comdat_folded", "gc_discarded", "icf_folded", "unextracted_or_stripped"
    std::vector<std::string> input_objects;
};

struct LinkAuditSummary {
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
    std::optional<double> total_link_ms;
};

struct LinkAuditReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "link-audit";
    bool ok = true;
    std::string error;
    std::string binary_path;
    LinkAuditSummary summary;
    std::optional<LinkTimeSummary> link_time;
    std::vector<SymbolLinkLifecycle> symbol_lifecycle;
    std::vector<WhyExtractEntry> why_extract;
    std::vector<GcSectionEntry> gc_sections;
    std::vector<IcfGroupEntry> icf_groups;
    std::vector<CrefEntry> cref;
    std::vector<std::string> notes;
};

}  // namespace bssan
