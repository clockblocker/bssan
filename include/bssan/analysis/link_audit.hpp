#pragma once

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "bssan/model/link_types.hpp"
#include "bssan/model/object_types.hpp"
#include "bssan/model/trace_types.hpp"

namespace bssan {

using DemangleFn = std::function<std::string(std::string_view)>;

// Pure parsers for LLD diagnostic outputs (zero LLVM headers, zero regex).
std::vector<WhyExtractEntry> parse_lld_why_extract(std::string_view text, const DemangleFn& demangle = nullptr);
std::vector<GcSectionEntry> parse_lld_gc_sections(std::string_view text);
std::vector<IcfGroupEntry> parse_lld_icf_sections(std::string_view text);
std::vector<LinkMapEntry> parse_lld_map(std::string_view text);
std::vector<CrefEntry> parse_lld_cref(std::string_view text, const DemangleFn& demangle = nullptr);

// Analyze LLD `--time-trace` JSON document (parsed via trace_reader_json).
LinkTimeSummary analyze_lld_time_trace(const RawTraceDocument& doc, std::string_view trace_path, int top_n = 20);

struct LinkAuditInputs {
    std::vector<RawObjectInspection> input_objects;
    std::optional<RawObjectInspection> linked_binary;
    std::optional<LinkTimeSummary> link_time;
    std::vector<WhyExtractEntry> why_extract;
    std::vector<GcSectionEntry> gc_sections;
    std::vector<IcfGroupEntry> icf_groups;
    std::vector<LinkMapEntry> map_entries;
    std::vector<CrefEntry> cref;
    int top_n = 30;
    int64_t min_bytes = 1;
};

// Join emitted `.o`/`.a` symbols with LLD GC/ICF/Map/WhyExtract/TimeTrace + final linked binary.
LinkAuditReport analyze_link_audit(const LinkAuditInputs& in);

std::string format_link_audit_report(const LinkAuditReport& rep, bool markdown = false, int top_n = 20);

}  // namespace bssan
