#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "bssan/model/object_types.hpp"
#include "bssan/model/opt_remarks_types.hpp"
#include "bssan/model/trace_types.hpp"

namespace bssan {

using OptRemarkDemangleFn = std::function<std::string(std::string_view)>;

// Pure C++20 parser for LLVM `-fsave-optimization-record` YAML (`.opt.yaml`) files.
std::vector<OptRemarkRecord> parse_opt_remarks_yaml(
    std::string_view yaml_text,
    const OptRemarkDemangleFn& demangle = nullptr);

// Group Passed/Missed/Analysis remarks (inline, loop-vectorize, slp-vectorizer, loop-unroll, ...)
// by function & family, and join onto `-ftime-trace` OptFunction durations and ELF symbol sizes.
// Unmatched sides remain std::nullopt (JSON null) — never synthesized as 0.
OptRemarksSummary analyze_and_join_opt_remarks(
    const std::vector<OptRemarkRecord>& remarks,
    std::string_view remarks_path,
    const RawTraceDocument* raw_trace = nullptr,
    const RawObjectInspection* obj_insp = nullptr,
    const OptRemarkDemangleFn& demangle = nullptr,
    int top_n = 25);

std::string format_opt_remarks_section(const OptRemarksSummary& summary, bool markdown = false, int top_n = 15);

}  // namespace bssan
