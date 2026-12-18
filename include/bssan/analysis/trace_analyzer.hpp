#pragma once

#include <cstddef>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "bssan/model/trace_types.hpp"

namespace bssan {

using DemangleFn = std::function<std::string(std::string_view)>;

struct TraceAnalyzeOptions {
    std::size_t top_n = 15;
    bool all_families = false;
    std::vector<std::filesystem::path> display_roots;
};

// Analyze parsed raw Clang -ftime-trace events (interval-stack self/inclusive,
// Source header spans, OptFunction demangled families, RunPass, CodeGen Function,
// smell evidence). Exact port of Python bssan.trace.parse_time_trace.
TraceAnalysis analyze_raw_trace(
    const RawTraceDocument& doc,
    const TraceAnalyzeOptions& opts = {},
    const DemangleFn& demangle = {});

// Detect high-signal Pass 3 compile-time smells.
// Exact port of Python bssan.trace.analyze_pass3_smells.
std::vector<Pass3Smell> analyze_pass3_smells(
    const TraceAnalysis* trace,
    const ObjectSummary* obj = nullptr,
    const AstStats* ast = nullptr);

// Extract (parse_ms, inst_ms, be_ms) matching trace.py extract_parse_inst_be_ms.
struct ParseInstBeMs {
    std::optional<double> parse_ms;
    std::optional<double> inst_ms;
    std::optional<double> be_ms;
};
ParseInstBeMs extract_parse_inst_be_ms(const TraceAnalysis& trace);

// Hand-written parser for `clang++ -Xclang -print-stats` stderr (no <regex>).
AstStats parse_clang_print_stats(std::string_view stderr_text);

}  // namespace bssan
