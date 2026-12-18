#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "bssan/model/compiler_sample_types.hpp"
#include "bssan/model/runtime_types.hpp"
#include "bssan/model/trace_types.hpp"

namespace bssan {

// Classify an internal Clang/LLVM or GCC compiler symbol into an explanatory cost bucket.
std::string classify_compiler_symbol(std::string_view sym);

// Analyze a parsed compiler stack sample profile (folded / perf script / perf report)
// and optionally correlate with Clang `-ftime-trace` phase totals.
CompilerSampleReport analyze_compiler_sample_profile(
    const RuntimeProfileSummary& profile,
    const TraceAnalysis* trace = nullptr,
    std::string_view compiler_label = "compiler",
    std::string_view input_tu = "");

// Out-of-band diagnostic sampling of a compiler invocation via `perf record` + `perf script`.
// Probes capabilities first and degrades honestly to status="unavailable" on WSL/restricted hosts.
CompilerSampleReport run_out_of_band_compiler_sample(
    const std::vector<std::string>& compile_cmd,
    const std::optional<std::filesystem::path>& cwd = std::nullopt,
    const TraceAnalysis* trace = nullptr,
    int sample_freq_hz = 999,
    double timeout_s = 120.0);

std::string format_compiler_sample_report(const CompilerSampleReport& rep, bool markdown = false);

}  // namespace bssan
