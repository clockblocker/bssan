#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

struct OptRemarkRecord {
    std::string kind;  // "Passed", "Missed", "Analysis"
    std::string pass;  // "inline", "loop-vectorize", "slp-vectorizer", "loop-unroll", ...
    std::string name;  // "AlwaysInline", "Inlined", "NeverInline", "Vectorized", ...
    std::string function_mangled;
    std::string function_demangled;
    std::string family;
    std::string file;
    int line = 0;
    int column = 0;
    std::string callee_mangled;
    std::string callee_demangled;
    std::string message;
};

struct OptRemarkPassCount {
    std::string pass;
    int64_t passed = 0;
    int64_t missed = 0;
    int64_t analysis = 0;
    int64_t total = 0;
};

struct OptRemarkFunctionSummary {
    std::string function_mangled;
    std::string function_demangled;
    std::string family;
    std::string source_loc;
    int64_t total_remarks = 0;
    int64_t passed_count = 0;
    int64_t missed_count = 0;
    int64_t analysis_count = 0;
    int64_t inline_passed = 0;
    int64_t inline_missed = 0;
    int64_t vectorize_passed = 0;
    int64_t vectorize_missed = 0;
    int64_t unroll_passed = 0;
    int64_t unroll_missed = 0;
    std::optional<double> opt_function_ms;
    std::optional<int64_t> elf_symbol_bytes;
    std::string join_match_kind = "none";  // "exact_mangled", "demangled", "family", "none"
};

struct OptRemarksSummary {
    std::string remarks_path;
    int64_t total_remarks = 0;
    int64_t passed_count = 0;
    int64_t missed_count = 0;
    int64_t analysis_count = 0;
    int64_t inline_passed = 0;
    int64_t inline_missed = 0;
    int64_t vectorize_passed = 0;
    int64_t vectorize_missed = 0;
    int64_t unroll_passed = 0;
    int64_t unroll_missed = 0;
    int64_t functions_with_remarks = 0;
    int64_t joined_opt_function_count = 0;
    int64_t joined_elf_symbol_count = 0;
    std::vector<OptRemarkPassCount> by_pass;
    std::vector<OptRemarkFunctionSummary> top_functions;
};

}  // namespace bssan
