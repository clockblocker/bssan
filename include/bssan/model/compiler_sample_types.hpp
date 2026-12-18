#pragma once

#include <optional>
#include <string>
#include <vector>

namespace bssan {

struct CompilerSampleBucket {
    std::string bucket;
    double samples = 0.0;
    double pct = 0.0;
    std::vector<std::string> top_symbols;
};

struct CompilerTraceCorrelation {
    double execute_compiler_ms = 0.0;
    double frontend_ms = 0.0;
    double backend_ms = 0.0;
    double traced_fine_frontend_ms = 0.0;
    double opaque_frontend_gap_ms = 0.0;
    std::string note;
};

struct CompilerSampleReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "sample-compiler";
    bool diagnostic_only = true;  // Strictly out-of-band; never mixed into timed benchmark loops
    bool ok = true;
    std::string status = "ok";    // "ok", "unavailable", "stripped_symbols"
    std::string unavailable_reason;
    std::string compiler;
    std::string input_tu;
    double total_samples = 0.0;
    double resolved_symbol_pct = 0.0;
    std::vector<CompilerSampleBucket> buckets;
    std::optional<CompilerTraceCorrelation> trace_correlation;
    std::vector<std::string> notes;
};

}  // namespace bssan
