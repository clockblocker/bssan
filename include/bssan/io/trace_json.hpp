#pragma once

#include <filesystem>
#include <string>
#include <string_view>

#include "bssan/model/trace_types.hpp"

namespace bssan {

// Parse a Clang -ftime-trace JSON string or file into RawTraceDocument via reflect-cpp.
RawTraceDocument parse_raw_trace_json_str(std::string_view json_text);
RawTraceDocument parse_raw_trace_json_file(const std::filesystem::path& path);

// Serialize a TraceReport to Python-compatible JSON via reflect-cpp.
std::string write_trace_report_json(const TraceReport& report, bool pretty = true);

}  // namespace bssan
