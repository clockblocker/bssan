#pragma once

#include <filesystem>
#include <optional>
#include <string>

#include "bssan/model/report_types.hpp"

namespace bssan {

// Parse any saved BSSan JSON artifact (`matrix`, `dup`, `rebuild`, `trace`, `build`, `scan`, `diff`)
// and compute its SHA-256 hex digest. On failure, returns std::nullopt and sets `out_error`.
std::optional<ParsedArtifact> load_bssan_artifact_file(const std::filesystem::path& path,
                                                       ReportError& out_error);

// Parse a BSSan JSON artifact from an in-memory string (useful for unit tests and stdin).
std::optional<ParsedArtifact> parse_bssan_artifact_json(const std::string& json_text,
                                                        const std::string& label,
                                                        const std::string& path_str,
                                                        ReportError& out_error);

// Serialize `bssan advise --json` output.
std::string write_advise_report_json(const AdviseReport& report, bool pretty = true);

// Serialize `bssan report --json` output (schema_version=1, report_schema_version="1.0").
std::string write_regression_report_json(const RegressionReport& report, bool pretty = true);

}  // namespace bssan
