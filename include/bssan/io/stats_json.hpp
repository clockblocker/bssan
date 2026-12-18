#pragma once

#include <filesystem>
#include <string>
#include <string_view>

#include "bssan/model/stats_types.hpp"

namespace bssan {

bool read_matrix_report_json_str(std::string_view json_text, MatrixReport& out, std::string& err);
bool read_matrix_report_json_file(const std::filesystem::path& path, MatrixReport& out, std::string& err);

std::string write_matrix_confidence_json(const MatrixConfidenceReport& report, bool pretty = true);
std::string write_stochastic_comparison_json(const StochasticComparison& comp, bool pretty = true);

}  // namespace bssan
