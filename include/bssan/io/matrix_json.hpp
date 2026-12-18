#pragma once

#include <filesystem>
#include <string>

#include "bssan/model/matrix_run_types.hpp"

namespace bssan {

bool read_matrix_full_report_file(const std::filesystem::path& path,
                                  MatrixFullReport& out,
                                  std::string& err);

std::string write_matrix_full_report_json(const MatrixFullReport& report, bool pretty = true);

bool write_matrix_checkpoint_atomic(const std::filesystem::path& path,
                                    const MatrixFullReport& report,
                                    std::string& err);

}  // namespace bssan
