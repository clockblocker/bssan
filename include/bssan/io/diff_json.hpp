#pragma once

#include <filesystem>
#include <string>

#include "bssan/model/diff_types.hpp"

namespace bssan {

bool read_diff_snapshot_json_file(const std::filesystem::path& path,
                                  DiffSnapshotInput& out,
                                  std::string& err);

bool read_diff_snapshot_json_str(const std::string& json_text,
                                 DiffSnapshotInput& out,
                                 std::string& err);

std::string write_multi_diff_report_json(const MultiDiffReport& report, bool pretty = true);

}  // namespace bssan
