#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

struct CdbFlags {
    std::vector<std::string> includes;
    std::vector<std::string> isystems;
    std::vector<std::string> defines;
    std::optional<std::string> std_ver;
    std::vector<std::string> extra_flags;
};

// Look up compile flags for `target_file` (or merge project-wide flags if target_file is empty)
// from a build directory containing `compile_commands.json` or a direct path to `compile_commands.json`.
bool load_cdb_flags(const std::filesystem::path& cdb_or_build_dir,
                    const std::optional<std::filesystem::path>& target_file,
                    CdbFlags& out,
                    std::string& err);

}  // namespace bssan
