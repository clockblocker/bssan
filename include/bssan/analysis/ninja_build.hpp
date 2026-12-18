#pragma once

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

#include "bssan/model/build_types.hpp"

namespace bssan {

struct NinjaDisplayInfo {
    std::string display_name;
    std::string target;
    std::string directory;
    std::string source_rel;
};

std::string classify_ninja_target(std::string_view output);
NinjaDisplayInfo parse_ninja_output_display(std::string_view output);

NinjaBuildAnalysis analyze_ninja_log(
    const std::filesystem::path& target_dir_or_log,
    std::size_t top_n = 15,
    const std::optional<std::string>& filter_glob = std::nullopt,
    bool all_runs = false,
    const std::optional<std::string>& label = std::nullopt);

NinjaBuildComparison compare_ninja_builds(
    const NinjaBuildAnalysis& before,
    const NinjaBuildAnalysis& after,
    std::size_t top_n = 15);

}  // namespace bssan
