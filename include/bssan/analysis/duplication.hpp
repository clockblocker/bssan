#pragma once

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "bssan/model/dup_types.hpp"
#include "bssan/model/object_types.hpp"

namespace bssan {

struct DupOptions {
    std::size_t top_n = 20;
    int64_t min_tu_count = 2;
    int64_t min_bytes = 1;
    std::string rank_by = "redundant";  // "redundant", "total", "unique"
    bool only_templates = false;
    bool include_compiler_labels = false;
    std::vector<std::string> exclude_globs;
};

// Discover `.o` files recursively from directories and explicit paths in deterministic order.
std::vector<std::filesystem::path> discover_object_files(
    const std::vector<std::filesystem::path>& inputs,
    const std::vector<std::string>& exclude_globs = {});

// Pure C++20 cross-TU duplication engine consuming RawObjectInspection results from LLVMObject.
DupReport analyze_cross_tu_duplication(
    const std::vector<std::string>& input_labels,
    const std::vector<RawObjectInspection>& object_inspections,
    const std::optional<RawObjectInspection>& linked_binary = std::nullopt,
    const DupOptions& opts = {});

}  // namespace bssan
