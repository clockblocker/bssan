#pragma once

#include <filesystem>
#include <string>
#include <string_view>

#include "bssan/model/runtime_types.hpp"

namespace bssan {

// Parse structured ABBA runtime benchmark JSON from string or file (via reflect-cpp).
bool parse_runtime_ab_json_str(std::string_view json_text,
                               std::string_view source_label,
                               RuntimeAbInput& out,
                               std::string& err);

bool load_runtime_ab_json_file(const std::filesystem::path& path,
                               RuntimeAbInput& out,
                               std::string& err);

}  // namespace bssan
