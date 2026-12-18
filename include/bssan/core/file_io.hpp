#pragma once

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace bssan {

std::string rel_display(const std::filesystem::path& p,
                        const std::vector<std::filesystem::path>& roots);

// File I/O helpers (returns false and populates err on failure).
bool read_file_to_string(const std::filesystem::path& path, std::string& out, std::string& err);
bool write_string_to_file(const std::filesystem::path& path, std::string_view content, std::string& err);

}  // namespace bssan
