#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace bssan {

// Zero-dependency RFC 6234 SHA-256 hex digest (lowercase 64-char hex).
std::string sha256_hex(const uint8_t* data, std::size_t len);
std::string sha256_hex(std::string_view data);
std::optional<std::string> sha256_file_hex(const std::filesystem::path& path);

}  // namespace bssan
