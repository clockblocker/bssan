#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "bssan/model/process_types.hpp"

namespace bssan {

// Process-group-guarded subprocess execution (POSIX setpgid + killpg SIGTERM->SIGKILL on timeout)
// with direct kernel wait4() Peak RSS (MB) and user/sys CPU capture.
// timeout_s <= 0 or nullopt disables the timeout.
TimedSubprocessResult run_timed_subprocess(
    const std::vector<std::string>& cmd,
    const std::optional<std::filesystem::path>& cwd = std::nullopt,
    const std::optional<std::string_view>& input_text = std::nullopt,
    std::optional<double> timeout_s = kDefaultTimeoutSeconds);

SubprocessOutcome run_subprocess_guarded(
    const std::vector<std::string>& cmd,
    const std::optional<std::filesystem::path>& cwd = std::nullopt,
    const std::optional<std::string_view>& input_text = std::nullopt,
    std::optional<double> timeout_s = kDefaultTimeoutSeconds);

// Locate an executable on PATH (or verify an explicit path with '/').
std::optional<std::string> find_executable(std::string_view name);

}  // namespace bssan
