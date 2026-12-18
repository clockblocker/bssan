#pragma once

#include <optional>
#include <string>
#include <vector>

namespace bssan {

inline constexpr int kSchemaVersion = 1;
inline constexpr double kDefaultTimeoutSeconds = 120.0;

struct SubprocessOutcome {
    int returncode = 0;
    std::string stdout_text;
    std::string stderr_text;
    bool timed_out = false;
    std::optional<double> timeout_s;
};

struct TimingMetrics {
    std::optional<double> rss_mb;
    std::optional<double> wall_s;
    std::optional<double> user_s;
    std::optional<double> sys_s;
    bool timed_out = false;
};

struct TimedSubprocessResult {
    SubprocessOutcome outcome;
    TimingMetrics timing;
};

}  // namespace bssan
