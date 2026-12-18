#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

struct TelemetryCapabilities {
    bool is_wsl = false;
    std::string perf_hw = "unavailable";  // "available", "unsupported_in_environment", "restricted_paranoid", "unavailable"
    std::string perf_sw = "unavailable";
    std::optional<int> perf_event_paranoid;
    std::string perf_path;
    std::string psi_cpu = "unavailable";  // "available", "unavailable"
    std::string psi_io = "unavailable";
    std::string psi_memory = "unavailable";
    std::vector<std::string> notes;
};

struct PsiResourceSnapshot {
    bool available = false;
    std::optional<double> some_avg10;
    std::optional<double> some_avg60;
    std::optional<double> some_avg300;
    std::optional<int64_t> some_total_us;
    std::optional<double> full_avg10;
    std::optional<double> full_avg60;
    std::optional<double> full_avg300;
    std::optional<int64_t> full_total_us;
};

struct PsiResourceDelta {
    std::string status = "unavailable";  // "ok", "unavailable"
    std::optional<double> some_avg10_after;
    std::optional<int64_t> some_total_delta_us;
    std::optional<double> full_avg10_after;
    std::optional<int64_t> full_total_delta_us;
};

struct PsiDeltaReport {
    PsiResourceDelta cpu;
    PsiResourceDelta io;
    PsiResourceDelta memory;
};

struct PerfCounterValue {
    std::string status = "unavailable";  // "ok", "not_supported", "not_counted", "unavailable"
    std::optional<int64_t> value;
};

struct PerfStatSample {
    std::string status = "unavailable";  // "ok", "partial", "unavailable", "off"
    PerfCounterValue cycles;
    PerfCounterValue instructions;
    PerfCounterValue cache_misses;
    PerfCounterValue page_faults;
    PerfCounterValue context_switches;
    PerfCounterValue cpu_migrations;
};

struct HostTelemetrySample {
    std::string mode = "off";  // "off", "auto", "require"
    TelemetryCapabilities capabilities;
    PsiDeltaReport psi;
    PerfStatSample perf;
};

struct HostTelemetryProbeReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "host-telemetry";
    bool ok = true;
    TelemetryCapabilities capabilities;
    PsiResourceSnapshot psi_cpu;
    PsiResourceSnapshot psi_io;
    PsiResourceSnapshot psi_memory;
};

}  // namespace bssan
