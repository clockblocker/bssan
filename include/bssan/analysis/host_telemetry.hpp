#pragma once

#include <optional>
#include <string>
#include <string_view>

#include "bssan/model/telemetry_types.hpp"

namespace bssan {

// Parse Linux `/proc/pressure/{cpu,io,memory}` text into a structured snapshot.
PsiResourceSnapshot parse_psi_content(std::string_view text);

// Compute exact microsecond stall deltas between two PSI snapshots.
// If either snapshot is unavailable, status stays "unavailable" and fields stay nullopt.
PsiResourceDelta compute_psi_delta(const PsiResourceSnapshot& before,
                                   const PsiResourceSnapshot& after);

// Parse `perf stat -x,` CSV output. Tokens `<not supported>` and `<not counted>` MUST
// yield std::nullopt (JSON null) with explicit status — NEVER 0.
PerfStatSample parse_perf_stat_csv(std::string_view csv_text);

// Probe host capabilities once (WSL detection, perf_event_paranoid, perf HW/SW events,
// `/proc/pressure/{cpu,io,memory}`). Never throws or fails on restricted environments.
TelemetryCapabilities probe_host_telemetry_capabilities(bool run_live_perf_probe = true);

// Capture current `/proc/pressure/{cpu,io,memory}` snapshot (read-only, microsecond overhead).
PsiResourceSnapshot read_proc_pressure(std::string_view resource);

// Full live probe report for `bssan host-telemetry`.
HostTelemetryProbeReport run_host_telemetry_probe();

std::string format_host_telemetry_probe(const HostTelemetryProbeReport& rep);

}  // namespace bssan
