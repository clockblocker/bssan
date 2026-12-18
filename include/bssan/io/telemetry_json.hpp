#pragma once

#include <string>

#include "bssan/model/telemetry_types.hpp"

namespace bssan {

std::string write_host_telemetry_probe_json(const HostTelemetryProbeReport& rep, bool pretty = true);
std::string write_host_telemetry_sample_json(const HostTelemetrySample& sample, bool pretty = true);

}  // namespace bssan
