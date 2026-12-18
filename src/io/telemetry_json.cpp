#include "bssan/io/telemetry_json.hpp"

#include <rfl/NoOptionals.hpp>
#include <rfl/json.hpp>

namespace bssan {

std::string write_host_telemetry_probe_json(const HostTelemetryProbeReport& rep, bool pretty) {
    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write<rfl::NoOptionals>(rep, flags);
}

std::string write_host_telemetry_sample_json(const HostTelemetrySample& sample, bool pretty) {
    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write<rfl::NoOptionals>(sample, flags);
}

}  // namespace bssan
