#include "bssan/analysis/host_telemetry.hpp"

#include "bssan/core/file_io.hpp"
#include "bssan/core/process.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <cmath>
#include <filesystem>
#include <sstream>

namespace bssan {

namespace {

bool parse_kv_double(std::string_view tok, std::string_view key, std::optional<double>& dst) {
    if (!tok.starts_with(key) || tok.size() <= key.size() || tok[key.size()] != '=') return false;
    try {
        double v = std::stod(std::string(tok.substr(key.size() + 1)));
        if (std::isfinite(v)) dst = v;
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_kv_i64(std::string_view tok, std::string_view key, std::optional<int64_t>& dst) {
    if (!tok.starts_with(key) || tok.size() <= key.size() || tok[key.size()] != '=') return false;
    try {
        dst = std::stoll(std::string(tok.substr(key.size() + 1)));
        return true;
    } catch (...) {
        return false;
    }
}

std::string canonical_perf_event(std::string_view raw) {
    std::string s = to_lower_ascii(trim_sv(raw));
    // Strip modifier suffixes like `:u`, `:k`, `:uk`
    if (auto col = s.find(':'); col != std::string::npos) s.resize(col);
    // Handle `cpu_core/cycles/` or `cpu_atom/instructions/` hybrid PMU names
    if (auto sl = s.find('/'); sl != std::string::npos) {
        auto sl2 = s.find('/', sl + 1);
        if (sl2 != std::string::npos && sl2 > sl + 1) {
            s = s.substr(sl + 1, sl2 - sl - 1);
        }
    }
    if (s == "cpu-cycles") return "cycles";
    if (s == "faults") return "page-faults";
    if (s == "cs") return "context-switches";
    if (s == "migrations") return "cpu-migrations";
    return s;
}

PerfCounterValue parse_perf_val_field(std::string_view val_sv) {
    PerfCounterValue out;
    val_sv = trim_sv(val_sv);
    std::string lower = to_lower_ascii(val_sv);
    if (lower.empty()) {
        out.status = "unavailable";
        return out;
    }
    if (lower.find("not supported") != std::string::npos) {
        out.status = "not_supported";
        return out;
    }
    if (lower.find("not counted") != std::string::npos) {
        out.status = "not_counted";
        return out;
    }
    // Parse integer or floating count (strip commas/spaces if locale leaked).
    std::string digits;
    digits.reserve(val_sv.size());
    for (char c : val_sv) {
        if ((c >= '0' && c <= '9') || c == '.' || c == '-') digits.push_back(c);
    }
    if (digits.empty()) {
        out.status = "unavailable";
        return out;
    }
    try {
        double v = std::stod(digits);
        if (std::isfinite(v) && v >= 0.0) {
            out.status = "ok";
            out.value = static_cast<int64_t>(std::llround(v));
            return out;
        }
    } catch (...) {}
    out.status = "unavailable";
    return out;
}

}  // namespace

PsiResourceSnapshot parse_psi_content(std::string_view text) {
    PsiResourceSnapshot snap;
    bool parsed_any = false;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view line = trim_sv(text.substr(pos, nl - pos));
        pos = nl + 1;
        if (line.empty()) continue;

        bool is_some = line.starts_with("some ");
        bool is_full = line.starts_with("full ");
        if (!is_some && !is_full) continue;
        parsed_any = true;

        std::size_t idx = 5;
        while (idx < line.size()) {
            while (idx < line.size() && (line[idx] == ' ' || line[idx] == '\t')) ++idx;
            std::size_t end = idx;
            while (end < line.size() && line[end] != ' ' && line[end] != '\t') ++end;
            std::string_view tok = line.substr(idx, end - idx);
            idx = end;
            if (tok.empty()) continue;
            if (is_some) {
                parse_kv_double(tok, "avg10", snap.some_avg10);
                parse_kv_double(tok, "avg60", snap.some_avg60);
                parse_kv_double(tok, "avg300", snap.some_avg300);
                parse_kv_i64(tok, "total", snap.some_total_us);
            } else {
                parse_kv_double(tok, "avg10", snap.full_avg10);
                parse_kv_double(tok, "avg60", snap.full_avg60);
                parse_kv_double(tok, "avg300", snap.full_avg300);
                parse_kv_i64(tok, "total", snap.full_total_us);
            }
        }
    }
    snap.available = parsed_any;
    return snap;
}

PsiResourceDelta compute_psi_delta(const PsiResourceSnapshot& before,
                                   const PsiResourceSnapshot& after) {
    PsiResourceDelta d;
    if (!before.available || !after.available) {
        d.status = "unavailable";
        return d;
    }
    d.status = "ok";
    d.some_avg10_after = after.some_avg10;
    if (before.some_total_us.has_value() && after.some_total_us.has_value()) {
        d.some_total_delta_us = std::max<int64_t>(0, *after.some_total_us - *before.some_total_us);
    }
    d.full_avg10_after = after.full_avg10;
    if (before.full_total_us.has_value() && after.full_total_us.has_value()) {
        d.full_total_delta_us = std::max<int64_t>(0, *after.full_total_us - *before.full_total_us);
    }
    return d;
}

PerfStatSample parse_perf_stat_csv(std::string_view csv_text) {
    PerfStatSample out;
    int ok_count = 0;
    int seen_count = 0;

    std::size_t pos = 0;
    while (pos < csv_text.size()) {
        std::size_t nl = csv_text.find('\n', pos);
        if (nl == std::string_view::npos) nl = csv_text.size();
        std::string_view line = trim_sv(csv_text.substr(pos, nl - pos));
        pos = nl + 1;
        if (line.empty() || line.front() == '#') continue;

        // `perf stat -x,` fields: value,unit,event,runtime,pct_running,...
        std::vector<std::string_view> fields;
        std::size_t fp = 0;
        while (fp <= line.size()) {
            auto c = line.find(',', fp);
            if (c == std::string_view::npos) c = line.size();
            fields.push_back(line.substr(fp, c - fp));
            if (c == line.size()) break;
            fp = c + 1;
        }
        if (fields.size() < 3) continue;

        const std::string ev = canonical_perf_event(fields[2]);
        const PerfCounterValue val = parse_perf_val_field(fields[0]);

        auto assign_if = [&](PerfCounterValue& slot) {
            ++seen_count;
            // For hybrid CPUs that emit two lines for the same event, sum if both ok.
            if (slot.status == "ok" && val.status == "ok" && slot.value.has_value() && val.value.has_value()) {
                slot.value = *slot.value + *val.value;
            } else if (slot.status != "ok") {
                slot = val;
            }
            if (val.status == "ok") ++ok_count;
        };

        if (ev == "cycles") assign_if(out.cycles);
        else if (ev == "instructions") assign_if(out.instructions);
        else if (ev == "cache-misses") assign_if(out.cache_misses);
        else if (ev == "page-faults") assign_if(out.page_faults);
        else if (ev == "context-switches") assign_if(out.context_switches);
        else if (ev == "cpu-migrations") assign_if(out.cpu_migrations);
    }

    if (seen_count == 0) {
        out.status = "unavailable";
    } else if (ok_count == 0) {
        out.status = "unavailable";
    } else if (ok_count < 6) {
        out.status = "partial";
    } else {
        out.status = "ok";
    }
    return out;
}

PsiResourceSnapshot read_proc_pressure(std::string_view resource) {
    const std::filesystem::path p = std::filesystem::path("/proc/pressure") / std::string(resource);
    std::string text, err;
    if (!read_file_to_string(p, text, err)) return {};
    return parse_psi_content(text);
}

TelemetryCapabilities probe_host_telemetry_capabilities(bool run_live_perf_probe) {
    TelemetryCapabilities cap;

    // 1. Detect WSL
    std::string proc_ver, err;
    if (read_file_to_string("/proc/version", proc_ver, err)) {
        std::string low = to_lower_ascii(proc_ver);
        if (low.find("microsoft") != std::string::npos || low.find("wsl") != std::string::npos) {
            cap.is_wsl = true;
            cap.notes.emplace_back("WSL environment detected; hardware PMU counters are often unsupported.");
        }
    }

    // 2. Read perf_event_paranoid
    std::string para;
    if (read_file_to_string("/proc/sys/kernel/perf_event_paranoid", para, err)) {
        try { cap.perf_event_paranoid = std::stoi(trim(para)); } catch (...) {}
    }

    // 3. Probe Linux PSI `/proc/pressure/{cpu,io,memory}`
    cap.psi_cpu = read_proc_pressure("cpu").available ? "available" : "unavailable";
    cap.psi_io = read_proc_pressure("io").available ? "available" : "unavailable";
    cap.psi_memory = read_proc_pressure("memory").available ? "available" : "unavailable";
    if (cap.psi_cpu == "unavailable" && cap.psi_io == "unavailable" && cap.psi_memory == "unavailable") {
        cap.notes.emplace_back("/proc/pressure/* is not exposed by this kernel; PSI telemetry stays null/unavailable.");
    }

    // 4. Probe `perf stat` HW vs SW counters
    auto perf_bin = find_executable("perf");
    if (!perf_bin.has_value()) {
        cap.perf_hw = "unavailable";
        cap.perf_sw = "unavailable";
        cap.notes.emplace_back("`perf` binary not found on PATH.");
        return cap;
    }
    cap.perf_path = *perf_bin;

    if (!run_live_perf_probe) return cap;

    auto res = run_subprocess_guarded(
        {*perf_bin, "stat", "-x,", "-e", "cycles,instructions,context-switches,page-faults", "--", "/bin/true"},
        std::nullopt, std::nullopt, 5.0);
    if (res.timed_out || res.returncode != 0) {
        std::string low = to_lower_ascii(res.stderr_text);
        if (low.find("not found for kernel") != std::string::npos ||
            low.find("wsl") != std::string::npos) {
            cap.perf_hw = "unsupported_in_environment";
            cap.perf_sw = "unsupported_in_environment";
            cap.notes.push_back("perf stat unavailable for this kernel: " + shorten(trim(res.stderr_text), 140));
        } else if (low.find("permission") != std::string::npos ||
                   low.find("paranoid") != std::string::npos ||
                   low.find("access to performance monitoring") != std::string::npos) {
            cap.perf_hw = "restricted_paranoid";
            cap.perf_sw = "restricted_paranoid";
            cap.notes.push_back("perf stat restricted by kernel perf_event_paranoid.");
        } else {
            cap.perf_hw = "unavailable";
            cap.perf_sw = "unavailable";
            cap.notes.push_back("perf stat probe failed: " + shorten(trim(res.stderr_text), 140));
        }
        return cap;
    }

    auto parsed = parse_perf_stat_csv(res.stderr_text);
    if (parsed.cycles.status == "ok" || parsed.instructions.status == "ok") {
        cap.perf_hw = "available";
    } else if (parsed.cycles.status == "not_supported") {
        cap.perf_hw = "unsupported_in_environment";
    } else {
        cap.perf_hw = "unavailable";
    }

    if (parsed.context_switches.status == "ok" || parsed.page_faults.status == "ok") {
        cap.perf_sw = "available";
    } else if (parsed.context_switches.status == "not_supported") {
        cap.perf_sw = "unsupported_in_environment";
    } else {
        cap.perf_sw = "unavailable";
    }

    return cap;
}

HostTelemetryProbeReport run_host_telemetry_probe() {
    HostTelemetryProbeReport rep;
    rep.capabilities = probe_host_telemetry_capabilities(true);
    rep.psi_cpu = read_proc_pressure("cpu");
    rep.psi_io = read_proc_pressure("io");
    rep.psi_memory = read_proc_pressure("memory");
    return rep;
}

std::string format_host_telemetry_probe(const HostTelemetryProbeReport& rep) {
    std::ostringstream os;
    const auto& c = rep.capabilities;
    os << "=== BSSan Host Telemetry Capabilities ===\n"
       << "  Environment : " << (c.is_wsl ? "WSL / virtualized Linux" : "Linux")
       << (c.perf_event_paranoid ? (" (perf_event_paranoid=" + std::to_string(*c.perf_event_paranoid) + ")") : "")
       << "\n"
       << "  perf HW PMU : " << c.perf_hw << (c.perf_path.empty() ? "" : (" (" + c.perf_path + ")")) << "\n"
       << "  perf SW cnt : " << c.perf_sw << "\n"
       << "  PSI cpu     : " << c.psi_cpu
       << (rep.psi_cpu.some_avg10 ? (" (some avg10=" + std::to_string(*rep.psi_cpu.some_avg10) + "%)") : "") << "\n"
       << "  PSI io      : " << c.psi_io
       << (rep.psi_io.some_avg10 ? (" (some avg10=" + std::to_string(*rep.psi_io.some_avg10) + "%)") : "") << "\n"
       << "  PSI memory  : " << c.psi_memory
       << (rep.psi_memory.some_avg10 ? (" (some avg10=" + std::to_string(*rep.psi_memory.some_avg10) + "%)") : "") << "\n";
    for (const auto& n : c.notes) os << "  Note        : " << n << "\n";
    return os.str();
}

}  // namespace bssan
