#include "bssan/io/trace_json.hpp"

#include "bssan/core/file_io.hpp"

#include <rfl/DefaultIfMissing.hpp>
#include <rfl/Generic.hpp>
#include <rfl/json.hpp>

#include <cmath>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

namespace detail_trace_reader_io {

// Fast typed reflect-cpp DTO for standard Clang -ftime-trace JSON files.
// Unknown keys (beginningOfTime, cat, args.count, args."avg ms", etc.) are
// skipped cleanly by DirectJsonReader without DOM allocation.
struct FastTraceArgs {
    std::optional<std::string> detail;
};

struct FastTraceEvent {
    std::optional<int64_t> pid;
    std::optional<int64_t> tid;
    std::optional<int64_t> id;
    std::optional<std::string> ph;
    std::optional<double> ts;
    std::optional<double> dur;
    std::optional<std::string> name;
    std::optional<FastTraceArgs> args;
};

struct FastClangTraceDoc {
    std::optional<std::vector<FastTraceEvent>> traceEvents;
};

std::optional<double> generic_to_finite_double(const rfl::Generic& g) {
    if (g.to_bool()) return std::nullopt;
    if (auto iv = g.to_int()) return static_cast<double>(*iv);
    if (auto dv = g.to_double()) {
        if (std::isfinite(*dv)) return *dv;
    }
    return std::nullopt;
}

std::optional<int64_t> generic_to_int64(const rfl::Generic& g) {
    if (g.to_bool()) return std::nullopt;
    if (auto iv = g.to_int()) return static_cast<int64_t>(*iv);
    return std::nullopt;
}

RawTraceDocument parse_via_generic_fallback(std::string_view json_text) {
    RawTraceDocument out;
    auto parsed = rfl::json::read<rfl::Generic>(json_text);
    if (!parsed) {
        out.error = "Invalid JSON: " + parsed.error().what();
        return out;
    }
    auto root_obj = parsed->to_object();
    if (!root_obj) {
        out.error = "Expected a JSON object with non-empty traceEvents";
        return out;
    }
    auto ev_field = root_obj->get("traceEvents");
    if (!ev_field) {
        out.error = "Expected a Clang JSON trace with non-empty traceEvents";
        return out;
    }
    auto ev_arr = ev_field->to_array();
    if (!ev_arr || ev_arr->empty()) {
        out.error = "Expected a Clang JSON trace with non-empty traceEvents";
        return out;
    }

    out.events.reserve(ev_arr->size());
    for (const auto& item : *ev_arr) {
        auto ev_obj = item.to_object();
        if (!ev_obj) continue;

        auto name_f = ev_obj->get("name");
        if (!name_f) continue;
        auto name_s = name_f->to_string();
        if (!name_s || name_s->empty()) continue;

        RawTraceEvent ev;
        ev.name = *name_s;

        if (auto ph_f = ev_obj->get("ph")) {
            if (!ph_f->is_null()) {
                if (auto ph_s = ph_f->to_string()) {
                    ev.ph = *ph_s;
                    ev.has_ph = true;
                } else {
                    ev.ph = "\x01";
                    ev.has_ph = true;
                }
            }
        }
        if (auto pid_f = ev_obj->get("pid")) {
            if (auto v = generic_to_int64(*pid_f)) ev.pid = *v;
        }
        if (auto tid_f = ev_obj->get("tid")) {
            if (auto v = generic_to_int64(*tid_f)) ev.tid = *v;
        }
        if (auto id_f = ev_obj->get("id")) {
            if (auto s = id_f->to_string()) {
                ev.id_key = "s:" + *s;
            } else if (auto v = generic_to_int64(*id_f)) {
                ev.id_key = "i:" + std::to_string(*v);
            }
        }
        if (auto ts_f = ev_obj->get("ts")) {
            if (auto v = generic_to_finite_double(*ts_f)) {
                ev.ts_us = *v;
                ev.has_ts = true;
            }
        }
        if (auto dur_f = ev_obj->get("dur")) {
            if (auto v = generic_to_finite_double(*dur_f)) {
                ev.dur_us = *v;
                ev.has_dur = true;
            }
        }
        if (auto args_f = ev_obj->get("args")) {
            if (auto args_obj = args_f->to_object()) {
                if (auto det_f = args_obj->get("detail")) {
                    if (auto det_s = det_f->to_string()) {
                        ev.detail = *det_s;
                    }
                }
            }
        }
        out.events.push_back(std::move(ev));
    }

    out.ok = true;
    return out;
}

}  // namespace detail_trace_reader_io

using namespace detail_trace_reader_io;

RawTraceDocument parse_raw_trace_json_str(std::string_view json_text) {
    auto fast = rfl::json::read<FastClangTraceDoc, rfl::DefaultIfMissing>(json_text);
    if (fast) {
        RawTraceDocument out;
        if (!fast->traceEvents.has_value() || fast->traceEvents->empty()) {
            out.error = "Expected a Clang JSON trace with non-empty traceEvents";
            return out;
        }
        out.events.reserve(fast->traceEvents->size());
        for (auto& src : *fast->traceEvents) {
            if (!src.name.has_value() || src.name->empty()) continue;
            RawTraceEvent ev;
            ev.name = std::move(*src.name);
            if (src.ph.has_value()) {
                ev.ph = std::move(*src.ph);
                ev.has_ph = true;
            }
            ev.pid = src.pid.value_or(0);
            ev.tid = src.tid.value_or(0);
            if (src.id.has_value()) {
                ev.id_key = "i:" + std::to_string(*src.id);
            }
            if (src.ts.has_value() && std::isfinite(*src.ts)) {
                ev.ts_us = *src.ts;
                ev.has_ts = true;
            }
            if (src.dur.has_value() && std::isfinite(*src.dur)) {
                ev.dur_us = *src.dur;
                ev.has_dur = true;
            }
            if (src.args.has_value() && src.args->detail.has_value()) {
                ev.detail = std::move(*src.args->detail);
            }
            out.events.push_back(std::move(ev));
        }
        out.ok = true;
        return out;
    }

    return parse_via_generic_fallback(json_text);
}

RawTraceDocument parse_raw_trace_json_file(const std::filesystem::path& path) {
    std::string contents;
    std::string err;
    if (!read_file_to_string(path, contents, err)) {
        RawTraceDocument out;
        out.error = err;
        return out;
    }
    auto doc = parse_raw_trace_json_str(contents);
    if (!doc.ok && doc.error == "Expected a Clang JSON trace with non-empty traceEvents") {
        doc.error += ": " + path.string();
    }
    return doc;
}

}  // namespace bssan
