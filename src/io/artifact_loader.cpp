#include "bssan/io/report_json.hpp"

#include <rfl/DefaultIfMissing.hpp>
#include <rfl/Generic.hpp>
#include <rfl/json.hpp>

#include <filesystem>

#include "bssan/core/file_io.hpp"
#include "bssan/core/sha256.hpp"
#include "bssan/core/string_utils.hpp"

namespace bssan {

namespace detail_artifact_io {

struct SubcommandProbe {
    std::optional<std::string> subcommand;
};

std::string get_str(const rfl::Generic::Object& obj, const std::string& key) {
    auto res = obj.get(key);
    if (!res) return "";
    if (auto s = res.value().to_string()) return *s;
    return "";
}

double get_double(const rfl::Generic::Object& obj, const std::string& key, double fallback = 0.0) {
    auto res = obj.get(key);
    if (!res) return fallback;
    if (auto d = res.value().to_double()) return *d;
    if (auto i = res.value().to_int()) return static_cast<double>(*i);
    return fallback;
}

int64_t get_int(const rfl::Generic::Object& obj, const std::string& key, int64_t fallback = 0) {
    auto res = obj.get(key);
    if (!res) return fallback;
    if (auto i = res.value().to_int()) return *i;
    if (auto d = res.value().to_double()) return static_cast<int64_t>(*d);
    return fallback;
}

TraceArtifactSummary parse_trace_generic(const rfl::Generic::Object& root) {
    TraceArtifactSummary out;
    out.tu = get_str(root, "tu");
    out.label = get_str(root, "label");

    const rfl::Generic::Object* trace_obj = nullptr;
    rfl::Generic::Object trace_holder;
    if (auto tr = root.get("trace")) {
        if (auto o = tr.value().to_object()) {
            trace_holder = *o;
            trace_obj = &trace_holder;
        }
    } else if (auto tr2 = root.get("time_trace")) {
        if (auto o = tr2.value().to_object()) {
            trace_holder = *o;
            trace_obj = &trace_holder;
        }
    }

    if (trace_obj != nullptr) {
        if (auto tot = trace_obj->get("totals_ms")) {
            if (auto o = tot.value().to_object()) {
                for (const auto& [k, v] : *o) {
                    if (auto d = v.to_double()) out.totals_ms[k] = *d;
                    else if (auto i = v.to_int()) out.totals_ms[k] = static_cast<double>(*i);
                }
            }
        }
        if (auto arr = trace_obj->get("top_opt_function_families")) {
            if (auto a = arr.value().to_array()) {
                for (const auto& el : *a) {
                    if (auto o = el.to_object()) {
                        OptFunctionFamilyRow r;
                        r.family = get_str(*o, "family");
                        r.full_family = get_str(*o, "full_family");
                        r.count = get_int(*o, "count");
                        r.total_ms = get_double(*o, "total_ms");
                        r.pct = get_double(*o, "pct");
                        out.top_opt_function_families.push_back(std::move(r));
                    }
                }
            }
        }
        if (auto arr = trace_obj->get("top_families_by_self_time")) {
            if (auto a = arr.value().to_array()) {
                for (const auto& el : *a) {
                    if (auto o = el.to_object()) {
                        FamilySelfRow r;
                        r.kind = get_str(*o, "kind");
                        r.family = get_str(*o, "family");
                        r.full_family = get_str(*o, "full_family");
                        r.count = get_int(*o, "count");
                        r.self_ms = get_double(*o, "self_ms");
                        r.pct = get_double(*o, "pct");
                        out.top_families_by_self_time.push_back(std::move(r));
                    }
                }
            }
        }
        auto load_sources = [&](const char* key, const char* hdr_key, const char* ms_key) {
            if (auto arr = trace_obj->get(key)) {
                if (auto a = arr.value().to_array()) {
                    for (const auto& el : *a) {
                        if (auto o = el.to_object()) {
                            TraceSourceRow r;
                            r.header = get_str(*o, hdr_key);
                            r.inclusive_ms = get_double(*o, ms_key);
                            if (!r.header.empty()) out.top_sources.push_back(std::move(r));
                        }
                    }
                }
            }
        };
        load_sources("top_sources", "header", "inclusive_ms");
        if (out.top_sources.empty()) {
            load_sources("top_parsed_headers", "file", "total_ms");
        }
    }

    if (auto arr = root.get("smells")) {
        if (auto a = arr.value().to_array()) {
            for (const auto& el : *a) {
                if (auto o = el.to_object()) {
                    Pass3Smell sm;
                    sm.id = get_str(*o, "id");
                    sm.severity = get_str(*o, "severity");
                    if (sm.severity.empty()) sm.severity = "warn";
                    sm.summary = get_str(*o, "summary");
                    out.smells.push_back(std::move(sm));
                }
            }
        }
    }
    return out;
}

ScanArtifactSummary parse_scan_generic(const rfl::Generic::Object& root) {
    ScanArtifactSummary out;
    if (auto p1 = root.get("pass1")) {
        if (auto o = p1.value().to_object()) {
            if (auto cuts = o->get("cut_edge_ranking")) {
                if (auto a = cuts.value().to_array()) {
                    for (const auto& el : *a) {
                        if (auto co = el.to_object()) {
                            ScanCutEdgeSummary c;
                            c.header = get_str(*co, "header");
                            if (c.header.empty()) c.header = get_str(*co, "edge");
                            c.exclusive_pp_loc = get_int(*co, "exclusive_pp_loc");
                            if (c.exclusive_pp_loc == 0) {
                                c.exclusive_pp_loc = get_int(*co, "total_pp_loc");
                            }
                            c.affected_headers = get_int(*co, "affected_headers");
                            if (c.affected_headers == 0) {
                                c.affected_headers = get_int(*co, "reach");
                            }
                            out.cut_edge_ranking.push_back(std::move(c));
                        }
                    }
                }
            }
        }
    }
    if (auto p2 = root.get("pass2")) {
        if (auto o = p2.value().to_object()) {
            if (auto f = o->get("findings")) {
                if (auto a = f.value().to_array()) {
                    for (const auto& el : *a) {
                        if (auto fo = el.to_object()) {
                            ScanFindingSummary fs;
                            fs.file = get_str(*fo, "file");
                            fs.line = static_cast<int>(get_int(*fo, "line"));
                            fs.check = get_str(*fo, "check");
                            fs.message = get_str(*fo, "message");
                            out.findings.push_back(std::move(fs));
                        }
                    }
                }
            }
        }
    }
    return out;
}

DiffArtifactSummary parse_diff_generic(const rfl::Generic::Object& root) {
    DiffArtifactSummary out;
    if (auto regs = root.get("regressions")) {
        if (auto a = regs.value().to_array()) {
            for (const auto& el : *a) {
                if (auto s = el.to_string()) {
                    out.regressions.push_back(*s);
                } else {
                    out.regressions.push_back(rfl::json::write(el));
                }
            }
        }
    }
    return out;
}

}  // namespace detail_artifact_io

std::optional<ParsedArtifact> parse_bssan_artifact_json(const std::string& json_text,
                                                        const std::string& label,
                                                        const std::string& path_str,
                                                        ReportError& out_error) {
    // Validate JSON root is an object.
    auto generic_res = rfl::json::read<rfl::Generic>(json_text);
    if (!generic_res) {
        out_error = {"json_parse_error",
                     "Failed to parse " + path_str + ": " + generic_res.error().what(),
                     path_str};
        return std::nullopt;
    }
    auto root_obj = generic_res.value().to_object();
    if (!root_obj) {
        out_error = {"invalid_json_root", "Expected JSON object in " + path_str, path_str};
        return std::nullopt;
    }

    ParsedArtifact art;
    art.label = label;
    art.path = path_str;
    art.sha256 = sha256_hex(json_text);
    art.subcommand = detail_artifact_io::get_str(*root_obj, "subcommand");
    if (art.subcommand.empty()) art.subcommand = "unknown";

    if (art.subcommand == "matrix" || root_obj->get("rows").has_value()) {
        auto m = rfl::json::read<MatrixReport, rfl::DefaultIfMissing>(json_text);
        if (!m) {
            out_error = {"json_parse_error",
                         "Failed to decode matrix report " + path_str + ": " + m.error().what(),
                         path_str};
            return std::nullopt;
        }
        art.subcommand = "matrix";
        art.matrix = std::move(*m);
    } else if (art.subcommand == "dup") {
        auto d = rfl::json::read<DupReport, rfl::DefaultIfMissing>(json_text);
        if (!d) {
            out_error = {"json_parse_error",
                         "Failed to decode dup report " + path_str + ": " + d.error().what(),
                         path_str};
            return std::nullopt;
        }
        art.dup = std::move(*d);
    } else if (art.subcommand == "rebuild") {
        auto r = rfl::json::read<RebuildReport, rfl::DefaultIfMissing>(json_text);
        if (!r) {
            out_error = {"json_parse_error",
                         "Failed to decode rebuild report " + path_str + ": " + r.error().what(),
                         path_str};
            return std::nullopt;
        }
        art.rebuild = std::move(*r);
    } else if (art.subcommand == "churn") {
        auto ch = rfl::json::read<ChurnReport, rfl::DefaultIfMissing>(json_text);
        if (!ch) {
            out_error = {"json_parse_error",
                         "Failed to decode churn report " + path_str + ": " + ch.error().what(),
                         path_str};
            return std::nullopt;
        }
        art.churn = std::move(*ch);
    } else if (art.subcommand == "build") {
        auto b = rfl::json::read<NinjaBuildAnalysis, rfl::DefaultIfMissing>(json_text);
        if (!b) {
            out_error = {"json_parse_error",
                         "Failed to decode build report " + path_str + ": " + b.error().what(),
                         path_str};
            return std::nullopt;
        }
        art.build = std::move(*b);
    } else if (art.subcommand == "trace") {
        art.trace = detail_artifact_io::parse_trace_generic(*root_obj);
    } else if (art.subcommand == "scan") {
        art.scan = detail_artifact_io::parse_scan_generic(*root_obj);
    } else if (art.subcommand == "diff") {
        art.diff = detail_artifact_io::parse_diff_generic(*root_obj);
    }

    return art;
}

std::optional<ParsedArtifact> load_bssan_artifact_file(const std::filesystem::path& path,
                                                       ReportError& out_error) {
    if (!std::filesystem::is_regular_file(path)) {
        out_error = {"file_not_found", "Input JSON not found: " + path.string(), path.string()};
        return std::nullopt;
    }
    std::string content;
    std::string err;
    if (!read_file_to_string(path, content, err)) {
        out_error = {"json_parse_error", "Failed to read " + path.string() + ": " + err,
                     path.string()};
        return std::nullopt;
    }
    return parse_bssan_artifact_json(content, path.filename().string(), path.string(), out_error);
}

}  // namespace bssan
