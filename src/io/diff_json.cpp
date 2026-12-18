#include "bssan/io/diff_json.hpp"

#include "bssan/core/file_io.hpp"
#include "bssan/core/string_utils.hpp"

#include <rfl/Generic.hpp>
#include <rfl/Omittable.hpp>
#include <rfl/Present.hpp>
#include <rfl/json.hpp>

#include <cmath>

namespace bssan {

namespace detail_diff_io {

template <class T>
using Nullable = rfl::Present<std::optional<T>>;

std::string get_str(const rfl::Generic::Object& o, const std::string& k) {
    auto r = o.get(k);
    if (!r) return "";
    if (auto s = r.value().to_string()) return *s;
    return "";
}

std::optional<double> get_num(const rfl::Generic::Object& o, const std::string& k) {
    auto r = o.get(k);
    if (!r) return std::nullopt;
    if (r.value().to_bool()) return std::nullopt;
    if (auto i = r.value().to_int()) return static_cast<double>(*i);
    if (auto d = r.value().to_double()) {
        if (std::isfinite(*d)) return *d;
    }
    return std::nullopt;
}

std::optional<int64_t> get_nonneg_int(const rfl::Generic::Object& o, const std::string& k) {
    auto r = o.get(k);
    if (!r) return std::nullopt;
    if (r.value().to_bool()) return std::nullopt;
    if (auto i = r.value().to_int()) {
        return (*i >= 0) ? std::optional<int64_t>(*i) : std::nullopt;
    }
    if (auto d = r.value().to_double()) {
        if (std::isfinite(*d) && *d >= 0.0 && std::floor(*d) == *d) {
            return static_cast<int64_t>(*d);
        }
    }
    return std::nullopt;
}

bool row_is_ok(const rfl::Generic::Object& o) {
    if (auto to = o.get("timed_out")) {
        if (auto b = to.value().to_bool(); b && *b) return false;
    }
    if (auto okf = o.get("ok")) {
        auto b = okf.value().to_bool();
        return b.has_value() && *b;
    }
    if (!trim(get_str(o, "error")).empty()) return false;
    const std::string st = to_lower_ascii(trim(get_str(o, "status")));
    if (st == "fail" || st == "failed" || st == "error" || st == "timeout" || st == "timed_out") {
        return false;
    }
    return true;
}

// Wire structs omitting `_all_changed` and emitting explicit `null` inside per-snapshot arrays.
struct WireDiffPass1HeaderRow {
    std::string header;
    std::vector<Nullable<int64_t>> pp_loc;
    std::vector<Nullable<int64_t>> deltas;
    std::vector<Nullable<double>> pcts;
    int64_t max_abs_delta = 0;
    std::vector<std::map<std::string, std::vector<std::string>>> new_banned;
    std::vector<std::map<std::string, std::vector<std::string>>> removed_banned;
};

struct WireDiffPass1Section {
    std::vector<WireDiffPass1HeaderRow> headers;
    int64_t total_changed_headers = 0;
    std::vector<DiffBannedChange> banned_changes;
};

struct WireDiffPass2Section {
    std::vector<Nullable<int64_t>> totals;
    std::vector<DiffPass2Comparison> comparisons;
    std::vector<DiffFinding> new_findings;
    std::vector<DiffFinding> fixed_findings;
};

struct WireDiffPass3MetricSeries {
    std::string label;
    std::string format;
    std::vector<Nullable<double>> values;
    std::vector<Nullable<double>> deltas;
    std::vector<Nullable<double>> pcts;
};

struct WireDiffPass3TuRow {
    std::string tu;
    std::map<std::string, WireDiffPass3MetricSeries> metrics;
};

struct WireDiffPass3Section {
    std::vector<WireDiffPass3TuRow> tus;
    std::vector<DiffPass3Alert> alerts;
};

struct WireMultiDiffReport {
    int schema_version = 1;
    std::string tool;
    std::string subcommand;
    std::vector<std::string> labels;
    WireDiffPass1Section pass1;
    WireDiffPass2Section pass2;
    WireDiffPass3Section pass3;
    rfl::Omittable<std::vector<std::string>> regressions;
    rfl::Omittable<bool> passed;
};

}  // namespace detail_diff_io

using namespace detail_diff_io;

bool read_diff_snapshot_json_str(const std::string& json_text,
                                 DiffSnapshotInput& out,
                                 std::string& err) {
    out = DiffSnapshotInput{};
    auto parsed = rfl::json::read<rfl::Generic>(json_text);
    if (!parsed) {
        err = parsed.error().what();
        return false;
    }
    auto root = parsed->to_object();
    if (!root) {
        err = "Expected JSON object at snapshot root";
        return false;
    }

    // Pass 1
    if (auto p1 = root->get("pass1")) {
        if (auto p1o = p1.value().to_object()) {
            if (auto hdrs = p1o->get("headers")) {
                if (auto arr = hdrs.value().to_array()) {
                    out.has_pass1 = true;
                    for (const auto& el : *arr) {
                        auto ho = el.to_object();
                        if (!ho) {
                            out.pass1_has_invalid_entry = true;
                            continue;
                        }
                        std::string hname = get_str(*ho, "header");
                        if (trim(hname).empty()) {
                            out.pass1_has_invalid_entry = true;
                            continue;
                        }
                        DiffSnapshotPass1Header h;
                        h.header = std::move(hname);
                        h.ok = row_is_ok(*ho);
                        if (auto to = ho->get("timed_out")) {
                            if (auto b = to.value().to_bool()) h.timed_out = *b;
                        }
                        h.pp_loc = get_nonneg_int(*ho, "pp_loc");
                        if (auto b = ho->get("banned")) {
                            if (auto bo = b.value().to_object()) {
                                for (const auto& [bk, bv] : *bo) {
                                    std::vector<std::string> chain;
                                    if (auto ba = bv.to_array()) {
                                        for (const auto& cel : *ba) {
                                            if (auto cs = cel.to_string()) chain.push_back(*cs);
                                        }
                                    }
                                    h.banned[bk] = std::move(chain);
                                }
                            } else if (!b.value().is_null()) {
                                h.banned_valid = false;
                            }
                        }
                        if (auto c = ho->get("banned_culprits")) {
                            if (auto co = c.value().to_object()) {
                                for (const auto& [ck, cv] : *co) {
                                    if (auto cs = cv.to_string()) h.banned_culprits[ck] = *cs;
                                }
                            } else if (!c.value().is_null()) {
                                h.banned_valid = false;
                            }
                        }
                        out.pass1_headers.push_back(std::move(h));
                    }
                }
            }
        }
    }

    // Pass 2
    if (auto p2 = root->get("pass2")) {
        if (auto p2o = p2.value().to_object()) {
            out.pass2_total_findings = get_nonneg_int(*p2o, "total_findings");
            if (auto fs = p2o->get("findings")) {
                if (auto arr = fs.value().to_array()) {
                    for (const auto& el : *arr) {
                        if (auto fo = el.to_object()) {
                            DiffFinding f;
                            f.file = get_str(*fo, "file");
                            if (f.file.empty()) f.file = get_str(*fo, "header");
                            f.line = static_cast<int>(get_nonneg_int(*fo, "line").value_or(0));
                            f.col = static_cast<int>(get_nonneg_int(*fo, "col").value_or(1));
                            f.check = get_str(*fo, "check");
                            f.message = get_str(*fo, "message");
                            out.pass2_findings.push_back(std::move(f));
                        }
                    }
                }
            }
        }
    }

    // Pass 3
    if (auto p3 = root->get("pass3")) {
        if (auto p3o = p3.value().to_object()) {
            if (auto tus = p3o->get("tus")) {
                if (auto arr = tus.value().to_array()) {
                    for (const auto& el : *arr) {
                        auto to = el.to_object();
                        if (!to) continue;
                        DiffSnapshotPass3Tu tu;
                        tu.tu = get_str(*to, "tu");
                        if (tu.tu.empty()) continue;
                        if (auto okf = to->get("ok")) {
                            if (auto b = okf.value().to_bool()) tu.ok = *b;
                        }
                        if (tu.ok) {
                            auto put_if = [&](const std::string& k, std::optional<double> v) {
                                if (v.has_value()) tu.metrics[k] = *v;
                            };
                            if (auto ast = to->get("ast_stats")) {
                                if (auto ao = ast.value().to_object()) {
                                    for (const char* k : {"ast_alloc_bytes", "class_tpl_specs",
                                                          "template_spec_types", "subst_tpl_parm_types",
                                                          "decls_total", "stmts_total", "max_cfg_blocks"}) {
                                        put_if(k, get_num(*ao, k));
                                    }
                                }
                            }
                            if (auto tr = to->get("trace")) {
                                if (auto tro = tr.value().to_object()) {
                                    put_if("max_instantiation_depth", get_num(*tro, "max_instantiation_depth"));
                                    if (auto tot = tro->get("totals_ms")) {
                                        if (auto toto = tot.value().to_object()) {
                                            put_if("fe_ms", get_num(*toto, "Frontend"));
                                            put_if("be_ms", get_num(*toto, "Backend"));
                                        }
                                    }
                                }
                            }
                            if (auto obj = to->get("object")) {
                                if (auto oo = obj.value().to_object()) {
                                    put_if("obj_bytes", get_num(*oo, "obj_bytes"));
                                    put_if("total_mangled_name_bytes", get_num(*oo, "total_mangled_name_bytes"));
                                    put_if("max_mangled_name_len", get_num(*oo, "max_mangled_name_len"));
                                    if (auto secs = oo->get("sections")) {
                                        if (auto so = secs.value().to_object()) {
                                            put_if("sec_text", get_num(*so, ".text"));
                                            put_if("sec_strtab", get_num(*so, ".strtab"));
                                        }
                                    }
                                }
                            }
                            if (auto tim = to->get("timing")) {
                                if (auto timo = tim.value().to_object()) {
                                    put_if("rss_mb", get_num(*timo, "rss_mb"));
                                }
                            }
                        }
                        out.pass3_tus.push_back(std::move(tu));
                    }
                }
            }
        }
    }
    return true;
}

bool read_diff_snapshot_json_file(const std::filesystem::path& path,
                                  DiffSnapshotInput& out,
                                  std::string& err) {
    std::string txt;
    if (!read_file_to_string(path, txt, err)) return false;
    return read_diff_snapshot_json_str(txt, out, err);
}

std::string write_multi_diff_report_json(const MultiDiffReport& rep, bool pretty) {
    WireMultiDiffReport w;
    w.schema_version = rep.schema_version;
    w.tool = rep.tool;
    w.subcommand = rep.subcommand;
    w.labels = rep.labels;

    w.pass1.total_changed_headers = rep.pass1.total_changed_headers;
    w.pass1.banned_changes = rep.pass1.banned_changes;
    for (const auto& r : rep.pass1.headers) {
        WireDiffPass1HeaderRow wr;
        wr.header = r.header;
        for (const auto& v : r.pp_loc) wr.pp_loc.emplace_back(v);
        for (const auto& v : r.deltas) wr.deltas.emplace_back(v);
        for (const auto& v : r.pcts) wr.pcts.emplace_back(v);
        wr.max_abs_delta = r.max_abs_delta;
        wr.new_banned = r.new_banned;
        wr.removed_banned = r.removed_banned;
        w.pass1.headers.push_back(std::move(wr));
    }

    for (const auto& t : rep.pass2.totals) w.pass2.totals.emplace_back(t);
    w.pass2.comparisons = rep.pass2.comparisons;
    w.pass2.new_findings = rep.pass2.new_findings;
    w.pass2.fixed_findings = rep.pass2.fixed_findings;

    w.pass3.alerts = rep.pass3.alerts;
    for (const auto& tu : rep.pass3.tus) {
        WireDiffPass3TuRow wt;
        wt.tu = tu.tu;
        for (const auto& [k, m] : tu.metrics) {
            WireDiffPass3MetricSeries wm;
            wm.label = m.label;
            wm.format = m.format;
            for (const auto& v : m.values) wm.values.emplace_back(v);
            for (const auto& v : m.deltas) wm.deltas.emplace_back(v);
            for (const auto& v : m.pcts) wm.pcts.emplace_back(v);
            wt.metrics[k] = std::move(wm);
        }
        w.pass3.tus.push_back(std::move(wt));
    }

    if (rep.regressions.has_value()) w.regressions = *rep.regressions;
    if (rep.passed.has_value()) w.passed = *rep.passed;

    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write(w, flags);
}

}  // namespace bssan
