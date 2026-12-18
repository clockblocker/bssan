#include "bssan/analysis/diff_engine.hpp"

#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fnmatch.h>
#include <map>
#include <set>
#include <sstream>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace bssan {

namespace {

struct Pass3MetricDef {
    const char* key;
    const char* label;
    const char* format;
    bool deterministic;
};

constexpr Pass3MetricDef kPass3Metrics[] = {
    {"ast_alloc_bytes", "AST MB", "mb", true},
    {"class_tpl_specs", "ClsTpl", "int", true},
    {"template_spec_types", "TplTyp", "int", true},
    {"subst_tpl_parm_types", "Subst", "int", true},
    {"decls_total", "Decls", "int", true},
    {"stmts_total", "Stmts", "int", true},
    {"max_cfg_blocks", "MaxCFG", "int", true},
    {"max_instantiation_depth", "MaxDepth", "int", true},
    {"obj_bytes", ".o", "kb", true},
    {"sec_text", ".text", "kb", true},
    {"sec_strtab", ".strtab", "kb", true},
    {"total_mangled_name_bytes", "mangled", "kb", true},
    {"max_mangled_name_len", "maxSym", "bytes", true},
    {"rss_mb", "RSS", "rss", false},
    {"fe_ms", "FE ms", "ms", false},
    {"be_ms", "BE ms", "ms", false},
};

std::string norm_header_path(std::string_view raw) {
    std::string s = trim(raw);
    for (char& c : s) {
        if (c == '\\') c = '/';
    }
    while (s.size() >= 2 && s[0] == '.' && s[1] == '/') {
        s.erase(0, 2);
    }
    return s;
}

bool matches_any_pattern(const std::string& value, const std::vector<std::string>& pats) {
    const std::string low = to_lower_ascii(value);
    for (const auto& raw_p : pats) {
        const std::string p = trim(raw_p);
        if (p.empty()) continue;
        const bool is_glob = p.find_first_of("*?[") != std::string::npos;
        if (is_glob) {
            const std::string plow = to_lower_ascii(p);
            if (::fnmatch(p.c_str(), value.c_str(), 0) == 0 ||
                ::fnmatch(plow.c_str(), low.c_str(), 0) == 0) {
                return true;
            }
        } else {
            if (p == value || low.find(to_lower_ascii(p)) != std::string::npos) {
                return true;
            }
        }
    }
    return false;
}

std::vector<std::string> split_csv_filters(const std::vector<std::string>& items) {
    std::vector<std::string> out;
    for (const auto& item : items) {
        std::size_t pos = 0;
        while (pos <= item.size()) {
            std::size_t comma = item.find(',', pos);
            if (comma == std::string::npos) comma = item.size();
            std::string tok = trim(std::string_view(item).substr(pos, comma - pos));
            if (!tok.empty()) out.push_back(std::move(tok));
            if (comma == item.size()) break;
            pos = comma + 1;
        }
    }
    return out;
}

// Hand-written normalizer (no <regex>) matching Python diff.py:
//   \(\d+-line\b   -> (<N>-line
//   \bline\s+\d+\b -> line <N>
//   :\d+:\d+\b     -> :<L>:<C>
std::string normalize_finding_msg(std::string_view msg) {
    auto is_word = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '_';
    };
    auto is_digit = [](char c) { return c >= '0' && c <= '9'; };
    auto is_ws = [](char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; };

    std::string out;
    out.reserve(msg.size());
    std::size_t i = 0;
    while (i < msg.size()) {
        // Pattern 1: (\d+-line\b
        if (msg[i] == '(' && i + 1 < msg.size() && is_digit(msg[i + 1])) {
            std::size_t j = i + 1;
            while (j < msg.size() && is_digit(msg[j])) ++j;
            if (msg.substr(j, 5) == "-line" &&
                (j + 5 == msg.size() || !is_word(msg[j + 5]))) {
                out.append("(<N>-line");
                i = j + 5;
                continue;
            }
        }
        // Pattern 2: \bline\s+\d+\b
        if (msg.substr(i, 4) == "line" && (i == 0 || !is_word(msg[i - 1]))) {
            std::size_t j = i + 4;
            if (j < msg.size() && is_ws(msg[j])) {
                while (j < msg.size() && is_ws(msg[j])) ++j;
                if (j < msg.size() && is_digit(msg[j])) {
                    std::size_t k = j;
                    while (k < msg.size() && is_digit(msg[k])) ++k;
                    if (k == msg.size() || !is_word(msg[k])) {
                        out.append("line <N>");
                        i = k;
                        continue;
                    }
                }
            }
        }
        // Pattern 3: :\d+:\d+\b
        if (msg[i] == ':' && i + 1 < msg.size() && is_digit(msg[i + 1])) {
            std::size_t j = i + 1;
            while (j < msg.size() && is_digit(msg[j])) ++j;
            if (j < msg.size() && msg[j] == ':' && j + 1 < msg.size() && is_digit(msg[j + 1])) {
                std::size_t k = j + 1;
                while (k < msg.size() && is_digit(msg[k])) ++k;
                if (k == msg.size() || !is_word(msg[k])) {
                    out.append(":<L>:<C>");
                    i = k;
                    continue;
                }
            }
        }
        out.push_back(msg[i++]);
    }
    return out;
}

bool canonicalize_banned_observations(
    const std::string& header_name,
    const std::map<std::string, std::vector<std::string>>& banned_raw,
    const std::map<std::string, std::string>& culprits_raw,
    std::map<std::string, std::vector<std::string>>& canon_banned) {
    canon_banned.clear();

    std::map<std::string, std::set<std::string>> explicit_culs;
    for (const auto& [ck, cv] : culprits_raw) {
        auto cb = canonicalize_banned_key(ck);
        if (!cb.has_value()) return false;
        std::string nc = norm_header_path(cv);
        if (!nc.empty()) explicit_culs[*cb].insert(std::move(nc));
    }

    auto chain_proj_pred = [](const std::vector<std::string>& ch) -> std::string {
        if (ch.size() < 2) return "";
        for (std::size_t idx = ch.size() - 1; idx > 0; --idx) {
            std::string el = trim(ch[idx - 1]);
            if (el.size() >= 2 && el.front() == '<' && el.back() == '>') continue;
            return norm_header_path(el);
        }
        return "";
    };

    std::map<std::string, std::vector<std::vector<std::string>>> chains_by_canon;
    std::map<std::string, std::set<std::string>> preds_by_canon;
    for (const auto& [bk, chain] : banned_raw) {
        auto cb = canonicalize_banned_key(bk);
        if (!cb.has_value()) return false;
        std::string pred = chain_proj_pred(chain);
        if (!pred.empty()) preds_by_canon[*cb].insert(std::move(pred));
        chains_by_canon[*cb].push_back(chain);
    }

    for (const auto& [cb, cands] : chains_by_canon) {
        std::string chosen_cul = header_name;
        if (auto it = explicit_culs.find(cb); it != explicit_culs.end() && !it->second.empty()) {
            chosen_cul = *it->second.begin();
        } else if (auto it2 = preds_by_canon.find(cb);
                   it2 != preds_by_canon.end() && !it2->second.empty()) {
            chosen_cul = *it2->second.begin();
        }

        std::vector<std::vector<std::string>> matching;
        for (const auto& ch : cands) {
            if (ch.size() >= 2 && chain_proj_pred(ch) == chosen_cul) matching.push_back(ch);
        }
        const auto& pool = matching.empty() ? cands : matching;
        if (!pool.empty()) {
            canon_banned[cb] = *std::min_element(pool.begin(), pool.end());
        } else {
            canon_banned[cb] = {};
        }
    }
    return true;
}

std::string fmt_metric_val(const std::optional<double>& val, const std::string& fmt) {
    if (!val.has_value()) return "-";
    if (fmt == "mb") return fmt_mb(static_cast<int64_t>(std::llround(*val)));
    if (fmt == "kb") return fmt_kb(static_cast<int64_t>(std::llround(*val)));
    if (fmt == "bytes") return fmt_int(static_cast<int64_t>(std::llround(*val))) + "B";
    char buf[64];
    if (fmt == "rss") {
        std::snprintf(buf, sizeof(buf), "%.1f MB", *val);
        return buf;
    }
    if (fmt == "ms") {
        std::snprintf(buf, sizeof(buf), "%.1f", *val);
        return buf;
    }
    return fmt_int(static_cast<int64_t>(std::llround(*val)));
}

}  // namespace

std::optional<std::string> canonicalize_banned_key(std::string_view raw) {
    std::string s = trim(raw);
    if (s.empty()) return std::nullopt;
    if (s.front() == '<' || s.back() == '>') {
        if (!(s.front() == '<' && s.back() == '>' && s.size() >= 2)) return std::nullopt;
        s = trim(std::string_view(s).substr(1, s.size() - 2));
        if (s.empty() || s.find('<') != std::string::npos || s.find('>') != std::string::npos) {
            return std::nullopt;
        }
    } else if (s.find('<') != std::string::npos || s.find('>') != std::string::npos) {
        return std::nullopt;
    }
    for (char& c : s) {
        if (c == '\\') c = '/';
    }
    while (s.size() >= 2 && s[0] == '.' && s[1] == '/') s.erase(0, 2);
    s = trim(s);
    if (s.empty() || s.find('<') != std::string::npos || s.find('>') != std::string::npos) {
        return std::nullopt;
    }
    return s;
}

std::vector<std::string> derive_diff_labels(
    const std::vector<std::string>& paths,
    const std::vector<std::string>& explicit_labels,
    std::string& err) {
    const auto flat = split_csv_filters(explicit_labels);
    if (!flat.empty()) {
        if (flat.size() != paths.size()) {
            err = "--labels provided " + std::to_string(flat.size()) + " label(s) for " +
                  std::to_string(paths.size()) + " snapshot file(s)";
            return {};
        }
        return flat;
    }

    std::vector<std::string> stems;
    std::set<std::string> uniq;
    for (const auto& p : paths) {
        std::string st = std::filesystem::path(p).stem().string();
        stems.push_back(st);
        uniq.insert(st);
    }
    if (uniq.size() == stems.size()) return stems;

    std::vector<std::string> out;
    std::map<std::string, int> seen;
    for (const auto& p : paths) {
        std::filesystem::path fp(p);
        std::string parent = fp.parent_path().filename().string();
        std::string cand = parent.empty() ? fp.stem().string() : (parent + "/" + fp.stem().string());
        int& cnt = seen[cand];
        ++cnt;
        if (cnt > 1) cand += "#" + std::to_string(cnt);
        out.push_back(std::move(cand));
    }
    return out;
}

MultiDiffReport compute_multi_diff(
    const std::vector<DiffSnapshotInput>& snapshots,
    const std::vector<std::string>& labels,
    const MultiDiffOptions& opts) {
    MultiDiffReport rep;
    rep.labels = labels;
    const std::size_t n_snaps = snapshots.size();
    if (n_snaps < 2 || labels.size() != n_snaps) return rep;

    const auto h_pats = split_csv_filters(opts.headers_filter);
    const auto f_pats = split_csv_filters(opts.finding_filter);

    // --- Pass 1 multi-snapshot diff ---
    std::vector<std::map<std::string, const DiffSnapshotPass1Header*>> p1_maps(n_snaps);
    std::vector<std::set<std::string>> p1_dups(n_snaps);
    std::set<std::string> all_headers;

    for (std::size_t idx = 0; idx < n_snaps; ++idx) {
        if (!snapshots[idx].has_pass1) continue;
        for (const auto& h : snapshots[idx].pass1_headers) {
            std::string hp = norm_header_path(h.header);
            if (hp.empty()) continue;
            if (p1_maps[idx].count(hp) || p1_dups[idx].count(hp)) {
                p1_dups[idx].insert(hp);
                p1_maps[idx].erase(hp);
            } else {
                p1_maps[idx][hp] = &h;
                all_headers.insert(hp);
            }
        }
    }

    for (const auto& hname : all_headers) {
        if (!h_pats.empty() && !matches_any_pattern(hname, h_pats)) continue;
        DiffPass1HeaderRow row;
        row.header = hname;
        row.pp_loc.resize(n_snaps);
        row.deltas.resize(n_snaps);
        row.pcts.resize(n_snaps);
        row.new_banned.resize(n_snaps);
        row.removed_banned.resize(n_snaps);

        std::vector<const DiffSnapshotPass1Header*> valid_rows(n_snaps, nullptr);
        for (std::size_t idx = 0; idx < n_snaps; ++idx) {
            auto it = p1_maps[idx].find(hname);
            if (snapshots[idx].has_pass1 && it != p1_maps[idx].end() &&
                !p1_dups[idx].count(hname) && it->second->ok && !it->second->timed_out) {
                valid_rows[idx] = it->second;
                if (it->second->pp_loc.has_value() && *it->second->pp_loc >= 0) {
                    row.pp_loc[idx] = *it->second->pp_loc;
                }
            }
        }

        const auto base_loc = row.pp_loc[0];
        for (std::size_t idx = 0; idx < n_snaps; ++idx) {
            if (base_loc.has_value() && row.pp_loc[idx].has_value()) {
                row.deltas[idx] = *row.pp_loc[idx] - *base_loc;
                if (*base_loc != 0) {
                    row.pcts[idx] = pct_delta(static_cast<double>(*base_loc),
                                              static_cast<double>(*row.pp_loc[idx]), 1);
                }
            }
        }

        const bool base_has_failed =
            !snapshots[0].has_pass1 || snapshots[0].pass1_has_invalid_entry ||
            (p1_maps[0].count(hname) && valid_rows[0] == nullptr) || p1_dups[0].count(hname);

        std::map<std::string, std::vector<std::string>> base_banned;
        bool base_banned_ok = true;
        if (valid_rows[0] != nullptr) {
            base_banned_ok = valid_rows[0]->banned_valid &&
                             canonicalize_banned_observations(hname, valid_rows[0]->banned,
                                                              valid_rows[0]->banned_culprits,
                                                              base_banned);
        }

        bool any_banned_change = false;
        for (std::size_t idx = 1; idx < n_snaps; ++idx) {
            const bool cur_has_failed =
                !snapshots[idx].has_pass1 || snapshots[idx].pass1_has_invalid_entry ||
                (p1_maps[idx].count(hname) && valid_rows[idx] == nullptr) ||
                p1_dups[idx].count(hname);
            if (base_has_failed || cur_has_failed || !base_banned_ok || valid_rows[idx] == nullptr) {
                continue;
            }
            std::map<std::string, std::vector<std::string>> cur_banned;
            if (!valid_rows[idx]->banned_valid ||
                !canonicalize_banned_observations(hname, valid_rows[idx]->banned,
                                                  valid_rows[idx]->banned_culprits, cur_banned)) {
                continue;
            }
            for (const auto& [b, ch] : cur_banned) {
                if (!base_banned.count(b)) row.new_banned[idx][b] = ch;
            }
            if (valid_rows[0] != nullptr) {
                for (const auto& [b, ch] : base_banned) {
                    if (!cur_banned.count(b)) row.removed_banned[idx][b] = ch;
                }
            }
            if (!row.new_banned[idx].empty() || !row.removed_banned[idx].empty()) {
                any_banned_change = true;
                rep.pass1.banned_changes.push_back(
                    {hname, labels[idx], row.new_banned[idx], row.removed_banned[idx]});
            }
        }

        int64_t max_abs = 0;
        for (std::size_t idx = 1; idx < n_snaps; ++idx) {
            if (row.deltas[idx].has_value()) {
                max_abs = std::max<int64_t>(max_abs, std::abs(*row.deltas[idx]));
            }
        }
        row.max_abs_delta = max_abs;
        if (!h_pats.empty() || max_abs > 0 || any_banned_change) {
            rep.pass1.all_changed.push_back(std::move(row));
        }
    }

    std::sort(rep.pass1.all_changed.begin(), rep.pass1.all_changed.end(),
              [](const DiffPass1HeaderRow& a, const DiffPass1HeaderRow& b) {
                  if (a.max_abs_delta != b.max_abs_delta) return a.max_abs_delta > b.max_abs_delta;
                  return a.header < b.header;
              });
    rep.pass1.total_changed_headers = static_cast<int64_t>(rep.pass1.all_changed.size());
    if (h_pats.empty() && opts.top_n > 0 && rep.pass1.all_changed.size() > opts.top_n) {
        rep.pass1.headers.assign(rep.pass1.all_changed.begin(),
                                 rep.pass1.all_changed.begin() +
                                     static_cast<std::ptrdiff_t>(opts.top_n));
    } else {
        rep.pass1.headers = rep.pass1.all_changed;
    }

    // --- Pass 2 multi-snapshot multiset diff ---
    using FKey = std::tuple<std::string, std::string, std::string>;
    auto group_findings = [](const std::vector<DiffFinding>& items) {
        std::map<FKey, std::vector<DiffFinding>> g;
        for (const auto& f : items) {
            g[{f.file, f.check, normalize_finding_msg(f.message)}].push_back(f);
        }
        for (auto& [k, lst] : g) {
            std::sort(lst.begin(), lst.end(), [](const DiffFinding& a, const DiffFinding& b) {
                if (a.line != b.line) return a.line < b.line;
                return a.message < b.message;
            });
        }
        return g;
    };

    auto keep_finding = [&](const DiffFinding& f) {
        if (f_pats.empty()) return true;
        return matches_any_pattern(f.file + " " + f.check + " " + f.message, f_pats);
    };

    for (const auto& s : snapshots) rep.pass2.totals.push_back(s.pass2_total_findings);
    const auto base_groups = group_findings(snapshots[0].pass2_findings);

    for (std::size_t idx = 1; idx < n_snaps; ++idx) {
        const auto cur_groups = group_findings(snapshots[idx].pass2_findings);
        std::set<FKey> all_keys;
        for (const auto& [k, _] : base_groups) all_keys.insert(k);
        for (const auto& [k, _] : cur_groups) all_keys.insert(k);

        std::vector<DiffFinding> new_f, fixed_f;
        for (const auto& k : all_keys) {
            const auto bit = base_groups.find(k);
            const auto cit = cur_groups.find(k);
            const std::size_t nb = bit == base_groups.end() ? 0 : bit->second.size();
            const std::size_t nc = cit == cur_groups.end() ? 0 : cit->second.size();
            if (nc > nb) {
                for (std::size_t j = nb; j < nc; ++j) {
                    if (keep_finding(cit->second[j])) new_f.push_back(cit->second[j]);
                }
            } else if (nb > nc) {
                for (std::size_t j = nc; j < nb; ++j) {
                    if (keep_finding(bit->second[j])) fixed_f.push_back(bit->second[j]);
                }
            }
        }
        auto sort_f = [](std::vector<DiffFinding>& v) {
            std::sort(v.begin(), v.end(), [](const DiffFinding& a, const DiffFinding& b) {
                return std::tie(a.file, a.line, a.check) < std::tie(b.file, b.line, b.check);
            });
        };
        sort_f(new_f);
        sort_f(fixed_f);

        DiffPass2Comparison comp;
        comp.snapshot = labels[idx];
        comp.new_count = static_cast<int64_t>(new_f.size());
        comp.fixed_count = static_cast<int64_t>(fixed_f.size());
        comp.new_findings = new_f;
        comp.fixed_findings = fixed_f;
        rep.pass2.comparisons.push_back(std::move(comp));
        if (idx == n_snaps - 1) {
            rep.pass2.new_findings = std::move(new_f);
            rep.pass2.fixed_findings = std::move(fixed_f);
        }
    }

    // --- Pass 3 multi-snapshot diff ---
    std::vector<std::map<std::string, const DiffSnapshotPass3Tu*>> p3_maps(n_snaps);
    std::set<std::string> all_tus;
    for (std::size_t idx = 0; idx < n_snaps; ++idx) {
        for (const auto& t : snapshots[idx].pass3_tus) {
            if (!t.tu.empty()) {
                p3_maps[idx][t.tu] = &t;
                all_tus.insert(t.tu);
            }
        }
    }

    for (const auto& tu_name : all_tus) {
        DiffPass3TuRow tu_row;
        tu_row.tu = tu_name;
        for (const auto& def : kPass3Metrics) {
            std::vector<std::optional<double>> vals(n_snaps);
            bool any_val = false;
            for (std::size_t idx = 0; idx < n_snaps; ++idx) {
                auto it = p3_maps[idx].find(tu_name);
                if (it != p3_maps[idx].end() && it->second->ok) {
                    auto mit = it->second->metrics.find(def.key);
                    if (mit != it->second->metrics.end()) {
                        vals[idx] = mit->second;
                        any_val = true;
                    }
                }
            }
            if (!any_val) continue;
            DiffPass3MetricSeries series;
            series.label = def.label;
            series.format = def.format;
            series.values = vals;
            series.deltas.resize(n_snaps);
            series.pcts.resize(n_snaps);
            const auto base_v = vals[0];
            for (std::size_t idx = 0; idx < n_snaps; ++idx) {
                if (base_v.has_value() && vals[idx].has_value()) {
                    series.deltas[idx] = round_to(*vals[idx] - *base_v, 2);
                    series.pcts[idx] = pct_delta(base_v, vals[idx], 1);
                }
            }
            if (std::string_view(def.key) == "max_cfg_blocks" && base_v.has_value() &&
                *base_v > 0.0) {
                for (std::size_t idx = 1; idx < n_snaps; ++idx) {
                    if (vals[idx].has_value() && *vals[idx] > 2.0 * (*base_v)) {
                        const double ratio = round_to(*vals[idx] / *base_v, 2);
                        const int64_t bi = static_cast<int64_t>(std::llround(*base_v));
                        const int64_t ci = static_cast<int64_t>(std::llround(*vals[idx]));
                        char rbuf[32];
                        std::snprintf(rbuf, sizeof(rbuf), "%.2f", ratio);
                        rep.pass3.alerts.push_back({
                            "max-cfg-cliff",
                            tu_name,
                            labels[idx],
                            bi,
                            ci,
                            ratio,
                            "MaxCFG cliff (>2x Sema AST growth) in " + tu_name + " [" +
                                labels[idx] + "]: " + fmt_int(bi) + " -> " + fmt_int(ci) +
                                " blocks (" + rbuf +
                                "x). Check backend time and emitted code before attributing a slowdown.",
                        });
                    }
                }
            }
            tu_row.metrics[def.key] = std::move(series);
        }
        if (!tu_row.metrics.empty()) {
            rep.pass3.tus.push_back(std::move(tu_row));
        }
    }

    return rep;
}

std::vector<std::string> evaluate_diff_regressions(
    const MultiDiffReport& diff_data,
    double max_regression_pct) {
    std::vector<std::string> regressions;
    const auto& labels = diff_data.labels;
    const auto& p1_rows =
        !diff_data.pass1.all_changed.empty() ? diff_data.pass1.all_changed : diff_data.pass1.headers;

    for (const auto& row : p1_rows) {
        for (std::size_t idx = 1; idx < labels.size(); ++idx) {
            if (idx < row.deltas.size() && idx < row.pcts.size() &&
                row.deltas[idx].has_value() && *row.deltas[idx] > 0 &&
                row.pcts[idx].has_value() && *row.pcts[idx] > max_regression_pct) {
                char buf[128];
                std::snprintf(buf, sizeof(buf), " (+%.1f%% > %.1f%%)",
                              *row.pcts[idx], max_regression_pct);
                regressions.push_back("Pass 1 [" + labels[idx] + "]: " + row.header +
                                      " pp_loc +" + fmt_int(*row.deltas[idx]) + buf);
            }
            if (idx < row.new_banned.size() && !row.new_banned[idx].empty()) {
                std::string keys = "[";
                bool first = true;
                for (const auto& [k, _] : row.new_banned[idx]) {
                    if (!first) keys += ", ";
                    keys += "'" + k + "'";
                    first = false;
                }
                keys += "]";
                regressions.push_back("Pass 1 [" + labels[idx] + "]: " + row.header +
                                      " newly pulls banned " + keys);
            }
        }
    }

    for (const auto& comp : diff_data.pass2.comparisons) {
        if (comp.new_count > 0 && !comp.new_findings.empty()) {
            const auto& s = comp.new_findings[0];
            regressions.push_back("Pass 2 [" + comp.snapshot + "]: +" +
                                  std::to_string(comp.new_count) + " new hygiene finding(s) (e.g. " +
                                  s.file + ":" + std::to_string(s.line) + " [" + s.check + "])");
        }
    }

    for (const auto& alert : diff_data.pass3.alerts) {
        regressions.push_back("Pass 3 [" + alert.snapshot + "]: " + alert.summary);
    }

    std::unordered_set<std::string> det_keys;
    for (const auto& def : kPass3Metrics) {
        if (def.deterministic) det_keys.insert(def.key);
    }

    for (const auto& tu_entry : diff_data.pass3.tus) {
        for (const auto& [mkey, md] : tu_entry.metrics) {
            if (!det_keys.count(mkey)) continue;
            for (std::size_t idx = 1; idx < labels.size(); ++idx) {
                if (idx < md.deltas.size() && idx < md.pcts.size() &&
                    md.deltas[idx].has_value() && *md.deltas[idx] > 0.0 &&
                    md.pcts[idx].has_value() && *md.pcts[idx] > max_regression_pct) {
                    char buf[128];
                    std::snprintf(buf, sizeof(buf), " +%.1f%% > %.1f%%",
                                  *md.pcts[idx], max_regression_pct);
                    regressions.push_back("Pass 3 [" + labels[idx] + "]: " + tu_entry.tu + " " +
                                          md.label + buf);
                }
            }
        }
    }
    return regressions;
}

std::string format_multi_diff_report(
    const MultiDiffReport& diff_data,
    bool markdown,
    std::size_t top_n) {
    std::ostringstream out;
    const auto& labels = diff_data.labels;

    std::string arrow;
    for (std::size_t i = 0; i < labels.size(); ++i) {
        if (i > 0) arrow += " -> ";
        arrow += markdown ? ("`" + labels[i] + "`") : labels[i];
    }

    if (markdown) {
        out << "## BSSan Multi-Snapshot Diff: " << arrow << "\n\n";
    } else {
        out << "=== BSSan Multi-Snapshot Diff: " << arrow << " ===\n";
    }

    if (!diff_data.pass1.headers.empty()) {
        out << (markdown ? "### Pass 1 — Header PP LOC & Banned Header Deltas\n"
                         : "\nPass 1 — Header PP LOC Deltas:\n");
        for (std::size_t i = 0; i < diff_data.pass1.headers.size() && i < top_n; ++i) {
            const auto& r = diff_data.pass1.headers[i];
            const std::string b = r.pp_loc.empty() || !r.pp_loc[0] ? "-" : fmt_int(*r.pp_loc[0]);
            const std::string c = r.pp_loc.back() ? fmt_int(*r.pp_loc.back()) : "-";
            std::string d_s = "-";
            if (r.deltas.back().has_value()) {
                d_s = (*r.deltas.back() >= 0 ? "+" : "") + fmt_int(*r.deltas.back());
                if (r.pcts.back().has_value()) {
                    char pb[32];
                    std::snprintf(pb, sizeof(pb), " (%+.1f%%)", *r.pcts.back());
                    d_s += pb;
                }
            }
            out << "  " << r.header << " : " << b << " -> " << c << "  " << d_s << "\n";
        }
    }

    if (!diff_data.pass2.comparisons.empty()) {
        out << (markdown ? "\n### Pass 2 — Hygiene Findings Diff\n" : "\nPass 2 — Hygiene Findings Diff:\n");
        for (const auto& comp : diff_data.pass2.comparisons) {
            out << "  vs " << labels[0] << " -> " << comp.snapshot << ": +" << comp.new_count
                << " new, -" << comp.fixed_count << " fixed\n";
        }
    }

    if (!diff_data.pass3.tus.empty()) {
        out << (markdown ? "\n### Pass 3 — Deterministic AST / Object / Trace Diff\n"
                         : "\nPass 3 — AST / Object / Trace Diff:\n");
        for (const auto& al : diff_data.pass3.alerts) {
            out << "  ! ALERT (" << al.id << "): " << al.summary << "\n";
        }
        for (const auto& tu : diff_data.pass3.tus) {
            out << "  TU: " << tu.tu << "\n";
            for (const auto& def : kPass3Metrics) {
                auto it = tu.metrics.find(def.key);
                if (it == tu.metrics.end()) continue;
                const auto& m = it->second;
                out << "    " << m.label << ": " << fmt_metric_val(m.values.front(), m.format)
                    << " -> " << fmt_metric_val(m.values.back(), m.format);
                if (m.pcts.back().has_value()) {
                    char pb[32];
                    std::snprintf(pb, sizeof(pb), " (%+.1f%%)", *m.pcts.back());
                    out << pb;
                }
                out << "\n";
            }
        }
    }

    if (diff_data.regressions.has_value()) {
        if (diff_data.regressions->empty()) {
            out << "\nRegression Gate: PASS (0 regressions)\n";
        } else {
            out << "\nRegression Gate: FAIL (" << diff_data.regressions->size()
                << " regression(s)):\n";
            for (const auto& reg : *diff_data.regressions) out << "  ! " << reg << "\n";
        }
    }
    out << "\n";
    return out.str();
}

}  // namespace bssan
