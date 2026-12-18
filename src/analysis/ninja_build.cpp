#include "bssan/analysis/ninja_build.hpp"

#include "bssan/core/file_io.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <fnmatch.h>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace bssan {

namespace {

int kind_priority(std::string_view k) {
    if (k == "compile") return 3;
    if (k == "pch") return 2;
    if (k == "link") return 1;
    return 0;
}

bool ends_with_versioned_so(std::string_view low) {
    auto pos = low.find(".so.");
    if (pos == std::string_view::npos) return false;
    std::string_view tail = low.substr(pos + 4);
    if (tail.empty()) return false;
    bool prev_dot = true;
    for (char c : tail) {
        if (c == '.') {
            if (prev_dot) return false;
            prev_dot = true;
        } else if (c >= '0' && c <= '9') {
            prev_dot = false;
        } else {
            return false;
        }
    }
    return !prev_dot;
}

bool ends_with_versioned_dylib(std::string_view low) {
    if (!low.ends_with(".dylib")) return false;
    std::string_view stem = low.substr(0, low.size() - 6);
    auto dot = stem.rfind('.');
    if (dot == std::string_view::npos) return false;
    // Check if trailing dot-separated numeric version exists
    std::size_t i = stem.size();
    bool saw_digit = false;
    while (i > 0) {
        char c = stem[i - 1];
        if (c >= '0' && c <= '9') { saw_digit = true; --i; }
        else if (c == '.' && saw_digit) { return true; }
        else break;
    }
    return false;
}

bool is_non_link_ext(std::string_view ext) {
    static constexpr std::string_view kExts[] = {
        ".cmake", ".stamp", ".rule", ".d", ".json", ".txt", ".rsp", ".dep",
        ".log", ".h", ".hpp", ".hh", ".hxx", ".c", ".cc", ".cpp", ".cxx",
        ".inl", ".inc", ".md", ".py", ".sh", ".xml", ".yaml", ".yml", ".pc",
        ".in", ".verify_globs",
    };
    for (std::string_view e : kExts) {
        if (ext == e) return true;
    }
    return false;
}

std::optional<double> normalize_mtime_seconds(int64_t raw_mtime) {
    if (raw_mtime <= 0) return std::nullopt;
    double sec = 0.0;
    if (raw_mtime >= 100000000000000LL) sec = static_cast<double>(raw_mtime) / 1e9;
    else if (raw_mtime >= 100000000000LL) sec = static_cast<double>(raw_mtime) / 1e3;
    else sec = static_cast<double>(raw_mtime);
    return sec >= 1e8 ? std::optional<double>(sec) : std::nullopt;
}

bool parse_int64_exact(std::string_view s, int64_t& out) {
    if (s.empty()) return false;
    int64_t v = 0;
    auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || ptr != s.data() + s.size()) return false;
    out = v;
    return true;
}

double percentile_sorted(const std::vector<int64_t>& sorted_vals, double pct) {
    if (sorted_vals.empty()) return 0.0;
    if (sorted_vals.size() == 1) return static_cast<double>(sorted_vals[0]);
    const double k = static_cast<double>(sorted_vals.size() - 1) * (pct / 100.0);
    const std::size_t lo = static_cast<std::size_t>(std::floor(k));
    const std::size_t hi = static_cast<std::size_t>(std::ceil(k));
    if (lo == hi) return static_cast<double>(sorted_vals[lo]);
    const double frac = k - static_cast<double>(lo);
    return round_to(static_cast<double>(sorted_vals[lo]) +
                        static_cast<double>(sorted_vals[hi] - sorted_vals[lo]) * frac, 1);
}

bool matches_filter(const NinjaEvent& e, std::string_view pat) {
    const std::string low_pat = to_lower_ascii(pat);
    const bool has_glob = pat.find_first_of("*?[") != std::string_view::npos;
    const std::string_view cands[] = {e.output, e.display_name, e.source_rel, e.target, e.directory};
    const std::string pat_s(pat);
    for (std::string_view c : cands) {
        if (has_glob) {
            const std::string cs(c);
            const std::string cl = to_lower_ascii(c);
            if (::fnmatch(pat_s.c_str(), cs.c_str(), 0) == 0 ||
                ::fnmatch(low_pat.c_str(), cl.c_str(), 0) == 0) {
                return true;
            }
        } else {
            if (to_lower_ascii(c).find(low_pat) != std::string::npos) return true;
        }
    }
    return false;
}

}  // namespace

std::string classify_ninja_target(std::string_view output) {
    std::string norm(output);
    std::replace(norm.begin(), norm.end(), '\\', '/');
    const std::size_t slash = norm.rfind('/');
    const std::string_view base = (slash == std::string::npos) ? std::string_view(norm)
                                                               : std::string_view(norm).substr(slash + 1);
    const std::string low = to_lower_ascii(base);

    if (low.ends_with(".pch") || low.ends_with(".gch") ||
        low.find(".pch.") != std::string::npos || low.find(".gch.") != std::string::npos) {
        return "pch";
    }
    if (low.ends_with(".o") || low.ends_with(".obj")) {
        return "compile";
    }
    if (low.ends_with(".a") || low.ends_with(".so") || low.ends_with(".dylib") ||
        low.ends_with(".dll") || low.ends_with(".lib") || low.ends_with(".exe") ||
        low.ends_with(".out") || low.ends_with(".bin") ||
        ends_with_versioned_so(low) || ends_with_versioned_dylib(low)) {
        return "link";
    }
    const std::string norm_low = to_lower_ascii(norm);
    if (norm_low.find("cmakefiles/") != std::string::npos ||
        low.starts_with("cmake_") ||
        low == "build.ninja" || low == "cmakecache.txt" || low == "cmake.verify_globs") {
        return "other";
    }
    const std::size_t dot = low.rfind('.');
    if (dot != std::string::npos && dot > 0) {
        if (is_non_link_ext(std::string_view(low).substr(dot))) return "other";
        return "other";
    }
    if (!base.empty()) return "link";
    return "other";
}

NinjaDisplayInfo parse_ninja_output_display(std::string_view output) {
    std::string norm(output);
    std::replace(norm.begin(), norm.end(), '\\', '/');
    while (norm.starts_with("./")) norm.erase(0, 2);

    // Match ^(?:(.+?)/)?CMakeFiles/([^/]+)\.dir/(.+)$
    std::size_t cm = norm.find("CMakeFiles/");
    if (cm != std::string::npos && (cm == 0 || norm[cm - 1] == '/')) {
        std::string prefix = (cm > 0) ? norm.substr(0, cm - 1) : "";
        std::size_t after_cm = cm + 11;
        std::size_t slash = norm.find('/', after_cm);
        if (slash != std::string::npos) {
            std::string dir_part = norm.substr(after_cm, slash - after_cm);
            if (dir_part.ends_with(".dir")) {
                std::string target = dir_part.substr(0, dir_part.size() - 4);
                std::string inner = norm.substr(slash + 1);
                std::string low_in = to_lower_ascii(inner);
                if (low_in.ends_with(".o")) inner.resize(inner.size() - 2);
                else if (low_in.ends_with(".obj")) inner.resize(inner.size() - 4);
                while (inner.starts_with("__/")) inner.erase(0, 3);
                std::string source_rel = prefix.empty() ? inner : (prefix + "/" + inner);
                std::size_t ls = source_rel.rfind('/');
                std::string directory = (ls == std::string::npos) ? "." : source_rel.substr(0, ls);
                return {target + ": " + source_rel, target, directory, source_rel};
            }
        }
    }

    if (auto cm_idx = norm.find("/CMakeFiles/"); cm_idx != std::string::npos) {
        norm = norm.substr(cm_idx + 1);
    }
    std::string source_rel = norm;
    std::string low_sr = to_lower_ascii(source_rel);
    if (low_sr.ends_with(".o")) source_rel.resize(source_rel.size() - 2);
    else if (low_sr.ends_with(".obj")) source_rel.resize(source_rel.size() - 4);

    std::size_t ls = source_rel.rfind('/');
    if (ls != std::string::npos) {
        std::string directory = source_rel.substr(0, ls);
        std::size_t fs = directory.find('/');
        std::string target = (fs == std::string::npos) ? directory : directory.substr(0, fs);
        if (target.empty()) target = "(root)";
        return {source_rel, target, directory, source_rel};
    }
    return {source_rel, "(root)", ".", source_rel};
}

NinjaBuildAnalysis analyze_ninja_log(
    const std::filesystem::path& target_dir_or_log,
    std::size_t top_n,
    const std::optional<std::string>& filter_glob,
    bool all_runs,
    const std::optional<std::string>& label) {
    NinjaBuildAnalysis out;
    out.all_runs = all_runs;
    out.filter = filter_glob;

    std::error_code ec;
    std::filesystem::path resolved = std::filesystem::weakly_canonical(target_dir_or_log, ec);
    if (ec) resolved = target_dir_or_log;
    std::filesystem::path log_path;
    if (std::filesystem::is_directory(resolved, ec)) {
        log_path = resolved / ".ninja_log";
        if (!std::filesystem::is_regular_file(log_path, ec)) {
            out.error = ".ninja_log not found in build directory: " + resolved.string();
            return out;
        }
    } else if (std::filesystem::is_regular_file(resolved, ec)) {
        log_path = resolved;
    } else {
        out.error = "Path not found: " + resolved.string();
        return out;
    }

    out.log_path = log_path.string();
    if (label.has_value() && !label->empty()) {
        out.label = *label;
    } else if (log_path.filename() == ".ninja_log" && !log_path.parent_path().filename().empty()) {
        out.label = log_path.parent_path().filename().string();
    } else {
        out.label = log_path.filename().string();
    }

    std::string contents;
    if (!read_file_to_string(log_path, contents, out.error)) return out;
    if (contents.empty()) {
        out.error = "Empty .ninja_log: " + log_path.string();
        return out;
    }

    // Parse header line `# ninja log v5` or `v6`
    std::size_t pos = 0;
    int version = 0;
    while (pos < contents.size()) {
        std::size_t nl = contents.find('\n', pos);
        if (nl == std::string::npos) nl = contents.size();
        std::string_view ln = trim_sv(std::string_view(contents).substr(pos, nl - pos));
        pos = nl + 1;
        if (ln.empty()) continue;
        if (ln.starts_with("#") && ln.find("ninja log v") != std::string_view::npos) {
            std::size_t vp = ln.find("ninja log v") + 11;
            int64_t v = 0;
            if (parse_int64_exact(trim_sv(ln.substr(vp)), v)) {
                version = static_cast<int>(v);
            }
        }
        break;
    }
    if (version != 5 && version != 6) {
        out.error = "Unsupported or unrecognized .ninja_log header (expected '# ninja log v5' or 'v6')";
        return out;
    }
    out.ninja_log_version = version;

    struct RawRow {
        int64_t seq = 0;
        int64_t start_ms = 0;
        int64_t end_ms = 0;
        int64_t dur_ms = 0;
        int64_t mtime = 0;
        std::optional<double> origin_s;
        std::string output;
        std::string cmd_hash;
    };
    std::vector<RawRow> raw;
    int64_t seq = 0;
    while (pos < contents.size()) {
        std::size_t nl = contents.find('\n', pos);
        if (nl == std::string::npos) nl = contents.size();
        std::string_view ln = std::string_view(contents).substr(pos, nl - pos);
        if (!ln.empty() && ln.back() == '\r') ln.remove_suffix(1);
        pos = nl + 1;
        if (ln.empty() || ln[0] == '#') continue;

        std::size_t t1 = ln.find('\t');
        if (t1 == std::string_view::npos) continue;
        std::size_t t2 = ln.find('\t', t1 + 1);
        if (t2 == std::string_view::npos) continue;
        std::size_t t3 = ln.find('\t', t2 + 1);
        if (t3 == std::string_view::npos) continue;
        std::size_t t4 = ln.find('\t', t3 + 1);

        int64_t st = 0, en = 0, mt = 0;
        if (!parse_int64_exact(ln.substr(0, t1), st)) continue;
        if (!parse_int64_exact(ln.substr(t1 + 1, t2 - t1 - 1), en)) continue;
        if (!parse_int64_exact(ln.substr(t2 + 1, t3 - t2 - 1), mt)) continue;
        if (st < 0 || en < st) continue;
        std::string output = trim(t4 == std::string_view::npos
                                      ? ln.substr(t3 + 1)
                                      : ln.substr(t3 + 1, t4 - t3 - 1));
        if (output.empty()) continue;
        std::string ch = (t4 == std::string_view::npos) ? "" : trim(ln.substr(t4 + 1));

        auto mt_s = normalize_mtime_seconds(mt);
        std::optional<double> origin_s = mt_s ? std::optional<double>(*mt_s - static_cast<double>(en) / 1000.0)
                                              : std::nullopt;
        raw.push_back({seq++, st, en, en - st, mt, origin_s, std::move(output), std::move(ch)});
    }

    // Segment into build invocations
    std::vector<std::vector<RawRow>> runs;
    std::vector<RawRow> epoch_rows;
    for (const auto& r : raw) {
        if (r.origin_s.has_value()) epoch_rows.push_back(r);
    }
    if (!epoch_rows.empty()) {
        std::sort(epoch_rows.begin(), epoch_rows.end(), [](const RawRow& a, const RawRow& b) {
            if (*a.origin_s != *b.origin_s) return *a.origin_s < *b.origin_s;
            return a.seq < b.seq;
        });
        std::vector<std::vector<RawRow>> clusters;
        for (const auto& e : epoch_rows) {
            if (clusters.empty() || (*e.origin_s - *clusters.back().back().origin_s) > 5.0) {
                clusters.push_back({e});
            } else {
                clusters.back().push_back(e);
            }
        }
        for (auto& cl : clusters) {
            std::sort(cl.begin(), cl.end(), [](const RawRow& a, const RawRow& b) { return a.seq < b.seq; });
            std::vector<RawRow> sub = {cl[0]};
            for (std::size_t i = 1; i < cl.size(); ++i) {
                const auto& cur = cl[i];
                const auto& prev = sub.back();
                if (cur.end_ms < prev.end_ms - 50 && (*cur.origin_s - *prev.origin_s) > 0.5) {
                    runs.push_back(std::move(sub));
                    sub = {cur};
                } else {
                    sub.push_back(cur);
                }
            }
            runs.push_back(std::move(sub));
        }
        std::sort(runs.begin(), runs.end(), [](const auto& a, const auto& b) {
            return *a[a.size() / 2].origin_s < *b[b.size() / 2].origin_s;
        });
    } else if (!raw.empty()) {
        runs.push_back({raw[0]});
        for (std::size_t i = 1; i < raw.size(); ++i) {
            if (raw[i].end_ms < runs.back().back().end_ms) runs.push_back({raw[i]});
            else runs.back().push_back(raw[i]);
        }
    }

    out.runs_detected = static_cast<int>(runs.size());
    std::vector<RawRow> selected;
    if (runs.empty()) {
        out.selected_run_index = 0;
    } else if (all_runs) {
        selected = raw;
        out.selected_run_index = -1;
    } else {
        selected = runs.back();
        out.selected_run_index = static_cast<int>(runs.size() - 1);
    }

    // Deduplicate by output taking latest (mtime, seq)
    std::sort(selected.begin(), selected.end(), [](const RawRow& a, const RawRow& b) {
        if (a.mtime != b.mtime) return a.mtime < b.mtime;
        return a.seq < b.seq;
    });
    std::unordered_map<std::string, RawRow> by_output;
    for (auto& r : selected) by_output[r.output] = std::move(r);

    // Enrich & deduplicate multi-output Ninja commands sharing (start_ms, end_ms, cmd_hash)
    std::vector<NinjaEvent> events;
    struct CmdKey {
        int64_t st;
        int64_t en;
        std::string ch;
        bool operator<(const CmdKey& o) const {
            if (st != o.st) return st < o.st;
            if (en != o.en) return en < o.en;
            return ch < o.ch;
        }
    };
    std::map<CmdKey, NinjaEvent> dedup_cmd;
    for (const auto& [_, r] : by_output) {
        NinjaEvent ev;
        ev.output = r.output;
        auto di = parse_ninja_output_display(r.output);
        ev.display_name = std::move(di.display_name);
        ev.source_rel = std::move(di.source_rel);
        ev.target = std::move(di.target);
        ev.directory = std::move(di.directory);
        ev.kind = classify_ninja_target(r.output);
        ev.start_ms = r.start_ms;
        ev.end_ms = r.end_ms;
        ev.dur_ms = r.dur_ms;
        ev.mtime = r.mtime;
        ev.cmd_hash = r.cmd_hash;

        if (ev.cmd_hash.empty()) {
            events.push_back(std::move(ev));
        } else {
            CmdKey ck{ev.start_ms, ev.end_ms, ev.cmd_hash};
            auto it = dedup_cmd.find(ck);
            if (it == dedup_cmd.end()) {
                dedup_cmd.emplace(std::move(ck), std::move(ev));
            } else {
                const auto& prev = it->second;
                const int p_cur = kind_priority(ev.kind);
                const int p_prev = kind_priority(prev.kind);
                const bool better = (p_cur != p_prev) ? (p_cur > p_prev)
                                  : (ev.output.size() != prev.output.size()
                                         ? ev.output.size() < prev.output.size()
                                         : ev.output > prev.output);
                if (better) it->second = std::move(ev);
            }
        }
    }
    for (auto& [_, ev] : dedup_cmd) events.push_back(std::move(ev));

    if (filter_glob.has_value() && !trim_sv(*filter_glob).empty()) {
        std::string pat = trim(*filter_glob);
        std::vector<NinjaEvent> filt;
        for (auto& e : events) {
            if (matches_filter(e, pat)) filt.push_back(std::move(e));
        }
        events = std::move(filt);
    }

    int64_t min_start = 0, max_end = 0;
    if (!events.empty()) {
        min_start = events[0].start_ms;
        max_end = events[0].end_ms;
        for (const auto& e : events) {
            min_start = std::min(min_start, e.start_ms);
            max_end = std::max(max_end, e.end_ms);
        }
    }
    const int64_t wall_ms = events.empty() ? 0 : std::max<int64_t>(0, max_end - min_start);
    for (auto& e : events) {
        e.rel_start_ms = e.start_ms - min_start;
        e.rel_end_ms = e.end_ms - min_start;
    }

    // Greedy interval lane packing
    std::sort(events.begin(), events.end(), [](const NinjaEvent& a, const NinjaEvent& b) {
        if (a.rel_start_ms != b.rel_start_ms) return a.rel_start_ms < b.rel_start_ms;
        if (a.rel_end_ms != b.rel_end_ms) return a.rel_end_ms < b.rel_end_ms;
        return a.output < b.output;
    });
    std::vector<int64_t> lane_ends;
    for (auto& ev : events) {
        int assigned = -1;
        for (std::size_t idx = 0; idx < lane_ends.size(); ++idx) {
            if (lane_ends[idx] <= ev.rel_start_ms) {
                lane_ends[idx] = ev.rel_end_ms;
                assigned = static_cast<int>(idx);
                break;
            }
        }
        if (assigned < 0) {
            assigned = static_cast<int>(lane_ends.size());
            lane_ends.push_back(ev.rel_end_ms);
        }
        ev.lane = assigned;
    }

    // Sweep-line peak concurrency & idle tail
    std::vector<std::pair<int64_t, int>> pts;
    pts.reserve(events.size() * 2);
    for (const auto& ev : events) {
        if (ev.rel_end_ms > ev.rel_start_ms) {
            pts.emplace_back(ev.rel_start_ms, 1);
            pts.emplace_back(ev.rel_end_ms, -1);
        }
    }
    int peak_conc = events.empty() ? 0 : 1;
    int64_t idle_tail = 0;
    if (!pts.empty()) {
        std::sort(pts.begin(), pts.end());
        int active = 0, peak = 0;
        int64_t last_gt2_end = 0;
        int64_t prev_t = pts[0].first;
        std::size_t i = 0;
        while (i < pts.size()) {
            const int64_t t = pts[i].first;
            if (t > prev_t && active > 2) last_gt2_end = t;
            while (i < pts.size() && pts[i].first == t) {
                active += pts[i].second;
                ++i;
            }
            if (active > peak) peak = active;
            prev_t = t;
        }
        peak_conc = peak;
        idle_tail = peak <= 2 ? 0 : std::max<int64_t>(0, wall_ms - last_gt2_end);
    }
    peak_conc = std::max(peak_conc, static_cast<int>(lane_ends.size()));

    std::vector<const NinjaEvent*> compile_evs;
    for (const auto& e : events) {
        out.total_cpu_ms += e.dur_ms;
        if (e.kind == "compile") { ++out.tu_count; out.compile_cpu_ms += e.dur_ms; compile_evs.push_back(&e); }
        else if (e.kind == "pch") { ++out.pch_count; out.pch_cpu_ms += e.dur_ms; }
        else if (e.kind == "link") { ++out.link_count; out.link_cpu_ms += e.dur_ms; }
        else { ++out.other_count; out.other_cpu_ms += e.dur_ms; }
    }
    out.total_targets = static_cast<int64_t>(events.size());
    out.wall_ms = wall_ms;
    out.effective_parallelism = wall_ms > 0
        ? round_to(static_cast<double>(out.total_cpu_ms) / static_cast<double>(wall_ms), 2)
        : 0.0;
    out.peak_concurrency = peak_conc;
    out.idle_tail_ms = idle_tail;

    std::vector<const NinjaEvent*> lat_pool = compile_evs;
    if (lat_pool.empty()) {
        for (const auto& e : events) lat_pool.push_back(&e);
    }
    std::vector<int64_t> durs;
    durs.reserve(lat_pool.size());
    for (const auto* e : lat_pool) durs.push_back(e->dur_ms);
    std::sort(durs.begin(), durs.end());
    out.p50_ms = percentile_sorted(durs, 50.0);
    out.p90_ms = percentile_sorted(durs, 90.0);
    out.p99_ms = percentile_sorted(durs, 99.0);

    std::sort(lat_pool.begin(), lat_pool.end(), [](const NinjaEvent* a, const NinjaEvent* b) {
        if (a->dur_ms != b->dur_ms) return a->dur_ms > b->dur_ms;
        return a->display_name < b->display_name;
    });
    if (!lat_pool.empty()) {
        const auto* m = lat_pool[0];
        out.max_tu = NinjaMaxTu{
            m->display_name, m->source_rel, m->output, m->target, m->directory,
            m->kind, m->dur_ms, m->rel_start_ms, m->rel_end_ms, m->lane,
        };
    }

    const double denom_tot = out.total_cpu_ms > 0 ? static_cast<double>(out.total_cpu_ms) : 1.0;
    const double denom_cmp = out.compile_cpu_ms > 0 ? static_cast<double>(out.compile_cpu_ms) : denom_tot;
    const std::size_t top_lim = std::min(std::max<std::size_t>(top_n, 10), lat_pool.size());
    out.top_tus.reserve(top_lim);
    for (std::size_t i = 0; i < top_lim; ++i) {
        const auto* e = lat_pool[i];
        out.top_tus.push_back({
            e->display_name, e->source_rel, e->output, e->target, e->directory, e->kind,
            e->dur_ms,
            round_to((static_cast<double>(e->dur_ms) / denom_tot) * 100.0, 2),
            round_to((static_cast<double>(e->dur_ms) / denom_cmp) * 100.0, 2),
            e->rel_start_ms, e->rel_end_ms, e->lane,
        });
    }

    struct GroupAgg { int64_t count = 0, cpu_ms = 0, max_ms = 0; };
    std::map<std::string, GroupAgg> dir_agg, tgt_agg;
    for (const auto& e : events) {
        auto& d = dir_agg[e.directory];
        ++d.count; d.cpu_ms += e.dur_ms; d.max_ms = std::max(d.max_ms, e.dur_ms);
        auto& t = tgt_agg[e.target];
        ++t.count; t.cpu_ms += e.dur_ms; t.max_ms = std::max(t.max_ms, e.dur_ms);
    }
    auto to_buckets = [&](const std::map<std::string, GroupAgg>& m) {
        std::vector<NinjaGroupBucket> v;
        v.reserve(m.size());
        for (const auto& [k, a] : m) {
            v.push_back({k, a.count, a.cpu_ms, round_to((static_cast<double>(a.cpu_ms) / denom_tot) * 100.0, 2), a.max_ms});
        }
        std::sort(v.begin(), v.end(), [](const NinjaGroupBucket& a, const NinjaGroupBucket& b) {
            if (a.cpu_ms != b.cpu_ms) return a.cpu_ms > b.cpu_ms;
            return a.name < b.name;
        });
        return v;
    };
    out.by_directory = to_buckets(dir_agg);
    out.by_target = to_buckets(tgt_agg);
    out.events = std::move(events);
    out.ok = true;
    return out;
}

NinjaBuildComparison compare_ninja_builds(
    const NinjaBuildAnalysis& before,
    const NinjaBuildAnalysis& after,
    std::size_t top_n) {
    NinjaBuildComparison cmp;
    cmp.before_label = before.label;
    cmp.after_label = after.label;
    cmp.before_wall_ms = before.wall_ms;
    cmp.after_wall_ms = after.wall_ms;
    cmp.delta_wall_ms = after.wall_ms - before.wall_ms;
    cmp.delta_wall_pct = pct_delta(static_cast<double>(before.wall_ms), static_cast<double>(after.wall_ms), 1);
    cmp.before_total_cpu_ms = before.total_cpu_ms;
    cmp.after_total_cpu_ms = after.total_cpu_ms;
    cmp.delta_total_cpu_ms = after.total_cpu_ms - before.total_cpu_ms;
    cmp.delta_total_cpu_pct = pct_delta(static_cast<double>(before.total_cpu_ms), static_cast<double>(after.total_cpu_ms), 1);
    cmp.before_compile_cpu_ms = before.compile_cpu_ms;
    cmp.after_compile_cpu_ms = after.compile_cpu_ms;
    cmp.delta_compile_cpu_ms = after.compile_cpu_ms - before.compile_cpu_ms;
    cmp.delta_compile_cpu_pct = pct_delta(static_cast<double>(before.compile_cpu_ms), static_cast<double>(after.compile_cpu_ms), 1);

    std::map<std::string, const NinjaEvent*> bmap, amap;
    for (const auto& e : before.events) bmap[e.display_name] = &e;
    for (const auto& e : after.events) amap[e.display_name] = &e;

    std::vector<NinjaTuDelta> regs, wins;
    for (const auto& [k, ae] : amap) {
        auto bit = bmap.find(k);
        if (bit == bmap.end()) {
            cmp.added_tus.push_back(k);
        } else {
            const int64_t bm = bit->second->dur_ms;
            const int64_t am = ae->dur_ms;
            const int64_t d = am - bm;
            if (d == 0) continue;
            NinjaTuDelta row{k, ae->source_rel, ae->kind, bm, am, d,
                             pct_delta(static_cast<double>(bm), static_cast<double>(am), 1)};
            if (d > 0) regs.push_back(std::move(row));
            else wins.push_back(std::move(row));
        }
    }
    for (const auto& [k, _] : bmap) {
        if (!amap.count(k)) cmp.removed_tus.push_back(k);
    }

    std::sort(regs.begin(), regs.end(), [](const NinjaTuDelta& a, const NinjaTuDelta& b) {
        if (a.delta_ms != b.delta_ms) return a.delta_ms > b.delta_ms;
        return a.display_name < b.display_name;
    });
    std::sort(wins.begin(), wins.end(), [](const NinjaTuDelta& a, const NinjaTuDelta& b) {
        if (a.delta_ms != b.delta_ms) return a.delta_ms < b.delta_ms;
        return a.display_name < b.display_name;
    });
    if (regs.size() > top_n) regs.resize(top_n);
    if (wins.size() > top_n) wins.resize(top_n);
    cmp.slowest_regressions = std::move(regs);
    cmp.biggest_wins = std::move(wins);
    return cmp;
}

}  // namespace bssan
