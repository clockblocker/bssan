#include "bssan/analysis/trace_analyzer.hpp"

#include "bssan/core/file_io.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace bssan {

namespace {

constexpr std::string_view kTrackedPhases[] = {
    "ExecuteCompiler",
    "Frontend",
    "Backend",
    "Total Source",
    "Total ParseTemplate",
    "Total InstantiateClass",
    "Total InstantiateFunction",
    "Total PerformPendingInstantiations",
    "Total EvaluateAsConstantExpr",
    "Total EvaluateAsRValue",
    "Total EvaluateAsBooleanCondition",
    "Total CodeGen Function",
    "Total DebugType",
    "Total OptModule",
    "OptModule",
    "CodeGenPasses",
    "Total RunPass",
    "Total OptFunction",
};

bool is_tracked_phase(std::string_view name) {
    for (std::string_view p : kTrackedPhases) {
        if (name == p) return true;
    }
    return false;
}

bool is_interval_stack_event(std::string_view name) {
    return name == "InstantiateClass" ||
           name == "InstantiateFunction" ||
           name == "EvaluateAsConstantExpr" ||
           name == "EvaluateAsRValue" ||
           name == "EvaluateAsBooleanCondition";
}

bool is_word_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

bool contains_word(std::string_view text, std::string_view word) {
    std::size_t pos = 0;
    while ((pos = text.find(word, pos)) != std::string_view::npos) {
        const bool left_ok = (pos == 0) || !is_word_char(text[pos - 1]);
        const std::size_t end = pos + word.size();
        const bool right_ok = (end == text.size()) || !is_word_char(text[end]);
        if (left_ok && right_ok) return true;
        pos += 1;
    }
    return false;
}

bool matches_fast_path(std::string_view fam) {
    return contains_word(fam, "DirectJsonReader") ||
           contains_word(fam, "DirectJsonWriter") ||
           contains_word(fam, "DirectJsonFastWriter") ||
           contains_word(fam, "DirectJsonFastWriters");
}

bool matches_fallback_path(std::string_view fam) {
    if (contains_word(fam, "read_yyjson_fallback") ||
        contains_word(fam, "NamedTupleParser") ||
        contains_word(fam, "ViewReader")) {
        return true;
    }
    // \bwrite_dom_[A-Za-z0-9_]*fallback\b
    std::size_t pos = 0;
    while ((pos = fam.find("write_dom_", pos)) != std::string_view::npos) {
        const bool left_ok = (pos == 0) || !is_word_char(fam[pos - 1]);
        if (left_ok) {
            std::size_t j = pos + 10;
            while (j < fam.size() && is_word_char(fam[j])) ++j;
            std::string_view tok = fam.substr(pos, j - pos);
            if (tok.ends_with("fallback")) return true;
        }
        pos += 1;
    }
    return false;
}

bool matches_std_tuple(std::string_view fam) {
    static constexpr std::string_view kTargets[] = {
        "_Nth_type", "_Tuple_impl", "tuple_element", "__tuple_impl", "__tuple_leaf"
    };
    std::size_t pos = 0;
    while ((pos = fam.find("std::", pos)) != std::string_view::npos) {
        const bool left_ok = (pos == 0) || !is_word_char(fam[pos - 1]);
        if (left_ok) {
            std::size_t p = pos + 5;
            if (fam.substr(p).starts_with("__1::")) p += 5;
            for (std::string_view t : kTargets) {
                if (fam.substr(p).starts_with(t)) {
                    const std::size_t end = p + t.size();
                    if (end == fam.size() || !is_word_char(fam[end])) return true;
                }
            }
        }
        pos += 5;
    }
    return false;
}

bool matches_lambda_op(std::string_view fam) {
    return fam.find("::operator()") != std::string_view::npos ||
           fam.find("::operator(...)") != std::string_view::npos;
}

bool matches_lambda_hint(std::string_view fam) {
    return fam.find("lambda") != std::string_view::npos ||
           fam.find("unnamed") != std::string_view::npos ||
           fam.find("(...)::operator(") != std::string_view::npos;
}

struct PairKey {
    std::string first;
    std::string second;
    bool operator==(const PairKey& o) const = default;
};

struct PairKeyHash {
    std::size_t operator()(const PairKey& k) const noexcept {
        std::size_t h1 = std::hash<std::string>{}(k.first);
        std::size_t h2 = std::hash<std::string>{}(k.second);
        return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
    }
};

struct SrcOpenKey {
    int64_t pid = 0;
    int64_t tid = 0;
    std::string id;
    bool operator==(const SrcOpenKey& o) const = default;
};

struct SrcOpenKeyHash {
    std::size_t operator()(const SrcOpenKey& k) const noexcept {
        std::size_t h1 = std::hash<int64_t>{}(k.pid);
        std::size_t h2 = std::hash<int64_t>{}(k.tid);
        std::size_t h3 = std::hash<std::string>{}(k.id);
        return h1 ^ (h2 * 1315423911ULL) ^ (h3 + 0x9e3779b97f4a7c15ULL);
    }
};

struct CountSumMax {
    int64_t count = 0;
    double sum_us = 0.0;
    double max_us = 0.0;
};

struct CountSum {
    int64_t count = 0;
    double sum_us = 0.0;
};

}  // namespace

TraceAnalysis analyze_raw_trace(
    const RawTraceDocument& doc,
    const TraceAnalyzeOptions& opts,
    const DemangleFn& demangle) {
    TraceAnalysis out;
    if (!doc.ok || doc.events.empty()) return out;

    const auto& roots = opts.display_roots;
    auto norm_src_disp = [&](const std::string& raw_detail) -> std::string {
        if (!raw_detail.empty() && raw_detail[0] == '/') {
            return rel_display(std::filesystem::path(raw_detail), roots);
        }
        return raw_detail;
    };

    std::unordered_map<std::string, double> totals_us;
    std::unordered_map<PairKey, CountSumMax, PairKeyHash> tpl_agg;

    struct StackEv {
        double st;
        double en;
        std::string name;
        std::string detail;
    };
    std::vector<StackEv> stack_events;
    stack_events.reserve(doc.events.size() / 2 + 16);

    struct InstInterval {
        double st;
        double en;
        std::string label;
    };
    std::vector<InstInterval> inst_intervals;

    struct SrcSpan {
        double st;
        double en;
        std::string disp;
    };
    std::vector<SrcSpan> src_spans;
    std::unordered_map<SrcOpenKey, std::vector<std::pair<double, std::string>>, SrcOpenKeyHash> open_src;
    std::unordered_map<std::string, CountSumMax> src_no_ts;

    std::unordered_map<std::string, CountSumMax> optfn_agg;
    std::unordered_map<std::string, CountSumMax> runpass_agg;
    std::unordered_map<std::string, CountSumMax> codegen_agg;
    std::unordered_set<PairKey, PairKeyHash> lambda_fam_keys;
    std::vector<std::pair<double, double>> fe_spans;
    std::vector<std::pair<double, double>> be_spans;

    for (const auto& ev : doc.events) {
        if (ev.name.empty()) continue;

        // Async Source spans ("b"/"B"/"e"/"E") emitted by Clang 16+/23
        if (ev.name == "Source" && ev.has_ph &&
            (ev.ph == "b" || ev.ph == "B" || ev.ph == "e" || ev.ph == "E")) {
            if (!ev.has_ts || !std::isfinite(ev.ts_us)) continue;
            SrcOpenKey sk{ev.pid, ev.tid, ev.id_key};
            if (ev.ph == "b" || ev.ph == "B") {
                if (!ev.detail.empty()) {
                    open_src[sk].emplace_back(ev.ts_us, norm_src_disp(ev.detail));
                }
            } else {
                auto it = open_src.find(sk);
                if (it != open_src.end() && !it->second.empty()) {
                    auto [st_s, disp_s] = std::move(it->second.back());
                    it->second.pop_back();
                    if (ev.ts_us >= st_s) {
                        src_spans.push_back({st_s, ev.ts_us, std::move(disp_s)});
                    }
                }
            }
            continue;
        }

        if (ev.has_ph && ev.ph != "X") continue;
        if (!ev.has_dur || !std::isfinite(ev.dur_us) || ev.dur_us < 0.0) continue;
        const double dur_f = ev.dur_us;

        if (is_tracked_phase(ev.name)) {
            totals_us[ev.name] += dur_f;
        }
        if (ev.name == "Frontend" && dur_f > 0.0 && ev.has_ts && std::isfinite(ev.ts_us)) {
            fe_spans.emplace_back(ev.ts_us, ev.ts_us + dur_f);
        } else if (ev.name == "Backend" && dur_f > 0.0 && ev.has_ts && std::isfinite(ev.ts_us)) {
            be_spans.emplace_back(ev.ts_us, ev.ts_us + dur_f);
        }

        if (is_interval_stack_event(ev.name)) {
            if (ev.has_ts && std::isfinite(ev.ts_us)) {
                stack_events.push_back({ev.ts_us, ev.ts_us + dur_f, ev.name, ev.detail});
            } else {
                stack_events.push_back({0.0, dur_f, ev.name, ev.detail});
            }

            if (!ev.detail.empty() && ev.detail.find("::operator(") != std::string::npos) {
                std::string low = to_lower_ascii(ev.detail);
                if (low.find("lambda") != std::string::npos || low.find("unnamed") != std::string::npos) {
                    std::string fam_k = strip_template_args(ev.detail);
                    if (fam_k.empty()) fam_k = ev.name;
                    lambda_fam_keys.insert({ev.name, std::move(fam_k)});
                }
            }

            if (ev.name == "InstantiateClass" || ev.name == "InstantiateFunction") {
                if (ev.has_ts && std::isfinite(ev.ts_us)) {
                    std::string lbl = ev.detail.empty() ? ev.name : (ev.name + ": " + ev.detail);
                    inst_intervals.push_back({ev.ts_us, ev.ts_us + dur_f, std::move(lbl)});
                }
                if (!ev.detail.empty()) {
                    auto& ent = tpl_agg[{ev.name, ev.detail}];
                    ent.count += 1;
                    ent.sum_us += dur_f;
                    if (dur_f > ent.max_us) ent.max_us = dur_f;
                }
            }
        } else if (ev.name == "Source" && !ev.detail.empty()) {
            std::string disp = norm_src_disp(ev.detail);
            if (ev.has_ts && std::isfinite(ev.ts_us)) {
                src_spans.push_back({ev.ts_us, ev.ts_us + dur_f, std::move(disp)});
            } else {
                auto& ent = src_no_ts[std::move(disp)];
                ent.count += 1;
                ent.sum_us += dur_f;
                ent.max_us += dur_f;  // self_nt accumulator
            }
        } else if (ev.name == "OptFunction" && !ev.detail.empty()) {
            auto& ent = optfn_agg[ev.detail];
            ent.count += 1;
            ent.sum_us += dur_f;
            if (dur_f > ent.max_us) ent.max_us = dur_f;
        } else if (ev.name == "RunPass" && !ev.detail.empty()) {
            auto& ent = runpass_agg[ev.detail];
            ent.count += 1;
            ent.sum_us += dur_f;
            if (dur_f > ent.max_us) ent.max_us = dur_f;
        } else if (ev.name == "CodeGen Function" && !ev.detail.empty()) {
            auto& ent = codegen_agg[ev.detail];
            ent.count += 1;
            ent.sum_us += dur_f;
            if (dur_f > ent.max_us) ent.max_us = dur_f;
        }
    }

    // 1. Exact instantiation nesting depth
    std::stable_sort(inst_intervals.begin(), inst_intervals.end(),
                     [](const InstInterval& a, const InstInterval& b) {
                         if (a.st != b.st) return a.st < b.st;
                         return a.en > b.en;
                     });
    std::vector<std::pair<double, std::string>> depth_stack;
    int64_t max_depth = 0;
    std::vector<std::string> deepest_chain;
    for (const auto& iv : inst_intervals) {
        while (!depth_stack.empty() && depth_stack.back().first <= iv.st) {
            depth_stack.pop_back();
        }
        depth_stack.emplace_back(iv.en, iv.label);
        if (static_cast<int64_t>(depth_stack.size()) > max_depth) {
            max_depth = static_cast<int64_t>(depth_stack.size());
            deepest_chain.clear();
            const std::size_t cap = std::min<std::size_t>(depth_stack.size(), 12);
            deepest_chain.reserve(cap);
            for (std::size_t i = 0; i < cap; ++i) {
                deepest_chain.push_back(shorten(depth_stack[i].second, 120));
            }
        }
    }

    // 2. Interval-stack exclusive (self) time + non-recursive inclusive time
    std::stable_sort(stack_events.begin(), stack_events.end(),
                     [](const StackEv& a, const StackEv& b) {
                         if (a.st != b.st) return a.st < b.st;
                         return a.en > b.en;
                     });

    std::unordered_map<PairKey, CountSum, PairKeyHash> self_by_fam;
    std::unordered_map<PairKey, CountSum, PairKeyHash> outer_by_fam;
    std::unordered_map<PairKey, int, PairKeyHash> active_fams;

    struct EvFrame {
        double st;
        double en;
        PairKey key;
        double child_dur;
    };
    std::vector<EvFrame> ev_stack;

    auto pop_frame = [&]() {
        EvFrame f = std::move(ev_stack.back());
        ev_stack.pop_back();
        const double pdur = std::max(0.0, f.en - f.st);
        const double self_us = std::max(0.0, pdur - f.child_dur);
        auto& sent = self_by_fam[f.key];
        sent.count += 1;
        sent.sum_us += self_us;
        active_fams[f.key] -= 1;
        if (!ev_stack.empty()) {
            const double parent_span = std::max(0.0, ev_stack.back().en - ev_stack.back().st);
            ev_stack.back().child_dur = std::min(parent_span, ev_stack.back().child_dur + pdur);
        }
    };

    for (const auto& ev : stack_events) {
        while (!ev_stack.empty() && ev_stack.back().en <= ev.st) {
            pop_frame();
        }
        std::string fam = ev.detail.empty() ? ev.name : strip_template_args(ev.detail);
        if (fam.empty()) fam = ev.name;
        PairKey key{ev.name, std::move(fam)};
        int& act = active_fams[key];
        if (act == 0) {
            auto& oent = outer_by_fam[key];
            oent.count += 1;
            oent.sum_us += std::max(0.0, ev.en - ev.st);
        }
        act += 1;
        ev_stack.push_back({ev.st, ev.en, std::move(key), 0.0});
    }
    while (!ev_stack.empty()) pop_frame();

    // 2b. Interval-stack inclusive + exclusive (self) time for parsed headers (`Source`)
    std::stable_sort(src_spans.begin(), src_spans.end(),
                     [](const SrcSpan& a, const SrcSpan& b) {
                         if (a.st != b.st) return a.st < b.st;
                         return a.en > b.en;
                     });
    std::unordered_map<std::string, CountSum> src_self;
    std::unordered_map<std::string, CountSum> src_incl;
    std::unordered_map<std::string, int> active_srcs;

    struct SrcFrame {
        double st;
        double en;
        std::string file;
        double child_dur;
    };
    std::vector<SrcFrame> src_stack;

    auto pop_src = [&]() {
        SrcFrame f = std::move(src_stack.back());
        src_stack.pop_back();
        const double pdur = std::max(0.0, f.en - f.st);
        const double self_us = std::max(0.0, pdur - f.child_dur);
        auto& sent = src_self[f.file];
        sent.count += 1;
        sent.sum_us += self_us;
        active_srcs[f.file] -= 1;
        if (!src_stack.empty()) {
            const double parent_span = std::max(0.0, src_stack.back().en - src_stack.back().st);
            src_stack.back().child_dur = std::min(parent_span, src_stack.back().child_dur + pdur);
        }
    };

    for (const auto& sp : src_spans) {
        while (!src_stack.empty() && src_stack.back().en <= sp.st) pop_src();
        int& act = active_srcs[sp.disp];
        if (act == 0) {
            auto& ient = src_incl[sp.disp];
            ient.count += 1;
            ient.sum_us += std::max(0.0, sp.en - sp.st);
        }
        act += 1;
        src_stack.push_back({sp.st, sp.en, sp.disp, 0.0});
    }
    while (!src_stack.empty()) pop_src();

    for (const auto& [fdisp, v] : src_no_ts) {
        src_self[fdisp].count += v.count;
        src_self[fdisp].sum_us += v.max_us;
        src_incl[fdisp].count += v.count;
        src_incl[fdisp].sum_us += v.sum_us;
    }

    // Frontend/Backend overlap check
    bool fe_be_overlap = false;
    for (const auto& [fs, fe] : fe_spans) {
        for (const auto& [bs, be] : be_spans) {
            if (std::min(fe, be) - std::max(fs, bs) > 1e-3) {
                fe_be_overlap = true;
                break;
            }
        }
        if (fe_be_overlap) break;
    }
    if (!fe_be_overlap) {
        for (auto* spans : {&fe_spans, &be_spans}) {
            if (spans->size() > 1) {
                std::sort(spans->begin(), spans->end());
                for (std::size_t i = 0; i + 1 < spans->size(); ++i) {
                    if ((*spans)[i].second - (*spans)[i + 1].first > 1e-3) {
                        fe_be_overlap = true;
                        break;
                    }
                }
            }
            if (fe_be_overlap) break;
        }
    }

    // Phase totals
    for (const auto& [k, us] : totals_us) {
        out.totals_ms[k] = us_to_ms(us);
    }
    double exec_ms = out.totals_ms.count("ExecuteCompiler") ? out.totals_ms.at("ExecuteCompiler") : 0.0;
    if (exec_ms <= 0.0) {
        const double fe = out.totals_ms.count("Frontend") ? out.totals_ms.at("Frontend") : 0.0;
        const double be = out.totals_ms.count("Backend") ? out.totals_ms.at("Backend") : 0.0;
        exec_ms = round_to(fe + be, 2);
    }
    const double denom_ms = exec_ms > 0.0 ? exec_ms : 1.0;
    auto pct = [&](double ms) -> double {
        return exec_ms > 0.0 ? round_to((ms / denom_ms) * 100.0, 2) : 0.0;
    };

    for (std::string_view ph : kTrackedPhases) {
        std::string ph_s(ph);
        auto it = out.totals_ms.find(ph_s);
        if (it != out.totals_ms.end()) {
            out.phase_breakdown.push_back({ph_s, it->second, pct(it->second)});
        }
    }

    out.populated = true;
    out.frontend_backend_overlap = fe_be_overlap;
    out.trace_instantiation_events = static_cast<int64_t>(inst_intervals.size());
    out.max_instantiation_depth = max_depth;
    out.deepest_chain = std::move(deepest_chain);

    const std::size_t top_n = opts.top_n;

    // Top templates by time & count
    using TplEntry = std::pair<PairKey, CountSumMax>;
    std::vector<TplEntry> tpl_vec(tpl_agg.begin(), tpl_agg.end());
    std::sort(tpl_vec.begin(), tpl_vec.end(), [](const TplEntry& a, const TplEntry& b) {
        if (a.second.sum_us != b.second.sum_us) return a.second.sum_us > b.second.sum_us;
        if (a.first.first != b.first.first) return a.first.first < b.first.first;
        return a.first.second < b.first.second;
    });
    for (std::size_t i = 0; i < std::min(top_n, tpl_vec.size()); ++i) {
        const auto& [k, v] = tpl_vec[i];
        out.top_templates_by_time.push_back({
            k.first, shorten(k.second, 120), k.second, v.count,
            round_to(v.sum_us / 1000.0, 2), round_to(v.max_us / 1000.0, 2),
        });
    }

    std::sort(tpl_vec.begin(), tpl_vec.end(), [](const TplEntry& a, const TplEntry& b) {
        if (a.second.count != b.second.count) return a.second.count > b.second.count;
        if (a.second.sum_us != b.second.sum_us) return a.second.sum_us > b.second.sum_us;
        return a.first.second < b.first.second;
    });
    for (std::size_t i = 0; i < std::min(top_n, tpl_vec.size()); ++i) {
        const auto& [k, v] = tpl_vec[i];
        out.top_templates_by_count.push_back({
            k.first, shorten(k.second, 120), v.count, round_to(v.sum_us / 1000.0, 2),
        });
    }

    // Top families (self, inclusive, count)
    using FamEntry = std::pair<PairKey, CountSum>;
    std::vector<FamEntry> self_vec(self_by_fam.begin(), self_by_fam.end());
    std::sort(self_vec.begin(), self_vec.end(), [](const FamEntry& a, const FamEntry& b) {
        if (a.second.sum_us != b.second.sum_us) return a.second.sum_us > b.second.sum_us;
        if (a.first.first != b.first.first) return a.first.first < b.first.first;
        return a.first.second < b.first.second;
    });
    const std::size_t fam_lim = opts.all_families ? self_vec.size() : std::min(top_n, self_vec.size());
    out.top_families_by_self_time.reserve(fam_lim);
    for (std::size_t i = 0; i < fam_lim; ++i) {
        const auto& [k, v] = self_vec[i];
        out.top_families_by_self_time.push_back({
            k.first, shorten(k.second, 120), k.second, v.count,
            us_to_ms(v.sum_us), pct(v.sum_us / 1000.0),
        });
    }

    std::vector<FamEntry> incl_vec(outer_by_fam.begin(), outer_by_fam.end());
    std::sort(incl_vec.begin(), incl_vec.end(), [](const FamEntry& a, const FamEntry& b) {
        if (a.second.sum_us != b.second.sum_us) return a.second.sum_us > b.second.sum_us;
        if (a.first.first != b.first.first) return a.first.first < b.first.first;
        return a.first.second < b.first.second;
    });
    const std::size_t incl_lim = opts.all_families ? incl_vec.size() : std::min(top_n, incl_vec.size());
    out.top_families_by_inclusive_time.reserve(incl_lim);
    for (std::size_t i = 0; i < incl_lim; ++i) {
        const auto& [k, v] = incl_vec[i];
        const int64_t tot_cnt = self_by_fam.count(k) ? self_by_fam.at(k).count : v.count;
        out.top_families_by_inclusive_time.push_back({
            k.first, shorten(k.second, 120), k.second, v.count, tot_cnt,
            us_to_ms(v.sum_us), pct(v.sum_us / 1000.0),
        });
    }

    std::sort(self_vec.begin(), self_vec.end(), [](const FamEntry& a, const FamEntry& b) {
        if (a.second.count != b.second.count) return a.second.count > b.second.count;
        if (a.second.sum_us != b.second.sum_us) return a.second.sum_us > b.second.sum_us;
        return a.first.second < b.first.second;
    });
    for (std::size_t i = 0; i < std::min(top_n, self_vec.size()); ++i) {
        const auto& [k, v] = self_vec[i];
        const double incl_us = outer_by_fam.count(k) ? outer_by_fam.at(k).sum_us : 0.0;
        out.top_families_by_count.push_back({
            k.first, shorten(k.second, 120), v.count,
            round_to(v.sum_us / 1000.0, 2), round_to(incl_us / 1000.0, 2),
        });
    }

    // 3. Backend OptFunction (demangle in-process!)
    auto do_demangle = [&](std::string_view sym) -> std::string {
        if (demangle) return demangle(sym);
        return std::string(sym);
    };

    using SymEntry = std::pair<std::string, CountSumMax>;
    std::vector<SymEntry> optfn_vec(optfn_agg.begin(), optfn_agg.end());
    std::sort(optfn_vec.begin(), optfn_vec.end(), [](const SymEntry& a, const SymEntry& b) {
        if (a.second.sum_us != b.second.sum_us) return a.second.sum_us > b.second.sum_us;
        return a.first < b.first;
    });
    const std::size_t pool_n = opts.all_families
                                   ? optfn_vec.size()
                                   : std::min(std::max<std::size_t>(250, top_n), optfn_vec.size());

    std::unordered_map<std::string, CountSum> optfn_fam_agg;
    optfn_fam_agg.reserve(pool_n / 2 + 16);

    for (std::size_t i = 0; i < pool_n; ++i) {
        const auto& [sym, v] = optfn_vec[i];
        std::string dname = do_demangle(sym);
        if (i < top_n) {
            const double ms = round_to(v.sum_us / 1000.0, 2);
            out.top_opt_functions.push_back({
                shorten(sym, 140),
                shorten(dname, 140),
                dname,
                v.count,
                ms,
                round_to(v.max_us / 1000.0, 2),
                pct(ms),
            });
        }
        std::string fam = strip_template_args(dname);
        if (fam.empty()) fam = dname;
        auto& fent = optfn_fam_agg[fam];
        fent.count += v.count;
        fent.sum_us += v.sum_us;
    }

    using OptFamEntry = std::pair<std::string, CountSum>;
    std::vector<OptFamEntry> optfam_vec(optfn_fam_agg.begin(), optfn_fam_agg.end());
    std::sort(optfam_vec.begin(), optfam_vec.end(), [](const OptFamEntry& a, const OptFamEntry& b) {
        if (a.second.sum_us != b.second.sum_us) return a.second.sum_us > b.second.sum_us;
        return a.first < b.first;
    });
    const std::size_t optfam_lim = opts.all_families ? optfam_vec.size() : std::min(top_n, optfam_vec.size());
    out.top_opt_function_families.reserve(optfam_lim);
    for (std::size_t i = 0; i < optfam_lim; ++i) {
        const auto& [fam, v] = optfam_vec[i];
        out.top_opt_function_families.push_back({
            shorten(fam, 130), fam, v.count, us_to_ms(v.sum_us), pct(v.sum_us / 1000.0),
        });
    }

    // RunPass
    std::vector<SymEntry> rp_vec(runpass_agg.begin(), runpass_agg.end());
    std::sort(rp_vec.begin(), rp_vec.end(), [](const SymEntry& a, const SymEntry& b) {
        if (a.second.sum_us != b.second.sum_us) return a.second.sum_us > b.second.sum_us;
        return a.first < b.first;
    });
    for (std::size_t i = 0; i < std::min(top_n, rp_vec.size()); ++i) {
        const auto& [pname, v] = rp_vec[i];
        out.top_run_passes.push_back({
            shorten(pname, 110), pname, v.count,
            round_to(v.sum_us / 1000.0, 2), round_to(v.max_us / 1000.0, 2), pct(v.sum_us / 1000.0),
        });
    }

    // CodeGen Function
    std::vector<SymEntry> cg_vec(codegen_agg.begin(), codegen_agg.end());
    std::sort(cg_vec.begin(), cg_vec.end(), [](const SymEntry& a, const SymEntry& b) {
        if (a.second.sum_us != b.second.sum_us) return a.second.sum_us > b.second.sum_us;
        return a.first < b.first;
    });
    for (std::size_t i = 0; i < std::min(top_n, cg_vec.size()); ++i) {
        const auto& [nm, v] = cg_vec[i];
        std::string disp = (nm.starts_with("_Z") || nm.starts_with("?")) ? do_demangle(nm) : nm;
        out.top_codegen_functions.push_back({
            shorten(disp, 130), v.count,
            round_to(v.sum_us / 1000.0, 2), round_to(v.max_us / 1000.0, 2), pct(v.sum_us / 1000.0),
        });
    }

    // Top parsed headers (Source)
    struct SrcAggRow {
        std::string file;
        int64_t count;
        double incl_us;
        double self_us;
    };
    std::vector<SrcAggRow> src_rows;
    src_rows.reserve(src_self.size());
    for (const auto& [fdisp, sv] : src_self) {
        const double incl_us = src_incl.count(fdisp) ? src_incl.at(fdisp).sum_us : 0.0;
        src_rows.push_back({fdisp, sv.count, incl_us, sv.sum_us});
    }
    std::sort(src_rows.begin(), src_rows.end(), [](const SrcAggRow& a, const SrcAggRow& b) {
        if (a.incl_us != b.incl_us) return a.incl_us > b.incl_us;
        if (a.self_us != b.self_us) return a.self_us > b.self_us;
        return a.file < b.file;
    });
    for (std::size_t i = 0; i < std::min(top_n, src_rows.size()); ++i) {
        const auto& r = src_rows[i];
        out.top_parsed_headers.push_back({
            r.file, r.count, us_to_ms(r.incl_us), us_to_ms(r.self_us), pct(r.incl_us / 1000.0),
        });
    }
    std::sort(src_rows.begin(), src_rows.end(), [](const SrcAggRow& a, const SrcAggRow& b) {
        if (a.self_us != b.self_us) return a.self_us > b.self_us;
        if (a.incl_us != b.incl_us) return a.incl_us > b.incl_us;
        return a.file < b.file;
    });
    for (std::size_t i = 0; i < std::min(top_n, src_rows.size()); ++i) {
        const auto& r = src_rows[i];
        out.top_parsed_headers_by_self_time.push_back({
            r.file, r.count, us_to_ms(r.self_us), us_to_ms(r.incl_us), pct(r.self_us / 1000.0),
        });
    }

    // 4. Compact smell evidence across ALL families
    for (const auto& [k, sv] : self_by_fam) {
        const double incl_us = outer_by_fam.count(k) ? outer_by_fam.at(k).sum_us : 0.0;
        SmellFamilyRow row{
            k.first, shorten(k.second, 120), sv.count,
            round_to(sv.sum_us / 1000.0, 2), round_to(incl_us / 1000.0, 2),
        };
        if (matches_fast_path(k.second)) out.smell_evidence.fast_path.push_back(row);
        if (matches_fallback_path(k.second)) out.smell_evidence.fallback_path.push_back(row);
        if (matches_std_tuple(k.second)) out.smell_evidence.std_tuple.push_back(row);
        if (lambda_fam_keys.count(k) ||
            (matches_lambda_op(k.second) && matches_lambda_hint(k.second))) {
            out.smell_evidence.lambda_closures.push_back(row);
        }
    }

    auto sort_by_self = [](std::vector<SmellFamilyRow>& v) {
        std::sort(v.begin(), v.end(), [](const SmellFamilyRow& a, const SmellFamilyRow& b) {
            if (a.self_ms != b.self_ms) return a.self_ms > b.self_ms;
            return a.family < b.family;
        });
        if (v.size() > 20) v.resize(20);
    };
    auto sort_by_cnt_self = [](std::vector<SmellFamilyRow>& v) {
        std::sort(v.begin(), v.end(), [](const SmellFamilyRow& a, const SmellFamilyRow& b) {
            if (a.count != b.count) return a.count > b.count;
            if (a.self_ms != b.self_ms) return a.self_ms > b.self_ms;
            return a.family < b.family;
        });
        if (v.size() > 20) v.resize(20);
    };
    sort_by_self(out.smell_evidence.fast_path);
    sort_by_self(out.smell_evidence.fallback_path);
    sort_by_cnt_self(out.smell_evidence.std_tuple);
    sort_by_cnt_self(out.smell_evidence.lambda_closures);

    return out;
}

std::vector<Pass3Smell> analyze_pass3_smells(
    const TraceAnalysis* trace,
    const ObjectSummary* obj,
    const AstStats* ast) {
    std::vector<Pass3Smell> smells;
    const SmellEvidence empty_ev;
    const SmellEvidence& ev = (trace && trace->populated) ? trace->smell_evidence : empty_ev;

    // 1. dual-path-instantiation
    if (!ev.fast_path.empty() && !ev.fallback_path.empty()) {
        int64_t fb_count = 0;
        double fb_self = 0.0;
        double fb_incl = 0.0;
        std::vector<std::string> fb_names;
        for (const auto& r : ev.fallback_path) {
            fb_count += r.count;
            fb_self += r.self_ms;
            fb_incl += r.inclusive_ms;
            if (fb_names.size() < 4 &&
                std::find(fb_names.begin(), fb_names.end(), r.family) == fb_names.end()) {
                fb_names.push_back(r.family);
            }
        }
        fb_self = round_to(fb_self, 2);
        fb_incl = round_to(fb_incl, 2);
        char buf[512];
        std::snprintf(buf, sizeof(buf),
                      "TU instantiates both fast-path (%s) and DOM fallback (%s): %s fallback "
                      "instantiations (%.1f ms self / %.1f ms incl)",
                      shorten(ev.fast_path[0].family, 45).c_str(),
                      shorten(ev.fallback_path[0].family, 45).c_str(),
                      fmt_int(fb_count).c_str(), fb_self, fb_incl);
        Pass3Smell sm;
        sm.id = "dual-path-instantiation";
        sm.summary = buf;
        sm.fallback_count = fb_count;
        sm.self_ms = fb_self;
        sm.inclusive_ms = fb_incl;
        sm.fallback_tax_ms = fb_self > 0.0 ? fb_self : fb_incl;
        sm.families = std::move(fb_names);
        smells.push_back(std::move(sm));
    }

    // 2. std-tuple-recursive-blowup
    if (!ev.std_tuple.empty()) {
        int64_t cnt = 0;
        double self_ms = 0.0;
        double incl_ms = 0.0;
        std::vector<std::string> fams;
        for (const auto& r : ev.std_tuple) {
            cnt += r.count;
            self_ms += r.self_ms;
            incl_ms += r.inclusive_ms;
            if (fams.size() < 4) fams.push_back(r.family);
        }
        self_ms = round_to(self_ms, 2);
        incl_ms = round_to(incl_ms, 2);
        if (cnt >= 200 || self_ms >= 50.0 || incl_ms >= 100.0) {
            std::string top_s = shorten(fams[0], 36);
            if (fams.size() >= 2) top_s += ", " + shorten(fams[1], 36);
            char buf[512];
            std::snprintf(buf, sizeof(buf),
                          "O(N^2) libstdc++ std::tuple recursive instantiation blowup: %s events "
                          "(%.1f ms self / %.1f ms incl) across %s",
                          fmt_int(cnt).c_str(), self_ms, incl_ms, top_s.c_str());
            Pass3Smell sm;
            sm.id = "std-tuple-recursive-blowup";
            sm.summary = buf;
            sm.count = cnt;
            sm.self_ms = self_ms;
            sm.inclusive_ms = incl_ms;
            sm.families = std::move(fams);
            smells.push_back(std::move(sm));
        }
    }

    // 3. backend-dominated-codegen
    double exec_ms = 0.0;
    double backend_ms = 0.0;
    if (trace && trace->populated) {
        if (auto it = trace->totals_ms.find("ExecuteCompiler"); it != trace->totals_ms.end()) exec_ms = it->second;
        if (auto it = trace->totals_ms.find("Backend"); it != trace->totals_ms.end()) backend_ms = it->second;
    }
    const double backend_pct = exec_ms > 0.0 ? round_to((backend_ms / exec_ms) * 100.0, 1) : 0.0;

    int64_t obj_bytes = (obj && obj->populated) ? obj->obj_bytes : 0;
    int64_t debug_bytes = 0;
    if (obj && obj->populated) {
        if (auto it = obj->sections.find(".debug"); it != obj->sections.end()) debug_bytes = it->second;
    }
    const double debug_pct = obj_bytes > 0
                                 ? round_to((static_cast<double>(debug_bytes) / static_cast<double>(obj_bytes)) * 100.0, 1)
                                 : 0.0;

    std::vector<std::string> reasons;
    if (exec_ms > 0.0 && backend_pct > 60.0) {
        char buf[160];
        std::snprintf(buf, sizeof(buf), "Backend is %.1f%% of ExecuteCompiler (%.1f/%.1f ms)",
                      backend_pct, backend_ms, exec_ms);
        reasons.emplace_back(buf);
    }
    if (obj_bytes > 10LL * 1024 * 1024) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), ".o size is %.1f MB (> 10 MB)",
                      static_cast<double>(obj_bytes) / (1024.0 * 1024.0));
        reasons.emplace_back(buf);
    }
    if (debug_bytes >= 1024 * 1024 && debug_pct > 60.0) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), ".debug is %.1f%% of .o (%.1f MB)",
                      debug_pct, static_cast<double>(debug_bytes) / (1024.0 * 1024.0));
        reasons.emplace_back(buf);
    }
    if (!reasons.empty()) {
        std::string summary;
        for (std::size_t i = 0; i < reasons.size(); ++i) {
            if (i > 0) summary += "; ";
            summary += reasons[i];
        }
        if (trace && trace->populated) {
            std::vector<std::string> culprits;
            if (!trace->top_opt_function_families.empty()) {
                const auto& f0 = trace->top_opt_function_families[0];
                char buf[200];
                std::snprintf(buf, sizeof(buf), "top OptFunction=%s (%.1f ms)",
                              shorten(f0.family, 50).c_str(), f0.total_ms);
                culprits.emplace_back(buf);
            } else if (!trace->top_opt_functions.empty()) {
                const auto& f0 = trace->top_opt_functions[0];
                char buf[200];
                std::snprintf(buf, sizeof(buf), "top OptFunction=%s (%.1f ms)",
                              shorten(f0.demangled, 50).c_str(), f0.total_ms);
                culprits.emplace_back(buf);
            }
            if (!trace->top_run_passes.empty()) {
                const auto& p0 = trace->top_run_passes[0];
                char buf[160];
                std::snprintf(buf, sizeof(buf), "top RunPass=%s (%.1f ms)",
                              p0.name.c_str(), p0.total_ms);
                culprits.emplace_back(buf);
            }
            if (!culprits.empty()) {
                summary += "; ";
                for (std::size_t i = 0; i < culprits.size(); ++i) {
                    if (i > 0) summary += ", ";
                    summary += culprits[i];
                }
            }
        }
        Pass3Smell sm;
        sm.id = "backend-dominated-codegen";
        sm.summary = std::move(summary);
        sm.backend_pct = backend_pct;
        sm.backend_ms = round_to(backend_ms, 2);
        sm.execute_compiler_ms = round_to(exec_ms, 2);
        sm.obj_bytes = obj_bytes;
        sm.debug_bytes = debug_bytes;
        sm.debug_pct = debug_pct;
        smells.push_back(std::move(sm));
    }

    // 4. max-cfg-cliff
    if (ast && ast->populated && ast->max_cfg_blocks.has_value() && *ast->max_cfg_blocks > 500) {
        const int64_t max_cfg = *ast->max_cfg_blocks;
        char buf[384];
        std::snprintf(buf, sizeof(buf),
                      "MaxCFG=%s Sema AST blocks (> 500 threshold; includes consteval/if-constexpr "
                      "folds that may emit 0 IR — verify against BE/OptFunction)",
                      fmt_int(max_cfg).c_str());
        Pass3Smell sm;
        sm.id = "max-cfg-cliff";
        sm.summary = buf;
        sm.max_cfg_blocks = max_cfg;
        if (exec_ms > 0.0) sm.backend_pct = backend_pct;
        smells.push_back(std::move(sm));
    }

    // 5. lambda-pack-explosion
    std::vector<SmellFamilyRow> lam_hot;
    for (const auto& r : ev.lambda_closures) {
        if (r.count > 50) lam_hot.push_back(r);
    }
    if (!lam_hot.empty()) {
        std::sort(lam_hot.begin(), lam_hot.end(), [](const SmellFamilyRow& a, const SmellFamilyRow& b) {
            if (a.count != b.count) return a.count > b.count;
            return a.self_ms > b.self_ms;
        });
        int64_t tot_cnt = 0;
        double tot_self = 0.0;
        std::vector<std::string> top_fams;
        for (const auto& r : lam_hot) {
            tot_cnt += r.count;
            tot_self += r.self_ms;
            if (top_fams.size() < 5) top_fams.push_back(r.family);
        }
        tot_self = round_to(tot_self, 2);
        char buf[512];
        std::snprintf(buf, sizeof(buf),
                      "Closure ::operator() pack explosion: %zu family(s) >50x (%sx total, %.1f ms self; "
                      "worst: %sx %s)",
                      lam_hot.size(), fmt_int(tot_cnt).c_str(), tot_self,
                      fmt_int(lam_hot[0].count).c_str(), shorten(lam_hot[0].family, 55).c_str());
        Pass3Smell sm;
        sm.id = "lambda-pack-explosion";
        sm.summary = buf;
        sm.count = tot_cnt;
        sm.self_ms = tot_self;
        sm.families = std::move(top_fams);
        smells.push_back(std::move(sm));
    }

    return smells;
}

ParseInstBeMs extract_parse_inst_be_ms(const TraceAnalysis& trace) {
    ParseInstBeMs out;
    if (!trace.populated) return out;
    if (auto it = trace.totals_ms.find("Total Source"); it != trace.totals_ms.end()) {
        out.parse_ms = round_to(it->second, 1);
    }
    auto ic = trace.totals_ms.find("Total InstantiateClass");
    auto ifn = trace.totals_ms.find("Total InstantiateFunction");
    if (ic != trace.totals_ms.end() || ifn != trace.totals_ms.end()) {
        const double a = ic != trace.totals_ms.end() ? ic->second : 0.0;
        const double b = ifn != trace.totals_ms.end() ? ifn->second : 0.0;
        out.inst_ms = round_to(a + b, 1);
    }
    if (auto it = trace.totals_ms.find("Backend"); it != trace.totals_ms.end()) {
        out.be_ms = round_to(it->second, 1);
    }
    return out;
}

}  // namespace bssan
