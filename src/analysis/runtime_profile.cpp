#include "bssan/analysis/runtime_profile.hpp"

#include "bssan/analysis/identity.hpp"
#include "bssan/analysis/statistics.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <cmath>
#include <map>
#include <set>
#include <unordered_map>

namespace bssan {

namespace {

std::string clean_frame_symbol(std::string_view raw) {
    raw = trim_sv(raw);
    // Strip trailing ` (module)` or `+0x123`
    if (auto lp = raw.rfind(" ("); lp != std::string_view::npos && raw.back() == ')') {
        raw = trim_sv(raw.substr(0, lp));
    }
    if (auto plus = raw.rfind("+0x"); plus != std::string_view::npos) {
        raw = trim_sv(raw.substr(0, plus));
    }
    // Strip leading `[.] ` or `[k] ` from perf report
    if (raw.size() >= 4 && raw[0] == '[' && raw[2] == ']') {
        raw = trim_sv(raw.substr(3));
    }
    return std::string(raw);
}

bool try_parse_double(std::string_view sv, double& out) {
    sv = trim_sv(sv);
    if (sv.empty()) return false;
    try {
        std::size_t idx = 0;
        std::string s(sv);
        double v = std::stod(s, &idx);
        if (idx == 0 || !std::isfinite(v)) return false;
        out = v;
        return true;
    } catch (...) {
        return false;
    }
}

}  // namespace

RuntimeProfileSummary parse_runtime_profile(std::string_view text, std::string_view source_path) {
    RuntimeProfileSummary out;
    out.source_path = std::string(source_path);

    // Detect format: perf report has `%` lines with `[.]`/`[k]`; perf script has hex address frames;
    // folded stacks have `<frames> <count>` (space-separated positive number at end of line).
    bool looks_perf_report = false;
    bool looks_perf_script = false;
    {
        std::size_t pos = 0;
        int checked = 0;
        while (pos < text.size() && checked < 40) {
            std::size_t nl = text.find('\n', pos);
            if (nl == std::string_view::npos) nl = text.size();
            std::string_view line = text.substr(pos, nl - pos);
            pos = nl + 1;
            std::string_view tr = trim_sv(line);
            if (tr.empty() || tr.front() == '#') continue;
            ++checked;
            if (tr.find("%") != std::string_view::npos &&
                (tr.find("[.]") != std::string_view::npos || tr.find("[k]") != std::string_view::npos)) {
                looks_perf_report = true;
                break;
            }
            if (!line.empty() && (line[0] == '\t' || line.starts_with("        ")) &&
                tr.find(' ') != std::string_view::npos) {
                looks_perf_script = true;
            }
        }
    }

    struct Acc {
        double self_s = 0.0;
        double incl_s = 0.0;
    };
    std::map<std::string, Acc> acc;

    if (looks_perf_report) {
        out.format = "perf_report";
        std::size_t pos = 0;
        while (pos < text.size()) {
            std::size_t nl = text.find('\n', pos);
            if (nl == std::string_view::npos) nl = text.size();
            std::string_view line = trim_sv(text.substr(pos, nl - pos));
            pos = nl + 1;
            if (line.empty() || line.front() == '#') continue;
            auto pct_pos = line.find('%');
            if (pct_pos == std::string_view::npos) continue;
            double pct = 0.0;
            if (!try_parse_double(line.substr(0, pct_pos), pct)) continue;
            auto marker = line.find("[.]");
            if (marker == std::string_view::npos) marker = line.find("[k]");
            if (marker == std::string_view::npos) continue;
            std::string sym = clean_frame_symbol(line.substr(marker + 3));
            if (sym.empty()) continue;
            acc[sym].self_s += pct;
            acc[sym].incl_s += pct;
            out.total_samples += pct;
        }
        if (out.total_samples <= 0.0) out.total_samples = 100.0;
    } else if (looks_perf_script) {
        out.format = "perf_script";
        std::vector<std::string> stack;
        auto flush_stack = [&]() {
            if (stack.empty()) return;
            // Top of perf script stack is the leaf (self).
            out.total_samples += 1.0;
            acc[stack.front()].self_s += 1.0;
            std::set<std::string> seen;
            for (const auto& f : stack) {
                if (seen.insert(f).second) acc[f].incl_s += 1.0;
            }
            stack.clear();
        };
        std::size_t pos = 0;
        while (pos < text.size()) {
            std::size_t nl = text.find('\n', pos);
            if (nl == std::string_view::npos) nl = text.size();
            std::string_view line = text.substr(pos, nl - pos);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            pos = nl + 1;
            if (trim_sv(line).empty()) {
                flush_stack();
                continue;
            }
            if (line[0] == '\t' || line.starts_with("  ")) {
                std::string_view tr = trim_sv(line);
                // Format: <hex_addr> <symbol+offset> (<dso>)
                auto sp = tr.find(' ');
                if (sp != std::string_view::npos) {
                    std::string sym = clean_frame_symbol(tr.substr(sp + 1));
                    if (!sym.empty() && sym != "[unknown]") stack.push_back(std::move(sym));
                }
            } else {
                flush_stack();
            }
        }
        flush_stack();
    } else {
        out.format = "folded";
        std::size_t pos = 0;
        while (pos < text.size()) {
            std::size_t nl = text.find('\n', pos);
            if (nl == std::string_view::npos) nl = text.size();
            std::string_view line = trim_sv(text.substr(pos, nl - pos));
            pos = nl + 1;
            if (line.empty() || line.front() == '#') continue;
            auto sp = line.rfind(' ');
            if (sp == std::string_view::npos) continue;
            double count = 0.0;
            if (!try_parse_double(line.substr(sp + 1), count) || count <= 0.0) continue;
            std::string_view stack_sv = trim_sv(line.substr(0, sp));
            if (stack_sv.empty()) continue;

            out.total_samples += count;
            std::vector<std::string> frames;
            std::size_t fp = 0;
            while (fp <= stack_sv.size()) {
                auto sc = stack_sv.find(';', fp);
                if (sc == std::string_view::npos) sc = stack_sv.size();
                std::string sym = clean_frame_symbol(stack_sv.substr(fp, sc - fp));
                if (!sym.empty()) frames.push_back(std::move(sym));
                if (sc == stack_sv.size()) break;
                fp = sc + 1;
            }
            if (frames.empty()) continue;
            // In folded stacks (`root;mid;leaf count`), last frame is leaf (self).
            acc[frames.back()].self_s += count;
            std::set<std::string> seen;
            for (const auto& f : frames) {
                if (seen.insert(f).second) acc[f].incl_s += count;
            }
        }
    }

    const double denom = out.total_samples > 0.0 ? out.total_samples : 1.0;
    for (const auto& [sym, a] : acc) {
        RuntimeProfileSymbol rs;
        rs.symbol = sym;
        rs.family = normalize_family_name(strip_template_args(sym));
        rs.self_samples = a.self_s;
        rs.inclusive_samples = a.incl_s;
        rs.self_pct = round_to((a.self_s / denom) * 100.0, 2);
        rs.inclusive_pct = round_to((a.incl_s / denom) * 100.0, 2);
        out.symbols.push_back(std::move(rs));
    }
    std::sort(out.symbols.begin(), out.symbols.end(),
              [](const RuntimeProfileSymbol& a, const RuntimeProfileSymbol& b) {
                  if (a.inclusive_samples != b.inclusive_samples) return a.inclusive_samples > b.inclusive_samples;
                  return a.symbol < b.symbol;
              });
    return out;
}

std::vector<ColdHotCorrelationRow> correlate_runtime_with_compile(
    const RuntimeProfileSummary& profile,
    const std::vector<ParsedArtifact>& artifacts,
    double hot_threshold_pct,
    double cold_threshold_pct) {
    // Index runtime % by exact symbol AND normalized family.
    std::unordered_map<std::string, std::pair<double, double>> rt_by_sym;
    std::unordered_map<std::string, std::pair<double, double>> rt_by_fam;
    for (const auto& s : profile.symbols) {
        auto& ps = rt_by_sym[s.symbol];
        ps.first = std::max(ps.first, s.self_pct);
        ps.second = std::max(ps.second, s.inclusive_pct);
        if (!s.family.empty()) {
            auto& pf = rt_by_fam[s.family];
            pf.first = std::max(pf.first, s.self_pct);
            pf.second = std::max(pf.second, s.inclusive_pct);
        }
    }

    auto lookup_rt = [&](const std::string& sym, const std::string& fam) -> std::pair<double, double> {
        if (auto it = rt_by_sym.find(sym); it != rt_by_sym.end()) return it->second;
        if (!fam.empty()) {
            if (auto it2 = rt_by_fam.find(fam); it2 != rt_by_fam.end()) return it2->second;
        }
        // Fallback substring match for short function names vs signature strings
        for (const auto& s : profile.symbols) {
            if (s.symbol.size() >= 4 &&
                (sym.find(s.symbol) != std::string::npos || s.symbol.find(sym) != std::string::npos)) {
                return {s.self_pct, s.inclusive_pct};
            }
        }
        return {0.0, 0.0};
    };

    struct CompileCost {
        std::string symbol;
        std::string family;
        std::optional<double> compile_ms;
        std::optional<int64_t> elf_bytes;
    };
    std::map<std::string, CompileCost> by_key;

    auto add_cost = [&](const std::string& sym, const std::string& fam,
                        std::optional<double> ms, std::optional<int64_t> bytes) {
        const std::string key = !fam.empty() ? fam : sym;
        if (key.empty()) return;
        auto& c = by_key[key];
        if (c.symbol.empty()) c.symbol = sym;
        if (c.family.empty()) c.family = fam;
        if (ms.has_value()) c.compile_ms = c.compile_ms.value_or(0.0) + *ms;
        if (bytes.has_value()) c.elf_bytes = std::max(c.elf_bytes.value_or(0), *bytes);
    };

    for (const auto& art : artifacts) {
        if (art.dup.has_value()) {
            for (const auto& r : art.dup->repeated_specializations) {
                add_cost(r.demangled_name, r.family, std::nullopt, r.redundant_compile_bytes + r.max_bytes);
            }
            for (const auto& f : art.dup->repeated_families) {
                add_cost(f.family, f.family, std::nullopt, f.unique_specialization_bytes + f.redundant_compile_bytes);
            }
        }
        if (art.trace.has_value()) {
            for (const auto& f : art.trace->top_opt_function_families) {
                add_cost(f.family, f.family, f.total_ms, std::nullopt);
            }
            for (const auto& f : art.trace->top_families_by_self_time) {
                add_cost(f.family, f.family, f.self_ms, std::nullopt);
            }
        }
    }

    std::vector<ColdHotCorrelationRow> rows;
    rows.reserve(by_key.size());
    for (const auto& [k, c] : by_key) {
        auto [self_pct, incl_pct] = lookup_rt(c.symbol, c.family);
        const double rt_pct = std::max(self_pct, incl_pct);
        ColdHotCorrelationRow row;
        row.symbol = c.symbol;
        row.family = c.family;
        row.runtime_self_pct = self_pct;
        row.runtime_inclusive_pct = incl_pct;
        row.compile_ms = c.compile_ms;
        row.elf_bytes = c.elf_bytes;

        const double cost_mag = c.compile_ms.value_or(0.0) +
                                static_cast<double>(c.elf_bytes.value_or(0)) / 1024.0 * 10.0;
        if (rt_pct >= hot_threshold_pct) {
            row.classification = "hot";
            row.recommendation_action = "protect_hot_inline";
            row.score = round_to(rt_pct * 10.0 + cost_mag * 0.1, 2);
        } else if (rt_pct < cold_threshold_pct) {
            row.classification = "cold";
            row.recommendation_action = "extract_cold_code";
            row.score = round_to(cost_mag * 2.0, 2);
        } else {
            row.classification = "warm";
            row.recommendation_action = "monitor";
            row.score = round_to(cost_mag, 2);
        }
        rows.push_back(std::move(row));
    }

    // Rank cold high-compile-cost symbols highest for extraction, keeping deterministic order.
    std::sort(rows.begin(), rows.end(), [](const ColdHotCorrelationRow& a, const ColdHotCorrelationRow& b) {
        auto tier = [](const std::string& cls) { return cls == "cold" ? 2 : (cls == "hot" ? 1 : 0); };
        if (tier(a.classification) != tier(b.classification)) {
            return tier(a.classification) > tier(b.classification);
        }
        if (a.score != b.score) return a.score > b.score;
        return a.symbol < b.symbol;
    });
    return rows;
}

RuntimeGateSummary evaluate_runtime_ab_gate(
    const RuntimeAbInput& input,
    const StatThresholds& thresholds,
    double max_runtime_regression_pct) {
    RuntimeGateSummary out;
    out.source_path = input.source_path;
    out.max_regression_pct = max_runtime_regression_pct;

    StatThresholds rt_thr = thresholds;
    rt_thr.max_wall_regression_pct = max_runtime_regression_pct;
    rt_thr.practical_wall_pct = max_runtime_regression_pct;

    for (const auto& bm : input.benchmarks) {
        RuntimeBenchmarkGateResult r;
        r.name = bm.name;
        r.unit = bm.unit.empty() ? input.unit : bm.unit;
        r.higher_is_better = bm.higher_is_better;
        r.n_base = static_cast<int>(bm.base_samples.size());
        r.n_cand = static_cast<int>(bm.cand_samples.size());

        // Transform higher-is-better throughput (e.g. ops/s) to lower-is-better inverse latency (1/x)
        // so positive delta_median_pct ALWAYS means slower / regression.
        std::vector<double> b_vals = bm.base_samples;
        std::vector<double> c_vals = bm.cand_samples;
        if (bm.higher_is_better) {
            for (double& v : b_vals) v = (v > 0.0) ? (1.0 / v) : 0.0;
            for (double& v : c_vals) v = (v > 0.0) ? (1.0 / v) : 0.0;
        }

        auto cmp = compare_stochastic_samples(
            b_vals, c_vals, "wall_s", r.unit, bm.paired, rt_thr,
            max_runtime_regression_pct, max_runtime_regression_pct);
        r.base_median = bm.higher_is_better ? summarize_samples(bm.base_samples).median : cmp.base.median;
        r.cand_median = bm.higher_is_better ? summarize_samples(bm.cand_samples).median : cmp.cand.median;
        r.delta_median_pct = cmp.delta_median_pct;
        r.classification = cmp.classification;
        r.sub_status = cmp.sub_status;
        r.confidence = cmp.confidence;

        if (cmp.classification == "confirmed_regression") {
            r.regressed = true;
            out.has_regression = true;
        } else if ((cmp.classification == "inconclusive" || cmp.classification == "noisy" ||
                    cmp.classification == "insufficient_samples") &&
                   cmp.delta_median_pct.has_value() &&
                   *cmp.delta_median_pct >= max_runtime_regression_pct) {
            r.inconclusive = true;
            out.has_inconclusive = true;
        }
        out.benchmarks.push_back(std::move(r));
    }

    out.passed = !out.has_regression && !out.has_inconclusive;
    return out;
}

}  // namespace bssan
