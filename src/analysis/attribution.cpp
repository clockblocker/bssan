#include "bssan/analysis/attribution.hpp"

#include "bssan/analysis/identity.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <cmath>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace bssan {

namespace {

enum class StageMode { Self, Inclusive, Optimizer, Elf };

struct FamilyObs {
    std::optional<int64_t> count;
    double value = 0.0;
};

struct ClippedObs {
    std::string kind;
    std::string name;
    std::optional<int64_t> count;
    double value = 0.0;
};

bool is_clipped_name(std::string_view name, bool has_full) {
    if (name.ends_with("...") || name.ends_with("\xE2\x80\xA6")) return true;
    if (!has_full) {
        std::string cleaned(name);
        auto erase_all = [&](std::string_view pat) {
            std::size_t p = 0;
            while ((p = cleaned.find(pat, p)) != std::string::npos) {
                cleaned.erase(p, pat.size());
            }
        };
        erase_all("<...>");
        erase_all("(...)");
        if (cleaned.find("...") != std::string::npos) return true;
    }
    return false;
}

using FamilyMap = std::map<FrontendIdentity, FamilyObs>;

void insert_obs(FamilyMap& map,
                std::vector<ClippedObs>* clipped,
                std::string_view kind,
                std::string_view full,
                std::string_view short_name,
                std::optional<int64_t> count,
                double value) {
    if (!std::isfinite(value)) return;
    std::string full_trimmed = trim(full);
    std::string name = !full_trimmed.empty() ? full_trimmed : trim(short_name);
    if (name.empty()) return;

    if (count.has_value() && *count < 0) count = std::nullopt;

    if (is_clipped_name(name, !full_trimmed.empty())) {
        if (clipped) {
            clipped->push_back({std::string(kind), std::move(name), count, value});
        }
        return;
    }

    FrontendIdentity id{std::string(kind), std::move(name)};
    auto it = map.find(id);
    if (it == map.end()) {
        map.emplace(std::move(id), FamilyObs{count, round_to(value, 6)});
    } else {
        if (it->second.count.has_value() && count.has_value()) {
            it->second.count = *it->second.count + *count;
        } else {
            it->second.count = std::nullopt;
        }
        it->second.value = round_to(it->second.value + value, 6);
    }
}

FamilyMap collect_family_values(const TraceAnalysis* trace,
                                const ObjectSummary* obj,
                                StageMode mode,
                                std::vector<ClippedObs>* clipped = nullptr) {
    FamilyMap out;
    if (mode == StageMode::Elf) {
        if (!obj || !obj->populated) return out;
        for (const auto& row : obj->top_code_symbol_families) {
            insert_obs(out, clipped, "", row.full_family, row.family, row.count,
                       static_cast<double>(row.total_code_bytes));
        }
        return out;
    }

    if (!trace || !trace->populated) return out;
    if (mode == StageMode::Self) {
        for (const auto& row : trace->top_families_by_self_time) {
            insert_obs(out, clipped, row.kind, row.full_family, row.family, row.count, row.self_ms);
        }
    } else if (mode == StageMode::Inclusive) {
        for (const auto& row : trace->top_families_by_inclusive_time) {
            insert_obs(out, clipped, row.kind, row.full_family, row.family, row.total_count, row.inclusive_ms);
        }
    } else if (mode == StageMode::Optimizer) {
        for (const auto& row : trace->top_opt_function_families) {
            insert_obs(out, clipped, "", row.full_family, row.family, row.count, row.total_ms);
        }
    }
    return out;
}

std::optional<AttributionMetric> make_metric(
    StageMode mode,
    const std::string& family,
    const FamilyObs* before,
    const FamilyObs* after) {
    if (!before && !after) return std::nullopt;
    AttributionMetric m;
    m.family = family;
    m.unit = (mode == StageMode::Elf) ? "bytes" : "ms";
    if (before) {
        m.before = before->value;
        m.before_cnt = before->count;
        if (before->count.has_value() && *before->count > 0) {
            m.before_avg = round_to(before->value / static_cast<double>(*before->count), 6);
        }
    }
    if (after) {
        m.after = after->value;
        m.after_cnt = after->count;
        if (after->count.has_value() && *after->count > 0) {
            m.after_avg = round_to(after->value / static_cast<double>(*after->count), 6);
        }
    }
    if (m.before.has_value() && m.after.has_value()) {
        m.delta = round_to(*m.after - *m.before, 6);
    }
    if (m.before_avg.has_value() && m.after_avg.has_value()) {
        m.avg_delta = round_to(*m.after_avg - *m.before_avg, 6);
    }
    return m;
}

std::vector<FamilyDiffRow> diff_mode(const FamilyMap& left, const FamilyMap& right, StageMode mode) {
    std::set<FrontendIdentity> keys;
    for (const auto& [k, _] : left) keys.insert(k);
    for (const auto& [k, _] : right) keys.insert(k);

    std::vector<FamilyDiffRow> rows;
    for (const auto& k : keys) {
        auto lit = left.find(k);
        auto rit = right.find(k);
        std::optional<double> b = (lit != left.end()) ? std::optional<double>(lit->second.value) : std::nullopt;
        std::optional<double> a = (rit != right.end()) ? std::optional<double>(rit->second.value) : std::nullopt;
        std::optional<int64_t> bc = (lit != left.end()) ? lit->second.count : std::nullopt;
        std::optional<int64_t> ac = (rit != right.end()) ? rit->second.count : std::nullopt;
        if (a == b && ac == bc) continue;

        FamilyDiffRow row;
        row.kind = k.first;
        row.family = k.second;
        row.unit = (mode == StageMode::Elf) ? "bytes" : "ms";
        row.before = b;
        row.after = a;
        row.before_cnt = bc;
        row.after_cnt = ac;
        if (b.has_value() && a.has_value()) {
            row.delta = round_to(*a - *b, 6);
        }
        row.pct = pct_delta(b, a, 1);
        rows.push_back(std::move(row));
    }

    std::sort(rows.begin(), rows.end(), [](const FamilyDiffRow& lhs, const FamilyDiffRow& rhs) {
        const bool l_none = !lhs.delta.has_value();
        const bool r_none = !rhs.delta.has_value();
        if (l_none != r_none) return !l_none;
        const double l_mag = lhs.delta.has_value()
                                 ? std::abs(*lhs.delta)
                                 : (lhs.before.value_or(lhs.after.value_or(0.0)));
        const double r_mag = rhs.delta.has_value()
                                 ? std::abs(*rhs.delta)
                                 : (rhs.before.value_or(rhs.after.value_or(0.0)));
        if (l_mag != r_mag) return l_mag > r_mag;
        if (lhs.kind != rhs.kind) return lhs.kind < rhs.kind;
        return lhs.family < rhs.family;
    });

    return rows;
}

}  // namespace

std::vector<AttributionRow> attribute_families(
    const TraceAnalysis& after_trace,
    const ObjectSummary& after_obj,
    const TraceAnalysis* before_trace,
    const ObjectSummary* before_obj) {
    std::vector<AttributionRow> rows;

    static constexpr StageMode kModes[] = {
        StageMode::Self, StageMode::Inclusive, StageMode::Optimizer, StageMode::Elf
    };

    auto collect_side = [&](const TraceAnalysis* tr, const ObjectSummary* ob, bool is_baseline) {
        std::map<StageMode, FamilyMap> side;
        for (StageMode mode : kModes) {
            std::vector<ClippedObs> clipped;
            side[mode] = collect_family_values(tr, ob, mode, &clipped);
            for (const auto& c : clipped) {
                FamilyObs obs{c.count, c.value};
                AttributionRow row;
                row.family = c.name;
                row.kind = c.kind;
                row.match = "unmatched";
                auto m = is_baseline ? make_metric(mode, c.name, &obs, nullptr)
                                     : make_metric(mode, c.name, nullptr, &obs);
                if (mode == StageMode::Self) row.self = std::move(m);
                else if (mode == StageMode::Inclusive) row.inclusive = std::move(m);
                else if (mode == StageMode::Optimizer) row.optimizer = std::move(m);
                else row.elf = std::move(m);
                rows.push_back(std::move(row));
            }
        }
        return side;
    };

    auto left = collect_side(before_trace, before_obj, true);
    auto right = collect_side(&after_trace, &after_obj, false);

    std::set<FrontendIdentity> fe_keys;
    std::set<std::string> opt_keys;
    std::set<std::string> elf_keys;

    for (StageMode m : {StageMode::Self, StageMode::Inclusive}) {
        for (const auto& [k, _] : left[m]) fe_keys.insert(k);
        for (const auto& [k, _] : right[m]) fe_keys.insert(k);
    }
    for (const auto& [k, _] : left[StageMode::Optimizer]) opt_keys.insert(k.second);
    for (const auto& [k, _] : right[StageMode::Optimizer]) opt_keys.insert(k.second);
    for (const auto& [k, _] : left[StageMode::Elf]) elf_keys.insert(k.second);
    for (const auto& [k, _] : right[StageMode::Elf]) elf_keys.insert(k.second);

    if (fe_keys.empty() && opt_keys.empty() && elf_keys.empty()) {
        return rows;
    }

    auto groups = match_families(fe_keys, opt_keys, elf_keys);
    auto lookup = [](const FamilyMap& fm, const FrontendIdentity& key) -> const FamilyObs* {
        auto it = fm.find(key);
        return it == fm.end() ? nullptr : &it->second;
    };

    for (const auto& g : groups) {
        AttributionRow row;
        if (g.frontend.has_value()) {
            row.kind = g.frontend->first;
            row.family = g.frontend->second;
        } else {
            row.kind = "";
            row.family = g.optimizer.has_value() ? *g.optimizer : g.elf.value_or("");
        }
        row.match = g.match;
        row.related_to = g.related_to;

        if (g.frontend.has_value() && !g.frontend->second.empty()) {
            row.self = make_metric(StageMode::Self, g.frontend->second,
                                   lookup(left[StageMode::Self], *g.frontend),
                                   lookup(right[StageMode::Self], *g.frontend));
            row.inclusive = make_metric(StageMode::Inclusive, g.frontend->second,
                                        lookup(left[StageMode::Inclusive], *g.frontend),
                                        lookup(right[StageMode::Inclusive], *g.frontend));
        }
        if (g.optimizer.has_value() && !g.optimizer->empty()) {
            FrontendIdentity ok{"", *g.optimizer};
            row.optimizer = make_metric(StageMode::Optimizer, *g.optimizer,
                                        lookup(left[StageMode::Optimizer], ok),
                                        lookup(right[StageMode::Optimizer], ok));
        }
        if (g.elf.has_value() && !g.elf->empty()) {
            FrontendIdentity ek{"", *g.elf};
            row.elf = make_metric(StageMode::Elf, *g.elf,
                                  lookup(left[StageMode::Elf], ek),
                                  lookup(right[StageMode::Elf], ek));
        }
        rows.push_back(std::move(row));
    }

    std::sort(rows.begin(), rows.end(), [](const AttributionRow& a, const AttributionRow& b) {
        if (a.family != b.family) return a.family < b.family;
        return a.kind < b.kind;
    });
    return rows;
}

FamilyDiffs compare_trace_families(
    const TraceAnalysis& before_trace,
    const ObjectSummary& before_obj,
    const TraceAnalysis& after_trace,
    const ObjectSummary& after_obj) {
    FamilyDiffs diffs;
    diffs.self = diff_mode(
        collect_family_values(&before_trace, nullptr, StageMode::Self),
        collect_family_values(&after_trace, nullptr, StageMode::Self),
        StageMode::Self);
    diffs.inclusive = diff_mode(
        collect_family_values(&before_trace, nullptr, StageMode::Inclusive),
        collect_family_values(&after_trace, nullptr, StageMode::Inclusive),
        StageMode::Inclusive);
    diffs.optimizer = diff_mode(
        collect_family_values(&before_trace, nullptr, StageMode::Optimizer),
        collect_family_values(&after_trace, nullptr, StageMode::Optimizer),
        StageMode::Optimizer);
    if (before_obj.populated && after_obj.populated) {
        diffs.elf = diff_mode(
            collect_family_values(nullptr, &before_obj, StageMode::Elf),
            collect_family_values(nullptr, &after_obj, StageMode::Elf),
            StageMode::Elf);
    }
    return diffs;
}

}  // namespace bssan
