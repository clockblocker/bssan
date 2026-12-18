#include "bssan/analysis/statistics.hpp"

#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <limits>
#include <map>
#include <numeric>
#include <set>
#include <unordered_map>
#include <utility>

namespace bssan {

namespace {

double betacf(double a, double b, double x) {
    constexpr int kMaxIter = 200;
    constexpr double kEps = 3.0e-12;
    constexpr double kFpMin = 1.0e-300;

    const double qab = a + b;
    const double qap = a + 1.0;
    const double qam = a - 1.0;
    double c = 1.0;
    double d = 1.0 - qab * x / qap;
    if (std::abs(d) < kFpMin) d = kFpMin;
    d = 1.0 / d;
    double h = d;

    for (int m = 1; m <= kMaxIter; ++m) {
        const double m2 = 2.0 * m;
        double aa = m * (b - m) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if (std::abs(d) < kFpMin) d = kFpMin;
        c = 1.0 + aa / c;
        if (std::abs(c) < kFpMin) c = kFpMin;
        d = 1.0 / d;
        h *= d * c;

        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if (std::abs(d) < kFpMin) d = kFpMin;
        c = 1.0 + aa / c;
        if (std::abs(c) < kFpMin) c = kFpMin;
        d = 1.0 / d;
        const double delta = d * c;
        h *= delta;
        if (std::abs(delta - 1.0) < kEps) break;
    }
    return h;
}

double median_sorted(const std::vector<double>& s) {
    const std::size_t n = s.size();
    if (n == 0) return 0.0;
    if (n % 2 == 1) return s[n / 2];
    return 0.5 * (s[n / 2 - 1] + s[n / 2]);
}

double median_unsorted(std::vector<double> vals) {
    if (vals.empty()) return 0.0;
    std::sort(vals.begin(), vals.end());
    return median_sorted(vals);
}

double quantile_linear(const std::vector<double>& sorted_vals, double q) {
    const std::size_t n = sorted_vals.size();
    if (n == 0) return 0.0;
    if (n == 1) return sorted_vals[0];
    const double pos = static_cast<double>(n - 1) * q;
    const std::size_t lo = static_cast<std::size_t>(std::floor(pos));
    const std::size_t hi = static_cast<std::size_t>(std::ceil(pos));
    if (lo == hi) return sorted_vals[lo];
    const double frac = pos - static_cast<double>(lo);
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac;
}

double sample_variance(const std::vector<double>& xs, double mean) {
    if (xs.size() < 2) return 0.0;
    double acc = 0.0;
    for (double x : xs) {
        const double d = x - mean;
        acc += d * d;
    }
    return acc / static_cast<double>(xs.size() - 1);
}

std::pair<std::vector<double>, std::vector<int>> midranks(const std::vector<double>& values) {
    const std::size_t n = values.size();
    std::vector<std::size_t> order(n);
    std::iota(order.begin(), order.end(), 0);
    std::sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
        if (values[a] != values[b]) return values[a] < values[b];
        return a < b;
    });
    std::vector<double> ranks(n, 0.0);
    std::vector<int> tie_sizes;
    std::size_t i = 0;
    while (i < n) {
        std::size_t j = i + 1;
        while (j < n && values[order[j]] == values[order[i]]) ++j;
        const double avg_rank = 0.5 * static_cast<double>(i + 1 + j);
        for (std::size_t k = i; k < j; ++k) ranks[order[k]] = avg_rank;
        if (j - i > 1) tie_sizes.push_back(static_cast<int>(j - i));
        i = j;
    }
    return {ranks, tie_sizes};
}

// Recursive exact combination enumeration for Mann-Whitney U (n1 + n2 <= 16).
void enum_combinations(const std::vector<double>& ranks,
                       std::size_t start,
                       std::size_t remaining,
                       double cur_sum,
                       double exp_r1,
                       double obs_dev,
                       int64_t& total,
                       int64_t& extreme) {
    if (remaining == 0) {
        ++total;
        if (std::abs(cur_sum - exp_r1) >= obs_dev - 1e-12) ++extreme;
        return;
    }
    const std::size_t limit = ranks.size() - remaining;
    for (std::size_t i = start; i <= limit; ++i) {
        enum_combinations(ranks, i + 1, remaining - 1, cur_sum + ranks[i],
                          exp_r1, obs_dev, total, extreme);
    }
}

struct PermResult {
    std::optional<double> p_value;
    std::string method = "unavailable";
    std::optional<double> min_achievable_p;
};

PermResult paired_permutation_test(const std::vector<double>& diffs) {
    const std::size_t n = diffs.size();
    if (n == 0) return {};

    bool all_zero = true;
    for (double d : diffs) {
        if (d != 0.0) { all_zero = false; break; }
    }
    if (all_zero) {
        if (n <= 14) {
            return {1.0, "exact_sign_flip", round_to(2.0 / static_cast<double>(1ULL << n), 6)};
        }
        return {1.0, "t_fallback", std::nullopt};
    }

    if (n <= 14) {
        double sum = 0.0;
        for (double d : diffs) sum += d;
        const double obs = std::abs(sum);
        const uint64_t total = 1ULL << n;
        uint64_t extreme = 0;
        for (uint64_t mask = 0; mask < total; ++mask) {
            double s = 0.0;
            for (std::size_t idx = 0; idx < n; ++idx) {
                s += ((mask >> idx) & 1ULL) ? diffs[idx] : -diffs[idx];
            }
            if (std::abs(s) >= obs - 1e-12) ++extreme;
        }
        return {
            round_to(std::min(1.0, static_cast<double>(extreme) / static_cast<double>(total)), 6),
            "exact_sign_flip",
            round_to(2.0 / static_cast<double>(total), 6),
        };
    }

    const double mean_d = std::accumulate(diffs.begin(), diffs.end(), 0.0) / static_cast<double>(n);
    const double var_d = sample_variance(diffs, mean_d);
    const double sd_d = std::sqrt(var_d);
    double p = 1.0;
    if (sd_d == 0.0) {
        p = mean_d != 0.0 ? 0.0 : 1.0;
    } else {
        const double t_val = mean_d / (sd_d / std::sqrt(static_cast<double>(n)));
        p = student_t_two_sided_p(t_val, static_cast<double>(n - 1));
    }
    return {round_to(p, 6), "paired_t", std::nullopt};
}

std::vector<double> extract_row_samples(const MatrixRow& row, bool is_wall) {
    const auto& vec_opt = is_wall ? row.wall_samples_s : row.rss_samples_mb;
    if (vec_opt.has_value() && !vec_opt->empty()) {
        std::vector<double> vals;
        vals.reserve(vec_opt->size());
        for (double x : *vec_opt) {
            if (std::isfinite(x)) vals.push_back(x);
        }
        if (!vals.empty()) return vals;
    }
    const auto& scalar_opt = is_wall ? row.wall_s : row.rss_mb;
    if (scalar_opt.has_value() && std::isfinite(*scalar_opt)) {
        return {*scalar_opt};
    }
    return {};
}

std::string rev_identity(const MatrixVariant& v) {
    std::string rev = v.rev.has_value() ? trim(*v.rev) : "";
    std::string spec = v.spec.has_value() ? trim(*v.spec) : "";
    if (!rev.empty() && rev != "local" && rev != "unknown") return rev;
    return !spec.empty() ? spec : rev;
}

bool is_hex_str(std::string_view s) {
    for (char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

bool revs_compatible(std::string_view a, std::string_view b) {
    if (a.empty() || b.empty()) return true;
    if (a == b) return true;
    std::string_view shorter = (a.size() <= b.size()) ? a : b;
    std::string_view longer = (a.size() <= b.size()) ? b : a;
    if (shorter.size() >= 7 && is_hex_str(shorter) && longer.starts_with(shorter)) {
        return true;
    }
    return false;
}

struct VariantPairResolution {
    std::string base_lbl;
    std::string cand_lbl;
    std::string error;
};

VariantPairResolution resolve_variant_pair(
    const MatrixReport& rep,
    const std::optional<std::string>& base_variant,
    const std::optional<std::string>& cand_variant) {
    std::vector<std::string> labels;
    for (const auto& v : rep.variants) {
        if (!v.label.empty()) labels.push_back(v.label);
    }
    if (labels.empty()) {
        for (const auto& r : rep.rows) {
            if (!r.variant.empty() &&
                std::find(labels.begin(), labels.end(), r.variant) == labels.end()) {
                labels.push_back(r.variant);
            }
        }
    }
    if (labels.size() < 2) {
        return {"", "", "matrix report must contain at least 2 variants for comparison"};
    }
    const std::string b_lbl = (base_variant.has_value() && !base_variant->empty())
                                  ? *base_variant
                                  : labels[0];
    if (std::find(labels.begin(), labels.end(), b_lbl) == labels.end()) {
        return {"", "", "base variant '" + b_lbl + "' not found in report variants"};
    }
    std::string c_lbl;
    if (cand_variant.has_value() && !cand_variant->empty()) {
        c_lbl = *cand_variant;
        if (std::find(labels.begin(), labels.end(), c_lbl) == labels.end()) {
            return {"", "", "candidate variant '" + c_lbl + "' not found in report variants"};
        }
    } else {
        for (const auto& l : labels) {
            if (l != b_lbl) { c_lbl = l; break; }
        }
    }
    if (b_lbl == c_lbl) {
        return {"", "", "base and candidate variants must differ (both '" + b_lbl + "')"};
    }
    return {b_lbl, c_lbl, ""};
}

struct StochasticRunInput {
    int run_index = 0;
    std::vector<double> base;
    std::vector<double> cand;
};

StochasticComparison analyze_cross_run_stochastic(
    const std::vector<StochasticRunInput>& runs,
    const std::string& metric,
    const std::string& unit,
    const StatThresholds& th,
    double practical_pct,
    double max_regression_pct) {
    if (runs.empty()) {
        return compare_stochastic_samples({}, {}, metric, unit, false, th, practical_pct, max_regression_pct);
    }
    if (runs.size() == 1) {
        const auto& r = runs[0];
        const bool paired = (r.base.size() == r.cand.size()) && r.base.size() >= 2;
        auto res = compare_stochastic_samples(r.base, r.cand, metric, unit, paired, th,
                                              practical_pct, max_regression_pct);
        res.run_count = 1;
        res.cross_run = std::nullopt;
        return res;
    }

    std::vector<StochasticPerRunSummary> per_run;
    std::vector<double> pooled_base;
    std::vector<double> pooled_cand;
    std::vector<double> norm_base;
    std::vector<double> norm_cand;
    std::vector<double> base_medians;
    std::vector<double> delta_pcts;

    for (const auto& r : runs) {
        const bool paired = (r.base.size() == r.cand.size()) && r.base.size() >= 2;
        auto single = compare_stochastic_samples(r.base, r.cand, metric, unit, paired, th,
                                                 practical_pct, max_regression_pct);
        per_run.push_back({
            r.run_index,
            single.base.n,
            single.cand.n,
            single.base.median,
            single.cand.median,
            single.delta_median_pct,
            single.noise_floor_pct,
            single.classification,
            single.sub_status,
            single.base.samples,
            single.cand.samples,
        });
        pooled_base.insert(pooled_base.end(), single.base.samples.begin(), single.base.samples.end());
        pooled_cand.insert(pooled_cand.end(), single.cand.samples.begin(), single.cand.samples.end());
        if (single.base.median.has_value() && *single.base.median > 0.0) {
            const double bm = *single.base.median;
            base_medians.push_back(bm);
            for (double x : single.base.samples) norm_base.push_back(x / bm);
            for (double x : single.cand.samples) norm_cand.push_back(x / bm);
        }
        if (single.delta_median_pct.has_value()) {
            delta_pcts.push_back(*single.delta_median_pct);
        }
    }

    auto raw_pooled = compare_stochastic_samples(
        pooled_base, pooled_cand, metric, unit,
        (pooled_base.size() == pooled_cand.size() && pooled_base.size() >= 2),
        th, practical_pct, max_regression_pct);
    auto norm_pooled = compare_stochastic_samples(
        norm_base, norm_cand, metric, "ratio_to_run_base",
        (norm_base.size() == norm_cand.size() && norm_base.size() >= 2),
        th, practical_pct, max_regression_pct);

    std::optional<double> baseline_drift_pct;
    if (base_medians.size() >= 2) {
        const double med_b = median_unsorted(base_medians);
        if (med_b > 0.0) {
            auto [mn, mx] = std::minmax_element(base_medians.begin(), base_medians.end());
            baseline_drift_pct = round_to(((*mx - *mn) / med_b) * 100.0, 2);
        }
    }

    std::optional<double> delta_discrepancy_pct;
    if (delta_pcts.size() >= 2) {
        auto [mn, mx] = std::minmax_element(delta_pcts.begin(), delta_pcts.end());
        delta_discrepancy_pct = round_to(*mx - *mn, 2);
    }

    bool vanished_gain = false;
    bool vanished_regression = false;
    bool inconsistent_runs = false;
    std::vector<std::string> cross_reasons;

    if (baseline_drift_pct.has_value() && *baseline_drift_pct > th.max_baseline_drift_pct) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "baseline_drift_%.1fpct", *baseline_drift_pct);
        cross_reasons.emplace_back(buf);
    }

    if (delta_pcts.size() >= 2) {
        bool any_win = false, any_no_win = false, any_reg = false, any_no_reg = false;
        for (double d : delta_pcts) {
            if (d <= -practical_pct) any_win = true; else any_no_win = true;
            if (d >= max_regression_pct) any_reg = true; else any_no_reg = true;
        }
        if (any_win && any_no_win) {
            vanished_gain = true;
            inconsistent_runs = true;
            cross_reasons.emplace_back("gain_vanished_on_rerun");
        }
        if (any_reg && any_no_reg) {
            vanished_regression = true;
            inconsistent_runs = true;
            cross_reasons.emplace_back("regression_not_replicated");
        }
        if (delta_discrepancy_pct.has_value() && *delta_discrepancy_pct > th.max_rerun_discrepancy_pct) {
            inconsistent_runs = true;
            char buf[64];
            std::snprintf(buf, sizeof(buf), "rerun_discrepancy_%.1fpp", *delta_discrepancy_pct);
            cross_reasons.emplace_back(buf);
        }
    }

    const bool all_runs_improve = delta_pcts.size() >= 2 &&
        std::all_of(delta_pcts.begin(), delta_pcts.end(), [&](double d) { return d <= -practical_pct; });
    const bool all_runs_regress = delta_pcts.size() >= 2 &&
        std::all_of(delta_pcts.begin(), delta_pcts.end(), [&](double d) { return d >= max_regression_pct; });
    const bool all_runs_small = delta_pcts.size() >= 2 &&
        std::all_of(delta_pcts.begin(), delta_pcts.end(), [&](double d) { return std::abs(d) < practical_pct; });

    const bool replicated = !inconsistent_runs && (
        (all_runs_improve && norm_pooled.classification == "confirmed_improvement") ||
        (all_runs_regress && norm_pooled.classification == "confirmed_regression") ||
        (all_runs_small && norm_pooled.classification == "no_change"));

    StochasticComparison result = std::move(raw_pooled);
    result.run_count = static_cast<int>(runs.size());
    for (const auto& cr : cross_reasons) {
        if (std::find(result.reasons.begin(), result.reasons.end(), cr) == result.reasons.end()) {
            result.reasons.push_back(cr);
        }
    }
    result.normalized_pooled_delta_pct = norm_pooled.delta_median_pct;
    result.normalized_pooled_p_value = norm_pooled.welch.p_value;

    std::optional<double> mean_run_delta;
    if (!delta_pcts.empty()) {
        mean_run_delta = round_to(
            std::accumulate(delta_pcts.begin(), delta_pcts.end(), 0.0) / static_cast<double>(delta_pcts.size()), 2);
    }

    result.cross_run = StochasticCrossRun{
        static_cast<int>(runs.size()),
        replicated,
        vanished_gain,
        vanished_regression,
        inconsistent_runs,
        baseline_drift_pct,
        delta_discrepancy_pct,
        mean_run_delta,
        norm_pooled.delta_median_pct,
        norm_pooled.welch.ci_low_pct,
        norm_pooled.welch.ci_high_pct,
        std::move(per_run),
        std::move(cross_reasons),
    };

    if (vanished_gain) {
        result.classification = "inconclusive";
        result.sub_status = "vanished_on_rerun";
        result.confidence = "none";
        result.noisy = true;
    } else if (vanished_regression) {
        result.classification = "inconclusive";
        result.sub_status = "regression_unreplicated";
        result.confidence = "none";
        result.noisy = true;
    } else if (inconsistent_runs) {
        result.classification = "inconclusive";
        result.sub_status = "inconsistent_across_reruns";
        result.confidence = "low";
        result.noisy = true;
    } else if (all_runs_improve && norm_pooled.classification == "confirmed_improvement") {
        result.classification = "confirmed_improvement";
        result.sub_status = "replicated_improvement";
        result.confidence = "high";
        result.noisy = false;
    } else if (all_runs_regress && norm_pooled.classification == "confirmed_regression") {
        result.classification = "confirmed_regression";
        result.sub_status = "replicated_regression";
        result.confidence = "high";
        result.noisy = false;
    } else if (all_runs_small && norm_pooled.classification == "no_change") {
        result.classification = "no_change";
        result.sub_status = "replicated_no_change";
        result.confidence = "high";
        result.noisy = false;
    }

    return result;
}

struct DetRunInput {
    int run_index = 0;
    std::optional<int64_t> base;
    std::optional<int64_t> cand;
    bool ok = true;
    std::optional<std::string> err;
};

DeterministicComparison analyze_cross_run_deterministic(
    const std::vector<DetRunInput>& runs,
    const std::string& metric,
    const std::string& unit,
    const StatThresholds& th) {
    if (runs.empty()) {
        return compare_deterministic_metric(std::nullopt, std::nullopt, metric, unit, th);
    }
    for (const auto& r : runs) {
        if (!r.ok) {
            return compare_deterministic_metric(std::nullopt, std::nullopt, metric, unit, th, false, r.err);
        }
    }
    auto res = compare_deterministic_metric(runs[0].base, runs[0].cand, metric, unit, th);
    res.run_count = static_cast<int>(runs.size());
    if (runs.size() == 1) {
        res.cross_run = std::nullopt;
        return res;
    }

    std::vector<DeterministicPerRunSummary> per_run;
    std::vector<int64_t> deltas;
    std::vector<double> pcts;
    for (const auto& r : runs) {
        auto single = compare_deterministic_metric(r.base, r.cand, metric, unit, th);
        per_run.push_back({r.run_index, r.base, r.cand, single.delta, single.delta_pct});
        if (single.delta.has_value()) deltas.push_back(*single.delta);
        if (single.delta_pct.has_value()) pcts.push_back(*single.delta_pct);
    }

    std::set<int64_t> uniq_deltas(deltas.begin(), deltas.end());
    const bool exact_replicated = uniq_deltas.size() <= 1 && deltas.size() == runs.size();
    bool pct_replicated = false;
    if (pcts.size() == runs.size()) {
        auto [mn, mx] = std::minmax_element(pcts.begin(), pcts.end());
        pct_replicated = (*mx - *mn) <= 0.1;
    }
    const bool replicated = exact_replicated || (metric == "obj_bytes" && pct_replicated);
    if (!replicated) {
        res.reasons.emplace_back("deterministic_metric_mismatch_across_runs");
        res.classification = "inconclusive";
        res.sub_status = "non_deterministic_across_runs";
        res.confidence = "low";
    } else if (res.classification == "confirmed_improvement" ||
               res.classification == "confirmed_regression" ||
               res.classification == "no_change") {
        res.sub_status = "replicated_" + res.sub_status;
    }
    res.cross_run = DeterministicCrossRun{
        static_cast<int>(runs.size()),
        replicated,
        exact_replicated,
        std::move(per_run),
    };
    return res;
}

std::vector<double> sum_round_vectors(const std::vector<std::vector<double>>& vecs) {
    if (vecs.empty()) return {};
    std::size_t k = vecs[0].size();
    for (const auto& v : vecs) k = std::min(k, v.size());
    std::vector<double> out(k, 0.0);
    for (std::size_t i = 0; i < k; ++i) {
        double s = 0.0;
        for (const auto& v : vecs) s += v[i];
        out[i] = round_to(s, 4);
    }
    return out;
}

}  // namespace

double regularized_incomplete_beta(double x, double a, double b) {
    if (x <= 0.0) return 0.0;
    if (x >= 1.0) return 1.0;
    const double log_bt = std::lgamma(a + b) - std::lgamma(a) - std::lgamma(b) +
                          a * std::log(x) + b * std::log(1.0 - x);
    const double bt = std::exp(log_bt);
    if (x < (a + 1.0) / (a + b + 2.0)) {
        return bt * betacf(a, b, x) / a;
    }
    return 1.0 - bt * betacf(b, a, 1.0 - x) / b;
}

double student_t_two_sided_p(double t_stat, double df) {
    if (!std::isfinite(t_stat) || !std::isfinite(df) || df <= 0.0) return 1.0;
    if (t_stat == 0.0) return 1.0;
    const double x = df / (df + t_stat * t_stat);
    const double p = regularized_incomplete_beta(x, df / 2.0, 0.5);
    return std::clamp(p, 0.0, 1.0);
}

double student_t_critical(double alpha, double df) {
    if (!std::isfinite(df) || df <= 0.0 || !(alpha > 0.0 && alpha < 1.0)) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    double lo = 0.0;
    double hi = 1.0;
    while (student_t_two_sided_p(hi, df) > alpha && hi < 1.0e7) {
        hi *= 2.0;
    }
    for (int i = 0; i < 70; ++i) {
        const double mid = 0.5 * (lo + hi);
        if (student_t_two_sided_p(mid, df) > alpha) lo = mid;
        else hi = mid;
    }
    return 0.5 * (lo + hi);
}

double normal_two_sided_p(double z_stat) {
    if (!std::isfinite(z_stat)) return 1.0;
    return std::clamp(std::erfc(std::abs(z_stat) / std::sqrt(2.0)), 0.0, 1.0);
}

MannWhitneyResult mann_whitney_u_test(const std::vector<double>& base,
                                      const std::vector<double>& cand) {
    const std::size_t n1 = base.size();
    const std::size_t n2 = cand.size();
    if (n1 == 0 || n2 == 0) return {};

    std::vector<double> combined;
    combined.reserve(n1 + n2);
    combined.insert(combined.end(), base.begin(), base.end());
    combined.insert(combined.end(), cand.begin(), cand.end());

    auto [ranks, tie_sizes] = midranks(combined);
    double r1_obs = 0.0;
    for (std::size_t i = 0; i < n1; ++i) r1_obs += ranks[i];
    const double u1 = r1_obs - static_cast<double>(n1 * (n1 + 1)) / 2.0;
    const double u2 = static_cast<double>(n1 * n2) - u1;
    const double u_stat = std::min(u1, u2);
    const double exp_r1 = static_cast<double>(n1 * (n1 + n2 + 1)) / 2.0;
    const double obs_dev = std::abs(r1_obs - exp_r1);

    if (n1 + n2 <= 16) {
        int64_t total = 0;
        int64_t extreme = 0;
        enum_combinations(ranks, 0, n1, 0.0, exp_r1, obs_dev, total, extreme);
        const double p_val = total > 0 ? (static_cast<double>(extreme) / static_cast<double>(total)) : 1.0;
        const double min_p = total > 0 ? (2.0 / static_cast<double>(total)) : 1.0;
        return {
            round_to(u_stat, 4),
            round_to(std::min(1.0, p_val), 6),
            "exact_permutation",
            round_to(min_p, 6),
        };
    }

    const double nt = static_cast<double>(n1 + n2);
    double tie_term = 0.0;
    for (int t : tie_sizes) {
        const double td = static_cast<double>(t);
        tie_term += td * td * td - td;
    }
    const double var_u =
        nt > 1.0 ? (static_cast<double>(n1 * n2) / 12.0) * ((nt + 1.0) - tie_term / (nt * (nt - 1.0))) : 0.0;
    if (var_u <= 0.0) {
        return {round_to(u_stat, 4), 1.0, "normal_approx", std::nullopt};
    }
    const double mean_u = static_cast<double>(n1 * n2) / 2.0;
    const double diff = std::abs(u1 - mean_u);
    const double z = std::max(0.0, diff - 0.5) / std::sqrt(var_u);
    return {
        round_to(u_stat, 4),
        round_to(normal_two_sided_p(z), 6),
        "normal_approx",
        std::nullopt,
    };
}

WelchTestResult welch_t_test_and_ci(const std::vector<double>& base,
                                    const std::vector<double>& cand,
                                    double alpha) {
    const std::size_t n1 = base.size();
    const std::size_t n2 = cand.size();
    if (n1 < 2 || n2 < 2) return {};

    const double m1 = std::accumulate(base.begin(), base.end(), 0.0) / static_cast<double>(n1);
    const double m2 = std::accumulate(cand.begin(), cand.end(), 0.0) / static_cast<double>(n2);
    const double diff = m2 - m1;
    const double v1 = sample_variance(base, m1);
    const double v2 = sample_variance(cand, m2);
    const double se2 = v1 / static_cast<double>(n1) + v2 / static_cast<double>(n2);

    if (se2 <= 0.0) {
        WelchTestResult r;
        r.t_stat = (diff == 0.0) ? std::optional<double>(0.0) : std::nullopt;
        r.zero_variance = true;
        r.df = static_cast<double>(n1 + n2 - 2);
        r.p_value = (diff == 0.0) ? 1.0 : 0.0;
        r.ci_low = round_to(diff, 6);
        r.ci_high = round_to(diff, 6);
        if (m1 != 0.0) {
            const double pct = round_to((diff / m1) * 100.0, 2);
            r.ci_low_pct = pct;
            r.ci_high_pct = pct;
        }
        return r;
    }

    const double se = std::sqrt(se2);
    const double t_stat = diff / se;
    const double term1 = (v1 / static_cast<double>(n1));
    const double term2 = (v2 / static_cast<double>(n2));
    const double denom = (term1 * term1) / static_cast<double>(n1 - 1) +
                         (term2 * term2) / static_cast<double>(n2 - 1);
    const double df = denom > 0.0 ? (se2 * se2) / denom : static_cast<double>(n1 + n2 - 2);
    const double p_val = student_t_two_sided_p(t_stat, df);
    const double t_crit = student_t_critical(alpha, df);
    const double ci_lo = diff - t_crit * se;
    const double ci_hi = diff + t_crit * se;

    WelchTestResult r;
    r.t_stat = round_to(t_stat, 4);
    r.df = round_to(df, 3);
    r.p_value = round_to(p_val, 6);
    r.ci_low = round_to(ci_lo, 6);
    r.ci_high = round_to(ci_hi, 6);
    if (m1 != 0.0) {
        r.ci_low_pct = round_to((ci_lo / m1) * 100.0, 2);
        r.ci_high_pct = round_to((ci_hi / m1) * 100.0, 2);
    }
    return r;
}

PairedTestResult paired_t_test_and_ci(const std::vector<double>& base,
                                      const std::vector<double>& cand,
                                      double alpha) {
    PairedTestResult r;
    r.n_pairs = static_cast<int>(std::min(base.size(), cand.size()));
    if (base.size() != cand.size() || base.size() < 2) return r;

    const std::size_t n = base.size();
    std::vector<double> diffs(n);
    for (std::size_t i = 0; i < n; ++i) diffs[i] = cand[i] - base[i];
    const double mean_d = std::accumulate(diffs.begin(), diffs.end(), 0.0) / static_cast<double>(n);
    const double base_mean = std::accumulate(base.begin(), base.end(), 0.0) / static_cast<double>(n);
    const PermResult perm = paired_permutation_test(diffs);
    const double v_d = sample_variance(diffs, mean_d);

    r.df = static_cast<int>(n - 1);
    r.perm_p_value = perm.p_value;
    r.perm_min_achievable_p = perm.min_achievable_p;

    if (v_d <= 0.0) {
        r.t_stat = (mean_d == 0.0) ? std::optional<double>(0.0) : std::nullopt;
        r.zero_variance = true;
        r.p_value = (mean_d == 0.0) ? 1.0 : 0.0;
        r.ci_low = round_to(mean_d, 6);
        r.ci_high = round_to(mean_d, 6);
        if (base_mean != 0.0) {
            const double pct = round_to((mean_d / base_mean) * 100.0, 2);
            r.ci_low_pct = pct;
            r.ci_high_pct = pct;
        }
        return r;
    }

    const double se = std::sqrt(v_d / static_cast<double>(n));
    const double df = static_cast<double>(n - 1);
    const double t_stat = mean_d / se;
    const double p_val = student_t_two_sided_p(t_stat, df);
    const double t_crit = student_t_critical(alpha, df);
    const double ci_lo = mean_d - t_crit * se;
    const double ci_hi = mean_d + t_crit * se;

    r.t_stat = round_to(t_stat, 4);
    r.p_value = round_to(p_val, 6);
    r.ci_low = round_to(ci_lo, 6);
    r.ci_high = round_to(ci_hi, 6);
    if (base_mean != 0.0) {
        r.ci_low_pct = round_to((ci_lo / base_mean) * 100.0, 2);
        r.ci_high_pct = round_to((ci_hi / base_mean) * 100.0, 2);
    }
    return r;
}

SampleSummary summarize_samples(const std::vector<double>& samples) {
    SampleSummary out;
    std::vector<double> clean;
    clean.reserve(samples.size());
    for (double x : samples) {
        if (std::isfinite(x)) clean.push_back(x);
    }
    const std::size_t n = clean.size();
    out.n = static_cast<int>(n);
    if (n == 0) return out;

    std::vector<double> s_sorted = clean;
    std::sort(s_sorted.begin(), s_sorted.end());

    const double med = median_sorted(s_sorted);
    const double mean = std::accumulate(clean.begin(), clean.end(), 0.0) / static_cast<double>(n);
    const double sd = n >= 2 ? std::sqrt(sample_variance(clean, mean)) : 0.0;

    std::vector<double> abs_devs(n);
    for (std::size_t i = 0; i < n; ++i) abs_devs[i] = std::abs(s_sorted[i] - med);
    const double mad = median_unsorted(std::move(abs_devs));

    const double q1 = quantile_linear(s_sorted, 0.25);
    const double q3 = quantile_linear(s_sorted, 0.75);
    const double iqr = q3 - q1;
    const double mn = s_sorted.front();
    const double mx = s_sorted.back();
    const double spread_pct = med != 0.0 ? ((mx - mn) / med * 100.0) : 0.0;

    std::optional<double> cv_pct;
    if (n >= 2) {
        cv_pct = mean != 0.0 ? round_to((sd / std::abs(mean)) * 100.0, 2) : 0.0;
    }

    bool monotonic_drift = false;
    if (n >= 3 && spread_pct > 2.0) {
        bool inc = true, dec = true;
        for (std::size_t i = 0; i + 1 < n; ++i) {
            if (!(clean[i] < clean[i + 1])) inc = false;
            if (!(clean[i] > clean[i + 1])) dec = false;
        }
        monotonic_drift = inc || dec;
    }

    out.samples.reserve(n);
    for (double x : clean) out.samples.push_back(round_to(x, 6));
    out.median = round_to(med, 6);
    out.mean = round_to(mean, 6);
    if (n >= 2) out.sd = round_to(sd, 6);
    out.mad = round_to(mad, 6);
    out.iqr = round_to(iqr, 6);
    out.cv_pct = cv_pct;
    out.min = round_to(mn, 6);
    out.max = round_to(mx, 6);
    out.spread_pct = round_to(spread_pct, 2);
    out.monotonic_drift = monotonic_drift;
    return out;
}

EffectSizes compute_effect_sizes(const std::vector<double>& base,
                                 const std::vector<double>& cand) {
    EffectSizes out;
    const std::size_t n1 = base.size();
    const std::size_t n2 = cand.size();
    if (n1 == 0 || n2 == 0) return out;

    const double b_med = median_unsorted(base);
    std::vector<double> pair_diffs;
    pair_diffs.reserve(n1 * n2);
    int64_t gt = 0, lt = 0;
    for (double c : cand) {
        for (double b : base) {
            pair_diffs.push_back(c - b);
            if (c > b) ++gt;
            else if (c < b) ++lt;
        }
    }
    const double hl = median_unsorted(std::move(pair_diffs));
    out.hodges_lehmann = round_to(hl, 6);
    if (b_med != 0.0) out.hodges_lehmann_pct = round_to((hl / b_med) * 100.0, 2);
    out.cliffs_delta = round_to(static_cast<double>(gt - lt) / static_cast<double>(n1 * n2), 4);

    if (n1 >= 2 && n2 >= 2) {
        const double m1 = std::accumulate(base.begin(), base.end(), 0.0) / static_cast<double>(n1);
        const double m2 = std::accumulate(cand.begin(), cand.end(), 0.0) / static_cast<double>(n2);
        const double v1 = sample_variance(base, m1);
        const double v2 = sample_variance(cand, m2);
        const double df = static_cast<double>(n1 + n2 - 2);
        const double pooled_var = df > 0.0
                                      ? ((static_cast<double>(n1 - 1) * v1 + static_cast<double>(n2 - 1) * v2) / df)
                                      : 0.0;
        if (pooled_var > 0.0) {
            const double d = (m2 - m1) / std::sqrt(pooled_var);
            const double j = df > 1.0 ? (1.0 - (3.0 / (4.0 * df - 1.0))) : 1.0;
            out.hedges_g = round_to(d * j, 4);
        } else if (m2 == m1) {
            out.hedges_g = 0.0;
        }
    }

    auto [b_min, b_max] = std::minmax_element(base.begin(), base.end());
    auto [c_min, c_max] = std::minmax_element(cand.begin(), cand.end());
    out.ranges_overlap = std::max(*b_min, *c_min) <= std::min(*b_max, *c_max);
    return out;
}

StochasticComparison compare_stochastic_samples(
    const std::vector<double>& base_samples,
    const std::vector<double>& cand_samples,
    const std::string& metric,
    const std::string& unit,
    bool paired,
    const StatThresholds& th,
    std::optional<double> practical_pct_opt,
    std::optional<double> max_regression_pct_opt) {
    const double practical_pct = practical_pct_opt.value_or(
        (metric == "rss_mb" || metric == "max_rss_mb") ? th.practical_rss_pct : th.practical_wall_pct);
    const double max_regression_pct = max_regression_pct_opt.value_or(
        (metric == "rss_mb" || metric == "max_rss_mb") ? th.max_rss_regression_pct : th.max_wall_regression_pct);

    StochasticComparison out;
    out.metric = metric;
    out.unit = unit;
    out.base = summarize_samples(base_samples);
    out.cand = summarize_samples(cand_samples);
    const int n_base = out.base.n;
    const int n_cand = out.cand.n;
    out.paired = paired && (n_base == n_cand) && (n_base >= 2);
    out.effect_sizes = compute_effect_sizes(out.base.samples, out.cand.samples);
    out.welch = welch_t_test_and_ci(out.base.samples, out.cand.samples, th.alpha);
    out.mann_whitney = mann_whitney_u_test(out.base.samples, out.cand.samples);
    if (paired && n_base == n_cand) {
        out.paired_test = paired_t_test_and_ci(out.base.samples, out.cand.samples, th.alpha);
    }

    if (n_base == 0 || n_cand == 0) {
        out.reasons.emplace_back("missing_samples");
        return out;
    }

    const double b_med = *out.base.median;
    const double c_med = *out.cand.median;
    const double b_mean = *out.base.mean;
    const double c_mean = *out.cand.mean;
    const double d_med = c_med - b_med;
    const double d_mean = c_mean - b_mean;
    std::optional<double> d_med_pct = b_med != 0.0 ? std::optional<double>(d_med / b_med * 100.0) : std::nullopt;
    std::optional<double> d_mean_pct = b_mean != 0.0 ? std::optional<double>(d_mean / b_mean * 100.0) : std::nullopt;

    out.delta_median = round_to(d_med, 6);
    if (d_med_pct.has_value()) out.delta_median_pct = round_to(*d_med_pct, 2);
    out.delta_mean = round_to(d_mean, 6);
    if (d_mean_pct.has_value()) out.delta_mean_pct = round_to(*d_mean_pct, 2);

    if (n_base < 2 || n_cand < 2) {
        out.classification = "insufficient_samples";
        out.sub_status = "single_sample";
        out.confidence = "none";
        out.noisy = true;
        out.reasons.emplace_back("single_sample_no_variance");
        return out;
    }

    const double nf = std::max(out.base.spread_pct.value_or(0.0), out.cand.spread_pct.value_or(0.0));
    out.noise_floor_pct = round_to(nf, 2);

    if (out.base.monotonic_drift || out.cand.monotonic_drift) {
        out.reasons.emplace_back("monotonic_drift_detected");
    }
    if ((out.base.cv_pct.has_value() && *out.base.cv_pct > th.max_cv_pct) ||
        (out.cand.cv_pct.has_value() && *out.cand.cv_pct > th.max_cv_pct)) {
        out.reasons.emplace_back("high_within_run_variance");
    }

    const bool within_noise_floor = d_med_pct.has_value() && std::abs(*d_med_pct) <= nf;
    if (within_noise_floor) out.reasons.emplace_back("within_noise_floor");

    const bool welch_ci_excl = out.welch.ci_low.has_value() && out.welch.ci_high.has_value() &&
                               (*out.welch.ci_high < 0.0 || *out.welch.ci_low > 0.0);
    const bool welch_sig = out.welch.p_value.has_value() && *out.welch.p_value < th.alpha && welch_ci_excl;
    const bool mw_sig = out.mann_whitney.p_value.has_value() && *out.mann_whitney.p_value < th.alpha;

    bool paired_sig = false;
    if (out.paired_test.has_value() && out.paired_test->p_value.has_value() &&
        out.paired_test->ci_low.has_value() && out.paired_test->ci_high.has_value()) {
        const bool paired_ci_excl = *out.paired_test->ci_high < 0.0 || *out.paired_test->ci_low > 0.0;
        paired_sig = *out.paired_test->p_value < th.alpha && paired_ci_excl;
    }

    const std::optional<double> ci_lo_pct =
        (out.paired_test.has_value() && out.paired_test->ci_low_pct.has_value())
            ? out.paired_test->ci_low_pct
            : out.welch.ci_low_pct;
    const std::optional<double> ci_hi_pct =
        (out.paired_test.has_value() && out.paired_test->ci_high_pct.has_value())
            ? out.paired_test->ci_high_pct
            : out.welch.ci_high_pct;
    const bool ci_inside_practical =
        ci_lo_pct.has_value() && ci_hi_pct.has_value() &&
        *ci_lo_pct > -practical_pct && *ci_hi_pct < practical_pct;

    const int min_n = std::min(n_base, n_cand);
    if (min_n < th.min_samples) {
        out.reasons.push_back("low_sample_size_n" + std::to_string(min_n) + "_lt_" + std::to_string(th.min_samples));
        if (!d_med_pct.has_value() || within_noise_floor ||
            out.effect_sizes.ranges_overlap.value_or(true) || !(welch_sig || paired_sig)) {
            out.classification = "noisy";
            out.sub_status = "noisy_low_sample_size";
            out.confidence = "none";
            out.noisy = true;
        } else if (*d_med_pct <= -practical_pct) {
            out.classification = "inconclusive";
            out.sub_status = "tentative_improvement_low_samples";
            out.confidence = "low";
            out.noisy = true;
        } else if (*d_med_pct >= max_regression_pct) {
            out.classification = "inconclusive";
            out.sub_status = "tentative_regression_low_samples";
            out.confidence = "low";
            out.noisy = true;
        } else {
            out.classification = "inconclusive";
            out.sub_status = "small_delta_low_samples";
            out.confidence = "low";
            out.noisy = true;
        }
        return out;
    }

    const bool perm_sig = out.paired_test.has_value() &&
                          out.paired_test->perm_p_value.has_value() &&
                          *out.paired_test->perm_p_value < th.alpha;
    const bool nonparam_ok = mw_sig || perm_sig ||
                             (!out.effect_sizes.ranges_overlap.value_or(true) &&
                              std::abs(out.effect_sizes.cliffs_delta.value_or(0.0)) >= 0.8);
    const bool stat_sig = (welch_sig || paired_sig) && nonparam_ok;

    if (!stat_sig || within_noise_floor) {
        if (!stat_sig) out.reasons.emplace_back("not_statistically_significant");
        if (ci_inside_practical && d_med_pct.has_value() && std::abs(*d_med_pct) < practical_pct) {
            out.classification = "no_change";
            out.sub_status = "equivalent_within_threshold";
            out.confidence = "high";
            out.noisy = false;
        } else {
            out.classification = "noisy";
            out.sub_status = "signal_within_noise";
            out.confidence = "low";
            out.noisy = true;
        }
        return out;
    }

    if (d_med_pct.has_value() && *d_med_pct <= -practical_pct) {
        out.classification = "confirmed_improvement";
        out.sub_status = "statistically_and_practically_faster";
        out.confidence = "high";
        out.noisy = false;
    } else if (d_med_pct.has_value() && *d_med_pct >= max_regression_pct) {
        out.classification = "confirmed_regression";
        out.sub_status = "statistically_and_practically_slower";
        out.confidence = "high";
        out.noisy = false;
    } else {
        out.classification = "no_change";
        out.sub_status = "statistically_significant_but_below_practical_threshold";
        out.confidence = "high";
        out.noisy = false;
    }
    return out;
}

DeterministicComparison compare_deterministic_metric(
    std::optional<int64_t> base_val,
    std::optional<int64_t> cand_val,
    const std::string& metric,
    const std::string& unit,
    const StatThresholds& th,
    bool comparable,
    const std::optional<std::string>& incomparable_reason) {
    DeterministicComparison out;
    out.metric = metric;
    out.unit = unit;
    out.base = base_val;
    out.cand = cand_val;

    if (!comparable) {
        const std::string reason = incomparable_reason.value_or("incomparable_measurement");
        out.classification = "incomparable";
        out.sub_status = reason;
        out.reasons.push_back(reason);
        return out;
    }
    if (!base_val.has_value() || !cand_val.has_value()) {
        out.reasons.emplace_back("missing_value");
        return out;
    }

    const int64_t delta = *cand_val - *base_val;
    std::optional<double> delta_pct;
    if (*base_val != 0) {
        delta_pct = (static_cast<double>(delta) / static_cast<double>(*base_val)) * 100.0;
    } else if (delta == 0) {
        delta_pct = 0.0;
    }
    out.delta = delta;
    if (delta_pct.has_value()) out.delta_pct = round_to(*delta_pct, 2);
    out.confidence = "deterministic";

    if (delta == 0) {
        out.classification = "no_change";
        out.sub_status = "exact_match";
    } else if (delta_pct.has_value() && *delta_pct <= -th.practical_size_pct) {
        out.classification = "confirmed_improvement";
        out.sub_status = "deterministic_reduction";
    } else if (delta_pct.has_value() && *delta_pct >= th.max_size_regression_pct) {
        out.classification = "confirmed_regression";
        out.sub_status = "deterministic_increase";
    } else {
        out.classification = "no_change";
        out.sub_status = "deterministic_delta_below_threshold";
    }
    return out;
}

ComparabilityCheck check_runs_comparability(
    const std::vector<MatrixReport>& reports,
    const std::optional<std::string>& base_variant,
    const std::optional<std::string>& cand_variant,
    const std::optional<std::string>& compiler) {
    ComparabilityCheck chk;

    for (std::size_t idx = 0; idx < reports.size(); ++idx) {
        const auto& rep = reports[idx];
        const int r_idx = static_cast<int>(idx);
        if (rep.subcommand.value_or("") != "matrix") {
            chk.issues.push_back({
                "invalid_matrix_report", r_idx, std::nullopt, std::nullopt,
                "run " + std::to_string(r_idx) + ": expected subcommand='matrix'",
            });
            continue;
        }
        if (rep.preflight_failed.value_or(false)) {
            chk.issues.push_back({
                "preflight_failed", r_idx, std::nullopt, std::nullopt,
                "run " + std::to_string(r_idx) + ": matrix preflight failed",
            });
        }
        auto vp = resolve_variant_pair(rep, base_variant, cand_variant);
        if (!vp.error.empty()) {
            chk.issues.push_back({
                "variant_resolution_error", r_idx, std::nullopt, std::nullopt,
                "run " + std::to_string(r_idx) + ": " + vp.error,
            });
            continue;
        }

        std::map<std::string, MatrixVariant> vmap;
        for (const auto& v : rep.variants) {
            if (!v.label.empty()) vmap[v.label] = v;
        }
        MatrixVariant b_info = vmap.count(vp.base_lbl) ? vmap[vp.base_lbl] : MatrixVariant{vp.base_lbl};
        MatrixVariant c_info = vmap.count(vp.cand_lbl) ? vmap[vp.cand_lbl] : MatrixVariant{vp.cand_lbl};

        std::vector<std::string> comps = rep.compilers;
        if (comps.empty()) {
            for (const auto& r : rep.rows) {
                if (!r.compiler.empty() &&
                    std::find(comps.begin(), comps.end(), r.compiler) == comps.end()) {
                    comps.push_back(r.compiler);
                }
            }
        }
        const std::string chosen_comp = (compiler.has_value() && !compiler->empty())
                                            ? *compiler
                                            : (!comps.empty() ? comps[0] : "");
        if (!chosen_comp.empty() && !comps.empty() &&
            std::find(comps.begin(), comps.end(), chosen_comp) == comps.end()) {
            chk.issues.push_back({
                "compiler_not_found", r_idx, std::nullopt, chosen_comp,
                "run " + std::to_string(r_idx) + ": compiler '" + chosen_comp + "' not found",
            });
            continue;
        }

        chk.runs.push_back({
            r_idx,
            vp.base_lbl,
            vp.cand_lbl,
            rev_identity(b_info),
            rev_identity(c_info),
            b_info.spec.value_or(""),
            c_info.spec.value_or(""),
            chosen_comp,
        });
    }

    if (chk.runs.size() >= 2) {
        const auto& ref = chk.runs[0];
        for (std::size_t i = 1; i < chk.runs.size(); ++i) {
            const auto& cur = chk.runs[i];
            if (!revs_compatible(ref.base_rev, cur.base_rev)) {
                chk.issues.push_back({
                    "baseline_mismatch", cur.run_index, ref.base_rev, cur.base_rev,
                    "run " + std::to_string(cur.run_index) + " baseline revision '" + cur.base_rev +
                        "' does not match run 0 baseline '" + ref.base_rev + "'",
                });
            }
            if (!revs_compatible(ref.cand_rev, cur.cand_rev)) {
                chk.issues.push_back({
                    "candidate_mismatch", cur.run_index, ref.cand_rev, cur.cand_rev,
                    "run " + std::to_string(cur.run_index) + " candidate revision '" + cur.cand_rev +
                        "' does not match run 0 candidate '" + ref.cand_rev + "'",
                });
            }
            if (ref.compiler != cur.compiler) {
                chk.issues.push_back({
                    "compiler_mismatch", cur.run_index, ref.compiler, cur.compiler,
                    "run " + std::to_string(cur.run_index) + " compiler '" + cur.compiler +
                        "' does not match run 0 compiler '" + ref.compiler + "'",
                });
            }
            const auto& r0_cs = reports[static_cast<std::size_t>(ref.run_index)].cache_state;
            const auto& ri_cs = reports[static_cast<std::size_t>(cur.run_index)].cache_state;
            if (r0_cs.has_value() && ri_cs.has_value() && *r0_cs != *ri_cs &&
                *r0_cs != "unknown" && *ri_cs != "unknown") {
                chk.issues.push_back({
                    "cache_state_mismatch", cur.run_index, *r0_cs, *ri_cs,
                    "run " + std::to_string(cur.run_index) + " cache_state '" + *ri_cs +
                        "' does not match run 0 cache_state '" + *r0_cs + "'",
                });
            }
            const auto& r0_tm = reports[static_cast<std::size_t>(ref.run_index)].host_telemetry_mode;
            const auto& ri_tm = reports[static_cast<std::size_t>(cur.run_index)].host_telemetry_mode;
            if (r0_tm.has_value() && ri_tm.has_value() && *r0_tm != *ri_tm) {
                chk.issues.push_back({
                    "telemetry_mode_mismatch", cur.run_index, *r0_tm, *ri_tm,
                    "run " + std::to_string(cur.run_index) + " host_telemetry_mode '" + *ri_tm +
                        "' does not match run 0 host_telemetry_mode '" + *r0_tm + "'",
                });
            }
        }
    }

    chk.comparable = chk.issues.empty() && chk.runs.size() == reports.size() && !reports.empty();
    return chk;
}

MatrixConfidenceReport analyze_matrix_confidence(
    const std::vector<MatrixReport>& reports,
    const std::optional<std::string>& base_variant,
    const std::optional<std::string>& cand_variant,
    const std::optional<std::string>& compiler,
    const StatThresholds& th) {
    MatrixConfidenceReport out;
    out.run_count = static_cast<int>(reports.size());
    out.thresholds = th;
    out.comparability = check_runs_comparability(reports, base_variant, cand_variant, compiler);
    out.comparable = out.comparability.comparable;
    if (!out.comparable) {
        out.base_variant = base_variant;
        out.cand_variant = cand_variant;
        return out;
    }

    const auto& run_meta = out.comparability.runs;
    const std::string& chosen_comp = run_meta[0].compiler;
    out.compiler = chosen_comp;
    out.base_variant = run_meta[0].base_variant;
    out.cand_variant = run_meta[0].cand_variant;
    out.base_rev = run_meta[0].base_rev;
    out.cand_rev = run_meta[0].cand_rev;

    // Index rows per run: run_idx -> tu -> variant -> pointer to MatrixRow
    std::vector<std::string> tu_order;
    std::vector<std::map<std::string, std::map<std::string, const MatrixRow*>>> run_rows(reports.size());

    for (std::size_t r_idx = 0; r_idx < reports.size(); ++r_idx) {
        const auto& rep = reports[r_idx];
        const auto& meta = run_meta[r_idx];
        for (const auto& row : rep.rows) {
            if (row.compiler != chosen_comp) continue;
            if (row.variant != meta.base_variant && row.variant != meta.cand_variant) continue;
            if (row.tu.empty()) continue;
            if (std::find(tu_order.begin(), tu_order.end(), row.tu) == tu_order.end()) {
                tu_order.push_back(row.tu);
            }
            run_rows[r_idx][row.tu][row.variant] = &row;
            const std::string st = row.status.value_or("");
            if (!row.ok && st != "ABSENT" && st != "N/A") {
                out.failed_cells.push_back({
                    static_cast<int>(r_idx),
                    chosen_comp,
                    row.tu,
                    row.variant,
                    st.empty() ? "FAIL" : st,
                    row.error.value_or(""),
                });
            }
        }
    }

    auto get_row = [&](std::size_t r_idx, const std::string& tu, const std::string& vlbl) -> const MatrixRow* {
        auto tit = run_rows[r_idx].find(tu);
        if (tit == run_rows[r_idx].end()) return nullptr;
        auto vit = tit->second.find(vlbl);
        return vit == tit->second.end() ? nullptr : vit->second;
    };
    auto is_ok = [](const MatrixRow* r) { return r != nullptr && r->ok; };
    auto is_absent = [](const MatrixRow* r) {
        if (!r) return true;
        const std::string st = r->status.value_or("");
        return st == "ABSENT" || st == "N/A";
    };
    auto is_failed = [](const MatrixRow* r) {
        if (!r || r->ok) return false;
        const std::string st = r->status.value_or("");
        return st != "ABSENT" && st != "N/A";
    };

    std::vector<std::string> shared_tus;
    std::vector<TuCostSnapshot> added_tus;
    std::vector<TuCostSnapshot> removed_tus;
    std::vector<std::string> failed_tus;
    std::map<std::string, std::string> tu_statuses;

    for (const auto& tu : tu_order) {
        bool any_fail = false;
        bool all_b_ok = true, all_c_ok = true;
        bool all_b_abs = true, all_c_abs = true;
        for (std::size_t r_idx = 0; r_idx < reports.size(); ++r_idx) {
            const MatrixRow* b = get_row(r_idx, tu, run_meta[r_idx].base_variant);
            const MatrixRow* c = get_row(r_idx, tu, run_meta[r_idx].cand_variant);
            if (is_failed(b) || is_failed(c)) any_fail = true;
            if (!is_ok(b)) all_b_ok = false;
            if (!is_ok(c)) all_c_ok = false;
            if (!is_absent(b)) all_b_abs = false;
            if (!is_absent(c)) all_c_abs = false;
        }
        if (any_fail) {
            tu_statuses[tu] = "failed";
            failed_tus.push_back(tu);
        } else if (all_b_ok && all_c_ok) {
            tu_statuses[tu] = "comparable";
            shared_tus.push_back(tu);
        } else if (all_b_abs && all_c_ok) {
            tu_statuses[tu] = "added";
            const MatrixRow* c0 = get_row(0, tu, run_meta[0].cand_variant);
            added_tus.push_back({
                tu, c0->wall_s, c0->stripped_obj_bytes, c0->obj_bytes, c0->text_bytes, c0->strtab_bytes,
            });
        } else if (all_b_ok && all_c_abs) {
            tu_statuses[tu] = "removed";
            const MatrixRow* b0 = get_row(0, tu, run_meta[0].base_variant);
            removed_tus.push_back({
                tu, b0->wall_s, b0->stripped_obj_bytes, b0->obj_bytes, b0->text_bytes, b0->strtab_bytes,
            });
        } else {
            tu_statuses[tu] = "missing";
        }
    }

    // Per-TU analysis
    for (const auto& tu : tu_order) {
        const std::string& st = tu_statuses[tu];
        if (st != "comparable") {
            PerTuConfidence entry;
            entry.tu = tu;
            entry.compiler = chosen_comp;
            entry.status = st;
            entry.verdict = (st == "failed") ? "error" : "info";
            if (st == "added") {
                const MatrixRow* c0 = get_row(0, tu, run_meta[0].cand_variant);
                entry.cand_cost = TuCostSnapshot{
                    tu, c0->wall_s, c0->stripped_obj_bytes, c0->obj_bytes, c0->text_bytes, c0->strtab_bytes,
                };
            } else if (st == "removed") {
                const MatrixRow* b0 = get_row(0, tu, run_meta[0].base_variant);
                entry.base_cost = TuCostSnapshot{
                    tu, b0->wall_s, b0->stripped_obj_bytes, b0->obj_bytes, b0->text_bytes, b0->strtab_bytes,
                };
            }
            out.per_tu.push_back(std::move(entry));
            continue;
        }

        std::vector<StochasticRunInput> wall_runs, rss_runs;
        std::vector<DetRunInput> strip_runs, obj_runs, text_runs, strtab_runs;
        std::set<std::string> strip_tools_seen;

        for (std::size_t r_idx = 0; r_idx < reports.size(); ++r_idx) {
            const MatrixRow* b = get_row(r_idx, tu, run_meta[r_idx].base_variant);
            const MatrixRow* c = get_row(r_idx, tu, run_meta[r_idx].cand_variant);
            wall_runs.push_back({static_cast<int>(r_idx), extract_row_samples(*b, true), extract_row_samples(*c, true)});
            rss_runs.push_back({static_cast<int>(r_idx), extract_row_samples(*b, false), extract_row_samples(*c, false)});

            if (b->strip_tool.has_value() && !b->strip_tool->empty()) strip_tools_seen.insert(*b->strip_tool);
            if (c->strip_tool.has_value() && !c->strip_tool->empty()) strip_tools_seen.insert(*c->strip_tool);
            const bool strip_ok = (b->strip_tool == c->strip_tool) && (strip_tools_seen.size() <= 1);
            const std::optional<std::string> strip_err = strip_ok ? std::nullopt : std::optional<std::string>("strip_tool_mismatch");
            if (b->stripped_obj_bytes.has_value() || c->stripped_obj_bytes.has_value() || !strip_ok) {
                strip_runs.push_back({static_cast<int>(r_idx), b->stripped_obj_bytes, c->stripped_obj_bytes, strip_ok, strip_err});
            }
            obj_runs.push_back({static_cast<int>(r_idx), b->obj_bytes, c->obj_bytes, true, std::nullopt});
            text_runs.push_back({static_cast<int>(r_idx), b->text_bytes, c->text_bytes, true, std::nullopt});
            strtab_runs.push_back({static_cast<int>(r_idx), b->strtab_bytes, c->strtab_bytes, true, std::nullopt});
        }

        PerTuMetrics m;
        m.wall_s = analyze_cross_run_stochastic(wall_runs, "wall_s", "s", th,
                                                th.practical_wall_pct, th.max_wall_regression_pct);
        m.rss_mb = analyze_cross_run_stochastic(rss_runs, "rss_mb", "MB", th,
                                                th.practical_rss_pct, th.max_rss_regression_pct);
        if (!strip_runs.empty()) {
            m.stripped_obj_bytes = analyze_cross_run_deterministic(strip_runs, "stripped_obj_bytes", "bytes", th);
        }
        m.obj_bytes = analyze_cross_run_deterministic(obj_runs, "obj_bytes", "bytes", th);
        m.text_bytes = analyze_cross_run_deterministic(text_runs, "text_bytes", "bytes", th);
        m.strtab_bytes = analyze_cross_run_deterministic(strtab_runs, "strtab_bytes", "bytes", th);

        const std::string& cls_wall = m.wall_s->classification;
        std::string cls_size;
        if (m.stripped_obj_bytes.has_value()) cls_size = m.stripped_obj_bytes->classification;
        else if (m.text_bytes.has_value()) cls_size = m.text_bytes->classification;

        std::string verdict = "pass";
        if (cls_wall == "confirmed_regression" || cls_size == "confirmed_regression") {
            verdict = "regress";
        } else if ((cls_wall == "inconclusive" || cls_wall == "insufficient_samples" || cls_wall == "noisy") &&
                   m.wall_s->cross_run.has_value() && m.wall_s->cross_run->vanished_gain) {
            verdict = "inconclusive";
        } else if (cls_wall == "confirmed_improvement" || cls_size == "confirmed_improvement") {
            verdict = (cls_wall == "confirmed_improvement" || cls_wall == "no_change") ? "improve" : "inconclusive";
        } else if (cls_wall == "inconclusive" || cls_wall == "insufficient_samples") {
            verdict = "inconclusive";
        }

        out.per_tu.push_back({tu, chosen_comp, st, std::move(m), std::move(verdict), std::nullopt, std::nullopt});
    }

    // Aggregate Suite Totals (honest moved/added/removed TU accounting!)
    TuAccounting acct;
    acct.shared_tus = shared_tus;
    acct.added_tus = added_tus;
    acct.removed_tus = removed_tus;
    acct.failed_tus = failed_tus;
    acct.base_tu_count = static_cast<int>(shared_tus.size() + removed_tus.size());
    acct.cand_tu_count = static_cast<int>(shared_tus.size() + added_tus.size());
    acct.moved_cost_detected = !added_tus.empty() || !removed_tus.empty();

    if (out.failed_cells.empty() && (!shared_tus.empty() || !added_tus.empty() || !removed_tus.empty())) {
        std::vector<std::string> all_accounted;
        for (const auto& t : tu_order) {
            const auto& st = tu_statuses[t];
            if (st == "comparable" || st == "added" || st == "removed") all_accounted.push_back(t);
        }

        std::vector<StochasticRunInput> agg_wall_runs, agg_sh_wall_runs, agg_rss_runs;
        std::vector<DetRunInput> agg_strip, agg_sh_strip, agg_obj, agg_text, agg_strtab;
        std::set<std::string> strip_tools_global;

        for (std::size_t r_idx = 0; r_idx < reports.size(); ++r_idx) {
            std::vector<std::vector<double>> b_walls, c_walls, b_sh_walls, c_sh_walls;
            std::vector<double> b_rss_max, c_rss_max;
            int64_t b_strip_sum = 0, c_strip_sum = 0, b_sh_strip_sum = 0, c_sh_strip_sum = 0;
            int64_t b_obj_sum = 0, c_obj_sum = 0, b_text_sum = 0, c_text_sum = 0;
            int64_t b_str_sum = 0, c_str_sum = 0;
            bool has_strip_all = true;

            for (const auto& tu : all_accounted) {
                const MatrixRow* b = get_row(r_idx, tu, run_meta[r_idx].base_variant);
                const MatrixRow* c = get_row(r_idx, tu, run_meta[r_idx].cand_variant);
                const bool bok = is_ok(b);
                const bool cok = is_ok(c);
                std::vector<double> bw = bok ? extract_row_samples(*b, true) : std::vector<double>{};
                std::vector<double> cw = cok ? extract_row_samples(*c, true) : std::vector<double>{};
                const std::size_t nr = std::max<std::size_t>({bw.size(), cw.size(), 1});
                if (bw.empty()) bw.assign(nr, 0.0);
                if (cw.empty()) cw.assign(nr, 0.0);
                b_walls.push_back(bw);
                c_walls.push_back(cw);
                const bool is_shared = std::find(shared_tus.begin(), shared_tus.end(), tu) != shared_tus.end();
                if (is_shared) {
                    b_sh_walls.push_back(bw);
                    c_sh_walls.push_back(cw);
                }

                if (bok && b->rss_mb.has_value()) b_rss_max.push_back(*b->rss_mb);
                if (cok && c->rss_mb.has_value()) c_rss_max.push_back(*c->rss_mb);

                if (bok) {
                    if (b->obj_bytes.has_value()) b_obj_sum += *b->obj_bytes;
                    if (b->text_bytes.has_value()) b_text_sum += *b->text_bytes;
                    if (b->strtab_bytes.has_value()) b_str_sum += *b->strtab_bytes;
                    if (!b->stripped_obj_bytes.has_value()) {
                        has_strip_all = false;
                    } else {
                        b_strip_sum += *b->stripped_obj_bytes;
                        if (is_shared) b_sh_strip_sum += *b->stripped_obj_bytes;
                        if (b->strip_tool.has_value() && !b->strip_tool->empty()) {
                            strip_tools_global.insert(*b->strip_tool);
                        }
                    }
                }
                if (cok) {
                    if (c->obj_bytes.has_value()) c_obj_sum += *c->obj_bytes;
                    if (c->text_bytes.has_value()) c_text_sum += *c->text_bytes;
                    if (c->strtab_bytes.has_value()) c_str_sum += *c->strtab_bytes;
                    if (!c->stripped_obj_bytes.has_value()) {
                        has_strip_all = false;
                    } else {
                        c_strip_sum += *c->stripped_obj_bytes;
                        if (is_shared) c_sh_strip_sum += *c->stripped_obj_bytes;
                        if (c->strip_tool.has_value() && !c->strip_tool->empty()) {
                            strip_tools_global.insert(*c->strip_tool);
                        }
                    }
                }
            }

            const bool strip_ok_run = strip_tools_global.size() <= 1;
            const std::optional<std::string> strip_err =
                strip_ok_run ? std::nullopt : std::optional<std::string>("strip_tool_mismatch");

            agg_wall_runs.push_back({static_cast<int>(r_idx), sum_round_vectors(b_walls), sum_round_vectors(c_walls)});
            if (!b_sh_walls.empty() && !c_sh_walls.empty()) {
                agg_sh_wall_runs.push_back({static_cast<int>(r_idx), sum_round_vectors(b_sh_walls), sum_round_vectors(c_sh_walls)});
            }
            std::vector<double> b_rm, c_rm;
            if (!b_rss_max.empty()) b_rm.push_back(round_to(*std::max_element(b_rss_max.begin(), b_rss_max.end()), 2));
            if (!c_rss_max.empty()) c_rm.push_back(round_to(*std::max_element(c_rss_max.begin(), c_rss_max.end()), 2));
            agg_rss_runs.push_back({static_cast<int>(r_idx), std::move(b_rm), std::move(c_rm)});

            if (has_strip_all) {
                agg_strip.push_back({static_cast<int>(r_idx), b_strip_sum, c_strip_sum, strip_ok_run, strip_err});
                if (!shared_tus.empty()) {
                    agg_sh_strip.push_back({static_cast<int>(r_idx), b_sh_strip_sum, c_sh_strip_sum, strip_ok_run, strip_err});
                }
            }
            agg_obj.push_back({static_cast<int>(r_idx), b_obj_sum, c_obj_sum, true, std::nullopt});
            agg_text.push_back({static_cast<int>(r_idx), b_text_sum, c_text_sum, true, std::nullopt});
            agg_strtab.push_back({static_cast<int>(r_idx), b_str_sum, c_str_sum, true, std::nullopt});
        }

        AggregateMetrics am;
        am.wall_s = analyze_cross_run_stochastic(agg_wall_runs, "wall_s", "s", th,
                                                 th.practical_wall_pct, th.max_wall_regression_pct);
        am.max_rss_mb = analyze_cross_run_stochastic(agg_rss_runs, "max_rss_mb", "MB", th,
                                                     th.practical_rss_pct, th.max_rss_regression_pct);
        if (!agg_strip.empty()) {
            am.stripped_obj_bytes = analyze_cross_run_deterministic(agg_strip, "stripped_obj_bytes", "bytes", th);
        }
        am.obj_bytes = analyze_cross_run_deterministic(agg_obj, "obj_bytes", "bytes", th);
        am.text_bytes = analyze_cross_run_deterministic(agg_text, "text_bytes", "bytes", th);
        am.strtab_bytes = analyze_cross_run_deterministic(agg_strtab, "strtab_bytes", "bytes", th);

        std::optional<StochasticComparison> sh_wall;
        if (!agg_sh_wall_runs.empty()) {
            sh_wall = analyze_cross_run_stochastic(agg_sh_wall_runs, "wall_s", "s", th,
                                                   th.practical_wall_pct, th.max_wall_regression_pct);
        }
        std::optional<DeterministicComparison> sh_strip;
        if (!agg_sh_strip.empty()) {
            sh_strip = analyze_cross_run_deterministic(agg_sh_strip, "stripped_obj_bytes", "bytes", th);
        }

        const auto net_wall = am.wall_s.delta_median_pct;
        const auto sh_w = sh_wall.has_value() ? sh_wall->delta_median_pct : std::nullopt;
        const auto net_strip = am.stripped_obj_bytes.has_value() ? am.stripped_obj_bytes->delta_pct : std::nullopt;
        const auto sh_s = sh_strip.has_value() ? sh_strip->delta_pct : std::nullopt;

        acct.shared_only_wall_delta_pct = sh_w;
        acct.net_total_wall_delta_pct = net_wall;
        if (acct.moved_cost_detected && net_wall.has_value() && sh_w.has_value()) {
            acct.moved_wall_offset_pp = round_to(*net_wall - *sh_w, 2);
        } else {
            acct.moved_wall_offset_pp = 0.0;
        }
        acct.shared_only_stripped_obj_delta_pct = sh_s;
        acct.net_total_stripped_obj_delta_pct = net_strip;

        out.aggregate = AggregateConfidence{
            chosen_comp,
            run_meta[0].base_variant,
            run_meta[0].cand_variant,
            run_meta[0].base_rev,
            run_meta[0].cand_rev,
            acct.base_tu_count,
            acct.cand_tu_count,
            std::move(am),
        };
    }

    out.tu_accounting = std::move(acct);
    return out;
}

}  // namespace bssan
