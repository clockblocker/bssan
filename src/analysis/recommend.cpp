#include "bssan/analysis/recommend.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <set>
#include <sstream>
#include <unordered_set>

#include "bssan/analysis/runtime_profile.hpp"
#include "bssan/analysis/statistics.hpp"
#include "bssan/core/string_utils.hpp"

namespace bssan {

namespace {

constexpr const char* kDefaultCorrectnessGuardrail =
    "Do not trade correctness or runtime regressions for speculative compile-time wins: "
    "verify unit/interoperability tests and an ABBA runtime benchmark before accepting.";

double confidence_weight(const std::string& conf) {
    if (conf == "high") return 1.0;
    if (conf == "medium") return 0.78;
    return 0.55;
}

int confidence_rank(const std::string& conf) {
    if (conf == "high") return 0;
    if (conf == "medium") return 1;
    if (conf == "low") return 2;
    return 9;
}

std::string fmt_fixed(double v, int decimals) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.*f", decimals, v);
    return buf;
}

std::string fmt_signed_fixed(double v, int decimals) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%+.*f", decimals, v);
    return buf;
}

std::string fmt_opt_double(const std::optional<double>& v, int decimals = 1) {
    if (!v.has_value()) return "None";
    return fmt_fixed(*v, decimals);
}

std::string join_strs(const std::vector<std::string>& items, std::string_view sep, std::size_t limit = 0) {
    std::string out;
    const std::size_t n = (limit > 0 && items.size() > limit) ? limit : items.size();
    for (std::size_t i = 0; i < n; ++i) {
        if (i > 0) out.append(sep);
        out.append(items[i]);
    }
    return out;
}

std::vector<std::string> dedup_preserve_order(const std::vector<std::string>& in) {
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    for (const auto& s : in) {
        if (seen.insert(s).second) out.push_back(s);
    }
    return out;
}

Recommendation make_recommendation(
    std::string rec_id,
    std::string category,
    std::string title,
    double impact_score,
    std::string confidence,
    std::string confidence_rationale,
    RecommendationTargets targets,
    std::vector<MeasuredObservation> obs,
    std::string hypothesis,
    std::vector<std::string> limitations,
    std::vector<std::string> guardrails,
    NextAbTest next_ab_test) {
    const double clamped = std::max(0.0, impact_score);
    const double cw = confidence_weight(confidence);
    guardrails.push_back(kDefaultCorrectnessGuardrail);

    Recommendation r;
    r.id = std::move(rec_id);
    r.category = std::move(category);
    r.priority_rank = 0;
    r.priority_score = round_to(clamped * cw, 2);
    r.impact_score = round_to(clamped, 2);
    r.title = std::move(title);
    r.evidence_kind = "measured";
    r.confidence = std::move(confidence);
    r.confidence_rationale = std::move(confidence_rationale);
    r.targets = std::move(targets);
    r.measured_observations = std::move(obs);
    r.hypothesis = std::move(hypothesis);
    r.limitations = std::move(limitations);
    r.guardrails = dedup_preserve_order(guardrails);
    r.next_ab_test = std::move(next_ab_test);
    return r;
}

MeasuredObservation make_num_obs(std::string source, std::string metric,
                                 std::optional<double> value, std::string unit,
                                 std::string context) {
    MeasuredObservation o;
    o.source = std::move(source);
    o.metric = std::move(metric);
    o.value = value;
    o.unit = std::move(unit);
    o.context = std::move(context);
    return o;
}

MeasuredObservation make_text_obs(std::string source, std::string metric,
                                  std::string value_text, std::string unit,
                                  std::string context) {
    MeasuredObservation o;
    o.source = std::move(source);
    o.metric = std::move(metric);
    o.value_text = std::move(value_text);
    o.unit = std::move(unit);
    o.context = std::move(context);
    return o;
}

void recs_from_matrix_analysis(const MatrixConfidenceReport& analysis,
                               const std::string& source_label,
                               std::vector<Recommendation>& recs) {
    if (!analysis.comparable) {
        std::vector<std::string> msgs;
        for (std::size_t i = 0; i < analysis.comparability.issues.size() && i < 3; ++i) {
            msgs.push_back(analysis.comparability.issues[i].message);
        }
        RecommendationTargets t;
        t.files.push_back(source_label);
        recs.push_back(make_recommendation(
            "rec:fix-incomparable-benchmarks",
            "measurement_rigor",
            "Re-run A/B matrix with matching baseline, candidate, and compiler",
            95.0,
            "high",
            "Deterministic metadata check detected incompatible benchmark inputs.",
            std::move(t),
            {make_num_obs(source_label, "comparability_issues",
                          static_cast<double>(analysis.comparability.issues.size()),
                          "issues", join_strs(msgs, "; "))},
            "Comparing runs with mismatched base/candidate revisions or compilers mixes "
            "unrelated changes with timing variance and invalidates automated decisions.",
            {"No performance deltas can be computed until inputs are comparable."},
            {"Pin compiler binary, flags, strip tool, and git SHAs identically across runs."},
            {"bssan matrix --refs base=<sha>,cand=<sha> --rounds 5 --strip-tool strip --json ab.json",
             "bssan report ab.json reports comparability.comparable == true.",
             "Any baseline_mismatch, candidate_mismatch, or compiler_mismatch error."}));
        return;
    }

    const std::string comp = analysis.compiler.value_or("compiler");
    const std::string b_lbl = analysis.base_variant.value_or("base");
    const std::string c_lbl = analysis.cand_variant.value_or("cand");

    // 1. Moved / added / removed TU accounting
    if (analysis.tu_accounting.has_value() && analysis.tu_accounting->moved_cost_detected) {
        const auto& tu_acc = *analysis.tu_accounting;
        const double offset_pp = tu_acc.moved_wall_offset_pp.value_or(0.0);
        std::vector<MeasuredObservation> obs;
        obs.push_back(make_num_obs(
            source_label, "shared_only_wall_delta_pct", tu_acc.shared_only_wall_delta_pct, "%",
            std::to_string(tu_acc.shared_tus.size()) + " shared TU(s)"));
        obs.push_back(make_num_obs(
            source_label, "net_total_wall_delta_pct", tu_acc.net_total_wall_delta_pct, "%",
            "including +" + std::to_string(tu_acc.added_tus.size()) + " added / -" +
                std::to_string(tu_acc.removed_tus.size()) + " removed TU(s) (offset " +
                fmt_signed_fixed(offset_pp, 2) + " pp)"));
        RecommendationTargets t;
        for (const auto& a : tu_acc.added_tus) {
            t.files.push_back(a.tu);
            const std::string strip_str =
                a.stripped_obj_bytes.has_value() ? fmt_kb(*a.stripped_obj_bytes) : "n/a";
            obs.push_back(make_num_obs(
                source_label, "added_tu_wall_s", a.wall_s, "s",
                "new TU '" + a.tu + "' (stripped=" + strip_str + ")"));
        }
        for (const auto& r : tu_acc.removed_tus) {
            t.files.push_back(r.tu);
        }
        std::string title = "Account for " + std::to_string(tu_acc.added_tus.size()) +
                            " added / " + std::to_string(tu_acc.removed_tus.size()) +
                            " removed TU(s) in net Suite Totals";
        if (tu_acc.net_total_wall_delta_pct.has_value() &&
            tu_acc.shared_only_wall_delta_pct.has_value()) {
            title += " (net " + fmt_signed_fixed(*tu_acc.net_total_wall_delta_pct, 1) +
                     "% vs shared-only " +
                     fmt_signed_fixed(*tu_acc.shared_only_wall_delta_pct, 1) + "%)";
        }
        recs.push_back(make_recommendation(
            "rec:moved-tu-cost-accounting",
            "measurement_rigor",
            std::move(title),
            std::min(90.0, 55.0 + std::fabs(offset_pp) * 6.0),
            "high",
            "Directly observed from ABSENT vs OK TU rows across variants.",
            std::move(t),
            std::move(obs),
            "Code moved out of existing TUs into newly created TU(s) shifts rather than eliminates "
            "compilation work; evaluating net Suite Totals prevents counting moved work as savings.",
            {"Single-threaded (-j1) Suite Total wall time sums TU compile times; parallel builds may "
             "still benefit if moving code off a long-pole TU improves critical-path concurrency."},
            {"Always include every added, removed, or moved TU in `bssan matrix` Suite Totals and "
             "check parallel whole-build wall time with `bssan build` if claiming concurrency wins."},
            {"bssan matrix --refs base=<base>,cand=<cand> --rounds 5 --strip-tool strip --tu ... --json net.json && bssan report net.json",
             "Net Suite Total (including added/removed TUs) achieves confirmed improvement.",
             "Net Suite Total gain disappears or regresses once added TUs are included."}));
    }

    // 2. Vanished gains or insufficient sample size on wall-clock timing
    if (analysis.aggregate.has_value()) {
        const auto& agg_wall = analysis.aggregate->metrics.wall_s;
        const auto& agg_strip = analysis.aggregate->metrics.stripped_obj_bytes;

        std::vector<const PerTuConfidence*> vanished_tus;
        for (const auto& t : analysis.per_tu) {
            if (t.status == "comparable" && t.metrics.wall_s.has_value() &&
                t.metrics.wall_s->sub_status == "vanished_on_rerun") {
                vanished_tus.push_back(&t);
            }
        }

        if (agg_wall.sub_status == "vanished_on_rerun" || !vanished_tus.empty()) {
            std::vector<std::string> tu_names;
            for (const auto* t : vanished_tus) tu_names.push_back(t->tu);
            if (tu_names.empty()) tu_names.push_back("TOTAL");

            std::vector<MeasuredObservation> obs;
            for (std::size_t i = 0; i < vanished_tus.size() && i < 3; ++i) {
                const auto& wm = *vanished_tus[i]->metrics.wall_s;
                std::vector<std::string> per_r;
                std::optional<double> disc;
                std::string drift_str = "None";
                if (wm.cross_run.has_value()) {
                    disc = wm.cross_run->delta_discrepancy_pct;
                    if (wm.cross_run->baseline_drift_pct.has_value()) {
                        drift_str = fmt_fixed(*wm.cross_run->baseline_drift_pct, 2);
                    }
                    for (const auto& r : wm.cross_run->per_run) {
                        if (r.delta_median_pct.has_value()) {
                            per_r.push_back("run" + std::to_string(r.run_index) + "=" +
                                            fmt_signed_fixed(*r.delta_median_pct, 1) + "%");
                        }
                    }
                }
                obs.push_back(make_num_obs(
                    source_label, vanished_tus[i]->tu + ".wall_s.cross_run", disc, "pp",
                    "vanished on rerun (" + join_strs(per_r, ", ") + "; baseline drift=" +
                        drift_str + "%)"));
            }
            if (agg_strip.has_value() && agg_strip->classification == "confirmed_improvement") {
                obs.push_back(make_num_obs(
                    source_label, "aggregate.stripped_obj_bytes.delta_pct", agg_strip->delta_pct, "%",
                    "deterministic object-size improvement replicated cleanly"));
            }

            RecommendationTargets t;
            t.files = tu_names;
            recs.push_back(make_recommendation(
                "rec:remeasure-vanished-wall-gain",
                "measurement_rigor",
                "Do not bank un-replicated wall-time gain on " + join_strs(tu_names, ", ", 3) +
                    "; remeasure on quiet host",
                88.0,
                "high",
                "Directly observed across independent reruns of identical revisions.",
                std::move(t),
                std::move(obs),
                "Apparent wall-time gains in a 3-round run that drop near 0% on an independent rerun "
                "reflect host/thermal jitter rather than a reliable compile-time speedup; deterministic "
                "code-size savings (if present) should be evaluated separately from wall-clock claims.",
                {"Cross-run replication flags unreliability but cannot separate host noise from a tiny "
                 "real effect (<2%) without larger quiet-host sample sizes."},
                {"Never accept a wall-clock optimization claim solely from n=3 rounds when an independent "
                 "rerun does not replicate it."},
                {"bssan matrix --refs " + b_lbl + "=<base>," + c_lbl + "=<cand> --compilers " + comp +
                     " --rounds 7 --strip-tool strip --json confirm.json && bssan report confirm.json",
                 "wall_s reaches classification='confirmed_improvement' with n>=5, Welch/Mann-Whitney p<0.05, and replicates across 2 independent runs.",
                 "wall_s remains noisy/inconclusive or delta discrepancy across reruns exceeds 3.0 pp."}));
        } else if ((agg_wall.classification == "insufficient_samples" ||
                    agg_wall.classification == "inconclusive") &&
                   agg_wall.base.n < analysis.thresholds.min_samples) {
            const int n_obs = agg_wall.base.n;
            RecommendationTargets t;
            for (const auto& tu : analysis.per_tu) {
                if (tu.status == "comparable") t.files.push_back(tu.tu);
            }
            const std::string dp_str = fmt_opt_double(agg_wall.delta_median_pct, 2);
            recs.push_back(make_recommendation(
                "rec:increase-sample-rounds",
                "measurement_rigor",
                "Increase matrix rounds from " + std::to_string(n_obs) +
                    " to >=5 before accepting wall-time delta (" + dp_str + "%)",
                74.0,
                "high",
                "n=" + std::to_string(n_obs) +
                    " samples cannot achieve non-parametric two-sided p<0.05 "
                    "(minimum Mann-Whitney p=0.10 at n=3).",
                std::move(t),
                {make_num_obs(source_label, "aggregate.wall_s.n_samples",
                              static_cast<double>(n_obs), "rounds",
                              "delta_median_pct=" + dp_str + "%, sub_status=" + agg_wall.sub_status)},
                "Running >=5 interleaved ABBA rounds (or two independent 3-round runs) provides "
                "sufficient statistical power to separate real >2% compile wins from host jitter.",
                {"Higher round counts increase benchmark wall time proportionally."},
                {"Run on a quiet host (`-j1`) with identical compiler flags and paths."},
                {"bssan matrix --refs " + b_lbl + "=<base>," + c_lbl +
                     "=<cand> --rounds 5 --strip-tool strip --json r5.json && bssan report r5.json",
                 "aggregate.metrics.wall_s.confidence == 'high' and classification == 'confirmed_improvement'.",
                 "Delta shrinks inside noise floor or CI crosses 0 with n>=5."}));
        }
    }

    // 3. Confirmed regressions on any TU
    struct RegEntry {
        std::string tu;
        std::string mname;
        double dp = 0.0;
        std::string conf;
    };
    std::vector<RegEntry> regressed;
    for (const auto& t : analysis.per_tu) {
        if (t.status != "comparable") continue;
        if (t.metrics.wall_s.has_value() &&
            t.metrics.wall_s->classification == "confirmed_regression") {
            regressed.push_back({t.tu, "wall_s",
                                 t.metrics.wall_s->delta_median_pct.value_or(0.0),
                                 t.metrics.wall_s->confidence});
        }
        auto check_det = [&](const std::optional<DeterministicComparison>& m, const char* name) {
            if (m.has_value() && m->classification == "confirmed_regression") {
                regressed.push_back({t.tu, name, m->delta_pct.value_or(0.0), m->confidence});
            }
        };
        check_det(t.metrics.stripped_obj_bytes, "stripped_obj_bytes");
        check_det(t.metrics.text_bytes, "text_bytes");
        check_det(t.metrics.strtab_bytes, "strtab_bytes");
    }
    if (!regressed.empty()) {
        std::stable_sort(regressed.begin(), regressed.end(),
                         [](const RegEntry& a, const RegEntry& b) { return a.dp > b.dp; });
        const auto& top = regressed[0];
        RecommendationTargets t;
        for (const auto& r : regressed) t.files.push_back(r.tu);
        t.files = dedup_preserve_order(t.files);
        std::vector<MeasuredObservation> obs;
        for (std::size_t i = 0; i < regressed.size() && i < 5; ++i) {
            obs.push_back(make_num_obs(
                source_label, regressed[i].tu + "." + regressed[i].mname + ".delta_pct",
                regressed[i].dp, "%", "confirmed regression (" + regressed[i].conf + ")"));
        }
        recs.push_back(make_recommendation(
            "rec:investigate-confirmed-regression",
            top.mname == "wall_s" ? "compile_time" : "binary_size",
            "Investigate confirmed " + top.mname + " regression (+" + fmt_fixed(top.dp, 1) +
                "%) in " + top.tu,
            std::min(98.0, 75.0 + top.dp * 2.0),
            "high",
            "Confirmed regression exceeded configured threshold with high/deterministic confidence.",
            std::move(t),
            std::move(obs),
            "A newly introduced template instantiation, header include, or inlining change "
            "increased code generation or frontend work in the regressed TU(s).",
            {"Matrix totals identify WHICH TU regressed, not which symbol or header caused it."},
            {"Revert or fix the regression before layering further optimizations."},
            {"bssan trace <tu_path> --target <cand> --vs <base> --json trace_diff.json",
             "Pinpoint the growing template family or ELF symbol and bring delta below max_regression_pct.",
             "Regression persists after candidate fix."}));
    }
}

void recs_from_duplication(const DupReport& dup,
                           const std::string& source_label,
                           std::vector<Recommendation>& recs) {
    const int64_t comdat_red = dup.summary.repeated_compile_work.comdat_weak_redundant_bytes;
    const int64_t local_dup = dup.summary.repeated_compile_work.local_duplicate_bytes;

    std::vector<const DupRepeatedSpecialization*> comdat_specs;
    for (const auto& s : dup.repeated_specializations) {
        if (s.linker_dedup_expected && s.redundant_compile_bytes > 0) {
            comdat_specs.push_back(&s);
        }
    }

    // 1. Exact COMDAT/weak cross-TU duplication -> extern template
    if (comdat_red >= 2048 && !comdat_specs.empty()) {
        std::set<std::string> aff_set;
        RecommendationTargets t;
        for (std::size_t i = 0; i < comdat_specs.size() && i < 5; ++i) {
            t.symbols.push_back(comdat_specs[i]->demangled_name);
            t.families.push_back(comdat_specs[i]->family);
            for (const auto& o : comdat_specs[i]->affected_objects) aff_set.insert(o.object);
        }
        t.families = dedup_preserve_order(t.families);
        for (const auto& f : aff_set) {
            if (t.files.size() >= 10) break;
            t.files.push_back(f);
        }

        recs.push_back(make_recommendation(
            "rec:cross-tu-comdat-extern-template",
            "compile_time",
            "Deduplicate " + fmt_kb(comdat_red) + " of repeated COMDAT/weak template codegen across " +
                std::to_string(dup.summary.object_count) + " TUs",
            std::min(92.0, 48.0 + (static_cast<double>(comdat_red) / 1024.0) * 0.45),
            "high",
            "Deterministic ELF symbol-table + COMDAT section-group measurement across project objects.",
            std::move(t),
            {make_num_obs(source_label, "comdat_weak_redundant_bytes",
                          static_cast<double>(comdat_red), "bytes",
                          std::to_string(comdat_specs.size()) +
                              " repeated COMDAT/weak specialization(s) across " +
                              std::to_string(dup.summary.object_count) + " objects"),
             make_num_obs(source_label, "top_repeated_specialization",
                          static_cast<double>(comdat_specs[0]->redundant_compile_bytes), "bytes",
                          std::to_string(comdat_specs[0]->tu_count) + " TUs: " +
                              shorten(comdat_specs[0]->demangled_name, 90))},
            "Declaring `extern template` in the shared header and emitting one explicit instantiation "
            "in a dedicated `.cpp` TU may eliminate repeated frontend+backend compilation of identical "
            "specializations across TUs.",
            {"COMDAT/weak duplicates are ALREADY folded by the linker; eliminating them saves compile "
             "time, `.o` disk size, and linker input work, NOT final linked `.text` size.",
             "Adding a new explicit-instantiation TU adds its own compile cost; net Suite Total must "
             "include the new TU.",
             "Outlining hot templates can inhibit cross-TU inlining."},
            {"Include the new explicit-instantiation TU in `bssan matrix` Suite Totals so moved work "
             "is never counted as eliminated.",
             "Verify runtime benchmark shows zero throughput regression from reduced inlining."},
            {"bssan matrix --refs base=<base>,cand=<cand> --rounds 5 --strip-tool strip --tu inst={ref}/src/explicit_inst.cpp --json ab.json && bssan report ab.json",
             "Net Suite Total wall_s improves >=2% with high confidence AND `bssan dup` comdat_weak_redundant_bytes drops with zero runtime regression.",
             "New TU compile cost offsets savings in net Suite Total or runtime benchmark regresses."}));
    }

    // 2. Multi-specialization template family bloat
    std::vector<const DupRepeatedFamily*> heavy_fams;
    for (const auto& f : dup.repeated_families) {
        if (f.distinct_specializations >= 3 && f.unique_specialization_bytes >= 4096) {
            heavy_fams.push_back(&f);
        }
    }
    if (!heavy_fams.empty()) {
        std::stable_sort(heavy_fams.begin(), heavy_fams.end(),
                         [](const DupRepeatedFamily* a, const DupRepeatedFamily* b) {
                             return a->unique_specialization_bytes > b->unique_specialization_bytes;
                         });
        const auto* tf = heavy_fams[0];
        RecommendationTargets t;
        for (std::size_t i = 0; i < tf->affected_objects.size() && i < 10; ++i) {
            t.files.push_back(tf->affected_objects[i].object);
        }
        for (std::size_t i = 0; i < heavy_fams.size() && i < 5; ++i) {
            t.families.push_back(heavy_fams[i]->family);
        }
        recs.push_back(make_recommendation(
            "rec:template-family-monomorphization",
            "binary_size",
            "Factor type-independent logic out of `" + shorten(tf->family, 60) + "` (" +
                std::to_string(tf->distinct_specializations) + " distinct specs, " +
                fmt_kb(tf->unique_specialization_bytes) + " post-COMDAT)",
            std::min(90.0, 45.0 + (static_cast<double>(tf->unique_specialization_bytes) / 1024.0) * 0.65),
            "high",
            "Deterministic ELF measurement of distinct specializations surviving COMDAT dedup.",
            std::move(t),
            {make_num_obs(source_label, "family.unique_specialization_bytes",
                          static_cast<double>(tf->unique_specialization_bytes), "bytes",
                          std::to_string(tf->distinct_specializations) + " distinct specializations (" +
                              std::to_string(tf->total_instances) + "x across " +
                              std::to_string(tf->tu_count) + " TUs)"),
             make_num_obs(source_label, "family.redundant_compile_bytes",
                          static_cast<double>(tf->redundant_compile_bytes), "bytes",
                          "exact cross-TU repeats within this family")},
            "Distinct specializations cannot be folded by COMDAT; hoisting type-erased parsing, "
            "validation, or error-formatting paths into non-template helpers may reduce BOTH "
            "compile time and final linked binary `.text`.",
            {"ELF symbol size does not show which lines inside the template are hot vs cold; "
             "inspect with `bssan trace` / disassembly before refactoring."},
            {"Keep hot loops specialized where needed; verify no runtime slowdown in ABBA runtime benchmark."},
            {"bssan matrix --refs base=<base>,cand=<cand> --rounds 5 --strip-tool strip --json ab.json && bssan report ab.json",
             "Deterministic stripped_obj_bytes / text_bytes drops >=1% and Suite Total wall_s does not regress.",
             "Code size savings <1%, or compile time / runtime throughput regresses."}));
    }

    // 3. Local (STB_LOCAL) cross-TU duplicates
    const auto& local_cols = dup.ambiguous_matches.local_name_collisions;
    if (local_dup >= 1024 && !local_cols.empty()) {
        const auto& top_l = local_cols[0];
        RecommendationTargets t;
        for (std::size_t i = 0; i < top_l.affected_objects.size() && i < 8; ++i) {
            t.files.push_back(top_l.affected_objects[i].object);
        }
        for (std::size_t i = 0; i < local_cols.size() && i < 5; ++i) {
            t.symbols.push_back(local_cols[i].demangled_name);
        }
        recs.push_back(make_recommendation(
            "rec:local-symbol-dedup",
            "binary_size",
            "Consolidate " + fmt_kb(local_dup) + " of non-COMDAT LOCAL duplicate code across TUs",
            std::min(80.0, 38.0 + (static_cast<double>(local_dup) / 1024.0) * 1.2),
            top_l.ambiguous_identity ? "medium" : "high",
            std::string("Measured via STB_LOCAL ELF symbols across multiple .o files; ") +
                (top_l.ambiguous_identity
                     ? "marked medium because closure/anonymous-namespace names can collide across unrelated helpers."
                     : "exact non-COMDAT local symbols repeated across TUs."),
            std::move(t),
            {make_num_obs(source_label, "local_duplicate_bytes",
                          static_cast<double>(local_dup), "bytes",
                          std::to_string(local_cols.size()) +
                              " LOCAL symbol group(s) emitted across multiple TUs")},
            "Because linker COMDAT folding does not deduplicate STB_LOCAL symbols, moving shared "
            "`static` / anonymous-namespace helpers from headers to a single `.cpp` (or `inline`) "
            "can save both compile work and final linked binary bytes.",
            {"Linker `--icf=safe`/`--icf=all` may already fold byte-identical local functions at link time.",
             "Local lambda/closure names are ambiguous across TUs and require source inspection."},
            {"Ensure ODR compliance and check final linked binary size with `bssan dup --binary`."},
            {"bssan dup <build_dir> --binary <linked_bin> --json dup_after.json",
             "local_duplicate_bytes drops and final linked binary does not grow.",
             "Symbols were distinct per-TU closures or moving them regresses inlining/runtime."}));
    }
}

void recs_from_rebuild(const RebuildReport& reb,
                       const std::string& source_label,
                       std::vector<Recommendation>& recs) {
    const std::string edited_first = reb.edited_files.empty() ? "<header>" : reb.edited_files[0];

    if (!reb.unexpected_rebuilds.empty()) {
        std::vector<std::string> chains;
        for (std::size_t i = 0; i < reb.unexpected_rebuilds.size() && i < 3; ++i) {
            if (!reb.unexpected_rebuilds[i].dependency_chain.empty()) {
                chains.push_back(join_strs(reb.unexpected_rebuilds[i].dependency_chain, " -> "));
            }
        }
        RecommendationTargets t;
        for (std::size_t i = 0; i < reb.unexpected_rebuilds.size() && i < 10; ++i) {
            t.files.push_back(reb.unexpected_rebuilds[i].display_name);
        }
        t.headers = reb.edited_files;

        std::string ctx = "edited=[" + join_strs(reb.edited_files, ", ") + "]";
        if (!chains.empty()) ctx += "; sample chain: " + chains[0];

        std::vector<MeasuredObservation> obs;
        obs.push_back(make_num_obs(source_label, "unexpected_rebuild_count",
                                   static_cast<double>(reb.unexpected_rebuilds.size()),
                                   "targets", ctx));
        if (reb.actual.has_value()) {
            obs.push_back(make_num_obs(
                source_label, "actual.wall_ms", reb.actual->wall_ms, "ms",
                std::to_string(reb.actual->compile_count) + " compile(s), " +
                    std::to_string(reb.actual->link_count) + " link(s)"));
        }

        recs.push_back(make_recommendation(
            "rec:unexpected-incremental-rebuild",
            "incremental_rebuild",
            "Break unexpected rebuild dependency from `" + join_strs(reb.edited_files, ", ", 2) +
                "` to " + std::to_string(reb.unexpected_rebuilds.size()) + " target(s)",
            std::min(96.0, 72.0 + static_cast<double>(reb.unexpected_rebuilds.size()) * 4.0),
            "high",
            "Directly measured via Ninja dependency graph and isolated incremental rebuild.",
            std::move(t),
            std::move(obs),
            "Removing the unintended transitive include or dependency edge between the edited header "
            "and forbidden target(s) will prevent unnecessary recompiles and relinks on unrelated edits.",
            {"Ensure no runtime target actually requires declarations from the split header."},
            {"Keep public API and ABI intact; run full test suite after header split."},
            {"bssan rebuild <build_dir> --comment " + edited_first + " --forbid-rebuild <pattern>",
             "unexpected_rebuilds == [] and passed == true.",
             "Forbidden target still rebuilds via an alternate include path."}));
    } else {
        const int64_t comp_cnt =
            reb.actual.has_value() ? reb.actual->compile_count : reb.predicted.compile_count;
        const int64_t cpu_ms =
            reb.actual.has_value() ? reb.actual->compile_cpu_ms
                                   : reb.predicted.estimated_cpu_ms.value_or(0);
        if (comp_cnt >= 5 || cpu_ms >= 5000) {
            RecommendationTargets t;
            t.headers = reb.edited_files;
            if (reb.actual.has_value()) {
                for (std::size_t i = 0; i < reb.actual->recompiles.size() && i < 8; ++i) {
                    t.files.push_back(reb.actual->recompiles[i].display_name);
                }
            } else {
                for (std::size_t i = 0; i < reb.predicted.targets.size() && i < 8; ++i) {
                    t.files.push_back(reb.predicted.targets[i].display_name);
                }
            }
            const std::string wall_str =
                reb.actual.has_value() ? fmt_fixed(reb.actual->wall_ms, 1) : "None";
            recs.push_back(make_recommendation(
                "rec:high-incremental-fanout",
                "incremental_rebuild",
                "Reduce incremental rebuild fanout of `" + join_strs(reb.edited_files, ", ", 2) +
                    "` (" + std::to_string(comp_cnt) + " compile(s))",
                std::min(85.0, 42.0 + static_cast<double>(comp_cnt) * 3.0),
                reb.actual.has_value() ? "high" : "medium",
                reb.actual.has_value()
                    ? "Measured via actual isolated Ninja incremental rebuild."
                    : "Predicted statically from .ninja_deps (dry_run).",
                std::move(t),
                {make_num_obs(source_label, "incremental_compile_count",
                              static_cast<double>(comp_cnt), "TUs",
                              "compile_cpu_ms=" + std::to_string(cpu_ms) +
                                  ", wall_ms=" + wall_str)},
                "Splitting frequently changing definitions (metadata, docs, or unrelated DTOs) out of "
                "high-fanout umbrella headers may shrink developer edit-compile-test latency.",
                {"Splitting a header can require updating include lists across consumers."},
                {"Confirm zero missing-header / self-containment issues with `bssan scan --passes hygiene`."},
                {"bssan rebuild <build_dir> --comment " + edited_first,
                 "compile_count and wall_ms decrease cleanly without unexpected rebuilds.",
                 "Consumers still pull the split header transitively via a sibling umbrella header."}));
        }
    }
}

void recs_from_trace(const TraceArtifactSummary& tr,
                     const std::string& source_label,
                     std::vector<Recommendation>& recs) {
    auto get_tot = [&](const char* k) -> double {
        auto it = tr.totals_ms.find(k);
        return it == tr.totals_ms.end() ? 0.0 : it->second;
    };
    const double exec_ms = get_tot("ExecuteCompiler");
    const double be_ms = get_tot("Backend");
    const double src_ms = get_tot("Total Source");
    const double inst_ms = get_tot("Total InstantiateClass") + get_tot("Total InstantiateFunction");
    const std::string tu_label = !tr.tu.empty() ? tr.tu : (!tr.label.empty() ? tr.label : source_label);

    if (exec_ms > 0.0) {
        const double be_share = be_ms / exec_ms;
        const double inst_share = inst_ms / exec_ms;
        const double src_share = src_ms / exec_ms;

        if (be_share >= 0.45 && !tr.top_opt_function_families.empty()) {
            const auto& top_opt = tr.top_opt_function_families[0];
            RecommendationTargets t;
            t.files.push_back(tu_label);
            for (std::size_t i = 0; i < tr.top_opt_function_families.size() && i < 5; ++i) {
                const auto& r = tr.top_opt_function_families[i];
                t.families.push_back(!r.full_family.empty() ? r.full_family : r.family);
            }
            recs.push_back(make_recommendation(
                "rec:backend-codegen-hotspot",
                "compile_time",
                "Target LLVM backend hotspot `" + shorten(top_opt.family, 60) + "` (Backend " +
                    fmt_fixed(be_share * 100.0, 0) + "% of " + fmt_fixed(exec_ms, 0) + " ms)",
                std::min(90.0, 45.0 + be_share * 45.0),
                "medium",
                "Measured from single-TU Clang -ftime-trace; requires multi-round matrix A/B to confirm wall speedup.",
                std::move(t),
                {make_num_obs(source_label, "Backend_share_pct", round_to(be_share * 100.0, 1), "%",
                              "Backend=" + fmt_fixed(be_ms, 1) + " ms / ExecuteCompiler=" +
                                  fmt_fixed(exec_ms, 1) + " ms"),
                 make_num_obs(source_label, "top_opt_function_family_ms", top_opt.total_ms, "ms",
                              std::to_string(top_opt.count) + "x " + shorten(top_opt.family, 80))},
                "Because Backend optimization/codegen dominates this TU, reducing emitted IR size "
                "or repeated instantiations in the top OptFunction families will impact compile time "
                "far more than trimming header parse time.",
                {"Single `-ftime-trace` run has timing overhead and no variance estimate; inlining can "
                 "attribute callee cost into caller OptFunction entries."},
                {"Do not weaken runtime optimization flags (`-O2`) or regress hot-path runtime performance."},
                {"bssan matrix --refs base=<base>,cand=<cand> --rounds 5 --strip-tool strip --json ab.json && bssan report ab.json",
                 "Deterministic .text/stripped_obj_bytes drops and wall_s improves >=2% with high confidence.",
                 "OptFunction time moves to another caller/TU with no net Suite Total gain."}));
        }

        if (inst_share >= 0.30 && !tr.top_families_by_self_time.empty()) {
            const auto& top_s = tr.top_families_by_self_time[0];
            RecommendationTargets t;
            t.files.push_back(tu_label);
            for (std::size_t i = 0; i < tr.top_families_by_self_time.size() && i < 5; ++i) {
                const auto& r = tr.top_families_by_self_time[i];
                t.families.push_back(!r.full_family.empty() ? r.full_family : r.family);
            }
            recs.push_back(make_recommendation(
                "rec:frontend-instantiation-hotspot",
                "compile_time",
                "Trim template instantiation cost led by `" + shorten(top_s.family, 60) + "` (Inst " +
                    fmt_fixed(inst_share * 100.0, 0) + "% of " + fmt_fixed(exec_ms, 0) + " ms)",
                std::min(86.0, 42.0 + inst_share * 45.0),
                "medium",
                "Measured via interval-stack exclusive/inclusive `-ftime-trace` on one TU.",
                std::move(t),
                {make_num_obs(source_label, "Instantiation_share_pct",
                              round_to(inst_share * 100.0, 1), "%",
                              "Inst=" + fmt_fixed(inst_ms, 1) + " ms / ExecuteCompiler=" +
                                  fmt_fixed(exec_ms, 1) + " ms"),
                 make_num_obs(source_label, "top_self_family_ms", top_s.self_ms, "ms",
                              std::to_string(top_s.count) + "x [" + top_s.kind + "] " +
                                  shorten(top_s.family, 80))},
                "Replacing recursive/trait-heavy template metaprogramming or caching repeated "
                "type computations in the top self-time families may reduce frontend instantiation time.",
                {"Trace granularity (default 25-500us) can omit many tiny instantiations."},
                {"Confirm deterministic AST counters (`class_tpl_specs`, `ast_alloc_bytes`) shrink alongside wall time."},
                {"bssan trace <tu> --target <cand> --vs <base> --json trace_ab.json && bssan matrix --refs base=<base>,cand=<cand> --rounds 5 --json mat.json",
                 "InstantiateClass/Function ms and AST counters decrease, with confirmed >=2% wall speedup.",
                 "AST counts stay flat or wall_s delta stays within noise."}));
        }

        if (src_share >= 0.25 && !tr.top_sources.empty()) {
            const auto& ts0 = tr.top_sources[0];
            RecommendationTargets t;
            for (std::size_t i = 0; i < tr.top_sources.size() && i < 5; ++i) {
                if (!tr.top_sources[i].header.empty()) t.headers.push_back(tr.top_sources[i].header);
            }
            const std::string hdr_name =
                std::filesystem::path(ts0.header.empty() ? "heavy.hpp" : ts0.header).filename().string();
            recs.push_back(make_recommendation(
                "rec:header-parse-hotspot",
                "header_hygiene",
                "Prune heavy header parse path `" + ts0.header + "` (" +
                    fmt_fixed(ts0.inclusive_ms, 0) + " ms)",
                std::min(82.0, 38.0 + src_share * 45.0),
                "medium",
                "Measured via `-ftime-trace` Source parse spans.",
                std::move(t),
                {make_num_obs(source_label, "Source_parse_share_pct",
                              round_to(src_share * 100.0, 1), "%",
                              "Total Source=" + fmt_fixed(src_ms, 1) + " ms; top header=" +
                                  ts0.header + " (" + fmt_fixed(ts0.inclusive_ms, 1) + " ms incl)")},
                "Forward-declaring or dropping unused transitive includes from the heaviest parsed header may cut frontend parse time across all TUs that include it.",
                {"Header parse savings only pay off if the header is not re-included via a sibling include."},
                {"Verify with `bssan what-if-drop` before refactoring headers."},
                {"bssan what-if-drop <repo> <header> --drop " + hdr_name,
                 "what-if-drop confirms meaningful PP LOC reduction, followed by confirmed matrix speedup.",
                 "Sibling include still pulls the same transitive graph (0 PP LOC saved)."}));
        }
    }

    for (const auto& sm : tr.smells) {
        const std::string sid = sm.id.empty() ? "smell" : sm.id;
        RecommendationTargets t;
        t.files.push_back(!tr.tu.empty() ? tr.tu : source_label);
        recs.push_back(make_recommendation(
            "rec:trace-smell-" + sid,
            "compile_time",
            "Address Pass 3 smell `" + sid + "`: " + shorten(sm.summary, 70),
            sm.severity == "high" ? 62.0 : 48.0,
            "medium",
            "Triggered by automated Pass 3 AST/trace smell detector.",
            std::move(t),
            {make_text_obs(source_label, "smell." + sid,
                           sm.severity.empty() ? "warn" : sm.severity, "severity", sm.summary)},
            "Resolving the detected compile-time pattern may reduce frontend/backend compilation cost.",
            {"MaxCFG smells reflect Sema AST blocks that may constant-fold before codegen; confirm "
             "actual OptFunction and ELF impact before refactoring."},
            {"Validate runtime behavior and benchmark before accepting structural changes."},
            {"bssan trace <tu> --target <cand> --vs <base>",
             "Smell clears and deterministic AST/ELF or confirmed wall time improves.",
             "Smell clears in Sema without measurable backend, size, or wall improvement."}));
    }
}

void recs_from_scan(const ScanArtifactSummary& scan,
                    const std::string& source_label,
                    std::vector<Recommendation>& recs) {
    if (!scan.cut_edge_ranking.empty()) {
        const auto& top_cut = scan.cut_edge_ranking[0];
        if (top_cut.exclusive_pp_loc > 0 && !top_cut.header.empty()) {
            RecommendationTargets t;
            for (std::size_t i = 0; i < scan.cut_edge_ranking.size() && i < 5; ++i) {
                if (!scan.cut_edge_ranking[i].header.empty()) {
                    t.headers.push_back(scan.cut_edge_ranking[i].header);
                }
            }
            const std::string hdr_name = std::filesystem::path(top_cut.header).filename().string();
            recs.push_back(make_recommendation(
                "rec:cut-edge-header-split",
                "header_hygiene",
                "Cut dominant include edge `" + top_cut.header + "` (" +
                    fmt_int(top_cut.exclusive_pp_loc) + " exclusive PP LOC)",
                std::min(84.0, 42.0 + std::min(42.0, static_cast<double>(top_cut.exclusive_pp_loc) / 5000.0)),
                "high",
                "Deterministic Pass 1 include-DAG dominator measurement.",
                std::move(t),
                {make_num_obs(source_label, "exclusive_pp_loc",
                              static_cast<double>(top_cut.exclusive_pp_loc), "lines",
                              "cut-edge dominator `" + top_cut.header + "` (affected headers=" +
                                  std::to_string(top_cut.affected_headers) + ")")},
                "Breaking this dominating include edge may remove its exclusive transitive preprocessed lines across all dominated headers.",
                {"PP LOC reduction does not always translate 1:1 to wall-clock speedup on backend-dominated TUs."},
                {"Confirm self-containment (`bssan scan --passes hygiene`) after dropping includes."},
                {"bssan what-if-drop <repo> <target_header> --drop " + hdr_name,
                 "what-if-drop confirms expected PP LOC drop and eliminated banned headers.",
                 "PP LOC remains unchanged due to alternate include paths or dropped header is required for self-containment."}));
        }
    }

    if (!scan.findings.empty()) {
        RecommendationTargets t;
        for (std::size_t i = 0; i < scan.findings.size() && i < 10; ++i) {
            if (!scan.findings[i].file.empty()) t.files.push_back(scan.findings[i].file);
        }
        t.files = dedup_preserve_order(t.files);
        for (std::size_t i = 0; i < scan.findings.size() && i < 5; ++i) {
            t.source_locations.push_back(scan.findings[i].file + ":" +
                                         std::to_string(scan.findings[i].line));
        }
        const auto& f0 = scan.findings[0];
        recs.push_back(make_recommendation(
            "rec:pass2-hygiene-findings",
            "header_hygiene",
            "Fix " + std::to_string(scan.findings.size()) +
                " Pass 2 header hygiene finding(s) (e.g. " + f0.check + ")",
            std::min(76.0, 40.0 + static_cast<double>(scan.findings.size()) * 3.0),
            "high",
            "Deterministic static header hygiene / clang-tidy detection.",
            std::move(t),
            {make_num_obs(source_label, "pass2.total_findings",
                          static_cast<double>(scan.findings.size()), "findings",
                          "first: " + f0.file + ":" + std::to_string(f0.line) + " [" +
                              f0.check + "] " + shorten(f0.message, 70))},
            "Fixing detected HeaderBS pitfalls eliminates portability hazards, transitive heavy-stdlib leaks, or inline bloat.",
            {"Static hygiene checks flag structural risks; measure compile/runtime delta separately."},
            {"Keep headers self-contained and re-verify with `bssan scan --passes hygiene`."},
            {"bssan diff base_scan.json cand_scan.json --fail-on-regressions",
             "pass2.total_findings drops to 0 new findings with zero Pass 1/3 regressions.",
             "New hygiene warnings or header self-containment failures appear."}));
    }
}

void recs_from_build(const NinjaBuildAnalysis& bld,
                     const std::string& source_label,
                     std::vector<Recommendation>& recs) {
    if (!bld.max_tu.has_value() || bld.compile_cpu_ms <= 0) return;
    const auto& max_tu = *bld.max_tu;
    const double compile_cpu = static_cast<double>(bld.compile_cpu_ms);
    const double wall_ms = static_cast<double>(bld.wall_ms);
    const double idle_tail = static_cast<double>(bld.idle_tail_ms);
    const double share = static_cast<double>(max_tu.dur_ms) / compile_cpu;
    const double tail_share = (wall_ms > 0.0) ? (idle_tail / wall_ms) : 0.0;

    if (share >= 0.15 || tail_share >= 0.20) {
        RecommendationTargets t;
        t.files.push_back(!max_tu.source_rel.empty() ? max_tu.source_rel : max_tu.output);
        recs.push_back(make_recommendation(
            "rec:long-pole-tu-split",
            "compile_time",
            "Profile & slim long-pole TU `" + shorten(max_tu.display_name, 55) + "` (" +
                fmt_fixed(static_cast<double>(max_tu.dur_ms) / 1000.0, 1) + "s, " +
                fmt_fixed(share * 100.0, 1) + "% compile CPU)",
            std::min(88.0, 44.0 + share * 80.0 + tail_share * 30.0),
            "medium",
            "Measured from .ninja_log single build run; Ninja wall time depends on host concurrency.",
            std::move(t),
            {make_num_obs(source_label, "max_tu.dur_ms", static_cast<double>(max_tu.dur_ms), "ms",
                          fmt_fixed(share * 100.0, 1) + "% of compile CPU (" +
                              fmt_fixed(compile_cpu, 0) + " ms); idle_tail=" +
                              fmt_fixed(idle_tail, 0) + " ms (" +
                              fmt_fixed(tail_share * 100.0, 1) + "% of wall)")},
            "Reducing instantiation/codegen work in the longest-pole TU (or splitting independent "
            "parts across parallelizable TUs) may shorten critical-path wall time.",
            {"Splitting a TU increases total CPU slightly due to duplicate header parsing; verify "
             "both parallel wall time (`bssan build`) and net `-j1` Suite Totals (`bssan matrix`)."},
            {"Do not degrade incremental rebuilds or runtime performance when splitting TUs."},
            {"bssan trace " + (!max_tu.source_rel.empty() ? max_tu.source_rel : "<tu>") +
                 " -p <build_dir> --json tu_trace.json",
             "Identify dominant Parse/Inst/BE phase in the long-pole TU, then confirm net wall speedup via `bssan build after/ --vs before/`.",
             "Total build wall time does not improve or total CPU regresses unacceptably."}));
    }
}

void recs_from_churn(const ChurnReport& churn,
                     const std::string& source_label,
                     std::vector<Recommendation>& recs) {
    for (const auto& e : churn.ranked_by_developer_wait) {
        if (e.kind == "header" && e.commits >= 2 && e.affected_tus >= 3) {
            RecommendationTargets t;
            t.headers.push_back(e.path);
            for (const auto& tu : e.sample_affected_tus) t.files.push_back(tu);
            const double dev_s = e.developer_wait_score_ms.value_or(0.0) / 1000.0;
            const double cpu_s = e.total_compiler_cpu_ms.value_or(0.0) / 1000.0;
            std::vector<MeasuredObservation> obs;
            obs.push_back(make_num_obs(source_label, "churn.commits", static_cast<double>(e.commits),
                                       "commits", "Git touches of `" + e.path + "`"));
            obs.push_back(make_num_obs(source_label, "churn.affected_tus", static_cast<double>(e.affected_tus),
                                       "tus", std::to_string(e.affected_tus) + "/" + std::to_string(e.total_tus) +
                                                  " TUs (" + fmt_fixed(e.blast_radius_pct, 1) + "% blast radius)"));
            if (e.developer_wait_score_ms.has_value()) {
                obs.push_back(make_num_obs(source_label, "churn.developer_wait_score_ms",
                                           *e.developer_wait_score_ms, "ms",
                                           "estimated developer wait=" + fmt_fixed(dev_s, 1) +
                                               "s vs fleet CPU=" + fmt_fixed(cpu_s, 1) + "s (" + e.evidence_kind + ")"));
            }
            recs.push_back(make_recommendation(
                "rec:churn-header-decouple",
                "incremental_rebuild",
                "Split high-churn / wide-fanout header `" + shorten(e.path, 55) + "` (" +
                    std::to_string(e.commits) + " commits x " + std::to_string(e.affected_tus) + "/" +
                    std::to_string(e.total_tus) + " TUs)",
                std::min(92.0, 48.0 + std::min(32.0, e.blast_radius_pct * 0.4) +
                                   std::min(12.0, static_cast<double>(e.commits) * 1.2)),
                e.measured_inc_wall_ms.has_value() ? "high" : "medium",
                e.measured_inc_wall_ms.has_value()
                    ? "Git history joined with sandbox-measured incremental rebuild wall time."
                    : "Git history joined with Ninja reverse-dependency graph and .ninja_log duration model.",
                std::move(t),
                std::move(obs),
                "Splitting stable declarations from frequently changing internals (or using forward "
                "declarations / pimpl boundaries) in this header cuts both developer edit-rebuild "
                "waiting time and fleet compiler CPU.",
                {"Historical commit churn does not guarantee future churn; verify hot sections are actually volatile.",
                 "Estimated wall time depends on -j parallelism and .ninja_log coverage unless verified via --measure-top."},
                {"Keep public headers self-contained (`bssan scan`) and verify zero runtime overhead on hot paths."},
                {"bssan rebuild " + churn.build_dir + " --touch " + e.path + " --forbid-rebuild <unrelated_target>",
                 "Isolated sandbox rebuild confirms affected TU count drops significantly after header split.",
                 "Affected TU fanout stays unchanged due to transitive re-exports."}));
            break;
        }
    }
}

std::string obs_value_str(const MeasuredObservation& ob) {
    if (ob.value_text.has_value()) return *ob.value_text;
    if (ob.value.has_value()) {
        const double v = *ob.value;
        if (std::fabs(v - std::round(v)) < 1e-9 && std::fabs(v) < 1e15) {
            return std::to_string(static_cast<int64_t>(std::llround(v)));
        }
        std::ostringstream oss;
        oss << v;
        return oss.str();
    }
    return "null";
}

}  // namespace

AdviseReport generate_recommendations(
    const std::vector<ParsedArtifact>& artifacts,
    const MatrixConfidenceReport* precomputed_matrix,
    const RecommendOptions& opts) {
    AdviseReport rep;
    std::vector<Recommendation> recs;
    std::vector<MatrixReport> matrix_docs;
    std::vector<std::string> matrix_labels;

    for (const auto& art : artifacts) {
        rep.sources.push_back({art.label, art.subcommand});
        if (art.subcommand == "matrix" && art.matrix.has_value()) {
            matrix_docs.push_back(*art.matrix);
            matrix_labels.push_back(art.label);
        } else if (art.subcommand == "dup" && art.dup.has_value()) {
            recs_from_duplication(*art.dup, art.label, recs);
        } else if (art.subcommand == "rebuild" && art.rebuild.has_value()) {
            recs_from_rebuild(*art.rebuild, art.label, recs);
        } else if (art.subcommand == "trace" && art.trace.has_value()) {
            recs_from_trace(*art.trace, art.label, recs);
        } else if (art.subcommand == "scan" && art.scan.has_value()) {
            recs_from_scan(*art.scan, art.label, recs);
        } else if (art.subcommand == "build" && art.build.has_value()) {
            recs_from_build(*art.build, art.label, recs);
        } else if (art.subcommand == "churn" && art.churn.has_value()) {
            recs_from_churn(*art.churn, art.label, recs);
        }
    }

    const std::string m_lbl =
        matrix_labels.empty() ? "matrix_analysis" : join_strs(matrix_labels, ", ");
    if (precomputed_matrix != nullptr) {
        recs_from_matrix_analysis(*precomputed_matrix, m_lbl, recs);
    } else if (!matrix_docs.empty()) {
        auto ma = analyze_matrix_confidence(matrix_docs, opts.base_variant, opts.cand_variant,
                                            opts.compiler, opts.thresholds);
        recs_from_matrix_analysis(ma, m_lbl, recs);
    }

    if (opts.runtime_profile.has_value()) {
        auto corr = correlate_runtime_with_compile(
            *opts.runtime_profile, artifacts, opts.hot_threshold_pct, opts.cold_threshold_pct);
        std::vector<ColdHotCorrelationRow> cold_rows;
        std::vector<ColdHotCorrelationRow> hot_rows;
        for (const auto& r : corr) {
            if (r.classification == "cold") cold_rows.push_back(r);
            else if (r.classification == "hot") hot_rows.push_back(r);
        }
        if (!cold_rows.empty()) {
            const auto& top_cold = cold_rows[0];
            RecommendationTargets t;
            for (std::size_t i = 0; i < cold_rows.size() && i < 5; ++i) {
                t.symbols.push_back(cold_rows[i].symbol);
                if (!cold_rows[i].family.empty()) t.families.push_back(cold_rows[i].family);
            }
            std::vector<MeasuredObservation> obs;
            obs.push_back(make_num_obs(opts.runtime_profile->source_path, "runtime_inclusive_pct",
                                       top_cold.runtime_inclusive_pct, "%",
                                       "cold symbol `" + shorten(top_cold.symbol, 64) + "` (<" +
                                           fmt_fixed(opts.cold_threshold_pct, 1) + "% runtime samples)"));
            if (top_cold.compile_ms.has_value()) {
                obs.push_back(make_num_obs("compile_artifact", "compile_ms", *top_cold.compile_ms, "ms",
                                           "high compile cost on cold path"));
            }
            if (top_cold.elf_bytes.has_value()) {
                obs.push_back(make_num_obs("compile_artifact", "elf_bytes",
                                           static_cast<double>(*top_cold.elf_bytes), "bytes",
                                           "emitted ELF bytes on cold path"));
            }
            recs.push_back(make_recommendation(
                "rec:cold-code-extract",
                "cold_code_extraction",
                "Outline / extract cold high-compile-cost symbol `" + shorten(top_cold.symbol, 52) +
                    "` (" + fmt_fixed(top_cold.runtime_inclusive_pct, 2) + "% runtime samples)",
                std::min(95.0, 62.0 + std::min(30.0, top_cold.score * 0.05)),
                "high",
                "Joined runtime sample profile with compile-time / ELF cost artifacts.",
                std::move(t),
                std::move(obs),
                "Extracting cold error-handling, formatting, or schema-generation logic into non-inline "
                "`.cpp` helpers or explicit instantiations reduces compile time and binary footprint "
                "with negligible runtime risk.",
                {"Sampling profiles only cover the workload exercised during profiling; confirm cold paths "
                 "are not latency-critical in other modes."},
                {"Keep hot callers inlined; gate the change with `bssan report --runtime-ab`."},
                {"bssan report matrix_ab.json --runtime-ab runtime_abba.json",
                 "Compile wall_s or stripped .o bytes improve while runtime ABBA shows 0 confirmed regression.",
                 "Runtime ABBA regresses or compile cost does not drop."}));
        }
        if (!hot_rows.empty()) {
            const auto& top_hot = hot_rows[0];
            RecommendationTargets t;
            for (std::size_t i = 0; i < hot_rows.size() && i < 5; ++i) {
                t.symbols.push_back(hot_rows[i].symbol);
                if (!hot_rows[i].family.empty()) t.families.push_back(hot_rows[i].family);
            }
            recs.push_back(make_recommendation(
                "rec:hot-path-inline-protect",
                "runtime_guardrail",
                "Protect hot symbol `" + shorten(top_hot.symbol, 54) + "` from outlining (" +
                    fmt_fixed(top_hot.runtime_inclusive_pct, 1) + "% runtime samples)",
                std::min(90.0, 58.0 + std::min(30.0, top_hot.runtime_inclusive_pct * 0.3)),
                "high",
                "High runtime sample share measured in profile; outlining risks measurable latency regression.",
                std::move(t),
                {make_num_obs(opts.runtime_profile->source_path, "runtime_inclusive_pct",
                              top_hot.runtime_inclusive_pct, "%",
                              "hot path (>=" + fmt_fixed(opts.hot_threshold_pct, 1) + "% runtime samples)")},
                "Do NOT move this hot path out-of-line or remove `always_inline` / header visibility to "
                "chase compile-time savings without an ABBA runtime proof.",
                {"Profile share reflects the profiled benchmark workload."},
                {"Require `bssan report --runtime-ab <abba.json>` (exit 0) for any edit touching this symbol."},
                {"bssan report matrix_ab.json --runtime-ab runtime_abba.json --max-runtime-regression-pct 1.0",
                 "Runtime ABBA confirms <=1% latency delta with high confidence.",
                 "Confirmed runtime slowdown blocks candidate acceptance (exit 1)."}));
        }
    }

    std::stable_sort(recs.begin(), recs.end(),
                     [](const Recommendation& a, const Recommendation& b) {
                         if (a.priority_score != b.priority_score) {
                             return a.priority_score > b.priority_score;
                         }
                         const int ca = confidence_rank(a.confidence);
                         const int cb = confidence_rank(b.confidence);
                         if (ca != cb) return ca < cb;
                         if (a.id != b.id) return a.id < b.id;
                         return a.title < b.title;
                     });
    for (std::size_t i = 0; i < recs.size(); ++i) {
        recs[i].priority_rank = static_cast<int>(i + 1);
    }

    rep.total_recommendations = static_cast<int>(recs.size());
    if (opts.top_n > 0 && static_cast<int>(recs.size()) > opts.top_n) {
        recs.resize(static_cast<std::size_t>(opts.top_n));
    }
    rep.recommendations = std::move(recs);
    return rep;
}

std::string format_recommendations_report(const AdviseReport& report, bool markdown) {
    std::ostringstream out;
    if (markdown) {
        out << "## BSSan Evidence-Backed Optimization Recommendations\n\n";
        if (report.recommendations.empty()) {
            out << "No actionable findings triggered from the supplied evidence.\n";
            return out.str();
        }
        for (const auto& r : report.recommendations) {
            std::string conf_up = r.confidence;
            for (char& c : conf_up) {
                if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
            }
            out << "### #" << r.priority_rank << " [" << conf_up << " | score "
                << fmt_fixed(r.priority_score, 1) << "] " << r.title << "\n";
            out << "- **Category**: `" << r.category << "` (`" << r.id << "`)\n";
            out << "- **Measured observations**:\n";
            for (const auto& ob : r.measured_observations) {
                out << "  - `" << ob.metric << "` = `" << obs_value_str(ob) << "` " << ob.unit
                    << " (" << ob.context << ") — `" << ob.source << "`\n";
            }
            out << "- **Hypothesis** *(unproven until tested)*: " << r.hypothesis << "\n";
            out << "- **Limitations**: " << join_strs(r.limitations, "; ") << "\n";
            out << "- **Next falsifiable A/B test**: `" << r.next_ab_test.command << "`\n";
            out << "  - Pass if: " << r.next_ab_test.success_criteria << "\n";
            out << "  - Falsified if: " << r.next_ab_test.falsification_criteria << "\n\n";
        }
        return out.str();
    }

    out << "=== BSSan Evidence-Backed Recommendations ===\n";
    if (report.recommendations.empty()) {
        out << "  No actionable recommendations triggered from supplied evidence.\n\n";
        return out.str();
    }
    for (const auto& r : report.recommendations) {
        out << "\n  #" << r.priority_rank << " " << r.title << "  [" << r.confidence
            << " · score=" << fmt_fixed(r.priority_score, 1) << " · " << r.category << "]\n";
        for (std::size_t i = 0; i < r.measured_observations.size() && i < 3; ++i) {
            const auto& ob = r.measured_observations[i];
            out << "     MEASURED   : " << ob.metric << "=" << obs_value_str(ob) << " " << ob.unit
                << " (" << ob.context << ")\n";
        }
        out << "     HYPOTHESIS : " << r.hypothesis << "\n";
        if (!r.limitations.empty()) {
            out << "     LIMITS     : " << r.limitations[0] << "\n";
        }
        out << "     NEXT TEST  : " << r.next_ab_test.command << "\n";
        out << "     SUCCESS IF : " << r.next_ab_test.success_criteria << "\n";
    }
    out << "\n";
    return out.str();
}

}  // namespace bssan
