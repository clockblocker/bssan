#include "bssan/analysis/regression.hpp"

#include <sys/utsname.h>
#include <unistd.h>

#include <cstdio>
#include <ctime>
#include <iomanip>
#include <sstream>

#include "bssan/analysis/recommend.hpp"
#include "bssan/analysis/runtime_profile.hpp"
#include "bssan/analysis/statistics.hpp"
#include "bssan/build_info.hpp"
#include "bssan/core/string_utils.hpp"

namespace bssan {

namespace {

std::string utc_now_iso8601() {
    const std::time_t now = std::time(nullptr);
    std::tm gm{};
    gmtime_r(&now, &gm);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &gm);
    return buf;
}

ReportPlatformInfo current_platform_info() {
    ReportPlatformInfo info;
    struct utsname u{};
    if (uname(&u) == 0) {
        info.system = u.sysname;
        info.release = u.release;
        info.machine = u.machine;
    }
    const long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    info.cpu_count = cpus > 0 ? static_cast<int>(cpus) : 1;
    return info;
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

std::string fmt_opt_pct(const std::optional<double>& v, int decimals = 2) {
    if (!v.has_value()) return "None";
    return fmt_fixed(*v, decimals);
}

std::string join_strs(const std::vector<std::string>& items, std::string_view sep) {
    std::string out;
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out.append(sep);
        out.append(items[i]);
    }
    return out;
}

ReportReproducibility build_reproducibility(
    const std::vector<ReportInputRecord>& inputs,
    const ComparabilityCheck* comparability,
    const StatThresholds& th,
    const std::string& objective) {
    ReportReproducibility rep;
    rep.generated_at_utc = utc_now_iso8601();
    rep.bssan_version = std::string(build_info::kVersion);
    rep.engine = "bssan-native";
    rep.reflect_cpp_branch = std::string(build_info::kReflectCppBranch);
    rep.reflect_cpp_sha = std::string(build_info::kReflectCppSha);
    rep.llvm_version = std::string(build_info::kLlvmVersion);
    rep.platform = current_platform_info();
    rep.objective = objective;
    rep.inputs = inputs;
    if (comparability != nullptr) {
        rep.comparability = *comparability;
    } else {
        rep.comparability.comparable = true;
    }

    rep.methodology.stochastic_metrics = {"wall_s", "rss_mb", "max_rss_mb"};
    rep.methodology.deterministic_metrics = {
        "stripped_obj_bytes", "obj_bytes", "text_bytes", "strtab_bytes"};
    rep.methodology.confidence_level = round_to(1.0 - th.alpha, 4);
    rep.methodology.alpha = th.alpha;
    rep.methodology.min_samples_for_confidence = th.min_samples;
    rep.methodology.statistical_tests = {
        "welch_t_test_and_ci",
        "paired_t_test_and_ci",
        "exact_paired_sign_flip_permutation",
        "exact_mann_whitney_u",
        "hodges_lehmann_shift",
        "cliffs_delta",
        "hedges_g",
        "cross_run_replication",
    };
    rep.methodology.exit_codes = {
        {"0", "pass_or_improve (accept)"},
        {"1", "regress (reject)"},
        {"2", "error (fix_error: malformed, failed compile, or incomparable baselines/tools)"},
        {"3", "inconclusive (remeasure: noisy, insufficient samples, or vanished on rerun)"},
    };
    return rep;
}

ReportDecision evaluate_decision(
    const MatrixConfidenceReport* matrix_analysis,
    const RebuildReport* rebuild_doc,
    const DiffArtifactSummary* diff_doc,
    const RuntimeGateSummary* runtime_gate,
    const std::vector<ReportError>& errors,
    const RegressionReportOptions& opts) {
    ReportDecision dec;
    bool has_error = !errors.empty();
    bool has_regression = false;
    bool has_inconclusive = false;
    bool has_confirmed_wall_improve = false;
    bool has_confirmed_size_improve = false;

    const bool wall_matters = (opts.objective == "balanced" || opts.objective == "wall");

    if (matrix_analysis != nullptr) {
        if (!matrix_analysis->comparable) {
            has_error = true;
            for (const auto& iss : matrix_analysis->comparability.issues) {
                dec.reasons.push_back({
                    iss.code.empty() ? "incomparable_inputs" : iss.code,
                    "error",
                    "comparability",
                    "run_" + std::to_string(iss.run_index),
                    iss.message.empty() ? "incompatible benchmark inputs" : iss.message,
                });
            }
        }
        for (const auto& fc : matrix_analysis->failed_cells) {
            has_error = true;
            dec.reasons.push_back({
                "failed_compile_cell",
                "error",
                "per_tu",
                fc.tu + ":" + fc.variant,
                "Compilation cell failed (" + fc.status + "): " + shorten(fc.error, 120),
            });
        }

        if (matrix_analysis->tu_accounting.has_value() &&
            matrix_analysis->tu_accounting->moved_cost_detected) {
            const auto& tu_acc = *matrix_analysis->tu_accounting;
            dec.reasons.push_back({
                "moved_tu_cost_accounted",
                "info",
                "aggregate",
                "TOTAL",
                "Suite Totals include +" + std::to_string(tu_acc.added_tus.size()) +
                    " added / -" + std::to_string(tu_acc.removed_tus.size()) +
                    " removed TU(s): shared-only wall=" +
                    fmt_opt_pct(tu_acc.shared_only_wall_delta_pct, 2) +
                    "%, net total wall=" +
                    fmt_opt_pct(tu_acc.net_total_wall_delta_pct, 2) + "%.",
            });
        }

        if (matrix_analysis->aggregate.has_value()) {
            const auto& am = matrix_analysis->aggregate->metrics;
            const auto& aw = am.wall_s;
            const DeterministicComparison* asize = nullptr;
            std::string asize_name;
            if (am.stripped_obj_bytes.has_value()) {
                asize = &(*am.stripped_obj_bytes);
                asize_name = "stripped_obj_bytes";
            } else if (am.text_bytes.has_value()) {
                asize = &(*am.text_bytes);
                asize_name = "text_bytes";
            }

            if (asize != nullptr) {
                const auto& sc = asize->classification;
                if (sc == "incomparable") {
                    has_error = true;
                    dec.reasons.push_back({
                        asize->sub_status.empty() ? "size_incomparable" : asize->sub_status,
                        "error",
                        "aggregate",
                        asize_name,
                        "Aggregate " + asize_name + " is incomparable (" + asize->sub_status + ").",
                    });
                } else if (sc == "confirmed_regression") {
                    has_regression = true;
                    dec.reasons.push_back({
                        "size_regression",
                        "blocking",
                        "aggregate",
                        asize_name,
                        "Aggregate " + asize_name + " regressed by " +
                            fmt_signed_fixed(asize->delta_pct.value_or(0.0), 2) + "% (limit +" +
                            fmt_fixed(opts.thresholds.max_size_regression_pct, 1) + "%).",
                    });
                } else if (sc == "confirmed_improvement") {
                    has_confirmed_size_improve = true;
                    dec.reasons.push_back({
                        "deterministic_size_improvement",
                        "info",
                        "aggregate",
                        asize_name,
                        "Aggregate " + asize_name + " improved deterministically by " +
                            fmt_signed_fixed(asize->delta_pct.value_or(0.0), 2) + "%.",
                    });
                }
            }

            const auto& wc = aw.classification;
            const auto& wsub = aw.sub_status;
            if (wc == "confirmed_regression") {
                if (wall_matters) has_regression = true;
                dec.reasons.push_back({
                    "wall_regression",
                    wall_matters ? "blocking" : "warning",
                    "aggregate",
                    "wall_s",
                    "Aggregate wall_s regressed by " +
                        fmt_signed_fixed(aw.delta_median_pct.value_or(0.0), 2) +
                        "% (confident, limit +" +
                        fmt_fixed(opts.thresholds.max_wall_regression_pct, 1) + "%).",
                });
            } else if (wc == "confirmed_improvement") {
                has_confirmed_wall_improve = true;
                dec.reasons.push_back({
                    "confirmed_wall_improvement",
                    "info",
                    "aggregate",
                    "wall_s",
                    "Aggregate wall_s improved with high confidence by " +
                        fmt_signed_fixed(aw.delta_median_pct.value_or(0.0), 2) + "%.",
                });
            } else if (wc == "inconclusive" || wc == "insufficient_samples" || wc == "noisy") {
                if (wall_matters) has_inconclusive = true;
                std::string code = "wall_noisy_or_inconclusive";
                if (wsub == "vanished_on_rerun") {
                    code = "wall_vanished_on_rerun";
                } else if (wc == "insufficient_samples" ||
                           wsub.find("low_sample") != std::string::npos) {
                    code = "wall_insufficient_samples";
                }
                dec.reasons.push_back({
                    code,
                    "warning",
                    "aggregate",
                    "wall_s",
                    "Aggregate wall_s (" + fmt_opt_pct(aw.delta_median_pct, 2) + "%) is " + wc +
                        " (" + wsub + ", n=" + std::to_string(aw.base.n) +
                        ", confidence=" + aw.confidence + ").",
                });
            }

            for (const auto& tu_r : matrix_analysis->per_tu) {
                if (tu_r.status != "comparable") continue;
                if (tu_r.metrics.wall_s.has_value()) {
                    const auto& tw = *tu_r.metrics.wall_s;
                    if (tw.sub_status == "vanished_on_rerun") {
                        if (wall_matters) has_inconclusive = true;
                        std::vector<std::string> per_r;
                        if (tw.cross_run.has_value()) {
                            for (const auto& r : tw.cross_run->per_run) {
                                if (r.delta_median_pct.has_value()) {
                                    per_r.push_back("run" + std::to_string(r.run_index) + "=" +
                                                    fmt_signed_fixed(*r.delta_median_pct, 1) + "%");
                                }
                            }
                        }
                        dec.reasons.push_back({
                            "tu_wall_vanished_on_rerun",
                            "warning",
                            "per_tu",
                            tu_r.tu,
                            "TU `" + tu_r.tu + "` wall gain vanished across independent reruns (" +
                                join_strs(per_r, ", ") + ").",
                        });
                    } else if (tw.classification == "confirmed_regression" && wall_matters) {
                        has_regression = true;
                        dec.reasons.push_back({
                            "tu_wall_regression",
                            "blocking",
                            "per_tu",
                            tu_r.tu,
                            "TU `" + tu_r.tu + "` wall_s regressed by " +
                                fmt_signed_fixed(tw.delta_median_pct.value_or(0.0), 2) + "%.",
                        });
                    }
                }
                const DeterministicComparison* ts = nullptr;
                if (tu_r.metrics.stripped_obj_bytes.has_value()) {
                    ts = &(*tu_r.metrics.stripped_obj_bytes);
                } else if (tu_r.metrics.text_bytes.has_value()) {
                    ts = &(*tu_r.metrics.text_bytes);
                }
                if (ts != nullptr && ts->classification == "confirmed_regression") {
                    has_regression = true;
                    dec.reasons.push_back({
                        "tu_size_regression",
                        "blocking",
                        "per_tu",
                        tu_r.tu,
                        "TU `" + tu_r.tu + "` " + ts->metric + " regressed by " +
                            fmt_signed_fixed(ts->delta_pct.value_or(0.0), 2) + "%.",
                    });
                }
            }
        }
    }

    // Runtime ABBA regression gate (blocks acceptance even when compile time/size improved)
    if (runtime_gate != nullptr) {
        for (const auto& bm : runtime_gate->benchmarks) {
            if (bm.regressed) {
                has_regression = true;
                dec.reasons.push_back({
                    "runtime_regression",
                    "blocking",
                    "runtime",
                    bm.name,
                    "Runtime benchmark `" + bm.name + "` regressed by " +
                        fmt_signed_fixed(bm.delta_median_pct.value_or(0.0), 2) +
                        "% (confident, limit +" + fmt_fixed(opts.max_runtime_regression_pct, 1) + "%).",
                });
            } else if (bm.inconclusive) {
                has_inconclusive = true;
                dec.reasons.push_back({
                    "runtime_inconclusive",
                    "warning",
                    "runtime",
                    bm.name,
                    "Runtime benchmark `" + bm.name + "` (" +
                        fmt_opt_pct(bm.delta_median_pct, 2) + "%) is inconclusive (" + bm.sub_status +
                        ", n=" + std::to_string(bm.n_base) + "); remeasure before accepting.",
                });
            }
        }
    }

    // Incremental rebuild gate
    if (rebuild_doc != nullptr) {
        if (!rebuild_doc->ok) {
            has_error = true;
            dec.reasons.push_back({
                "rebuild_failed",
                "error",
                "rebuild",
                rebuild_doc->edited_files.empty() ? "build" : join_strs(rebuild_doc->edited_files, ", "),
                "Incremental rebuild analysis failed: " + shorten(rebuild_doc->error, 120),
            });
        } else if (rebuild_doc->actual.has_value() && !rebuild_doc->actual->ok) {
            has_error = true;
            dec.reasons.push_back({
                "rebuild_failed",
                "error",
                "rebuild",
                rebuild_doc->edited_files.empty() ? "build" : join_strs(rebuild_doc->edited_files, ", "),
                "Incremental rebuild command failed: " + shorten(rebuild_doc->actual->error, 120),
            });
        }
        if (opts.forbid_unexpected_rebuilds &&
            (!rebuild_doc->unexpected_rebuilds.empty() || !rebuild_doc->policy_violations.empty())) {
            has_regression = true;
            if (!rebuild_doc->unexpected_rebuilds.empty()) {
                const auto& u0 = rebuild_doc->unexpected_rebuilds[0];
                dec.reasons.push_back({
                    "unexpected_rebuild",
                    "blocking",
                    "rebuild",
                    u0.display_name.empty() ? "target" : u0.display_name,
                    std::to_string(rebuild_doc->unexpected_rebuilds.size()) +
                        " unexpected incremental rebuild(s) detected (e.g. " + u0.display_name + ").",
                });
            }
            for (const auto& pv : rebuild_doc->policy_violations) {
                dec.reasons.push_back({
                    pv.code.empty() ? "rebuild_policy_violation" : pv.code,
                    "blocking",
                    "rebuild",
                    "rebuild",
                    pv.message.empty() ? "rebuild policy violation" : pv.message,
                });
            }
        }
    }

    // Diff regression gate
    if (diff_doc != nullptr && !diff_doc->regressions.empty()) {
        has_regression = true;
        dec.reasons.push_back({
            "diff_regressions",
            "blocking",
            "hygiene",
            "diff",
            "bssan diff reported " + std::to_string(diff_doc->regressions.size()) +
                " regression(s): " + shorten(diff_doc->regressions[0], 120),
        });
    }

    // Determine confirmed improvement under chosen objective
    bool improved = false;
    if (opts.objective == "wall") {
        improved = has_confirmed_wall_improve;
    } else if (opts.objective == "size") {
        improved = has_confirmed_size_improve;
    } else {
        improved = has_confirmed_wall_improve || has_confirmed_size_improve;
    }

    dec.improved = improved;
    dec.confirmed_wall_improvement = has_confirmed_wall_improve;
    dec.confirmed_size_improvement = has_confirmed_size_improve;

    // Precedence: error (2) > regress (1) > inconclusive (3) > improve/pass (0)
    if (has_error) {
        dec.verdict = "error";
        dec.action = "fix_error";
        dec.exit_code = kExitError;
        dec.summary = "Benchmark evaluation failed due to errors or incomparable inputs.";
    } else if (has_regression) {
        dec.verdict = "regress";
        dec.action = "reject";
        dec.exit_code = kExitRegress;
        dec.summary = "Confirmed regression or policy violation detected; reject candidate.";
    } else if (has_inconclusive && !opts.allow_inconclusive) {
        dec.verdict = "inconclusive";
        dec.action = "remeasure";
        dec.exit_code = kExitInconclusive;
        if (has_confirmed_size_improve) {
            dec.summary =
                "Wall-time evidence is inconclusive/unreplicated (remeasure before claiming speedup), "
                "though deterministic object-size reduction was confirmed.";
        } else {
            dec.summary =
                "Evidence is noisy, under-sampled, or un-replicated across reruns; remeasure before deciding.";
        }
    } else if (opts.require_improvement && !improved) {
        if (has_inconclusive) {
            dec.verdict = "inconclusive";
            dec.action = "remeasure";
            dec.exit_code = kExitInconclusive;
            dec.summary = "Required improvement not established because timing evidence is inconclusive.";
        } else {
            dec.verdict = "regress";
            dec.action = "reject";
            dec.exit_code = kExitRegress;
            dec.reasons.push_back({
                "improvement_not_achieved",
                "blocking",
                "aggregate",
                opts.objective,
                "--require-improvement set for objective='" + opts.objective +
                    "', but no confirmed improvement was measured.",
            });
            dec.summary = "No confirmed improvement measured under objective='" + opts.objective +
                          "'; reject candidate.";
        }
    } else if (improved) {
        dec.verdict = "improve";
        dec.action = "accept";
        dec.exit_code = kExitPass;
        dec.summary = "Confirmed improvement with no blocking regressions.";
    } else {
        dec.verdict = "pass";
        dec.action = "accept";
        dec.exit_code = kExitPass;
        dec.summary = "No regressions detected within configured thresholds.";
    }

    return dec;
}

}  // namespace

RegressionReport build_regression_report(
    const std::vector<ParsedArtifact>& matrix_inputs,
    const ParsedArtifact* rebuild_input,
    const ParsedArtifact* dup_input,
    const ParsedArtifact* trace_input,
    const ParsedArtifact* diff_input,
    const std::vector<ParsedArtifact>& extra_artifacts,
    const std::vector<ReportError>& initial_errors,
    const RegressionReportOptions& opts) {
    RegressionReport rep;
    std::vector<ReportError> err_list = initial_errors;
    if (opts.objective != "balanced" && opts.objective != "wall" && opts.objective != "size") {
        err_list.push_back({
            "invalid_objective",
            "Unknown objective '" + opts.objective + "'; expected 'balanced', 'wall', or 'size'",
            "cli",
        });
    }

    std::vector<ReportInputRecord> input_records;
    std::vector<ParsedArtifact> rec_artifacts;
    std::vector<MatrixReport> mat_docs;

    for (const auto& art : matrix_inputs) {
        rec_artifacts.push_back(art);
        ReportInputRecord ir;
        ir.path = !art.path.empty() ? art.path : art.label;
        ir.subcommand = art.subcommand;
        ir.sha256 = art.sha256;
        if (art.matrix.has_value()) {
            mat_docs.push_back(*art.matrix);
            for (const auto& v : art.matrix->variants) {
                ir.variants.push_back({v.label, v.rev, v.spec});
            }
        }
        input_records.push_back(std::move(ir));
    }

    auto register_opt = [&](const ParsedArtifact* art) {
        if (!art) return;
        rec_artifacts.push_back(*art);
        ReportInputRecord ir;
        ir.path = !art->path.empty() ? art->path : art->label;
        ir.subcommand = art->subcommand;
        ir.sha256 = art->sha256;
        input_records.push_back(std::move(ir));
    };

    register_opt(rebuild_input);
    register_opt(dup_input);
    register_opt(trace_input);
    register_opt(diff_input);
    for (const auto& ex : extra_artifacts) register_opt(&ex);

    std::optional<MatrixConfidenceReport> matrix_analysis;
    if (!mat_docs.empty()) {
        matrix_analysis = analyze_matrix_confidence(mat_docs, opts.base_variant, opts.cand_variant,
                                                    opts.compiler, opts.thresholds);
        if (!matrix_analysis->comparable) {
            for (const auto& iss : matrix_analysis->comparability.issues) {
                err_list.push_back({
                    iss.code.empty() ? "incomparable_inputs" : iss.code,
                    iss.message.empty() ? "incomparable inputs" : iss.message,
                    "matrix_run_" + std::to_string(iss.run_index),
                });
            }
        }
        for (const auto& fc : matrix_analysis->failed_cells) {
            err_list.push_back({
                "failed_compile_cell",
                fc.tu + " (" + fc.variant + "): " + fc.status + " - " + shorten(fc.error, 120),
                "matrix_run_" + std::to_string(fc.run_index),
            });
        }
    }

    const RebuildReport* reb_doc =
        (rebuild_input && rebuild_input->rebuild.has_value()) ? &(*rebuild_input->rebuild) : nullptr;
    const DupReport* dup_doc =
        (dup_input && dup_input->dup.has_value()) ? &(*dup_input->dup) : nullptr;
    const DiffArtifactSummary* diff_doc =
        (diff_input && diff_input->diff.has_value()) ? &(*diff_input->diff) : nullptr;

    if (mat_docs.empty() && reb_doc == nullptr && diff_doc == nullptr && dup_doc == nullptr &&
        err_list.empty()) {
        err_list.push_back({
            "no_evidence_inputs",
            "No valid BSSan JSON evidence inputs were provided.",
            "cli",
        });
    }

    std::optional<RuntimeGateSummary> runtime_gate;
    if (opts.runtime_ab.has_value()) {
        runtime_gate = evaluate_runtime_ab_gate(
            *opts.runtime_ab, opts.thresholds, opts.max_runtime_regression_pct);
    }

    rep.decision = evaluate_decision(matrix_analysis ? &(*matrix_analysis) : nullptr,
                                     reb_doc, diff_doc,
                                     runtime_gate ? &(*runtime_gate) : nullptr,
                                     err_list, opts);
    rep.runtime_gate = std::move(runtime_gate);

    RecommendOptions ropts;
    ropts.base_variant = opts.base_variant;
    ropts.cand_variant = opts.cand_variant;
    ropts.compiler = opts.compiler;
    ropts.thresholds = opts.thresholds;
    ropts.top_n = opts.top_recommendations;
    auto rec_payload = generate_recommendations(
        rec_artifacts, matrix_analysis ? &(*matrix_analysis) : nullptr, ropts);

    rep.reproducibility = build_reproducibility(
        input_records, matrix_analysis ? &matrix_analysis->comparability : nullptr,
        opts.thresholds, opts.objective);

    rep.thresholds.min_samples = opts.thresholds.min_samples;
    rep.thresholds.alpha = opts.thresholds.alpha;
    rep.thresholds.practical_wall_pct = opts.thresholds.practical_wall_pct;
    rep.thresholds.practical_size_pct = opts.thresholds.practical_size_pct;
    rep.thresholds.practical_rss_pct = opts.thresholds.practical_rss_pct;
    rep.thresholds.max_wall_regression_pct = opts.thresholds.max_wall_regression_pct;
    rep.thresholds.max_size_regression_pct = opts.thresholds.max_size_regression_pct;
    rep.thresholds.max_rss_regression_pct = opts.thresholds.max_rss_regression_pct;
    rep.thresholds.max_cv_pct = opts.thresholds.max_cv_pct;
    rep.thresholds.max_baseline_drift_pct = opts.thresholds.max_baseline_drift_pct;
    rep.thresholds.max_rerun_discrepancy_pct = opts.thresholds.max_rerun_discrepancy_pct;
    rep.thresholds.objective = opts.objective;
    rep.thresholds.require_improvement = opts.require_improvement;
    rep.thresholds.forbid_unexpected_rebuilds = opts.forbid_unexpected_rebuilds;
    rep.thresholds.allow_inconclusive = opts.allow_inconclusive;

    if (matrix_analysis.has_value()) {
        rep.tu_accounting = matrix_analysis->tu_accounting;
        rep.aggregate = matrix_analysis->aggregate;
        rep.per_file = matrix_analysis->per_tu;
        if (matrix_analysis->aggregate.has_value() &&
            matrix_analysis->aggregate->metrics.wall_s.cross_run.has_value()) {
            rep.cross_run = matrix_analysis->aggregate->metrics.wall_s.cross_run;
        }
    }

    if (reb_doc != nullptr) {
        ReportRebuildSummary rs;
        rs.mode = reb_doc->mode;
        rs.working_tree_modified = reb_doc->working_tree_modified;
        rs.edited_files = reb_doc->edited_files;
        rs.predicted = reb_doc->predicted;
        rs.actual = reb_doc->actual;
        rs.unexpected_rebuilds = reb_doc->unexpected_rebuilds;
        rs.policy_violations = reb_doc->policy_violations;
        rs.passed = reb_doc->passed;
        rep.incremental_rebuild = std::move(rs);
    }

    if (dup_doc != nullptr) {
        ReportDupSummary ds;
        ds.summary = dup_doc->summary;
        for (std::size_t i = 0; i < dup_doc->repeated_specializations.size() && i < 5; ++i) {
            ds.top_repeated_specializations.push_back(dup_doc->repeated_specializations[i]);
        }
        for (std::size_t i = 0; i < dup_doc->repeated_families.size() && i < 5; ++i) {
            ds.top_repeated_families.push_back(dup_doc->repeated_families[i]);
        }
        ds.unavailable_count = static_cast<int64_t>(dup_doc->unavailable_objects.size());
        rep.duplication = std::move(ds);
    }

    rep.recommendations = std::move(rec_payload.recommendations);
    rep.errors = std::move(err_list);
    return rep;
}

std::string format_regression_report(const RegressionReport& report, bool markdown) {
    std::ostringstream out;
    std::string verdict_up = report.decision.verdict;
    for (char& c : verdict_up) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }

    if (markdown) {
        out << "## BSSan Autonomous Regression Report — **" << verdict_up
            << "** (`action=" << report.decision.action << "`, `exit="
            << report.decision.exit_code << "`)\n\n";
        out << "> " << report.decision.summary << "\n\n";
        if (report.aggregate.has_value()) {
            const auto& agg = *report.aggregate;
            const auto& aw = agg.metrics.wall_s;
            out << "- **Comparison**: `" << agg.base_variant << "` (`" << agg.base_rev
                << "`) -> `" << agg.cand_variant << "` (`" << agg.cand_rev << "`) on `"
                << agg.compiler << "` (TUs: " << agg.tu_count_base << " -> "
                << agg.tu_count_cand << ")\n";
            out << "- **Aggregate Wall**: `" << fmt_opt_pct(aw.delta_median_pct, 2) << "%` (`"
                << aw.classification << "` / `" << aw.sub_status << "`, confidence=`"
                << aw.confidence << "`, n=" << aw.base.n << ")\n";
            if (agg.metrics.stripped_obj_bytes.has_value()) {
                const auto& astr = *agg.metrics.stripped_obj_bytes;
                out << "- **Aggregate Stripped .o**: `" << fmt_opt_pct(astr.delta_pct, 2)
                    << "%` (" << (astr.base ? fmt_kb(*astr.base) : "n/a") << " -> "
                    << (astr.cand ? fmt_kb(*astr.cand) : "n/a") << ", `" << astr.classification
                    << "`, confidence=`" << astr.confidence << "`)\n";
            }
            if (report.tu_accounting.has_value() && report.tu_accounting->moved_cost_detected) {
                const auto& tu_acc = *report.tu_accounting;
                out << "- **Moved TU accounting**: shared-only wall `"
                    << fmt_opt_pct(tu_acc.shared_only_wall_delta_pct, 2)
                    << "%` vs net total `" << fmt_opt_pct(tu_acc.net_total_wall_delta_pct, 2)
                    << "%` (+" << tu_acc.added_tus.size() << " / -" << tu_acc.removed_tus.size()
                    << " TU)\n";
            }
            out << "\n";
        }
        if (!report.per_file.empty()) {
            out << "### Per-TU Metrics\n"
                << "| TU | Status | Wall Δ% | Wall Confidence | Stripped Δ% | Verdict |\n"
                << "| --- | --- | ---: | --- | ---: | --- |\n";
            for (const auto& pf : report.per_file) {
                std::string dw = "-";
                std::string w_st = "-";
                if (pf.metrics.wall_s.has_value()) {
                    if (pf.metrics.wall_s->delta_median_pct.has_value()) {
                        dw = fmt_signed_fixed(*pf.metrics.wall_s->delta_median_pct, 1) + "%";
                    }
                    w_st = pf.metrics.wall_s->classification + "/" + pf.metrics.wall_s->confidence;
                }
                std::string ds = "-";
                if (pf.metrics.stripped_obj_bytes.has_value() &&
                    pf.metrics.stripped_obj_bytes->delta_pct.has_value()) {
                    ds = fmt_signed_fixed(*pf.metrics.stripped_obj_bytes->delta_pct, 1) + "%";
                }
                out << "| `" << pf.tu << "` | `" << pf.status << "` | " << dw << " | `" << w_st
                    << "` | " << ds << " | `" << pf.verdict << "` |\n";
            }
            out << "\n";
        }
        if (!report.recommendations.empty()) {
            out << "### Top Recommendations\n";
            for (std::size_t i = 0; i < report.recommendations.size() && i < 5; ++i) {
                const auto& r = report.recommendations[i];
                out << r.priority_rank << ". **[" << r.confidence << "]** " << r.title
                    << " — Next test: `" << r.next_ab_test.command << "`\n";
            }
            out << "\n";
        }
        return out.str();
    }

    out << "=== BSSan Regression Report: " << verdict_up
        << " (action=" << report.decision.action
        << ", exit=" << report.decision.exit_code << ") ===\n";
    out << "  Summary : " << report.decision.summary << "\n";
    if (report.aggregate.has_value()) {
        const auto& agg = *report.aggregate;
        const auto& aw = agg.metrics.wall_s;
        out << "  Compare : " << agg.base_variant << " (" << agg.base_rev << ") -> "
            << agg.cand_variant << " (" << agg.cand_rev << ") [" << agg.compiler << "]\n";
        out << "  Net Wall: " << fmt_opt_pct(aw.delta_median_pct, 2) << "%  ["
            << aw.classification << " / " << aw.sub_status << ", conf=" << aw.confidence
            << ", n=" << aw.base.n << "]\n";
        if (agg.metrics.stripped_obj_bytes.has_value()) {
            const auto& astr = *agg.metrics.stripped_obj_bytes;
            out << "  Stripped: " << fmt_opt_pct(astr.delta_pct, 2) << "%  ("
                << (astr.base ? fmt_kb(*astr.base) : "n/a") << " -> "
                << (astr.cand ? fmt_kb(*astr.cand) : "n/a") << ", " << astr.classification
                << ", conf=" << astr.confidence << ")\n";
        }
        if (report.tu_accounting.has_value() && report.tu_accounting->moved_cost_detected) {
            const auto& tu_acc = *report.tu_accounting;
            out << "  TU Move : shared-only wall="
                << fmt_opt_pct(tu_acc.shared_only_wall_delta_pct, 2)
                << "% vs net total=" << fmt_opt_pct(tu_acc.net_total_wall_delta_pct, 2)
                << "% (+" << tu_acc.added_tus.size() << " added / -"
                << tu_acc.removed_tus.size() << " removed)\n";
        }
    }
    if (!report.per_file.empty()) {
        out << "\nPer-TU Breakdown:\n";
        for (const auto& pf : report.per_file) {
            std::string dw = "-";
            std::string wsub = pf.status;
            if (pf.metrics.wall_s.has_value()) {
                if (pf.metrics.wall_s->delta_median_pct.has_value()) {
                    dw = fmt_signed_fixed(*pf.metrics.wall_s->delta_median_pct, 1) + "%";
                }
                if (!pf.metrics.wall_s->sub_status.empty()) wsub = pf.metrics.wall_s->sub_status;
            }
            std::string ds = "-";
            if (pf.metrics.stripped_obj_bytes.has_value() &&
                pf.metrics.stripped_obj_bytes->delta_pct.has_value()) {
                ds = fmt_signed_fixed(*pf.metrics.stripped_obj_bytes->delta_pct, 1) + "%";
            }
            char line[256];
            std::snprintf(line, sizeof(line), "  %-20s wall=%7s (%-34s) strip=%7s  [%s]\n",
                          shorten(pf.tu, 20).c_str(), dw.c_str(), wsub.c_str(), ds.c_str(),
                          pf.verdict.c_str());
            out << line;
        }
    }
    if (!report.errors.empty()) {
        out << "\nErrors:\n";
        for (const auto& e : report.errors) {
            out << "  ! [" << e.code << "] " << e.message << "\n";
        }
    } else if (!report.decision.reasons.empty()) {
        out << "\nDecision Reasons:\n";
        for (const auto& r : report.decision.reasons) {
            out << "  - [" << r.severity << "] (" << r.code << ") " << r.message << "\n";
        }
    }
    if (!report.recommendations.empty()) {
        out << "\nTop Actionable Recommendations:\n";
        for (std::size_t i = 0; i < report.recommendations.size() && i < 3; ++i) {
            const auto& r = report.recommendations[i];
            out << "  #" << r.priority_rank << " [" << r.confidence << "] " << r.title << "\n";
        }
    }
    out << "\n";
    return out.str();
}

}  // namespace bssan
