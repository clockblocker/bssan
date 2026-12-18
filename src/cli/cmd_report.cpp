#include "cli_commands.hpp"

#include "bssan/analysis/regression.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/string_utils.hpp"
#include "bssan/io/report_json.hpp"
#include "bssan/io/runtime_json.hpp"

#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace bssan::cli {

int run_report_cmd(const std::vector<std::string>& args) {
    std::vector<std::string> matrix_paths;
    std::optional<std::string> rebuild_path;
    std::optional<std::string> dup_path;
    std::optional<std::string> trace_path;
    std::optional<std::string> diff_path;
    std::optional<std::string> runtime_ab_path;
    std::vector<std::string> extra_paths;
    RegressionReportOptions opts;
    std::optional<std::string> json_out;
    bool markdown = false;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto& a = args[i];
        auto next = [&](const char* flag) -> std::string {
            if (i + 1 >= args.size()) {
                std::cerr << "error: missing argument for " << flag << "\n";
                std::exit(2);
            }
            return args[++i];
        };
        if (a == "-h" || a == "--help") {
            std::cout <<
                "Usage: bssan report [matrix1.json ...] [options]\n\n"
                "Versioned machine-readable regression report (schema 1.0).\n"
                "Exit codes: 0=pass/improve, 1=regress, 2=error/incomparable, 3=inconclusive.\n\n"
                "Options:\n"
                "  --rebuild PATH                Include `bssan rebuild --json` file\n"
                "  --dup PATH                    Include `bssan dup --json` file\n"
                "  --trace PATH                  Include `bssan trace --json` file\n"
                "  --diff PATH                   Include `bssan diff --json` file\n"
                "  --runtime-ab PATH             Gate candidate on structured ABBA runtime benchmark JSON\n"
                "  --max-runtime-regression-pct F Max runtime latency regression % (default: 2.0)\n"
                "  --artifact PATH               Additional BSSan JSON artifact (repeatable)\n"
                "  --base LABEL                  Baseline variant label\n"
                "  --cand LABEL                  Candidate variant label\n"
                "  --compiler COMP               Compiler column\n"
                "  --objective balanced|wall|size Decision objective (default: balanced)\n"
                "  --min-samples N               Minimum samples for confident timing (default: 5)\n"
                "  --alpha F                     Significance level alpha (default: 0.05)\n"
                "  --max-wall-regression-pct F   Max wall regression % (default: 2.0)\n"
                "  --max-size-regression-pct F   Max size regression % (default: 1.0)\n"
                "  --practical-wall-pct F        Min practical wall delta % (default: 2.0)\n"
                "  --practical-size-pct F        Min practical size delta % (default: 1.0)\n"
                "  --require-improvement         Require confirmed improvement under --objective\n"
                "  --allow-inconclusive          Treat inconclusive wall evidence as exit 0\n"
                "  --top-recs N                  Max embedded recommendations (default: 8)\n"
                "  --json PATH|-                 Write versioned JSON report to PATH or '-'\n"
                "  --markdown                    Emit Markdown summary\n";
            return 0;
        } else if (a == "--rebuild") {
            rebuild_path = next("--rebuild");
        } else if (a == "--dup") {
            dup_path = next("--dup");
        } else if (a == "--trace") {
            trace_path = next("--trace");
        } else if (a == "--diff") {
            diff_path = next("--diff");
        } else if (a == "--runtime-ab") {
            runtime_ab_path = next("--runtime-ab");
        } else if (a == "--max-runtime-regression-pct") {
            opts.max_runtime_regression_pct = std::stod(next("--max-runtime-regression-pct"));
        } else if (a == "--artifact") {
            extra_paths.push_back(next("--artifact"));
        } else if (a == "--base") {
            opts.base_variant = next("--base");
        } else if (a == "--cand") {
            opts.cand_variant = next("--cand");
        } else if (a == "--compiler") {
            opts.compiler = next("--compiler");
        } else if (a == "--objective") {
            opts.objective = next("--objective");
        } else if (a == "--min-samples") {
            opts.thresholds.min_samples = std::stoi(next("--min-samples"));
        } else if (a == "--alpha") {
            opts.thresholds.alpha = std::stod(next("--alpha"));
        } else if (a == "--max-wall-regression-pct") {
            opts.thresholds.max_wall_regression_pct = std::stod(next("--max-wall-regression-pct"));
        } else if (a == "--max-size-regression-pct") {
            opts.thresholds.max_size_regression_pct = std::stod(next("--max-size-regression-pct"));
        } else if (a == "--practical-wall-pct") {
            opts.thresholds.practical_wall_pct = std::stod(next("--practical-wall-pct"));
        } else if (a == "--practical-size-pct") {
            opts.thresholds.practical_size_pct = std::stod(next("--practical-size-pct"));
        } else if (a == "--require-improvement") {
            opts.require_improvement = true;
        } else if (a == "--allow-inconclusive") {
            opts.allow_inconclusive = true;
        } else if (a == "--top-recs") {
            opts.top_recommendations = std::stoi(next("--top-recs"));
        } else if (a == "--json") {
            json_out = next("--json");
        } else if (a == "--markdown") {
            markdown = true;
        } else if (a == "--no-color") {
            // accepted
        } else if (a.starts_with("-")) {
            std::cerr << "error: unknown option: " << a << "\n";
            return 2;
        } else {
            matrix_paths.push_back(a);
        }
    }

    std::vector<ReportError> errors;
    std::vector<ParsedArtifact> matrix_items;
    for (const auto& p : matrix_paths) {
        ReportError err;
        auto art = load_bssan_artifact_file(p, err);
        if (art.has_value()) {
            matrix_items.push_back(std::move(*art));
        } else {
            errors.push_back(std::move(err));
        }
    }

    auto load_opt = [&](const std::optional<std::string>& p) -> std::optional<ParsedArtifact> {
        if (!p.has_value()) return std::nullopt;
        ReportError err;
        auto art = load_bssan_artifact_file(*p, err);
        if (!art.has_value()) {
            errors.push_back(std::move(err));
        }
        return art;
    };

    auto reb_item = load_opt(rebuild_path);
    auto dup_item = load_opt(dup_path);
    auto trace_item = load_opt(trace_path);
    auto diff_item = load_opt(diff_path);
    if (runtime_ab_path.has_value()) {
        RuntimeAbInput rab;
        std::string rerr;
        if (load_runtime_ab_json_file(*runtime_ab_path, rab, rerr)) {
            opts.runtime_ab = std::move(rab);
        } else {
            errors.push_back({"runtime_ab_load_error", rerr, *runtime_ab_path});
        }
    }

    std::vector<ParsedArtifact> extra_items;
    for (const auto& p : extra_paths) {
        ReportError err;
        auto art = load_bssan_artifact_file(p, err);
        if (art.has_value()) {
            extra_items.push_back(std::move(*art));
        } else {
            errors.push_back(std::move(err));
        }
    }

    // Always build & emit strict JSON even on exit 2 errors!
    const auto rep = build_regression_report(
        matrix_items,
        reb_item ? &(*reb_item) : nullptr,
        dup_item ? &(*dup_item) : nullptr,
        trace_item ? &(*trace_item) : nullptr,
        diff_item ? &(*diff_item) : nullptr,
        extra_items,
        errors,
        opts);

    if (json_out.has_value()) {
        const std::string raw = write_regression_report_json(rep, true);
        if (*json_out == "-") {
            std::cout << raw;
        } else {
            std::string err;
            if (!write_string_to_file(*json_out, raw, err)) {
                std::cerr << "error: " << err << "\n";
                return 2;
            }
        }
    }
    if (!json_out.has_value() || *json_out != "-") {
        std::cout << format_regression_report(rep, markdown);
    }
    return rep.decision.exit_code;
}

}  // namespace bssan::cli
