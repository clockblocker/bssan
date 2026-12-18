#include "cli_commands.hpp"

#include "bssan/analysis/diff_engine.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/io/diff_json.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace bssan::cli {

int run_diff_cmd(const std::vector<std::string>& args) {
    std::vector<std::string> snap_paths;
    std::vector<std::string> explicit_labels;
    MultiDiffOptions opts;
    bool fail_on_regressions = false;
    std::optional<double> max_regression_pct;
    bool markdown = false;
    std::optional<std::string> json_out;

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
                "Usage: bssan diff <snap1.json> <snap2.json> [snap3.json ...] [options]\n\n"
                "Options:\n"
                "  --labels CSV               Comma-separated snapshot labels\n"
                "  --headers PAT              Filter Pass 1 headers (repeatable/CSV)\n"
                "  --finding-filter PAT       Filter Pass 2 findings (repeatable/CSV)\n"
                "  --top N                    Top changed headers to show (default: 15)\n"
                "  --fail-on-regressions      Exit 1 on any Pass 1/2/3 regression\n"
                "  --max-regression-pct F     Fail (exit 1) if PP LOC or deterministic Pass 3 grows > F%\n"
                "  --json PATH|-              Write JSON diff report to PATH or '-'\n"
                "  --markdown                 Emit Markdown tables\n";
            return 0;
        } else if (a == "--labels") {
            explicit_labels.push_back(next("--labels"));
        } else if (a == "--headers") {
            opts.headers_filter.push_back(next("--headers"));
        } else if (a == "--finding-filter") {
            opts.finding_filter.push_back(next("--finding-filter"));
        } else if (a == "--top") {
            opts.top_n = static_cast<std::size_t>(std::stoul(next("--top")));
        } else if (a == "--fail-on-regressions") {
            fail_on_regressions = true;
        } else if (a == "--max-regression-pct") {
            max_regression_pct = std::stod(next("--max-regression-pct"));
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
            snap_paths.push_back(a);
        }
    }

    if (snap_paths.size() < 2) {
        std::cerr << "error: diff requires at least 2 snapshot JSON files\n";
        return 2;
    }

    std::vector<DiffSnapshotInput> snaps;
    snaps.reserve(snap_paths.size());
    for (const auto& p : snap_paths) {
        if (!std::filesystem::is_regular_file(p)) {
            std::cerr << "error: snapshot file not found: " << p << "\n";
            return 2;
        }
        DiffSnapshotInput s;
        std::string err;
        if (!read_diff_snapshot_json_file(p, s, err)) {
            std::cerr << "error: failed to load " << p << ": " << err << "\n";
            return 2;
        }
        snaps.push_back(std::move(s));
    }

    std::string lerr;
    const auto labels = derive_diff_labels(snap_paths, explicit_labels, lerr);
    if (!lerr.empty()) {
        std::cerr << "error: " << lerr << "\n";
        return 2;
    }

    auto rep = compute_multi_diff(snaps, labels, opts);
    const bool gate_enabled = fail_on_regressions || max_regression_pct.has_value();
    if (gate_enabled) {
        const double thresh = max_regression_pct.value_or(0.0);
        auto regs = evaluate_diff_regressions(rep, thresh);
        rep.passed = regs.empty();
        rep.regressions = std::move(regs);
    }

    if (json_out.has_value()) {
        const std::string raw = write_multi_diff_report_json(rep, true);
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
        std::cout << format_multi_diff_report(rep, markdown, opts.top_n);
    }

    if (gate_enabled && rep.regressions.has_value() && !rep.regressions->empty()) {
        return 1;
    }
    return 0;
}

}  // namespace bssan::cli
