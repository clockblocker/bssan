#include "cli_commands.hpp"

#include "bssan/analysis/churn.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/io/churn_json.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace bssan::cli {

int run_churn_cmd(const std::vector<std::string>& args) {
    std::string build_dir;
    ChurnOptions opts;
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
                "Usage: bssan churn <build_dir> [options]\n\n"
                "Join Git commit churn with Ninja dependency fanout, incremental wall latency\n"
                "(developer wait time), total compiler CPU seconds, and cache-miss likelihood.\n\n"
                "Options:\n"
                "  --repo <dir>            Git repository root (auto-detected if omitted)\n"
                "  --since <spec>          Git history window (e.g. '90 days ago', '2026-01-01')\n"
                "  --max-commits <N>       Maximum commits to inspect (default: 500)\n"
                "  -j, --jobs <N>          Parallelism for incremental wall time model (default: auto)\n"
                "  --half-life-days <D>    Recency decay half-life in days (default: 30)\n"
                "  --cache-hit-rate <R>    Optional baseline compiler cache hit rate [0..1]\n"
                "  --measure-top <N>       Measure top N files via isolated sandbox rebuild (default: 0)\n"
                "  --top <N>               Number of ranked files to report (default: 20)\n"
                "  --ninja <bin>           Ninja binary (default: ninja)\n"
                "  --timeout <sec>         Subprocess timeout in seconds (default: 120)\n"
                "  --markdown              Render Markdown table\n"
                "  --json <path|->         Write machine-readable JSON ('-' for stdout)\n"
                "  --no-color              Accepted for compatibility\n";
            return 0;
        } else if (a == "--repo") {
            opts.repo_dir = next("--repo");
        } else if (a.starts_with("--repo=")) {
            opts.repo_dir = a.substr(7);
        } else if (a == "--since") {
            opts.since = next("--since");
        } else if (a.starts_with("--since=")) {
            opts.since = a.substr(8);
        } else if (a == "--max-commits") {
            opts.max_commits = std::stoi(next("--max-commits"));
        } else if (a == "-j" || a == "--jobs") {
            opts.parallelism_j = std::stoi(next(a.c_str()));
        } else if (a.starts_with("-j") && a.size() > 2) {
            opts.parallelism_j = std::stoi(a.substr(2));
        } else if (a == "--half-life-days") {
            opts.half_life_days = std::stod(next("--half-life-days"));
        } else if (a == "--cache-hit-rate") {
            opts.base_cache_hit_rate = std::stod(next("--cache-hit-rate"));
        } else if (a == "--measure-top") {
            opts.measure_top = std::stoi(next("--measure-top"));
        } else if (a == "--top") {
            opts.top_n = std::stoi(next("--top"));
        } else if (a == "--ninja") {
            opts.ninja_bin = next("--ninja");
        } else if (a == "--timeout") {
            opts.timeout_s = std::stod(next("--timeout"));
        } else if (a == "--markdown") {
            markdown = true;
        } else if (a == "--json") {
            json_out = next("--json");
        } else if (a.starts_with("--json=")) {
            json_out = a.substr(7);
        } else if (a == "--no-color") {
            // accepted
        } else if (!a.empty() && a[0] != '-' && build_dir.empty()) {
            build_dir = a;
        } else {
            std::cerr << "error: unknown option or extra argument: " << a << "\n";
            return 2;
        }
    }

    if (build_dir.empty()) {
        std::cerr << "error: `bssan churn` requires <build_dir>\n";
        return 2;
    }

    auto rep = analyze_git_churn(build_dir, opts);
    if (json_out.has_value()) {
        const std::string js = write_churn_report_json(rep, true);
        if (*json_out == "-") {
            std::cout << js << "\n";
        } else {
            std::string werr;
            if (!write_string_to_file(*json_out, js + "\n", werr)) {
                std::cerr << "error: failed to write " << *json_out << ": " << werr << "\n";
                return 2;
            }
            if (rep.ok) std::cout << format_churn_report(rep, markdown, opts.top_n);
        }
    } else {
        std::cout << format_churn_report(rep, markdown, opts.top_n);
    }

    return rep.ok ? 0 : 2;
}

}  // namespace bssan::cli
