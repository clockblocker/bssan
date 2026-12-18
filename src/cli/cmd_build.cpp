#include "cli_commands.hpp"

#include "bssan/analysis/ninja_build.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/string_utils.hpp"
#include "bssan/io/build_json.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace bssan::cli {

namespace {

std::string fmt_build_text(const NinjaBuildAnalysis& a,
                           const NinjaBuildComparison* vs,
                           std::size_t top_n,
                           bool markdown) {
    std::ostringstream out;
    if (markdown) {
        out << "## BSSan Ninja Build Summary (`" << a.label << "`)\n\n"
            << "- **Wall**: " << fmt_ms(static_cast<double>(a.wall_ms))
            << " | **Total CPU**: " << fmt_ms(static_cast<double>(a.total_cpu_ms))
            << " | **Compile CPU**: " << fmt_ms(static_cast<double>(a.compile_cpu_ms))
            << " | **Link CPU**: " << fmt_ms(static_cast<double>(a.link_cpu_ms)) << "\n"
            << "- **Targets**: " << a.tu_count << " compile, " << a.pch_count << " pch, "
            << a.link_count << " link, " << a.other_count << " other (total "
            << a.total_targets << ")\n"
            << "- **Parallelism**: effective " << a.effective_parallelism << "x (peak "
            << a.peak_concurrency << "), idle tail " << fmt_ms(static_cast<double>(a.idle_tail_ms))
            << " | p50=" << fmt_ms(a.p50_ms) << " p90=" << fmt_ms(a.p90_ms)
            << " p99=" << fmt_ms(a.p99_ms) << "\n\n";
        if (!a.top_tus.empty()) {
            out << "### Top Slowest TUs\n"
                << "| Dur | %CPU | Kind | Target |\n"
                << "| ---: | ---: | --- | --- |\n";
            for (std::size_t i = 0; i < a.top_tus.size() && i < top_n; ++i) {
                const auto& t = a.top_tus[i];
                out << "| " << fmt_ms(static_cast<double>(t.dur_ms)) << " | "
                    << t.pct_total_cpu << "% | `" << t.kind << "` | `" << t.display_name
                    << "` |\n";
            }
            out << "\n";
        }
        return out.str();
    }

    out << "=== BSSan Ninja Build Analysis: " << a.label << " ===\n"
        << "  Log         : " << a.log_path << " (v" << a.ninja_log_version
        << ", runs=" << a.runs_detected << ")\n"
        << "  Wall / CPU  : wall=" << fmt_ms(static_cast<double>(a.wall_ms))
        << "  total_cpu=" << fmt_ms(static_cast<double>(a.total_cpu_ms))
        << "  compile=" << fmt_ms(static_cast<double>(a.compile_cpu_ms))
        << "  link=" << fmt_ms(static_cast<double>(a.link_cpu_ms)) << "\n"
        << "  Counts      : " << a.tu_count << " compile, " << a.pch_count << " pch, "
        << a.link_count << " link, " << a.other_count << " other (total "
        << a.total_targets << ")\n"
        << "  Parallelism : eff=" << a.effective_parallelism << "x  peak="
        << a.peak_concurrency << "  idle_tail=" << fmt_ms(static_cast<double>(a.idle_tail_ms))
        << "  p50/p90/p99=" << fmt_ms(a.p50_ms) << "/" << fmt_ms(a.p90_ms) << "/"
        << fmt_ms(a.p99_ms) << "\n";
    if (vs != nullptr) {
        char buf[256];
        std::snprintf(buf, sizeof(buf),
                      "  Comparison  : vs %s | wall %+lld ms (%+.1f%%) | compile CPU %+lld ms (%+.1f%%)\n",
                      vs->before_label.c_str(),
                      static_cast<long long>(vs->delta_wall_ms),
                      vs->delta_wall_pct.value_or(0.0),
                      static_cast<long long>(vs->delta_compile_cpu_ms),
                      vs->delta_compile_cpu_pct.value_or(0.0));
        out << buf;
    }
    if (!a.top_tus.empty()) {
        out << "\nTop Slowest TUs:\n";
        for (std::size_t i = 0; i < a.top_tus.size() && i < top_n; ++i) {
            const auto& t = a.top_tus[i];
            char line[256];
            std::snprintf(line, sizeof(line), "  %9s  %5.1f%%  [%-7s]  %s\n",
                          fmt_ms(static_cast<double>(t.dur_ms)).c_str(),
                          t.pct_total_cpu, t.kind.c_str(),
                          shorten(t.display_name, 72).c_str());
            out << line;
        }
    }
    out << "\n";
    return out.str();
}

}  // namespace

int run_build_cmd(const std::vector<std::string>& args) {
    std::string target;
    std::optional<std::string> vs_path;
    std::optional<std::string> filter_glob;
    std::optional<std::string> json_out;
    std::size_t top_n = 15;
    bool all_runs = false;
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
                "Usage: bssan build <build_dir|.ninja_log> [options]\n\n"
                "Options:\n"
                "  --vs PATH        Baseline build dir or .ninja_log for Before/After comparison\n"
                "  --top N          Slowest TUs to show (default: 15)\n"
                "  --filter GLOB    Filter targets by substring or glob\n"
                "  --all-runs       Include all build runs in .ninja_log\n"
                "  --json PATH|-    Write JSON report to PATH or '-' for stdout\n"
                "  --markdown       Emit Markdown tables\n"
                "  --no-color       Ignored (plain output)\n";
            return 0;
        } else if (a == "--vs") {
            vs_path = next("--vs");
        } else if (a == "--top") {
            top_n = static_cast<std::size_t>(std::stoul(next("--top")));
        } else if (a == "--filter") {
            filter_glob = next("--filter");
        } else if (a == "--all-runs") {
            all_runs = true;
        } else if (a == "--json") {
            json_out = next("--json");
        } else if (a == "--markdown") {
            markdown = true;
        } else if (a == "--no-color") {
            // accepted for CLI parity
        } else if (a.starts_with("-")) {
            std::cerr << "error: unknown option: " << a << "\n";
            return 2;
        } else if (target.empty()) {
            target = a;
        } else {
            std::cerr << "error: unexpected positional argument: " << a << "\n";
            return 2;
        }
    }

    if (target.empty()) {
        std::cerr << "error: build requires <build_dir|.ninja_log>\n";
        return 2;
    }

    auto rep = analyze_ninja_log(target, top_n, filter_glob, all_runs);
    if (!rep.ok) {
        std::cerr << "error: " << rep.error << "\n";
        return 2;
    }

    std::optional<NinjaBuildComparison> comp;
    if (vs_path.has_value()) {
        auto before = analyze_ninja_log(*vs_path, top_n, filter_glob, all_runs);
        if (!before.ok) {
            std::cerr << "error: --vs " << before.error << "\n";
            return 2;
        }
        comp = compare_ninja_builds(before, rep, top_n);
    }

    if (json_out.has_value()) {
        const std::string raw = write_ninja_build_json(rep, comp ? &(*comp) : nullptr, true);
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
        std::cout << fmt_build_text(rep, comp ? &(*comp) : nullptr, top_n, markdown);
    }
    return 0;
}

}  // namespace bssan::cli
