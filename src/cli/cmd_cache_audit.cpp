#include "cli_commands.hpp"

#include "bssan/analysis/cache_audit.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/io/cache_json.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace bssan::cli {

int run_cache_audit_cmd(const std::vector<std::string>& args) {
    std::string tool_mode = "auto";  // auto, ccache, sccache
    std::optional<std::filesystem::path> ccache_dir;
    std::optional<std::filesystem::path> before_stats;
    std::optional<std::filesystem::path> after_stats;
    std::optional<std::filesystem::path> diff_a;
    std::optional<std::filesystem::path> diff_b;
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
                "Usage: bssan cache-audit [options]\n\n"
                "Read-only ccache/sccache statistics, warm/cold/uncached classification, and\n"
                "CCACHE_DEBUG input-text diffing to diagnose miss causes (path leaks, flags, PCH, headers).\n\n"
                "Options:\n"
                "  --tool auto|ccache|sccache   Cache tool to inspect (default: auto)\n"
                "  --ccache-dir DIR             Override CCACHE_DIR for read-only snapshot\n"
                "  --before FILE                Saved pre-build `--print-stats` / `--show-stats` snapshot\n"
                "  --after FILE                 Saved post-build snapshot (computes exact delta)\n"
                "  --diff-inputs FILE_A FILE_B  Diff two CCACHE_DEBUG .ccache-input-text files for miss cause\n"
                "  --markdown                   Render Markdown summary\n"
                "  --json PATH|-                Write JSON report\n";
            return 0;
        } else if (a == "--tool") {
            tool_mode = next("--tool");
        } else if (a == "--ccache-dir") {
            ccache_dir = next("--ccache-dir");
        } else if (a == "--before") {
            before_stats = next("--before");
        } else if (a == "--after") {
            after_stats = next("--after");
        } else if (a == "--diff-inputs") {
            diff_a = next("--diff-inputs");
            diff_b = next("--diff-inputs");
        } else if (a == "--markdown") {
            markdown = true;
        } else if (a == "--json") {
            json_out = next("--json");
        } else if (a == "--no-color") {
            // accepted
        } else {
            std::cerr << "error: unknown option: " << a << "\n";
            return 2;
        }
    }

    CacheAuditReport rep;
    std::string err;

    auto parse_file = [&](const std::filesystem::path& p) -> CacheStatsSnapshot {
        std::string txt;
        if (!read_file_to_string(p, txt, err)) return {};
        if (tool_mode == "sccache") return parse_sccache_stats(txt);
        if (tool_mode == "ccache") return parse_ccache_print_stats(txt);
        auto cc = parse_ccache_print_stats(txt);
        if (cc.available) return cc;
        return parse_sccache_stats(txt);
    };

    if (before_stats.has_value() && after_stats.has_value()) {
        auto b = parse_file(*before_stats);
        auto a = parse_file(*after_stats);
        rep.stats = diff_cache_snapshots(b, a);
    } else if (after_stats.has_value()) {
        rep.stats = parse_file(*after_stats);
    } else if (!diff_a.has_value()) {
        if (tool_mode == "ccache" || tool_mode == "auto") {
            rep.stats = snapshot_ccache_stats(ccache_dir);
        }
        if (!rep.stats.available && (tool_mode == "sccache" || tool_mode == "auto")) {
            rep.stats = snapshot_sccache_stats();
        }
    }

    rep.cache_tool = rep.stats.cache_tool;
    rep.cache_state = classify_cache_state(rep.stats, rep.stats.available);

    if (diff_a.has_value() && diff_b.has_value()) {
        std::string ta, tb;
        if (!read_file_to_string(*diff_a, ta, err) || !read_file_to_string(*diff_b, tb, err)) {
            rep.ok = false;
            rep.error = "failed to read --diff-inputs: " + err;
        } else {
            rep.miss_causes = diagnose_ccache_input_diff(ta, tb);
            if (rep.cache_tool == "none") rep.cache_tool = "ccache";
        }
    }

    if (json_out.has_value()) {
        const std::string js = write_cache_audit_report_json(rep, true);
        if (*json_out == "-") {
            std::cout << js;
        } else {
            if (!write_string_to_file(*json_out, js, err)) {
                std::cerr << "error: " << err << "\n";
                return 2;
            }
            if (rep.ok) std::cout << format_cache_audit_report(rep, markdown);
        }
    } else {
        std::cout << format_cache_audit_report(rep, markdown);
    }
    return rep.ok ? 0 : 2;
}

}  // namespace bssan::cli
