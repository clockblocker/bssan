#include "cli_commands.hpp"

#include "bssan/analysis/rebuild.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/string_utils.hpp"
#include "bssan/io/rebuild_json.hpp"

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace bssan::cli {

namespace {

std::string join_s(const std::vector<std::string>& v, std::string_view sep) {
    std::string out;
    for (std::size_t i = 0; i < v.size(); ++i) {
        if (i > 0) out.append(sep);
        out.append(v[i]);
    }
    return out;
}

std::string fmt_rebuild_text(const RebuildReport& rep, bool markdown) {
    std::ostringstream out;
    const std::string edited_s =
        rep.edited_files.empty() ? "(none)" : join_s(rep.edited_files, ", ");
    if (markdown) {
        out << "## BSSan Incremental Rebuild Analysis (`" << rep.mode << "`)\n\n"
            << "- **Edited**: `" << edited_s << "`\n"
            << "- **Predicted**: " << rep.predicted.compile_count << " compile, "
            << rep.predicted.link_count << " link, " << rep.predicted.pch_count << " pch, "
            << rep.predicted.other_count << " other (total " << rep.predicted.total_targets << ")\n";
        if (rep.actual.has_value()) {
            const auto& a = *rep.actual;
            out << "- **Actual**: `" << (a.ok ? "OK" : "FAIL") << "` | " << a.compile_count
                << " compile (" << a.compile_cpu_ms << " ms), " << a.link_count << " link ("
                << a.link_cpu_ms << " ms) | wall=" << a.wall_ms << " ms\n";
        }
        out << "- **Rebuild Gate**: **" << (rep.passed ? "PASS" : "FAIL") << "**\n\n";
        return out.str();
    }

    out << "=== BSSan Incremental Rebuild Analysis (" << rep.mode << ") ===\n"
        << "  Edited       : " << edited_s << "\n"
        << "  Predicted    : " << rep.predicted.compile_count << " compile(s), "
        << rep.predicted.link_count << " link(s), " << rep.predicted.pch_count << " pch, "
        << rep.predicted.other_count << " other (total " << rep.predicted.total_targets << ")";
    if (rep.predicted.estimated_cpu_ms.has_value()) {
        out << " | est CPU=" << *rep.predicted.estimated_cpu_ms << " ms";
    }
    out << "\n";
    if (rep.actual.has_value()) {
        const auto& a = *rep.actual;
        char buf[256];
        std::snprintf(buf, sizeof(buf),
                      "  Actual       : %s | %lld compile(s) (%lld ms), %lld link(s) (%lld ms), "
                      "%lld other | wall=%.1f ms\n",
                      a.ok ? "OK" : "FAIL",
                      static_cast<long long>(a.compile_count),
                      static_cast<long long>(a.compile_cpu_ms),
                      static_cast<long long>(a.link_count),
                      static_cast<long long>(a.link_cpu_ms),
                      static_cast<long long>(a.other_count),
                      a.wall_ms);
        out << buf;
        if (!rep.skipped_from_predicted.empty()) {
            out << "  Restat-skip  : " << rep.skipped_from_predicted.size()
                << " predicted target(s) did not rebuild\n";
        }
        if (!a.targets.empty()) {
            out << "\nRebuilt Targets:\n";
            for (const auto& t : a.targets) {
                char line[256];
                std::snprintf(line, sizeof(line), "  [%-7s] %6lld ms  %s%s\n",
                              t.kind.c_str(), static_cast<long long>(t.dur_ms),
                              shorten(t.display_name, 80).c_str(),
                              t.in_predicted_fanout ? "" : " [UNPREDICTED]");
                out << line;
            }
        }
    }
    if (!rep.unexpected_rebuilds.empty()) {
        out << "\nUnexpected Rebuilds (" << rep.unexpected_rebuilds.size() << "):\n";
        for (const auto& u : rep.unexpected_rebuilds) {
            out << "  ! [" << u.kind << "] " << u.display_name << " ("
                << join_s(u.reasons, ", ") << ")\n";
            if (!u.dependency_chain.empty()) {
                out << "      chain: " << join_s(u.dependency_chain, " -> ") << "\n";
            }
        }
    }
    for (const auto& pv : rep.policy_violations) {
        out << "  ! POLICY: " << pv.message << "\n";
    }
    out << "\n  Rebuild Gate : " << (rep.passed ? "PASS" : "FAIL") << "\n\n";
    return out.str();
}

}  // namespace

int run_rebuild_cmd(const std::vector<std::string>& args) {
    std::string build_dir;
    RebuildOptions opts;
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
                "Usage: bssan rebuild <build_dir> [options]\n\n"
                "Options:\n"
                "  --source-dir DIR          Source root (auto-detected from CMakeCache.txt)\n"
                "  --target TARGET           Ninja target (repeatable)\n"
                "  --comment FILE            Append comment to FILE in sandbox\n"
                "  --touch FILE              Bump FILE mtime in sandbox\n"
                "  --replace FILE::OLD::NEW  Replace first OLD with NEW in FILE\n"
                "  --patch FILE              Apply unified diff FILE in sandbox\n"
                "  --dry-run                 Static predicted fanout only\n"
                "  --in-place-restore        Opt-in in-place edit with restore\n"
                "  --configure-cmd CMD       Custom sandbox configure command\n"
                "  --cmake-arg ARG           Extra CMake arg for sandbox reconfigure\n"
                "  --forbid-rebuild PAT      Flag rebuilt targets matching PAT (repeatable)\n"
                "  --expect-rebuild PAT      Allowlist rebuilt targets matching PAT (repeatable)\n"
                "  --max-recompiles N        Fail if compile count > N\n"
                "  --max-relinks N           Fail if link count > N\n"
                "  -j, --jobs N              Ninja jobs\n"
                "  --ninja BIN               Ninja executable (default: ninja)\n"
                "  --timeout SEC             Subprocess timeout (default: 120)\n"
                "  --json PATH|-             Write JSON report to PATH or '-'\n"
                "  --markdown                Emit Markdown summary\n";
            return 0;
        } else if (a == "--source-dir") {
            opts.source_dir = next("--source-dir");
        } else if (a == "--target") {
            opts.targets.push_back(next("--target"));
        } else if (a == "--comment") {
            opts.comment_files.push_back(next("--comment"));
        } else if (a == "--touch") {
            opts.touch_files.push_back(next("--touch"));
        } else if (a == "--replace") {
            ReplaceSpec spec;
            std::string err;
            if (!parse_replace_spec(next("--replace"), spec, err)) {
                std::cerr << "error: " << err << "\n";
                return 2;
            }
            opts.replace_specs.push_back(std::move(spec));
        } else if (a == "--patch") {
            opts.patch_file = next("--patch");
        } else if (a == "--dry-run") {
            opts.dry_run = true;
        } else if (a == "--in-place-restore") {
            opts.in_place_restore = true;
        } else if (a == "--configure-cmd") {
            opts.configure_cmd = next("--configure-cmd");
        } else if (a == "--cmake-arg") {
            opts.cmake_args.push_back(next("--cmake-arg"));
        } else if (a == "--forbid-rebuild") {
            opts.forbid_rebuild.push_back(next("--forbid-rebuild"));
        } else if (a == "--expect-rebuild") {
            opts.expect_rebuild.push_back(next("--expect-rebuild"));
        } else if (a == "--max-recompiles") {
            opts.max_recompiles = std::stoll(next("--max-recompiles"));
        } else if (a == "--max-relinks") {
            opts.max_relinks = std::stoll(next("--max-relinks"));
        } else if (a == "-j" || a == "--jobs") {
            opts.jobs = std::stoi(next("--jobs"));
        } else if (a == "--ninja") {
            opts.ninja_bin = next("--ninja");
        } else if (a == "--timeout") {
            opts.timeout_s = std::stod(next("--timeout"));
        } else if (a == "--json") {
            json_out = next("--json");
        } else if (a == "--markdown") {
            markdown = true;
        } else if (a == "--no-color") {
            // accepted
        } else if (a.starts_with("-")) {
            std::cerr << "error: unknown option: " << a << "\n";
            return 2;
        } else if (build_dir.empty()) {
            build_dir = a;
        } else {
            std::cerr << "error: unexpected positional argument: " << a << "\n";
            return 2;
        }
    }

    if (build_dir.empty()) {
        std::cerr << "error: rebuild requires <build_dir>\n";
        return 2;
    }

    const auto rep = analyze_incremental_rebuild(build_dir, opts);
    if (!rep.ok) {
        std::cerr << "error: " << rep.error << "\n";
        return 2;
    }

    if (json_out.has_value()) {
        const std::string raw = write_rebuild_report_json(rep, true);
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
        std::cout << fmt_rebuild_text(rep, markdown);
    }
    return rep.passed ? 0 : 1;
}

}  // namespace bssan::cli
