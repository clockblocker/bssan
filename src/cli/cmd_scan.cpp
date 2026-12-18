#include "cli_commands.hpp"

#include "bssan/analysis/scan_engine.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/process.hpp"
#include "bssan/core/string_utils.hpp"
#include "bssan/io/cdb_json.hpp"
#include "bssan/io/scan_json.hpp"
#include "bssan/io/trace_json.hpp"
#include "bssan/llvm/demangler.hpp"
#include "bssan/llvm/object_inspector.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace bssan::cli {

int run_scan_cmd(const std::vector<std::string>& args) {
    ScanOptions opts;
    std::optional<std::string> target_arg;
    std::optional<std::string> cdb_arg;
    std::optional<std::string> json_out;
    std::optional<std::string> save_baseline;
    bool quick = false;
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
                "Usage: bssan [scan] [target_dir] [options]\n\n"
                "3-pass C++ HeaderBS & compile-time sanitizer:\n"
                "  Pass 1 (includes) : Include weight, cut-edge dominators, banned stdlib/SIMD, --flag-matrix\n"
                "  Pass 2 (hygiene)  : Self-containment, guards/collisions, HeaderBS checks (SHA-256 cached)\n"
                "  Pass 3 (stats)    : AST stats, -ftime-trace, in-process LLVM ELF, Peak RSS, smells\n\n"
                "Options:\n"
                "  --root, --header-root DIR  Header root directory\n"
                "  --passes CSV               Subset of includes,hygiene,stats (default: all)\n"
                "  --headers FILE             Explicit header(s) (repeatable)\n"
                "  --exclude GLOB             Exclude glob pattern (repeatable)\n"
                "  --tu FILE                  TU(s) for Pass 3 (repeatable)\n"
                "  --tu-from-headers N        Synthesize Pass 3 TUs from top N heaviest headers\n"
                "  -p, --cdb DIR              Build dir or compile_commands.json\n"
                "  -I DIR / -D MACRO          Include dir / preprocessor define\n"
                "  --std STD                  C++ standard (default: c++20)\n"
                "  --clang BIN                Clang executable (default: clang++)\n"
                "  --strict-banned            Also flag <functional>, <algorithm>, <map>, etc.\n"
                "  --flag-matrix CSV          Compare Pass 1 across compiler flags (e.g. default,-mavx2)\n"
                "  --no-cache / --cache-dir D Bypass or relocate Pass 2 SHA-256 cache\n"
                "  --max-pp-loc N             Budget violation if any header exceeds N PP LOC\n"
                "  --fail-on-banned           Exit 1 if any header pulls banned headers\n"
                "  --fail-on-hygiene          Exit 1 if any Pass 2 hygiene finding is reported\n"
                "  --json PATH|-              Write scan JSON to PATH or '-'\n"
                "  --save-baseline PATH       Save scan JSON baseline to PATH\n"
                "  --markdown / --quick       Markdown output / quick mode\n";
            return 0;
        } else if (a == "--root" || a == "--header-root") {
            opts.header_root = next(a.c_str());
        } else if (a == "--passes") {
            opts.passes.clear();
            const std::string csv = next("--passes");
            std::size_t pos = 0;
            while (pos <= csv.size()) {
                std::size_t c = csv.find(',', pos);
                if (c == std::string::npos) c = csv.size();
                std::string tok = to_lower_ascii(trim(std::string_view(csv).substr(pos, c - pos)));
                if (!tok.empty()) opts.passes.insert(std::move(tok));
                if (c == csv.size()) break;
                pos = c + 1;
            }
        } else if (a == "--headers") {
            opts.explicit_headers.push_back(next("--headers"));
        } else if (a == "--exclude") {
            opts.exclude_globs.push_back(next("--exclude"));
        } else if (a == "--tu") {
            opts.tus.emplace_back(next("--tu"));
        } else if (a == "--tu-from-headers") {
            opts.tu_from_headers = std::stoi(next("--tu-from-headers"));
        } else if (a == "-p" || a == "--cdb") {
            cdb_arg = next(a.c_str());
        } else if (a == "-I") {
            opts.include_dirs.emplace_back(next("-I"));
        } else if (a.starts_with("-I") && a.size() > 2) {
            opts.include_dirs.emplace_back(a.substr(2));
        } else if (a == "-D") {
            opts.defines.push_back(next("-D"));
        } else if (a.starts_with("-D") && a.size() > 2) {
            opts.defines.push_back(a.substr(2));
        } else if (a == "--std") {
            opts.std_ver = next("--std");
        } else if (a == "--clang" || a == "--cxx") {
            opts.clang = next(a.c_str());
        } else if (a == "--extra-flag") {
            opts.extra_flags.push_back(next("--extra-flag"));
        } else if (a.starts_with("--extra-flag=")) {
            opts.extra_flags.push_back(a.substr(13));
        } else if (a == "--strict-banned") {
            opts.strict_banned = true;
        } else if (a == "--flag-matrix") {
            const std::string csv = next("--flag-matrix");
            std::size_t pos = 0;
            while (pos <= csv.size()) {
                std::size_t c = csv.find(',', pos);
                if (c == std::string::npos) c = csv.size();
                std::string tok = trim(std::string_view(csv).substr(pos, c - pos));
                if (!tok.empty()) opts.flag_matrix.push_back(std::move(tok));
                if (c == csv.size()) break;
                pos = c + 1;
            }
        } else if (a == "--no-cache") {
            opts.use_cache = false;
        } else if (a == "--cache-dir") {
            opts.cache_dir = next("--cache-dir");
        } else if (a == "--max-pp-loc") {
            opts.max_pp_loc = std::stoll(next("--max-pp-loc"));
        } else if (a == "--fail-on-banned") {
            opts.fail_on_banned = true;
        } else if (a == "--fail-on-hygiene") {
            opts.fail_on_hygiene = true;
        } else if (a == "--top") {
            opts.top_n = static_cast<std::size_t>(std::stoul(next("--top")));
        } else if (a == "--timeout") {
            opts.timeout_s = std::stod(next("--timeout"));
        } else if (a == "--json") {
            json_out = next("--json");
        } else if (a == "--save-baseline") {
            save_baseline = next("--save-baseline");
        } else if (a == "--markdown") {
            markdown = true;
        } else if (a == "--quick") {
            quick = true;
        } else if (a == "--no-tidy" || a == "--no-color" || a == "--thorough") {
            // accepted for CLI parity
        } else if (a.starts_with("-")) {
            std::cerr << "error: unknown option: " << a << "\n";
            return 2;
        } else if (!target_arg.has_value()) {
            target_arg = a;
        } else {
            std::cerr << "error: unexpected positional argument: " << a << "\n";
            return 2;
        }
    }

    if (!find_executable(opts.clang).has_value()) {
        std::cerr << "error: compiler '" << opts.clang << "' not found on PATH\n";
        return 2;
    }

    if (opts.header_root.empty()) {
        if (target_arg.has_value()) {
            std::filesystem::path tp(*target_arg);
            if (!std::filesystem::exists(tp)) {
                std::cerr << "error: target path does not exist: " << tp.string() << "\n";
                return 2;
            }
            if (std::filesystem::is_directory(tp / "include")) {
                opts.header_root = tp / "include";
            } else {
                opts.header_root = tp;
            }
            opts.include_dirs.push_back(opts.header_root);
            if (std::filesystem::is_directory(tp / "src")) opts.include_dirs.push_back(tp / "src");
        } else if (opts.explicit_headers.empty() && opts.tus.empty()) {
            opts.header_root = std::filesystem::current_path();
        }
    }

    if (cdb_arg.has_value()) {
        CdbFlags cdb;
        std::string cerr;
        if (!load_cdb_flags(*cdb_arg, std::nullopt, cdb, cerr)) {
            std::cerr << "error: " << cerr << "\n";
            return 2;
        }
        if (cdb.std_ver.has_value()) opts.std_ver = *cdb.std_ver;
        for (const auto& i_dir : cdb.includes) opts.include_dirs.emplace_back(i_dir);
        for (const auto& is_dir : cdb.isystems) {
            opts.extra_flags.push_back("-isystem");
            opts.extra_flags.push_back(is_dir);
        }
        for (const auto& d : cdb.defines) opts.defines.push_back(d);
    }

    if (opts.passes.count("stats") && opts.tus.empty() && opts.tu_from_headers == 0) {
        opts.tu_from_headers = quick ? 1 : 2;
    }

    const auto rep = run_scan_engine(opts, inspect_object_file_llvm,
                                     parse_raw_trace_json_file, &demangle_symbol);

    if (save_baseline.has_value()) {
        std::string werr;
        if (!write_string_to_file(*save_baseline, write_scan_report_json(rep, true), werr)) {
            std::cerr << "error: " << werr << "\n";
            return 2;
        }
    }
    if (json_out.has_value()) {
        const std::string raw = write_scan_report_json(rep, true);
        if (*json_out == "-") {
            std::cout << raw;
        } else {
            std::string werr;
            if (!write_string_to_file(*json_out, raw, werr)) {
                std::cerr << "error: " << werr << "\n";
                return 2;
            }
        }
    }
    if (!json_out.has_value() || *json_out != "-") {
        std::cout << format_scan_report(rep, opts.top_n, markdown);
    }
    return rep.violations.empty() ? 0 : 1;
}

}  // namespace bssan::cli
