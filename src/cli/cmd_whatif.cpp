#include "cli_commands.hpp"

#include "bssan/analysis/scan_engine.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/process.hpp"
#include "bssan/io/cdb_json.hpp"
#include "bssan/io/scan_json.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace bssan::cli {

int run_whatif_cmd(const std::vector<std::string>& args) {
    std::string target_dir;
    std::string header_arg;
    std::vector<std::string> drop_patterns;
    WhatIfDropOptions opts;
    std::optional<std::string> cdb_arg;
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
                "Usage: bssan what-if-drop <dir> <header> --drop <pat> [options]\n\n"
                "Simulate removing #include lines in-memory (zero disk edits).\n\n"
                "Options:\n"
                "  --drop PAT            Include substring/glob to drop (repeatable)\n"
                "  --transitive,--shadow Also shadow matching transitive headers in a temp overlay\n"
                "  -p, --cdb DIR         Build dir or compile_commands.json\n"
                "  -I DIR / -D MACRO     Include dir / preprocessor define\n"
                "  --std STD             C++ standard (default: c++20)\n"
                "  --clang BIN           Clang executable (default: clang++)\n"
                "  --json PATH|-         Write JSON report to PATH or '-'\n"
                "  --markdown            Emit Markdown summary\n";
            return 0;
        } else if (a == "--drop") {
            drop_patterns.push_back(next("--drop"));
        } else if (a == "--transitive" || a == "--shadow") {
            opts.transitive = true;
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
        } else if (target_dir.empty()) {
            target_dir = a;
        } else if (header_arg.empty()) {
            header_arg = a;
        } else {
            std::cerr << "error: unexpected positional argument: " << a << "\n";
            return 2;
        }
    }

    if (target_dir.empty() || header_arg.empty() || drop_patterns.empty()) {
        std::cerr << "error: usage: bssan what-if-drop <dir> <header> --drop <pattern>\n";
        return 2;
    }
    if (!find_executable(opts.clang).has_value()) {
        std::cerr << "error: compiler '" << opts.clang << "' not found on PATH\n";
        return 2;
    }

    const std::filesystem::path tdir(target_dir);
    if (std::filesystem::is_directory(tdir / "include")) {
        opts.header_root = tdir / "include";
        opts.include_dirs.push_back(tdir / "include");
    } else {
        opts.header_root = tdir;
        opts.include_dirs.push_back(tdir);
    }
    if (std::filesystem::is_directory(tdir / "src")) opts.include_dirs.push_back(tdir / "src");

    if (cdb_arg.has_value()) {
        CdbFlags cdb;
        std::string cerr;
        if (!load_cdb_flags(*cdb_arg, std::nullopt, cdb, cerr)) {
            std::cerr << "error: " << cerr << "\n";
            return 2;
        }
        if (cdb.std_ver.has_value()) opts.std_ver = *cdb.std_ver;
        for (const auto& i_dir : cdb.includes) opts.include_dirs.emplace_back(i_dir);
        for (const auto& d : cdb.defines) opts.defines.push_back(d);
    }

    std::filesystem::path hdr(header_arg);
    if (!hdr.is_absolute()) {
        if (opts.header_root.has_value() && std::filesystem::is_regular_file(*opts.header_root / hdr)) {
            hdr = *opts.header_root / hdr;
        } else if (std::filesystem::is_regular_file(tdir / hdr)) {
            hdr = tdir / hdr;
        }
    }
    if (!std::filesystem::is_regular_file(hdr)) {
        std::cerr << "error: header not found: " << header_arg << "\n";
        return 2;
    }

    const auto rep = run_what_if_drop(hdr, drop_patterns, opts);
    if (json_out.has_value()) {
        const std::string raw = write_what_if_drop_json(rep, true);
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
        std::cout << format_what_if_drop_report(rep, markdown);
    }
    return 0;
}

}  // namespace bssan::cli
