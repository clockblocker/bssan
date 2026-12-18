#include "cli_commands.hpp"

#include "bssan/analysis/matrix_runner.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/string_utils.hpp"
#include "bssan/io/matrix_json.hpp"
#include "bssan/io/trace_json.hpp"
#include "bssan/llvm/object_inspector.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace bssan::cli {

int run_matrix_cmd(const std::vector<std::string>& args) {
    MatrixRunOptions opts;
    std::vector<std::string> raw_refs;
    std::vector<std::string> raw_only;
    std::vector<std::string> raw_tus;
    std::string compilers_str = "clang++:-O2,g++:-O2";
    std::string suite_str = "minimal,medium,wide64";
    std::optional<std::string> merge_path;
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
                "Usage: bssan matrix --refs a=ref,b=ref [options]\n\n"
                "Multi-variant x multi-compiler x multi-TU single-threaded (-j1) benchmark matrix.\n"
                "Supports --rounds N (interleaved ABBA), --strip-tool, {ref} expansion, ABSENT TUs,\n"
                "-fsyntax-only preflight, atomic per-row checkpointing, and --merge/--only.\n";
            return 0;
        } else if (a == "--refs") {
            raw_refs.push_back(next("--refs"));
        } else if (a.starts_with("--refs=")) {
            raw_refs.push_back(a.substr(7));
        } else if (a == "--only") {
            raw_only.push_back(next("--only"));
        } else if (a.starts_with("--only=")) {
            raw_only.push_back(a.substr(7));
        } else if (a == "--merge") {
            merge_path = next("--merge");
        } else if (a.starts_with("--merge=")) {
            merge_path = a.substr(8);
        } else if (a == "--no-preflight") {
            opts.preflight = false;
        } else if (a == "--repo") {
            opts.repo_path = next("--repo");
        } else if (a.starts_with("--repo=")) {
            opts.repo_path = a.substr(7);
        } else if (a == "--suite") {
            suite_str = next("--suite");
        } else if (a.starts_with("--suite=")) {
            suite_str = a.substr(8);
        } else if (a == "--suite-kind") {
            opts.suite_kind = next("--suite-kind");
        } else if (a.starts_with("--suite-kind=")) {
            opts.suite_kind = a.substr(13);
        } else if (a == "--suite-header") {
            opts.suite_header = next("--suite-header");
        } else if (a.starts_with("--suite-header=")) {
            opts.suite_header = a.substr(15);
        } else if (a == "--tu") {
            raw_tus.push_back(next("--tu"));
        } else if (a.starts_with("--tu=")) {
            raw_tus.push_back(a.substr(5));
        } else if (a == "--compilers") {
            compilers_str = next("--compilers");
        } else if (a.starts_with("--compilers=")) {
            compilers_str = a.substr(12);
        } else if (a == "-I") {
            opts.extra_includes.push_back(next("-I"));
        } else if (a.starts_with("-I") && a.size() > 2) {
            opts.extra_includes.push_back(a.substr(2));
        } else if (a == "-D") {
            opts.defines.push_back(next("-D"));
        } else if (a.starts_with("-D") && a.size() > 2) {
            opts.defines.push_back(a.substr(2));
        } else if (a == "--std") {
            opts.std_ver = next("--std");
        } else if (a.starts_with("--std=")) {
            opts.std_ver = a.substr(6);
        } else if (a == "--preset") {
            opts.preset = next("--preset");
        } else if (a.starts_with("--preset=")) {
            opts.preset = a.substr(9);
        } else if (a == "--extra-flag") {
            opts.extra_flags.push_back(next("--extra-flag"));
        } else if (a.starts_with("--extra-flag=")) {
            opts.extra_flags.push_back(a.substr(13));
        } else if (a == "--tu-flag") {
            opts.tu_flags.push_back(next("--tu-flag"));
        } else if (a.starts_with("--tu-flag=")) {
            opts.tu_flags.push_back(a.substr(10));
        } else if (a == "--stats") {
            opts.collect_stats = true;
        } else if (a == "--no-stats") {
            opts.collect_stats = false;
        } else if (a == "--granularity" || a == "--trace-granularity") {
            opts.granularity_us = std::stoi(next(a.c_str()));
        } else if (a == "--timeout") {
            opts.timeout_s = std::stod(next("--timeout"));
        } else if (a.starts_with("--timeout=")) {
            opts.timeout_s = std::stod(a.substr(10));
        } else if (a == "--strip-tool") {
            opts.strip_tool = next("--strip-tool");
        } else if (a.starts_with("--strip-tool=")) {
            opts.strip_tool = a.substr(13);
        } else if (a == "--rounds") {
            opts.rounds = std::stoi(next("--rounds"));
        } else if (a.starts_with("--rounds=")) {
            opts.rounds = std::stoi(a.substr(9));
        } else if (a == "--keep-tmp") {
            opts.keep_tmp = true;
        } else if (a == "--markdown") {
            markdown = true;
        } else if (a == "--json") {
            json_out = next("--json");
        } else if (a.starts_with("--json=")) {
            json_out = a.substr(7);
        } else if (a == "-q" || a == "--quiet") {
            opts.progress = false;
        } else if (a == "--no-color") {
            // accepted
        } else {
            std::cerr << "error: unknown option: " << a << "\n";
            return 2;
        }
    }

    std::string err;
    if (!parse_ref_specs(raw_refs, opts.ref_specs, err) ||
        !parse_compiler_specs(compilers_str, opts.compiler_specs, err) ||
        !parse_suite_selection(suite_str, opts.suites, err) ||
        !parse_tu_specs(raw_tus, opts.custom_tus, err)) {
        std::cerr << "error: " << err << "\n";
        return 2;
    }

    for (const auto& item : raw_only) {
        std::size_t pos = 0;
        while (pos <= item.size()) {
            std::size_t comma = item.find(',', pos);
            if (comma == std::string::npos) comma = item.size();
            std::string tok = trim(std::string_view(item).substr(pos, comma - pos));
            if (!tok.empty()) opts.only_variants.insert(std::move(tok));
            if (comma == item.size()) break;
            pos = comma + 1;
        }
    }

    if (opts.suite_kind == "generic" && !opts.suites.empty() &&
        (!opts.suite_header.has_value() || trim(*opts.suite_header).empty())) {
        std::cerr << "error: --suite-kind generic with --suite requires --suite-header <hdr.hpp> "
                     "(or pass --tu <file.cpp> --suite none, or --suite-kind rfl)\n";
        return 2;
    }

    if (merge_path.has_value()) {
        MatrixFullReport existing;
        if (!read_matrix_full_report_file(*merge_path, existing, err)) {
            std::cerr << "error: failed to load --merge " << *merge_path << ": " << err << "\n";
            return 2;
        }
        opts.existing_report = std::move(existing);
    }

    CheckpointFn cp_fn;
    if (json_out.has_value() && *json_out != "-") {
        const std::filesystem::path cp_path(*json_out);
        cp_fn = [cp_path](const MatrixFullReport& cur) {
            std::string cerr;
            (void)write_matrix_checkpoint_atomic(cp_path, cur, cerr);
        };
    }

    auto rep = run_matrix_benchmark(opts, inspect_object_file_llvm, parse_raw_trace_json_file,
                                    cp_fn, err);
    if (!err.empty()) {
        std::cerr << "error: " << err << "\n";
        return 2;
    }

    if (json_out.has_value()) {
        if (*json_out == "-") {
            std::cout << write_matrix_full_report_json(rep, true);
        } else {
            if (!write_matrix_checkpoint_atomic(*json_out, rep, err)) {
                std::cerr << "error: " << err << "\n";
                return 2;
            }
        }
    }
    if (!json_out.has_value() || *json_out != "-") {
        std::cout << format_matrix_report(rep, markdown);
    }

    if (rep.preflight_failed) return 1;
    for (const auto& r : rep.rows) {
        if (!r.ok && r.status != "N/A" && r.status != "ABSENT") return 1;
    }
    return 0;
}

}  // namespace bssan::cli
