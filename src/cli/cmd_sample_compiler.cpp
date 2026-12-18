#include "cli_commands.hpp"

#include "bssan/analysis/compiler_sampler.hpp"
#include "bssan/analysis/runtime_profile.hpp"
#include "bssan/analysis/trace_analyzer.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/io/compiler_sample_json.hpp"
#include "bssan/io/trace_json.hpp"
#include "bssan/llvm/demangler.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace bssan::cli {

int run_sample_compiler_cmd(const std::vector<std::string>& args) {
    std::optional<std::filesystem::path> profile_path;
    std::optional<std::filesystem::path> trace_path;
    std::string compiler_label = "compiler";
    std::vector<std::string> live_cmd;
    int freq_hz = 999;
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
        if (a == "--") {
            for (std::size_t j = i + 1; j < args.size(); ++j) live_cmd.push_back(args[j]);
            break;
        }
        if (a == "-h" || a == "--help") {
            std::cout <<
                "Usage:\n"
                "  bssan sample-compiler --profile <folded|perf_script> [--trace <trace.json>] [--json PATH|-]\n"
                "  bssan sample-compiler [--trace <trace.json>] -- clang++ -std=c++20 -O2 -c tu.cpp -o /tmp/out.o\n\n"
                "Out-of-band diagnostic sampling of Clang/GCC compiler internals (overload resolution,\n"
                "name mangling, AST allocation, debug info, codegen/regalloc). Strictly diagnostic_only\n"
                "and never executed inside timed benchmark loops.\n";
            return 0;
        } else if (a == "--profile") {
            profile_path = next("--profile");
        } else if (a == "--trace") {
            trace_path = next("--trace");
        } else if (a == "--compiler") {
            compiler_label = next("--compiler");
        } else if (a == "-F" || a == "--freq") {
            freq_hz = std::stoi(next(a.c_str()));
        } else if (a == "--markdown") {
            markdown = true;
        } else if (a == "--json") {
            json_out = next("--json");
        } else if (a == "--no-color") {
            // accepted
        } else {
            std::cerr << "error: unknown option: " << a << " (pass compiler command after `--`)\n";
            return 2;
        }
    }

    std::optional<TraceAnalysis> trace_opt;
    if (trace_path.has_value()) {
        auto doc = parse_raw_trace_json_file(*trace_path);
        if (doc.ok) {
            TraceAnalyzeOptions topts;
            trace_opt = analyze_raw_trace(doc, topts, &demangle_symbol);
        }
    }

    CompilerSampleReport rep;
    if (profile_path.has_value()) {
        std::string txt, err;
        if (!read_file_to_string(*profile_path, txt, err)) {
            std::cerr << "error: failed to read --profile: " << err << "\n";
            return 2;
        }
        auto prof = parse_runtime_profile(txt, profile_path->string());
        rep = analyze_compiler_sample_profile(prof, trace_opt ? &(*trace_opt) : nullptr,
                                              compiler_label, profile_path->string());
    } else if (!live_cmd.empty()) {
        rep = run_out_of_band_compiler_sample(live_cmd, std::nullopt,
                                              trace_opt ? &(*trace_opt) : nullptr, freq_hz);
    } else {
        std::cerr << "error: provide --profile <file> or a compiler command after `--`\n";
        return 2;
    }

    if (json_out.has_value()) {
        const std::string js = write_compiler_sample_report_json(rep, true);
        if (*json_out == "-") {
            std::cout << js;
        } else {
            std::string err;
            if (!write_string_to_file(*json_out, js, err)) {
                std::cerr << "error: " << err << "\n";
                return 2;
            }
            std::cout << format_compiler_sample_report(rep, markdown);
        }
    } else {
        std::cout << format_compiler_sample_report(rep, markdown);
    }
    return 0;
}

}  // namespace bssan::cli
