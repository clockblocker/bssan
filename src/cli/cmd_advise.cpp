#include "cli_commands.hpp"

#include "bssan/analysis/recommend.hpp"
#include "bssan/analysis/runtime_profile.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/string_utils.hpp"
#include "bssan/io/report_json.hpp"

#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace bssan::cli {

int run_advise_cmd(const std::vector<std::string>& args) {
    std::vector<std::string> inputs;
    std::optional<std::string> runtime_profile_path;
    RecommendOptions opts;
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
                "Usage: bssan advise <report1.json> [report2.json ...] [options]\n\n"
                "Options:\n"
                "  --base LABEL      Baseline variant label for matrix inputs\n"
                "  --cand LABEL      Candidate variant label for matrix inputs\n"
                "  --compiler COMP   Compiler column for matrix inputs\n"
                "  --top N                  Maximum recommendations to emit (default: 10)\n"
                "  --runtime-profile PATH   Folded/perf runtime profile to prioritize cold extraction & protect hot paths\n"
                "  --hot-pct F              Hot-path sample threshold % (default: 5.0)\n"
                "  --cold-pct F             Cold-path sample threshold % (default: 0.5)\n"
                "  --json PATH|-            Write JSON report to PATH or '-' for stdout\n"
                "  --markdown        Emit Markdown recommendations\n";
            return 0;
        } else if (a == "--base") {
            opts.base_variant = next("--base");
        } else if (a == "--cand") {
            opts.cand_variant = next("--cand");
        } else if (a == "--compiler") {
            opts.compiler = next("--compiler");
        } else if (a == "--top") {
            opts.top_n = std::stoi(next("--top"));
        } else if (a == "--runtime-profile") {
            runtime_profile_path = next("--runtime-profile");
        } else if (a == "--hot-pct") {
            opts.hot_threshold_pct = std::stod(next("--hot-pct"));
        } else if (a == "--cold-pct") {
            opts.cold_threshold_pct = std::stod(next("--cold-pct"));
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
            inputs.push_back(a);
        }
    }

    if (inputs.empty()) {
        std::cerr << "error: advise requires one or more saved BSSan JSON files\n";
        return 2;
    }

    std::vector<ParsedArtifact> loaded;
    loaded.reserve(inputs.size());
    for (const auto& p : inputs) {
        ReportError err;
        auto art = load_bssan_artifact_file(p, err);
        if (!art.has_value()) {
            std::cerr << "error: " << err.message << "\n";
            return 2;
        }
        loaded.push_back(std::move(*art));
    }

    if (runtime_profile_path.has_value()) {
        std::string rtext, rerr;
        if (!read_file_to_string(*runtime_profile_path, rtext, rerr)) {
            std::cerr << "error: failed to read --runtime-profile " << *runtime_profile_path << ": " << rerr << "\n";
            return 2;
        }
        opts.runtime_profile = parse_runtime_profile(rtext, *runtime_profile_path);
    }

    const auto rep = generate_recommendations(loaded, nullptr, opts);
    if (json_out.has_value()) {
        const std::string raw = write_advise_report_json(rep, true);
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
        std::cout << format_recommendations_report(rep, markdown);
    }
    return 0;
}

}  // namespace bssan::cli
