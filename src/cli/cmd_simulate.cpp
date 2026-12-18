#include "cli_commands.hpp"

#include "bssan/analysis/simulate.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/io/simulate_json.hpp"

#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace bssan::cli {

int run_simulate_cmd(const std::vector<std::string>& args) {
    std::string build_dir;
    SimulateOptions opts;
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
                "Usage: bssan simulate <build_dir> [options]\n\n"
                "Simulate Ninja critical paths and architectural what-if scenarios (TU splits,\n"
                "PCH introduction, header extraction). All predictions are labeled\n"
                "`evidence_kind: estimated_simulation` and can be validated with --validate-against.\n\n"
                "Options:\n"
                "  -j, --jobs N                 Parallelism for DAG simulation (default: auto)\n"
                "  --split-tu TARGET:K[:OVH_MS] Model splitting TARGET into K shards (default ovh=200ms)\n"
                "  --pch BUILD_MS:SAVE_MS       Model shared PCH build cost & per-TU parse savings\n"
                "  --extract-header HDR:SAVE_MS Model decoupling HDR from dependent TUs\n"
                "  --validate-against DIR       Compare predicted wall time against measured Ninja build\n"
                "  --ninja BIN                  Ninja executable (default: ninja)\n"
                "  --markdown                   Render Markdown table\n"
                "  --json PATH|-                Write JSON output\n";
            return 0;
        } else if (a == "-j" || a == "--jobs") {
            opts.parallelism_j = std::stoi(next(a.c_str()));
        } else if (a.starts_with("-j") && a.size() > 2) {
            opts.parallelism_j = std::stoi(a.substr(2));
        } else if (a == "--split-tu") {
            std::string raw = next("--split-tu");
            SplitTuScenarioSpec sp;
            auto c1 = raw.find(':');
            if (c1 == std::string::npos) {
                sp.target_match = raw;
            } else {
                sp.target_match = raw.substr(0, c1);
                auto c2 = raw.find(':', c1 + 1);
                if (c2 == std::string::npos) {
                    sp.shards_k = std::stoi(raw.substr(c1 + 1));
                } else {
                    sp.shards_k = std::stoi(raw.substr(c1 + 1, c2 - c1 - 1));
                    sp.parse_overhead_ms = std::stod(raw.substr(c2 + 1));
                }
            }
            opts.split_specs.push_back(std::move(sp));
        } else if (a == "--pch") {
            std::string raw = next("--pch");
            PchScenarioSpec ps;
            auto c = raw.find(':');
            if (c == std::string::npos) {
                ps.pch_build_ms = std::stod(raw);
            } else {
                ps.pch_build_ms = std::stod(raw.substr(0, c));
                ps.per_tu_savings_ms = std::stod(raw.substr(c + 1));
            }
            opts.pch_spec = ps;
        } else if (a == "--extract-header") {
            std::string raw = next("--extract-header");
            HeaderExtractScenarioSpec hs;
            auto c = raw.rfind(':');
            if (c == std::string::npos) {
                hs.header_path = raw;
            } else {
                hs.header_path = raw.substr(0, c);
                hs.per_tu_savings_ms = std::stod(raw.substr(c + 1));
            }
            opts.header_extract_spec = hs;
        } else if (a == "--validate-against") {
            opts.validate_against_build_dir = next("--validate-against");
        } else if (a == "--ninja") {
            opts.ninja_bin = next("--ninja");
        } else if (a == "--markdown") {
            markdown = true;
        } else if (a == "--json") {
            json_out = next("--json");
        } else if (a == "--no-color") {
            // accepted
        } else if (!a.empty() && a[0] != '-' && build_dir.empty()) {
            build_dir = a;
        } else {
            std::cerr << "error: unknown option: " << a << "\n";
            return 2;
        }
    }

    if (build_dir.empty()) {
        std::cerr << "error: `bssan simulate` requires <build_dir>\n";
        return 2;
    }

    auto rep = analyze_ninja_simulation(build_dir, opts);
    if (json_out.has_value()) {
        const std::string js = write_simulate_report_json(rep, true);
        if (*json_out == "-") {
            std::cout << js;
        } else {
            std::string err;
            if (!write_string_to_file(*json_out, js, err)) {
                std::cerr << "error: " << err << "\n";
                return 2;
            }
            if (rep.ok) std::cout << format_simulate_report(rep, markdown);
        }
    } else {
        std::cout << format_simulate_report(rep, markdown);
    }
    return rep.ok ? 0 : 2;
}

}  // namespace bssan::cli
