#include "cli_commands.hpp"

#include "bssan/analysis/statistics.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/string_utils.hpp"
#include "bssan/io/stats_json.hpp"

#include <cstdlib>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace bssan::cli {

namespace {

std::vector<double> parse_csv_doubles(const std::string& s) {
    std::vector<double> out;
    std::stringstream ss(s);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        std::string t = trim(tok);
        if (!t.empty()) out.push_back(std::stod(t));
    }
    return out;
}

}  // namespace

int run_stats_cmd(const std::vector<std::string>& args) {
    std::vector<std::string> matrix_files;
    std::optional<std::string> base_variant;
    std::optional<std::string> cand_variant;
    std::optional<std::string> compiler;
    std::optional<std::string> json_out;
    std::optional<std::string> base_samples_csv;
    std::optional<std::string> cand_samples_csv;
    bool paired = false;
    StatThresholds th;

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
                "Usage:\n"
                "  bssan stats <matrix1.json> [matrix2.json ...] [options]\n"
                "  bssan stats --base-samples a,b,c --cand-samples x,y,z [--paired]\n\n"
                "Options:\n"
                "  --base LABEL         Baseline variant label\n"
                "  --cand LABEL         Candidate variant label\n"
                "  --compiler COMP      Compiler key (e.g. clang++:-O2)\n"
                "  --min-samples N      Minimum samples for high-confidence timing (default: 5)\n"
                "  --alpha F            Significance level alpha (default: 0.05)\n"
                "  --json PATH|-        Write JSON output to PATH or '-' for stdout\n";
            return 0;
        } else if (a == "--base") {
            base_variant = next("--base");
        } else if (a == "--cand") {
            cand_variant = next("--cand");
        } else if (a == "--compiler") {
            compiler = next("--compiler");
        } else if (a == "--min-samples") {
            th.min_samples = std::stoi(next("--min-samples"));
        } else if (a == "--alpha") {
            th.alpha = std::stod(next("--alpha"));
        } else if (a == "--base-samples") {
            base_samples_csv = next("--base-samples");
        } else if (a == "--cand-samples") {
            cand_samples_csv = next("--cand-samples");
        } else if (a == "--paired") {
            paired = true;
        } else if (a == "--json") {
            json_out = next("--json");
        } else if (a.starts_with("-")) {
            std::cerr << "error: unknown option: " << a << "\n";
            return 2;
        } else {
            matrix_files.push_back(a);
        }
    }

    if (base_samples_csv.has_value() || cand_samples_csv.has_value()) {
        if (!base_samples_csv.has_value() || !cand_samples_csv.has_value()) {
            std::cerr << "error: both --base-samples and --cand-samples are required\n";
            return 2;
        }
        const auto b = parse_csv_doubles(*base_samples_csv);
        const auto c = parse_csv_doubles(*cand_samples_csv);
        const auto comp = compare_stochastic_samples(b, c, "wall_s", "s", paired, th);
        const std::string raw = write_stochastic_comparison_json(comp, true);
        if (json_out.has_value() && *json_out != "-") {
            std::string err;
            if (!write_string_to_file(*json_out, raw, err)) {
                std::cerr << "error: " << err << "\n";
                return 2;
            }
        } else {
            std::cout << raw;
        }
        return 0;
    }

    if (matrix_files.empty()) {
        std::cerr << "error: stats requires 1..N matrix JSON paths (or --base-samples/--cand-samples)\n";
        return 2;
    }

    std::vector<MatrixReport> reports;
    reports.reserve(matrix_files.size());
    for (const auto& mf : matrix_files) {
        MatrixReport rep;
        std::string err;
        if (!read_matrix_report_json_file(mf, rep, err)) {
            std::cerr << "error: failed to read " << mf << ": " << err << "\n";
            return 2;
        }
        reports.push_back(std::move(rep));
    }

    const auto conf = analyze_matrix_confidence(reports, base_variant, cand_variant, compiler, th);
    if (json_out.has_value()) {
        const std::string raw = write_matrix_confidence_json(conf, true);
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
        std::cout << format_matrix_confidence_report(conf);
    }
    return conf.comparable ? 0 : 2;
}

}  // namespace bssan::cli
