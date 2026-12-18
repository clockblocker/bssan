#include "cli_commands.hpp"

#include "bssan/analysis/elf_diff.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/string_utils.hpp"
#include "bssan/io/object_json.hpp"
#include "bssan/llvm/object_inspector.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace bssan::cli {

int run_elf_diff_cmd(const std::vector<std::string>& args) {
    std::string before_arg, after_arg;
    std::size_t top_n = 15;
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
                "Usage: bssan elf-diff <before.o> <after.o> [options]\n\n"
                "Options:\n"
                "  --top N          Rows in top-N diff tables (default: 15)\n"
                "  --json PATH|-    Write JSON diff to PATH or '-' for stdout\n"
                "  --markdown       Emit Markdown tables\n"
                "  --no-color       Accepted for CLI compatibility\n";
            return 0;
        } else if (a == "--top") {
            top_n = static_cast<std::size_t>(std::stoul(next("--top")));
        } else if (a == "--json") {
            json_out = next("--json");
        } else if (a == "--markdown") {
            markdown = true;
        } else if (a == "--no-color") {
            // accepted
        } else if (a == "--clang" || a == "--cxx" || a == "--compiler") {
            (void)next(a.c_str());  // native uses in-process LLVMObject + LLVMDemangle
        } else if (a.starts_with("-")) {
            std::cerr << "error: unknown option: " << a << "\n";
            return 2;
        } else if (before_arg.empty()) {
            before_arg = a;
        } else if (after_arg.empty()) {
            after_arg = a;
        } else {
            std::cerr << "error: unexpected positional argument: " << a << "\n";
            return 2;
        }
    }

    if (before_arg.empty() || after_arg.empty()) {
        std::cerr << "error: elf-diff requires <before.o> <after.o>\n";
        return 2;
    }

    const auto b_raw = inspect_object_file_llvm(before_arg);
    if (!b_raw.ok) {
        std::cerr << "error: " << b_raw.error << "\n";
        return 2;
    }
    const auto a_raw = inspect_object_file_llvm(after_arg);
    if (!a_raw.ok) {
        std::cerr << "error: " << a_raw.error << "\n";
        return 2;
    }

    const auto rep = compute_elf_diff(b_raw, a_raw, top_n);
    if (json_out.has_value()) {
        const std::string raw = write_elf_diff_report_json(rep, true);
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
        std::cout << format_elf_diff_report(rep, markdown);
    }
    return 0;
}

int run_inspect_obj_cmd(const std::vector<std::string>& args) {
    std::string obj_arg;
    std::size_t top_n = 8;
    bool all_families = false;
    std::optional<std::string> json_out;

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
                "Usage: bssan inspect-obj <file.o> [options]\n\n"
                "Options:\n"
                "  --top N          Rows per table (default: 8)\n"
                "  --all-families   Emit all code symbol families without truncation\n"
                "  --json PATH|-    Write JSON summary to PATH or '-' for stdout\n";
            return 0;
        } else if (a == "--top") {
            top_n = static_cast<std::size_t>(std::stoul(next("--top")));
        } else if (a == "--all-families") {
            all_families = true;
        } else if (a == "--json") {
            json_out = next("--json");
        } else if (a.starts_with("-")) {
            std::cerr << "error: unknown option: " << a << "\n";
            return 2;
        } else if (obj_arg.empty()) {
            obj_arg = a;
        } else {
            std::cerr << "error: unexpected positional argument: " << a << "\n";
            return 2;
        }
    }

    if (obj_arg.empty()) {
        std::cerr << "error: inspect-obj requires <file.o>\n";
        return 2;
    }

    const auto raw = inspect_object_file_llvm(obj_arg);
    if (!raw.ok) {
        std::cerr << "error: " << raw.error << "\n";
        return 2;
    }
    const auto summary = summarize_object_inspection(raw, top_n, all_families);
    if (json_out.has_value()) {
        const std::string out = write_object_summary_json(summary, true);
        if (*json_out == "-") {
            std::cout << out;
        } else {
            std::string err;
            if (!write_string_to_file(*json_out, out, err)) {
                std::cerr << "error: " << err << "\n";
                return 2;
            }
        }
    }
    if (!json_out.has_value() || *json_out != "-") {
        std::cout << format_object_summary_report(obj_arg, summary);
    }
    return 0;
}

}  // namespace bssan::cli
