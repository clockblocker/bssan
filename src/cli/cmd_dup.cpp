#include "cli_commands.hpp"

#include "bssan/analysis/duplication.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/string_utils.hpp"
#include "bssan/io/dup_json.hpp"
#include "bssan/llvm/object_inspector.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace bssan::cli {

namespace {

std::string fmt_dup_text(const DupReport& rep, bool markdown) {
    std::ostringstream out;
    const auto& s = rep.summary;
    const auto& rcw = s.repeated_compile_work;
    if (markdown) {
        out << "## BSSan Cross-TU Template Duplication\n\n"
            << "- **Objects inspected**: " << s.object_count << " (unavailable: "
            << s.unavailable_count << ") | **Total emitted**: "
            << fmt_kb(s.total_emitted_symbol_bytes) << "\n"
            << "- **COMDAT/weak redundant compile work** *(linker-folded, ~0 B linked binary saving)*: "
            << fmt_kb(rcw.comdat_weak_redundant_bytes) << "\n"
            << "- **STB_LOCAL cross-TU duplicates** *(not COMDAT-folded)*: "
            << fmt_kb(rcw.local_duplicate_bytes) << "\n"
            << "- **Multi-spec template family unique footprint**: "
            << fmt_kb(s.final_binary_impact.multi_specialization_family_unique_bytes) << "\n\n";
        if (!rep.repeated_specializations.empty()) {
            out << "### Top Exact Repeated Specializations\n"
                << "| Redundant | Total | TUs | COMDAT | Symbol |\n"
                << "| ---: | ---: | ---: | --- | --- |\n";
            for (const auto& r : rep.repeated_specializations) {
                out << "| " << fmt_kb(r.redundant_compile_bytes) << " | "
                    << fmt_kb(r.total_emitted_bytes) << " | " << r.tu_count << " | `"
                    << r.comdat_status << "` | `" << shorten(r.demangled_name, 72) << "` |\n";
            }
            out << "\n";
        }
        return out.str();
    }

    out << "=== BSSan Cross-TU Template Duplication (LLVM in-process) ===\n"
        << "  Objects      : " << s.object_count << " inspected, "
        << s.unavailable_count << " unavailable | total symbols="
        << fmt_kb(s.total_emitted_symbol_bytes) << "\n"
        << "  Compile Red. : " << fmt_kb(rcw.comdat_weak_redundant_bytes)
        << " COMDAT/weak (linker-folded -> ~0 B binary saving) | "
        << fmt_kb(rcw.local_duplicate_bytes) << " LOCAL dup\n"
        << "  Family Uniq. : " << fmt_kb(s.final_binary_impact.multi_specialization_family_unique_bytes)
        << " across " << rep.repeated_families.size() << " top families\n";

    if (!rep.repeated_specializations.empty()) {
        out << "\nTop Exact Repeated Specializations:\n";
        for (const auto& r : rep.repeated_specializations) {
            char line[256];
            std::snprintf(line, sizeof(line),
                          "  %9s red (%9s tot)  %3lld TUs  [%-10s]  %s%s\n",
                          fmt_kb(r.redundant_compile_bytes).c_str(),
                          fmt_kb(r.total_emitted_bytes).c_str(),
                          static_cast<long long>(r.tu_count),
                          r.comdat_status.c_str(),
                          shorten(r.demangled_name, 72).c_str(),
                          r.size_mismatch ? " [SIZE MISMATCH]" : "");
            out << line;
        }
    }
    if (!rep.repeated_families.empty()) {
        out << "\nTop Template Families (Compile Redundancy vs Post-COMDAT Footprint):\n";
        for (const auto& f : rep.repeated_families) {
            char line[256];
            std::snprintf(line, sizeof(line),
                          "  %9s red | %9s uniq | %3lld TUs | %4lld specs (%lldx)  %s\n",
                          fmt_kb(f.redundant_compile_bytes).c_str(),
                          fmt_kb(f.unique_specialization_bytes).c_str(),
                          static_cast<long long>(f.tu_count),
                          static_cast<long long>(f.distinct_specializations),
                          static_cast<long long>(f.total_instances),
                          shorten(f.family, 68).c_str());
            out << line;
        }
    }
    if (!rep.ambiguous_matches.local_name_collisions.empty()) {
        out << "\nLocal (Non-COMDAT) Cross-TU Duplicates ("
            << rep.ambiguous_matches.total_local_name_collisions << "):\n";
        for (std::size_t i = 0; i < rep.ambiguous_matches.local_name_collisions.size() && i < 5;
             ++i) {
            const auto& lc = rep.ambiguous_matches.local_name_collisions[i];
            char line[256];
            std::snprintf(line, sizeof(line), "  %9s dup  %3lld TUs  %s%s\n",
                          fmt_kb(lc.redundant_compile_bytes).c_str(),
                          static_cast<long long>(lc.tu_count),
                          shorten(lc.demangled_name, 72).c_str(),
                          lc.ambiguous_identity ? " [ambiguous]" : "");
            out << line;
        }
    }
    if (!rep.unavailable_objects.empty()) {
        out << "\nUnavailable Objects (" << rep.unavailable_objects.size() << "):\n";
        for (std::size_t i = 0; i < rep.unavailable_objects.size() && i < 5; ++i) {
            const auto& u = rep.unavailable_objects[i];
            out << "  ! " << u.object << ": " << u.reason << " (" << u.detail << ")\n";
        }
    }
    out << "\n";
    return out.str();
}

}  // namespace

int run_dup_cmd(const std::vector<std::string>& args) {
    std::vector<std::filesystem::path> inputs;
    std::vector<std::string> input_labels;
    std::optional<std::filesystem::path> linked_binary;
    std::optional<std::string> json_out;
    DupOptions opts;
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
                "Usage: bssan dup <obj_or_dir>... [options]\n\n"
                "Options:\n"
                "  --binary PATH             Linked binary/shared lib to cross-check surviving sizes\n"
                "  --top N                   Top N repeated specializations and families (default: 20)\n"
                "  --min-tus N               Minimum distinct .o files (default: 2)\n"
                "  --min-bytes N             Minimum total emitted bytes (default: 1)\n"
                "  --rank-by KEY             redundant (default) | total | unique\n"
                "  --only-templates          Restrict to demangled symbols containing '<'\n"
                "  --include-compiler-labels Include .L* and __clang_call_terminate labels\n"
                "  --exclude GLOB            Glob pattern of .o paths to exclude (repeatable)\n"
                "  --json PATH|-             Write JSON report to PATH or '-' for stdout\n"
                "  --markdown                Emit Markdown tables\n";
            return 0;
        } else if (a == "--binary") {
            linked_binary = next("--binary");
        } else if (a == "--top") {
            opts.top_n = static_cast<std::size_t>(std::stoul(next("--top")));
        } else if (a == "--min-tus") {
            opts.min_tu_count = std::stoll(next("--min-tus"));
        } else if (a == "--min-bytes") {
            opts.min_bytes = std::stoll(next("--min-bytes"));
        } else if (a == "--rank-by") {
            opts.rank_by = next("--rank-by");
        } else if (a == "--only-templates") {
            opts.only_templates = true;
        } else if (a == "--include-compiler-labels") {
            opts.include_compiler_labels = true;
        } else if (a == "--exclude") {
            opts.exclude_globs.push_back(next("--exclude"));
        } else if (a == "--clang" || a == "--cxx" || a == "--timeout") {
            (void)next(a.c_str());  // accepted for CLI parity; native uses LLVM in-process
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
            inputs.emplace_back(a);
            input_labels.push_back(a);
        }
    }

    if (inputs.empty()) {
        std::cerr << "error: dup requires at least one .o file or build directory\n";
        return 2;
    }

    const auto obj_paths = discover_object_files(inputs, opts.exclude_globs);
    if (obj_paths.empty()) {
        std::cerr << "error: no object files found in supplied inputs\n";
        return 2;
    }

    std::vector<RawObjectInspection> inspections;
    inspections.reserve(obj_paths.size());
    for (const auto& p : obj_paths) {
        auto expanded = inspect_object_or_archive_llvm(p);
        for (auto& item : expanded) inspections.push_back(std::move(item));
    }

    std::optional<RawObjectInspection> linked_insp;
    if (linked_binary.has_value()) {
        linked_insp = inspect_object_file_llvm(*linked_binary);
    }

    const auto rep = analyze_cross_tu_duplication(input_labels, inspections, linked_insp, opts);
    if (json_out.has_value()) {
        const std::string raw = write_dup_report_json(rep, true);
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
        std::cout << fmt_dup_text(rep, markdown);
    }
    return 0;
}

}  // namespace bssan::cli
