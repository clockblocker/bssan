#include "cli_commands.hpp"

#include "bssan/analysis/link_audit.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/io/link_json.hpp"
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

int run_link_audit_cmd(const std::vector<std::string>& args) {
    std::vector<std::filesystem::path> input_paths;
    std::optional<std::filesystem::path> binary_path;
    std::optional<std::filesystem::path> time_trace_path;
    std::optional<std::filesystem::path> map_path;
    std::optional<std::filesystem::path> why_extract_path;
    std::optional<std::filesystem::path> gc_log_path;
    std::optional<std::filesystem::path> icf_log_path;
    std::optional<std::filesystem::path> cref_path;
    std::optional<std::string> json_out;
    int top_n = 30;
    int64_t min_bytes = 1;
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
                "Usage: bssan link-audit [obj_or_archive.o|.a ...] [options]\n\n"
                "Inspect static archives (.a), object files (.o), linked binaries, and LLD\n"
                "diagnostics (--time-trace, -Map, --why-extract, --print-gc-sections,\n"
                "--print-icf-sections, --cref) to distinguish emitted bytes from linked bytes.\n\n"
                "Options:\n"
                "  --binary <exe|so>       Final linked binary for surviving-symbol cross-check\n"
                "  --time-trace <json>     LLD --time-trace JSON output\n"
                "  --map <file>            LLD -Map=<file> output\n"
                "  --why-extract <file>    LLD --why-extract=<file> output\n"
                "  --gc-log <file>         Stderr log containing --print-gc-sections output\n"
                "  --icf-log <file>        Stderr log containing --print-icf-sections output\n"
                "  --lld-log <file>        Combined LLD stderr log (parsed for GC + ICF + cref)\n"
                "  --cref <file>           LLD --cref cross-reference output\n"
                "  --top <N>               Max symbols / phases to report (default: 30)\n"
                "  --min-bytes <B>         Minimum symbol size in bytes (default: 1)\n"
                "  --markdown              Render Markdown table\n"
                "  --json <path|->         Write machine-readable JSON ('-' for stdout)\n";
            return 0;
        } else if (a == "--binary") {
            binary_path = next("--binary");
        } else if (a == "--time-trace") {
            time_trace_path = next("--time-trace");
        } else if (a == "--map") {
            map_path = next("--map");
        } else if (a == "--why-extract") {
            why_extract_path = next("--why-extract");
        } else if (a == "--gc-log") {
            gc_log_path = next("--gc-log");
        } else if (a == "--icf-log") {
            icf_log_path = next("--icf-log");
        } else if (a == "--lld-log") {
            auto p = std::filesystem::path(next("--lld-log"));
            if (!gc_log_path.has_value()) gc_log_path = p;
            if (!icf_log_path.has_value()) icf_log_path = p;
            if (!cref_path.has_value()) cref_path = p;
        } else if (a == "--cref") {
            cref_path = next("--cref");
        } else if (a == "--top") {
            top_n = std::stoi(next("--top"));
        } else if (a == "--min-bytes") {
            min_bytes = std::stoll(next("--min-bytes"));
        } else if (a == "--markdown") {
            markdown = true;
        } else if (a == "--json") {
            json_out = next("--json");
        } else if (a == "--no-color") {
            // accepted
        } else if (!a.empty() && a[0] != '-') {
            input_paths.emplace_back(a);
        } else {
            std::cerr << "error: unknown option: " << a << "\n";
            return 2;
        }
    }

    LinkAuditInputs in;
    in.top_n = top_n;
    in.min_bytes = min_bytes;

    for (const auto& p : input_paths) {
        auto insps = inspect_object_or_archive_llvm(p);
        for (auto& insp : insps) in.input_objects.push_back(std::move(insp));
    }
    if (binary_path.has_value()) {
        in.linked_binary = inspect_object_file_llvm(*binary_path);
    }

    auto dem = [](std::string_view s) { return demangle_symbol(s); };
    std::string text, err;
    if (time_trace_path.has_value()) {
        RawTraceDocument doc = parse_raw_trace_json_file(*time_trace_path);
        if (!doc.ok) {
            std::cerr << "error: failed to parse --time-trace " << *time_trace_path << ": " << doc.error << "\n";
            return 2;
        }
        in.link_time = analyze_lld_time_trace(doc, time_trace_path->string(), top_n);
    }
    if (why_extract_path.has_value()) {
        if (!read_file_to_string(*why_extract_path, text, err)) {
            std::cerr << "error: failed to read --why-extract: " << err << "\n";
            return 2;
        }
        in.why_extract = parse_lld_why_extract(text, dem);
    }
    if (gc_log_path.has_value()) {
        if (!read_file_to_string(*gc_log_path, text, err)) {
            std::cerr << "error: failed to read --gc-log: " << err << "\n";
            return 2;
        }
        in.gc_sections = parse_lld_gc_sections(text);
    }
    if (icf_log_path.has_value()) {
        if (!read_file_to_string(*icf_log_path, text, err)) {
            std::cerr << "error: failed to read --icf-log: " << err << "\n";
            return 2;
        }
        in.icf_groups = parse_lld_icf_sections(text);
    }
    if (map_path.has_value()) {
        if (!read_file_to_string(*map_path, text, err)) {
            std::cerr << "error: failed to read --map: " << err << "\n";
            return 2;
        }
        in.map_entries = parse_lld_map(text);
    }
    if (cref_path.has_value()) {
        if (!read_file_to_string(*cref_path, text, err)) {
            std::cerr << "error: failed to read --cref: " << err << "\n";
            return 2;
        }
        in.cref = parse_lld_cref(text, dem);
    }

    auto rep = analyze_link_audit(in);
    if (json_out.has_value()) {
        const std::string js = write_link_audit_report_json(rep, true);
        if (*json_out == "-") {
            std::cout << js << "\n";
        } else {
            if (!write_string_to_file(*json_out, js + "\n", err)) {
                std::cerr << "error: failed to write " << *json_out << ": " << err << "\n";
                return 2;
            }
            std::cout << format_link_audit_report(rep, markdown, top_n);
        }
    } else {
        std::cout << format_link_audit_report(rep, markdown, top_n);
    }

    return rep.ok ? 0 : 2;
}

}  // namespace bssan::cli
