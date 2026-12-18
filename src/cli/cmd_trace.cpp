#include "cli_commands.hpp"

#include "bssan/analysis/attribution.hpp"
#include "bssan/analysis/elf_diff.hpp"
#include "bssan/analysis/opt_remarks.hpp"
#include "bssan/analysis/trace_analyzer.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/process.hpp"
#include "bssan/core/string_utils.hpp"
#include "bssan/io/cdb_json.hpp"
#include "bssan/io/trace_json.hpp"
#include "bssan/llvm/demangler.hpp"
#include "bssan/llvm/object_inspector.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <unistd.h>
#include <vector>

namespace bssan::cli {

namespace {

void print_trace_usage() {
    std::cout <<
        "Usage: bssan trace <trace.json | tu.cpp | -> [options]\n\n"
        "Options:\n"
        "  --vs PATH              Baseline .json trace for Before/After comparison\n"
        "  -p, --cdb DIR          Build dir or compile_commands.json for TU flags\n"
        "  --ladder               Run preset isolation ladder (default, debug-min, debug, asan)\n"
        "  --top N                Rows per table (default: 15)\n"
        "  --json PATH|-          Write full JSON report to PATH or '-' for stdout\n"
        "  --markdown             Emit Markdown summary\n"
        "  --clang PATH           Compiler for .cpp TU mode (default: clang++)\n"
        "  --std STD              C++ standard for .cpp TU mode (default: c++20)\n"
        "  --opt FLAG             Optimization flag for .cpp TU mode (default: -O2)\n"
        "  -I DIR                 Include directory (repeatable)\n"
        "  -D MACRO               Preprocessor define (repeatable)\n"
        "  --extra-flag FLAG      Extra compiler flag (repeatable)\n"
        "  --granularity US       -ftime-trace-granularity in microseconds (default: 10)\n"
        "  --timeout SEC          Per-command process-group timeout (default: 120)\n"
        "  --save-trace PATH      Keep generated -ftime-trace JSON at PATH\n"
        "  --opt-remarks PATH|auto Join LLVM -fsave-optimization-record .opt.yaml (use 'auto' in .cpp mode)\n"
        "  --object PATH          Optional .o object file to join ELF symbol bytes in trace.json mode\n"
        "  --no-color             Accepted for CLI compatibility\n";
}

TraceReport analyze_json_file(const std::filesystem::path& path,
                              std::size_t top_n,
                              bool all_families,
                              const std::optional<std::filesystem::path>& opt_remarks_path = std::nullopt,
                              const std::optional<std::filesystem::path>& object_path = std::nullopt) {
    std::error_code ec;
    const auto abs_path = std::filesystem::weakly_canonical(path, ec);
    const std::string input_str = ec ? path.string() : abs_path.string();

    RawTraceDocument doc = parse_raw_trace_json_file(path);
    TraceReport rep;
    rep.mode = "trace_json";
    rep.input = input_str;
    rep.label = path.filename().string();

    if (!doc.ok) {
        rep.ok = false;
        rep.error = doc.error;
        return rep;
    }

    TraceAnalyzeOptions opts;
    opts.top_n = top_n;
    opts.all_families = all_families;
    opts.display_roots = {std::filesystem::current_path()};

    rep.trace = analyze_raw_trace(doc, opts, &demangle_symbol);
    rep.ok = rep.trace.populated;
    if (!rep.ok) {
        rep.error = "Expected a Clang JSON trace with non-empty traceEvents: " + input_str;
        return rep;
    }
    RawObjectInspection raw_obj;
    const RawObjectInspection* obj_ptr = nullptr;
    if (object_path.has_value()) {
        raw_obj = inspect_object_file_llvm(*object_path);
        if (raw_obj.ok) {
            obj_ptr = &raw_obj;
            rep.object = summarize_object_inspection(raw_obj, std::min<std::size_t>(top_n, 10), all_families);
        }
    }
    if (opt_remarks_path.has_value()) {
        std::string ytext, yerr;
        if (!read_file_to_string(*opt_remarks_path, ytext, yerr)) {
            rep.ok = false;
            rep.error = "failed to read --opt-remarks " + opt_remarks_path->string() + ": " + yerr;
            return rep;
        }
        auto dem = [](std::string_view s) { return demangle_symbol(s); };
        auto recs = parse_opt_remarks_yaml(ytext, dem);
        rep.opt_remarks = analyze_and_join_opt_remarks(
            recs, opt_remarks_path->string(), &doc, obj_ptr, dem, static_cast<int>(std::max<std::size_t>(top_n, 25)));
    }
    rep.smells = analyze_pass3_smells(&rep.trace, obj_ptr ? &rep.object : nullptr, nullptr);
    return rep;
}

TraceReport compile_and_trace_tu(const std::filesystem::path& tu_path,
                                 const std::string& clang,
                                 const std::string& std_ver,
                                 const std::string& opt_flag,
                                 const std::vector<std::string>& includes,
                                 const std::vector<std::string>& defines,
                                 const std::vector<std::string>& extra_flags,
                                 int granularity,
                                 std::size_t top_n,
                                 bool all_families,
                                 double timeout_s,
                                 const std::optional<std::filesystem::path>& save_trace,
                                 const std::optional<std::string>& opt_remarks_arg = std::nullopt) {
    std::error_code ec;
    const auto tu_abs = std::filesystem::weakly_canonical(tu_path, ec);
    const auto tu_p = ec ? tu_path : tu_abs;

    std::vector<std::filesystem::path> roots;
    roots.push_back(tu_p.parent_path());
    roots.push_back(std::filesystem::current_path());

    // Isolated temp dir for .o and trace.json
    std::string tmpl = (std::filesystem::temp_directory_path() / "bssan-native-trace-XXXXXX").string();
    std::vector<char> tmpl_buf(tmpl.begin(), tmpl.end());
    tmpl_buf.push_back('\0');
    char* created = ::mkdtemp(tmpl_buf.data());
    std::filesystem::path tmp_dir = created ? std::filesystem::path(created) : std::filesystem::temp_directory_path();
    struct TempCleanup {
        std::filesystem::path dir;
        bool active = false;
        ~TempCleanup() {
            if (active) {
                std::error_code e;
                std::filesystem::remove_all(dir, e);
            }
        }
    } cleanup{tmp_dir, created != nullptr};

    const auto obj_path = tmp_dir / "out.o";
    const auto trace_path = save_trace.has_value() ? *save_trace : (tmp_dir / "trace.json");
    const auto auto_remarks_path = tmp_dir / "out.opt.yaml";
    const bool emit_auto_remarks = opt_remarks_arg.has_value() && *opt_remarks_arg == "auto";
    if (save_trace.has_value() && trace_path.has_parent_path()) {
        std::filesystem::create_directories(trace_path.parent_path(), ec);
    }

    std::vector<std::string> cmd = {clang};
    if (!opt_flag.empty()) cmd.push_back(opt_flag);
    cmd.push_back("-std=" + std_ver);
    cmd.push_back("-I" + tu_p.parent_path().string());
    for (const auto& inc : includes) cmd.push_back("-I" + inc);
    for (const auto& def : defines) cmd.push_back("-D" + def);
    for (const auto& ef : extra_flags) cmd.push_back(ef);
    cmd.push_back("-Xclang");
    cmd.push_back("-print-stats");
    cmd.push_back("-ftime-trace=" + trace_path.string());
    cmd.push_back("-ftime-trace-granularity=" + std::to_string(granularity));
    if (emit_auto_remarks) {
        cmd.push_back("-fsave-optimization-record=yaml");
        cmd.push_back("-foptimization-record-file=" + auto_remarks_path.string());
    }
    cmd.push_back("-c");
    cmd.push_back(tu_p.string());
    cmd.push_back("-o");
    cmd.push_back(obj_path.string());

    auto res = run_timed_subprocess(cmd, std::nullopt, std::nullopt, timeout_s);

    TraceReport rep;
    rep.mode = "tu";
    rep.input = tu_p.string();
    rep.label = rel_display(tu_p, roots);
    rep.preset = "default";
    rep.granularity_us = granularity;
    if (save_trace.has_value()) rep.saved_trace = trace_path.string();
    rep.timing = res.timing;

    if (res.outcome.timed_out || res.outcome.returncode != 0) {
        rep.ok = false;
        rep.timed_out = res.outcome.timed_out;
        rep.error = shorten(res.outcome.stderr_text, 2000);
        return rep;
    }

    rep.ast_stats = parse_clang_print_stats(res.outcome.stderr_text);
    RawTraceDocument doc = parse_raw_trace_json_file(trace_path);
    TraceAnalyzeOptions opts;
    opts.top_n = top_n;
    opts.all_families = all_families;
    opts.display_roots = roots;
    rep.trace = analyze_raw_trace(doc, opts, &demangle_symbol);

    RawObjectInspection raw_obj = inspect_object_file_llvm(obj_path);
    if (raw_obj.ok) {
        rep.object = summarize_object_inspection(raw_obj, std::min<std::size_t>(top_n, 10), all_families);
    }
    if (opt_remarks_arg.has_value()) {
        const std::filesystem::path rpath = emit_auto_remarks ? auto_remarks_path : std::filesystem::path(*opt_remarks_arg);
        std::string ytext, yerr;
        if (read_file_to_string(rpath, ytext, yerr)) {
            auto dem = [](std::string_view s) { return demangle_symbol(s); };
            auto recs = parse_opt_remarks_yaml(ytext, dem);
            rep.opt_remarks = analyze_and_join_opt_remarks(
                recs, rpath.string(), &doc, raw_obj.ok ? &raw_obj : nullptr, dem,
                static_cast<int>(std::max<std::size_t>(top_n, 25)));
        }
    }
    rep.smells = analyze_pass3_smells(&rep.trace, &rep.object, &rep.ast_stats);
    rep.ok = true;
    return rep;
}

}  // namespace

int run_trace_cmd(const std::vector<std::string>& args) {
    std::string input_arg;
    std::optional<std::string> vs_arg;
    std::optional<std::string> cdb_arg;
    std::optional<std::string> json_out;
    std::optional<std::filesystem::path> save_trace;
    std::optional<std::string> opt_remarks_arg;
    std::optional<std::filesystem::path> object_arg;
    std::string clang = "clang++";
    std::string std_ver = "c++20";
    std::string opt_flag = "-O2";
    std::vector<std::string> includes, defines, extra_flags;
    std::size_t top_n = 15;
    int granularity = 10;
    double timeout_s = kDefaultTimeoutSeconds;
    bool markdown = false;
    bool ladder = false;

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
            print_trace_usage();
            return 0;
        } else if (a == "--vs") {
            vs_arg = next("--vs");
        } else if (a == "-p" || a == "--cdb") {
            cdb_arg = next(a.c_str());
        } else if (a == "--ladder") {
            ladder = true;
        } else if (a == "--top") {
            top_n = static_cast<std::size_t>(std::stoul(next("--top")));
        } else if (a == "--json") {
            json_out = next("--json");
        } else if (a == "--markdown") {
            markdown = true;
        } else if (a == "--no-color") {
            // accepted
        } else if (a == "--clang" || a == "--cxx" || a == "--compiler") {
            clang = next(a.c_str());
        } else if (a == "--std") {
            std_ver = next("--std");
        } else if (a == "--opt") {
            opt_flag = next("--opt");
            if (!opt_flag.empty() && opt_flag[0] != '-') {
                opt_flag = (opt_flag[0] == 'O') ? ("-" + opt_flag) : ("-O" + opt_flag);
            }
        } else if (a.starts_with("--opt=")) {
            opt_flag = a.substr(6);
            if (!opt_flag.empty() && opt_flag[0] != '-') {
                opt_flag = (opt_flag[0] == 'O') ? ("-" + opt_flag) : ("-O" + opt_flag);
            }
        } else if (a == "-I") {
            includes.push_back(next("-I"));
        } else if (a.starts_with("-I") && a.size() > 2) {
            includes.push_back(a.substr(2));
        } else if (a == "-D") {
            defines.push_back(next("-D"));
        } else if (a.starts_with("-D") && a.size() > 2) {
            defines.push_back(a.substr(2));
        } else if (a == "--extra-flag") {
            extra_flags.push_back(next("--extra-flag"));
        } else if (a.starts_with("--extra-flag=")) {
            extra_flags.push_back(a.substr(13));
        } else if (a == "--granularity" || a == "--trace-granularity") {
            granularity = std::stoi(next(a.c_str()));
        } else if (a == "--timeout") {
            timeout_s = std::stod(next("--timeout"));
        } else if (a == "--save-trace") {
            save_trace = next("--save-trace");
        } else if (a == "--opt-remarks") {
            opt_remarks_arg = next("--opt-remarks");
        } else if (a.starts_with("--opt-remarks=")) {
            opt_remarks_arg = a.substr(14);
        } else if (a == "--object") {
            object_arg = next("--object");
        } else if (a.starts_with("--object=")) {
            object_arg = a.substr(9);
        } else if (a == "-" && input_arg.empty()) {
            input_arg = "-";
        } else if (a.starts_with("-")) {
            std::cerr << "error: unknown option: " << a << "\n";
            return 2;
        } else if (input_arg.empty()) {
            input_arg = a;
        } else {
            std::cerr << "error: unexpected positional argument: " << a << "\n";
            return 2;
        }
    }

    if (input_arg.empty()) {
        std::cerr << "error: missing input path (<trace.json | tu.cpp | ->)\n";
        return 2;
    }

    // Support reading C++ source or JSON trace from stdin when input == "-"
    std::filesystem::path stdin_tmp_dir;
    struct StdinCleanup {
        std::filesystem::path dir;
        ~StdinCleanup() {
            if (!dir.empty()) {
                std::error_code e;
                std::filesystem::remove_all(dir, e);
            }
        }
    } stdin_guard;

    std::filesystem::path in_path(input_arg);
    if (input_arg == "-") {
        std::string stdin_content((std::istreambuf_iterator<char>(std::cin)),
                                  std::istreambuf_iterator<char>());
        const std::string trimmed = ltrim(stdin_content);
        const bool looks_json = !trimmed.empty() && trimmed.front() == '{';
        std::string tmpl = (std::filesystem::temp_directory_path() / "bssan-stdin-XXXXXX").string();
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        char* made = ::mkdtemp(buf.data());
        stdin_tmp_dir = made ? std::filesystem::path(made) : std::filesystem::temp_directory_path();
        if (made) stdin_guard.dir = stdin_tmp_dir;
        in_path = stdin_tmp_dir / (looks_json ? "stdin.json" : "stdin.cpp");
        std::string werr;
        if (!write_string_to_file(in_path, stdin_content, werr)) {
            std::cerr << "error: " << werr << "\n";
            return 2;
        }
    } else if (!std::filesystem::is_regular_file(in_path)) {
        std::cerr << "error: file not found: " << in_path.string() << "\n";
        return 2;
    }

    const bool is_json = to_lower_ascii(in_path.extension().string()) == ".json";
    if (!is_json && cdb_arg.has_value()) {
        CdbFlags cdb;
        std::string cerr;
        if (!load_cdb_flags(*cdb_arg, input_arg == "-" ? std::nullopt : std::optional<std::filesystem::path>(in_path), cdb, cerr)) {
            std::cerr << "error: " << cerr << "\n";
            return 2;
        }
        if (cdb.std_ver.has_value()) std_ver = *cdb.std_ver;
        for (const auto& i_dir : cdb.includes) includes.push_back(i_dir);
        for (const auto& is_dir : cdb.isystems) {
            extra_flags.push_back("-isystem");
            extra_flags.push_back(is_dir);
        }
        for (const auto& d : cdb.defines) defines.push_back(d);
    }

    const std::size_t parse_top = vs_arg.has_value() ? std::max<std::size_t>(top_n, 60) : top_n;

    if (!is_json && ladder) {
        if (!find_executable(clang).has_value()) {
            std::cerr << "error: compiler '" << clang << "' not found on PATH\n";
            return 2;
        }
        struct LadderStep { const char* name; std::vector<std::string> flags; };
        const std::vector<LadderStep> steps = {
            {"default", {}},
            {"debug-min", {"-gline-tables-only"}},
            {"debug", {"-g"}},
            {"asan", {"-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-gline-tables-only"}},
        };
        std::cout << "=== BSSan Trace Preset Ladder: " << in_path.filename().string() << " ===\n";
        for (const auto& st : steps) {
            auto ef = extra_flags;
            ef.insert(ef.end(), st.flags.begin(), st.flags.end());
            auto r = compile_and_trace_tu(in_path, clang, std_ver, opt_flag, includes, defines,
                                          ef, granularity, top_n, false, timeout_s, std::nullopt);
            if (!r.ok) {
                std::cout << "  [" << st.name << "] FAIL: " << shorten(r.error, 120) << "\n";
            } else {
                const auto pib = extract_parse_inst_be_ms(r.trace);
                char ln[256];
                std::snprintf(ln, sizeof(ln),
                              "  %-10s wall=%6.2fs  rss=%6.1f MB  .o=%9s  Parse=%6.0fms  Inst=%6.0fms  BE=%6.0fms\n",
                              st.name,
                              r.timing && r.timing->wall_s ? *r.timing->wall_s : 0.0,
                              r.timing && r.timing->rss_mb ? *r.timing->rss_mb : 0.0,
                              fmt_kb(r.object.obj_bytes).c_str(),
                              pib.parse_ms.value_or(0.0), pib.inst_ms.value_or(0.0), pib.be_ms.value_or(0.0));
                std::cout << ln;
            }
        }
        return 0;
    }

    TraceReport result;
    if (is_json) {
        std::optional<std::filesystem::path> rpath;
        if (opt_remarks_arg.has_value() && *opt_remarks_arg != "auto") rpath = *opt_remarks_arg;
        result = analyze_json_file(in_path, parse_top, true, rpath, object_arg);
    } else {
        if (!find_executable(clang).has_value()) {
            std::cerr << "error: compiler '" << clang << "' not found on PATH\n";
            return 2;
        }
        result = compile_and_trace_tu(in_path, clang, std_ver, opt_flag, includes, defines,
                                      extra_flags, granularity, parse_top, true, timeout_s, save_trace,
                                      opt_remarks_arg);
    }

    std::optional<TraceReport> before_res;
    if (vs_arg.has_value()) {
        const std::filesystem::path vs_path(*vs_arg);
        if (!std::filesystem::is_regular_file(vs_path)) {
            std::cerr << "error: --vs trace file not found: " << vs_path.string() << "\n";
            return 2;
        }
        before_res = analyze_json_file(vs_path, parse_top, true);
        if (!before_res->ok) {
            result.ok = false;
            result.error = "Baseline failed: " + before_res->error;
        } else if (result.ok) {
            result.before_label = before_res->label;
            result.before_trace = before_res->trace;
            result.before_object = before_res->object;
            result.family_diffs = compare_trace_families(
                before_res->trace, before_res->object, result.trace, result.object);
        }
    }

    if (result.ok) {
        result.family_attribution = attribute_families(
            result.trace, result.object,
            before_res ? &before_res->trace : nullptr,
            before_res ? &before_res->object : nullptr);
    }

    if (json_out.has_value()) {
        const std::string raw = write_trace_report_json(result, true);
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
        std::cout << format_trace_report(result, top_n, markdown);
    }

    return result.ok ? 0 : 1;
}

}  // namespace bssan::cli
