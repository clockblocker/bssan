#include "bssan/analysis/compiler_sampler.hpp"

#include "bssan/analysis/host_telemetry.hpp"
#include "bssan/analysis/runtime_profile.hpp"
#include "bssan/core/process.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <cstdlib>
#include <iomanip>
#include <map>
#include <sstream>
#include <unistd.h>

namespace bssan {

namespace {

bool contains_any(std::string_view s, std::initializer_list<std::string_view> pats) {
    for (auto p : pats) {
        if (s.find(p) != std::string_view::npos) return true;
    }
    return false;
}

}  // namespace

std::string classify_compiler_symbol(std::string_view sym) {
    if (sym.empty() || sym == "[unknown]" || sym.starts_with("0x")) {
        return "unknown_unresolved";
    }
    // 1. Overload resolution & template argument deduction (Clang + GCC)
    if (contains_any(sym, {
            "PerformOverloadResolution", "AddOverloadCandidate", "AddTemplateOverloadCandidate",
            "AddMethodCandidate", "DeduceTemplateArguments", "CheckFunctionConstraints",
            "IsAtLeastAsConstrained", "BestViableFunction", "OverloadCandidateSet",
            "resolve_nondeduced_context", "add_template_candidate", "add_function_candidate",
            "fn_type_unification", "joust", "tourney", "build_new_function_call"})) {
        return "overload_resolution";
    }
    // 2. Name mangling (Clang + GCC)
    if (contains_any(sym, {
            "ItaniumMangleContext", "MangleContext", "CXXNameMangler", "mangleName",
            "mangleType", "mangleFunctionName", "write_mangled_name", "mangle_decl",
            "write_encoding", "write_type", "write_template_args"})) {
        return "name_mangling";
    }
    // 3. AST / allocator / GC overhead (Clang + GCC)
    if (contains_any(sym, {
            "BumpPtrAllocator", "ASTContext::Allocate", "SlabAllocator", "FoldingSet",
            "ggc_internal_alloc", "ggc_collect", "ggc_mark", "alloc_node", "htab_find",
            "malloc", "calloc", "realloc", "free", "operator new", "tcmalloc", "jemalloc"})) {
        return "ast_allocation";
    }
    // 4. Debug info emission (Clang + GCC)
    if (contains_any(sym, {
            "CGDebugInfo", "DwarfDebug", "DwarfCompileUnit", "DwarfUnit", "DIEValue",
            "emitDebugInfo", "dwarf2out_", "gen_subprogram_die", "gen_type_die",
            "output_die", "build_abbrev_table"})) {
        return "debug_info";
    }
    // 5. Backend codegen, instruction selection & register allocation (LLVM + GCC)
    if (contains_any(sym, {
            "SelectionDAG", "RAGreedy", "RegAlloc", "LiveIntervals", "MachineScheduler",
            "FastISel", "GlobalISel", "AsmPrinter", "MCAssembler", "X86DAGToDAGISel",
            "AArch64DAGToDAGISel", "ira_", "lra_", "reload", "final_scan_insn",
            "expand_gimple", "emit_insn"})) {
        return "codegen_isel_regalloc";
    }
    // 6. Middle-end IR optimization (LLVM + GCC)
    if (contains_any(sym, {
            "InstCombiner", "GVNPass", "SROAPass", "InlinerPass", "LoopVectorize",
            "SLPVectorizer", "SimplifyCFG", "EarlyCSE", "PassManager", "ScalarEvolution",
            "execute_one_pass", "ipa_inline", "tree_ssa", "gimple_"})) {
        return "middle_end_opt";
    }
    // 7. Template instantiation (Clang + GCC)
    if (contains_any(sym, {
            "InstantiateFunctionDefinition", "InstantiateClass", "TreeTransform",
            "Sema::Subst", "SubstType", "tsubst", "instantiate_decl",
            "instantiate_class_template", "lookup_template_class"})) {
        return "template_instantiation";
    }
    // 8. Lexer / Preprocessor / Parser (Clang + GCC)
    if (contains_any(sym, {
            "clang::Lexer", "clang::Preprocessor", "clang::Parser", "ParseDeclaration",
            "cp_parser_", "cpp_get_token", "c_lex_with_flags"})) {
        return "lexer_parser";
    }
    return "other_compiler";
}

CompilerSampleReport analyze_compiler_sample_profile(
    const RuntimeProfileSummary& profile,
    const TraceAnalysis* trace,
    std::string_view compiler_label,
    std::string_view input_tu) {
    CompilerSampleReport rep;
    rep.diagnostic_only = true;
    rep.compiler = std::string(compiler_label);
    rep.input_tu = std::string(input_tu);
    rep.total_samples = profile.total_samples;

    if (profile.total_samples <= 0.0 || profile.symbols.empty()) {
        rep.status = "unavailable";
        rep.unavailable_reason = "Profile contained 0 samples.";
        return rep;
    }

    struct BucketAgg {
        double samples = 0.0;
        std::vector<std::pair<double, std::string>> syms;
    };
    std::map<std::string, BucketAgg> by_bucket;
    double unresolved_samples = 0.0;

    // Attribute by self_samples so bucket percentages sum cleanly to ~100% without double-counting frames.
    double denom = 0.0;
    for (const auto& s : profile.symbols) {
        if (s.self_samples <= 0.0) continue;
        denom += s.self_samples;
        const std::string b = classify_compiler_symbol(s.symbol);
        if (b == "unknown_unresolved") unresolved_samples += s.self_samples;
        auto& agg = by_bucket[b];
        agg.samples += s.self_samples;
        agg.syms.emplace_back(s.self_samples, s.symbol);
    }
    if (denom <= 0.0) denom = profile.total_samples;
    rep.resolved_symbol_pct = round_to(
        std::max(0.0, (1.0 - unresolved_samples / denom) * 100.0), 1);

    if (rep.resolved_symbol_pct < 20.0) {
        rep.status = "stripped_symbols";
        rep.notes.emplace_back(
            "Over 80% of compiler samples are unresolved; compiler binary appears stripped (install debuginfo/export symbols).");
    }

    for (auto& [bname, agg] : by_bucket) {
        std::sort(agg.syms.begin(), agg.syms.end(),
                  [](const auto& a, const auto& b) { return a.first > b.first; });
        CompilerSampleBucket cb;
        cb.bucket = bname;
        cb.samples = round_to(agg.samples, 1);
        cb.pct = round_to((agg.samples / denom) * 100.0, 2);
        for (std::size_t i = 0; i < agg.syms.size() && i < 5; ++i) {
            cb.top_symbols.push_back(agg.syms[i].second);
        }
        rep.buckets.push_back(std::move(cb));
    }
    std::sort(rep.buckets.begin(), rep.buckets.end(),
              [](const CompilerSampleBucket& a, const CompilerSampleBucket& b) {
                  if (a.samples != b.samples) return a.samples > b.samples;
                  return a.bucket < b.bucket;
              });

    if (trace != nullptr && trace->populated) {
        auto get_tot = [&](const std::string& k) -> double {
            auto it = trace->totals_ms.find(k);
            return it != trace->totals_ms.end() ? it->second : 0.0;
        };
        CompilerTraceCorrelation corr;
        corr.execute_compiler_ms = round_to(get_tot("ExecuteCompiler"), 2);
        corr.frontend_ms = round_to(get_tot("Frontend"), 2);
        corr.backend_ms = round_to(get_tot("Backend"), 2);
        corr.traced_fine_frontend_ms = round_to(
            get_tot("Source") + get_tot("InstantiateClass") + get_tot("InstantiateFunction"), 2);
        corr.opaque_frontend_gap_ms = round_to(
            std::max(0.0, corr.frontend_ms - corr.traced_fine_frontend_ms), 2);
        corr.note = "Correlated out-of-band compiler stack buckets against -ftime-trace phase totals (diagnostic_only).";
        rep.trace_correlation = std::move(corr);
    }

    return rep;
}

CompilerSampleReport run_out_of_band_compiler_sample(
    const std::vector<std::string>& compile_cmd,
    const std::optional<std::filesystem::path>& cwd,
    const TraceAnalysis* trace,
    int sample_freq_hz,
    double timeout_s) {
    CompilerSampleReport rep;
    rep.diagnostic_only = true;
    rep.compiler = compile_cmd.empty() ? "unknown" : compile_cmd[0];

    auto cap = probe_host_telemetry_capabilities(true);
    if (cap.perf_path.empty()) {
        rep.status = "unavailable";
        rep.unavailable_reason = "perf binary not found on PATH";
        return rep;
    }
    if (cap.perf_hw != "available" && cap.perf_sw != "available") {
        rep.status = "unavailable";
        rep.unavailable_reason = cap.is_wsl
            ? "perf sampling is unsupported or restricted in this WSL environment"
            : "perf sampling unavailable (" + cap.perf_hw + "/" + cap.perf_sw + ")";
        return rep;
    }

    std::string tmpl = (std::filesystem::temp_directory_path() / "bssan-csample-XXXXXX").string();
    char* d = ::mkdtemp(tmpl.data());
    if (!d) {
        rep.status = "unavailable";
        rep.unavailable_reason = "failed to create temporary directory for perf.data";
        return rep;
    }
    const std::filesystem::path tmp_dir(d);
    const std::filesystem::path perf_data = tmp_dir / "perf.data";

    std::vector<std::string> rec_cmd = {
        cap.perf_path, "record", "-F", std::to_string(std::max(99, sample_freq_hz)),
        "-g", "-o", perf_data.string(), "--",
    };
    rec_cmd.insert(rec_cmd.end(), compile_cmd.begin(), compile_cmd.end());

    auto rec = run_subprocess_guarded(rec_cmd, cwd, std::nullopt, timeout_s);
    if (rec.timed_out || rec.returncode != 0 || !std::filesystem::is_regular_file(perf_data)) {
        std::error_code ec;
        std::filesystem::remove_all(tmp_dir, ec);
        rep.status = "unavailable";
        rep.unavailable_reason = "perf record failed: " + shorten(trim(rec.stderr_text), 200);
        return rep;
    }

    auto scr = run_subprocess_guarded({cap.perf_path, "script", "-i", perf_data.string()},
                                      cwd, std::nullopt, timeout_s);
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    if (scr.timed_out || scr.returncode != 0) {
        rep.status = "unavailable";
        rep.unavailable_reason = "perf script failed: " + shorten(trim(scr.stderr_text), 200);
        return rep;
    }

    auto prof = parse_runtime_profile(scr.stdout_text, "perf_script");
    return analyze_compiler_sample_profile(prof, trace, rep.compiler, "");
}

std::string format_compiler_sample_report(const CompilerSampleReport& rep, bool markdown) {
    std::ostringstream os;
    if (rep.status == "unavailable") {
        os << "=== BSSan Compiler Self-Sampler [DIAGNOSTIC ONLY] ===\n"
           << "  Status : unavailable (" << rep.unavailable_reason << ")\n";
        return os.str();
    }
    if (markdown) {
        os << "## BSSan Out-of-Band Compiler Self-Sample (`diagnostic_only: true`)\n\n"
           << "- **Compiler**: `" << rep.compiler << "` | **Status**: `" << rep.status
           << "` | **Resolved symbols**: " << rep.resolved_symbol_pct << "%\n\n"
           << "| Bucket | Share | Samples | Top Symbols |\n"
           << "| --- | ---: | ---: | --- |\n";
        for (const auto& b : rep.buckets) {
            os << "| `" << b.bucket << "` | " << std::fixed << std::setprecision(1) << b.pct
               << "% | " << static_cast<int64_t>(b.samples) << " | `"
               << (b.top_symbols.empty() ? "-" : shorten(b.top_symbols[0], 50)) << "` |\n";
        }
        return os.str();
    }

    os << "=== BSSan Out-of-Band Compiler Self-Sampler [DIAGNOSTIC ONLY] ===\n"
       << "  Compiler : " << rep.compiler << " | status=" << rep.status
       << " | resolved=" << std::fixed << std::setprecision(1) << rep.resolved_symbol_pct
       << "% | samples=" << static_cast<int64_t>(rep.total_samples) << "\n";
    if (rep.trace_correlation.has_value()) {
        const auto& tc = *rep.trace_correlation;
        os << "  Trace    : ExecuteCompiler=" << tc.execute_compiler_ms << " ms | Frontend="
           << tc.frontend_ms << " ms | Backend=" << tc.backend_ms
           << " ms | OpaqueFrontendGap=" << tc.opaque_frontend_gap_ms << " ms\n";
    }
    os << "\nCompiler CPU Buckets:\n";
    for (const auto& b : rep.buckets) {
        os << "  " << std::right << std::setw(6) << std::fixed << std::setprecision(1) << b.pct << "%  "
           << std::left << std::setw(24) << b.bucket
           << (b.top_symbols.empty() ? "" : shorten(b.top_symbols[0], 56)) << "\n";
    }
    return os.str();
}

}  // namespace bssan
