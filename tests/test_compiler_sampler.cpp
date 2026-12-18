#include "test_harness.hpp"

#include "bssan/analysis/compiler_sampler.hpp"
#include "bssan/analysis/runtime_profile.hpp"
#include "bssan/io/compiler_sample_json.hpp"

#include <string>

namespace {

void test_clang_and_gcc_bucket_classification() {
    // Synthetic Clang folded stack covering all 5 opaque compiler buckets
    const std::string clang_folded =
        "clang::Sema::PerformOverloadResolution;clang::Sema::AddOverloadCandidate 300\n"
        "clang::ItaniumMangleContextImpl::mangleName 200\n"
        "llvm::BumpPtrAllocatorImpl::Allocate 150\n"
        "clang::CodeGen::CGDebugInfo::EmitFunctionStart 150\n"
        "llvm::SelectionDAGISel::SelectAllBasicBlocks 200\n";
    auto cprof = bssan::parse_runtime_profile(clang_folded, "clang.folded");

    bssan::TraceAnalysis tr;
    tr.populated = true;
    tr.totals_ms["ExecuteCompiler"] = 1000.0;
    tr.totals_ms["Frontend"] = 600.0;
    tr.totals_ms["Backend"] = 400.0;
    tr.totals_ms["Source"] = 200.0;
    tr.totals_ms["InstantiateClass"] = 100.0;

    auto crep = bssan::analyze_compiler_sample_profile(cprof, &tr, "clang++", "heavy.cpp");
    BSSAN_CHECK(crep.diagnostic_only);
    BSSAN_CHECK_EQ(crep.status, "ok");
    BSSAN_CHECK_NEAR(crep.resolved_symbol_pct, 100.0, 0.1);
    BSSAN_CHECK(crep.trace_correlation.has_value());
    BSSAN_CHECK_NEAR(crep.trace_correlation->opaque_frontend_gap_ms, 300.0, 0.5);

    auto pct_of = [&](const std::string& bname) -> double {
        for (const auto& b : crep.buckets) {
            if (b.bucket == bname) return b.pct;
        }
        return -1.0;
    };
    BSSAN_CHECK_NEAR(pct_of("overload_resolution"), 30.0, 0.1);
    BSSAN_CHECK_NEAR(pct_of("name_mangling"), 20.0, 0.1);
    BSSAN_CHECK_NEAR(pct_of("ast_allocation"), 15.0, 0.1);
    BSSAN_CHECK_NEAR(pct_of("debug_info"), 15.0, 0.1);
    BSSAN_CHECK_NEAR(pct_of("codegen_isel_regalloc"), 20.0, 0.1);

    // Synthetic GCC folded stack
    const std::string gcc_folded =
        "build_new_function_call;add_template_candidate 40\n"
        "mangle_decl;write_mangled_name 30\n"
        "dwarf2out_finish 20\n"
        "ggc_internal_alloc 10\n";
    auto gprof = bssan::parse_runtime_profile(gcc_folded, "gcc.folded");
    auto grep = bssan::analyze_compiler_sample_profile(gprof, nullptr, "g++", "heavy.cpp");
    BSSAN_CHECK(grep.diagnostic_only);
    BSSAN_CHECK_EQ(grep.status, "ok");
    BSSAN_CHECK_EQ(grep.buckets[0].bucket, "overload_resolution");
    BSSAN_CHECK_NEAR(grep.buckets[0].pct, 40.0, 0.1);

    // Verify diagnostic_only=true in strict JSON
    const std::string js = bssan::write_compiler_sample_report_json(crep, true);
    BSSAN_CHECK(js.find("\"diagnostic_only\": true") != std::string::npos);
    BSSAN_CHECK(js.find("\"overload_resolution\"") != std::string::npos);

    // Stripped compiler binary detection
    const std::string stripped = "[unknown] 90\nclang::Lexer::Lex 10\n";
    auto sprof = bssan::parse_runtime_profile(stripped, "stripped.folded");
    auto srep = bssan::analyze_compiler_sample_profile(sprof, nullptr, "clang++", "t.cpp");
    BSSAN_CHECK_EQ(srep.status, "stripped_symbols");

    // Live capability check degrades safely without crashing on WSL / restricted hosts
    auto live = bssan::run_out_of_band_compiler_sample({"/bin/true"}, std::nullopt, nullptr, 999, 5.0);
    BSSAN_CHECK(live.diagnostic_only);
    BSSAN_CHECK(!live.status.empty());
}

}  // namespace

int main() {
    test_clang_and_gcc_bucket_classification();
    return bssan::test::finish("test_compiler_sampler");
}
