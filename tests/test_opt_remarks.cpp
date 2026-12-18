#include "test_harness.hpp"

#include "bssan/analysis/opt_remarks.hpp"
#include "bssan/analysis/trace_analyzer.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/process.hpp"
#include "bssan/io/trace_json.hpp"
#include "bssan/llvm/demangler.hpp"
#include "bssan/llvm/object_inspector.hpp"

#include <cstdlib>
#include <filesystem>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

std::filesystem::path make_temp_dir(const char* prefix) {
    std::string tmpl = (std::filesystem::temp_directory_path() / (std::string(prefix) + "XXXXXX")).string();
    char* d = ::mkdtemp(tmpl.data());
    if (!d) throw std::runtime_error("mkdtemp failed");
    return std::filesystem::path(d);
}

void test_real_clang_opt_remarks_join() {
    auto dir = make_temp_dir("bssan-opt-remarks-");
    const auto src = dir / "sample.cpp";
    const auto obj = dir / "sample.o";
    const auto trace_json = dir / "sample.json";
    const auto remarks_yaml = dir / "sample.opt.yaml";

    std::string err;
    BSSAN_CHECK(bssan::write_string_to_file(src,
        "__attribute__((always_inline)) inline int forced_helper(int a, int b) { return a * 3 + b; }\n"
        "__attribute__((noinline)) int blocked_helper(int x) { return x * 19 + 7; }\n"
        "int kernel_work(const int* __restrict a, const int* __restrict b, int n) {\n"
        "    int sum = 0;\n"
        "    for (int i = 0; i < n; ++i) sum += forced_helper(a[i], b[i]);\n"
        "    int small = 0;\n"
        "    #pragma clang loop unroll(full)\n"
        "    for (int j = 0; j < 8; ++j) small += (j + 1) * a[j];\n"
        "    return sum + small + blocked_helper(n);\n"
        "}\n", err));

    auto res = bssan::run_subprocess_guarded({
        "clang++", "-std=c++20", "-O2",
        "-ftime-trace=" + trace_json.string(),
        "-ftime-trace-granularity=0",
        "-fsave-optimization-record=yaml",
        "-foptimization-record-file=" + remarks_yaml.string(),
        "-c", src.string(), "-o", obj.string(),
    }, dir, std::nullopt, 60.0);
    BSSAN_CHECK(!res.timed_out);
    BSSAN_CHECK_EQ(res.returncode, 0);

    std::string ytext;
    BSSAN_CHECK(bssan::read_file_to_string(remarks_yaml, ytext, err));
    auto dem = [](std::string_view s) { return bssan::demangle_symbol(s); };
    auto recs = bssan::parse_opt_remarks_yaml(ytext, dem);
    BSSAN_CHECK(!recs.empty());

    auto raw_trace = bssan::parse_raw_trace_json_file(trace_json);
    BSSAN_CHECK(raw_trace.ok);
    auto raw_obj = bssan::inspect_object_file_llvm(obj);
    BSSAN_CHECK(raw_obj.ok);

    auto summary = bssan::analyze_and_join_opt_remarks(recs, remarks_yaml.string(), &raw_trace, &raw_obj, dem, 25);
    BSSAN_CHECK(summary.total_remarks > 0);
    BSSAN_CHECK(summary.inline_passed >= 1);
    BSSAN_CHECK(summary.inline_missed >= 1);
    BSSAN_CHECK(summary.vectorize_passed >= 1);
    BSSAN_CHECK(summary.unroll_passed >= 1);
    BSSAN_CHECK(summary.joined_opt_function_count >= 1);
    BSSAN_CHECK(summary.joined_elf_symbol_count >= 1);

    bool found_kernel = false;
    for (const auto& f : summary.top_functions) {
        if (f.function_demangled.find("kernel_work") != std::string::npos) {
            found_kernel = true;
            BSSAN_CHECK(f.inline_passed >= 1);
            BSSAN_CHECK(f.inline_missed >= 1);
            BSSAN_CHECK(f.vectorize_passed >= 1);
            BSSAN_CHECK(f.opt_function_ms.has_value());
            BSSAN_CHECK(f.elf_symbol_bytes.has_value());
            BSSAN_CHECK(*f.elf_symbol_bytes > 0);
            BSSAN_CHECK_EQ(f.join_match_kind, "exact_mangled");
        }
    }
    BSSAN_CHECK(found_kernel);

    // Verify unmatched synthetic function keeps opt_function_ms & elf_symbol_bytes as nullopt (never 0).
    std::vector<bssan::OptRemarkRecord> synth = {
        {"Missed", "inline", "NeverInline", "_Z18ghost_unmatched_fnv", "ghost_unmatched_fn()", "ghost_unmatched_fn", "ghost.cpp", 10, 1, "", "", "not inlined"},
    };
    auto synth_sum = bssan::analyze_and_join_opt_remarks(synth, "synth.opt.yaml", &raw_trace, &raw_obj, dem, 10);
    BSSAN_CHECK_EQ(synth_sum.top_functions.size(), 1u);
    BSSAN_CHECK(!synth_sum.top_functions[0].opt_function_ms.has_value());
    BSSAN_CHECK(!synth_sum.top_functions[0].elf_symbol_bytes.has_value());
    BSSAN_CHECK_EQ(synth_sum.top_functions[0].join_match_kind, "none");

    // Verify TraceReport JSON includes opt_remarks cleanly
    bssan::TraceReport rep;
    rep.ok = true;
    rep.input = src.string();
    rep.label = "sample.cpp";
    rep.opt_remarks = summary;
    const std::string js = bssan::write_trace_report_json(rep, true);
    BSSAN_CHECK(js.find("\"opt_remarks\"") != std::string::npos);
    BSSAN_CHECK(js.find("\"inline_passed\"") != std::string::npos);
    BSSAN_CHECK(js.find("\"vectorize_passed\"") != std::string::npos);

    std::filesystem::remove_all(dir);
}

}  // namespace

int main() {
    test_real_clang_opt_remarks_join();
    return bssan::test::finish("test_opt_remarks");
}
