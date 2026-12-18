#include "test_harness.hpp"

#include "bssan/analysis/recommend.hpp"
#include "bssan/analysis/regression.hpp"
#include "bssan/analysis/runtime_profile.hpp"
#include "bssan/io/report_json.hpp"
#include "bssan/io/runtime_json.hpp"

#include <string>
#include <vector>

namespace {

void test_runtime_profile_cold_hot_advise() {
    // 95% samples in hot_loop, 5% in parser_dispatch, 0% in cold_error_formatter
    const std::string folded =
        "main;dispatch;hot_loop 950\n"
        "main;dispatch;parser_dispatch 50\n";
    auto prof = bssan::parse_runtime_profile(folded, "runtime.folded");
    BSSAN_CHECK_EQ(prof.format, "folded");
    BSSAN_CHECK_NEAR(prof.total_samples, 1000.0, 0.1);

    // Synthetic DupReport artifact containing both cold_error_formatter and hot_loop
    bssan::ParsedArtifact art;
    art.label = "dup.json";
    art.path = "dup.json";
    art.subcommand = "dup";
    bssan::DupReport dup;
    dup.summary.object_count = 10;

    bssan::DupRepeatedSpecialization cold_s;
    cold_s.mangled_name = "_Z20cold_error_formatterv";
    cold_s.demangled_name = "cold_error_formatter()";
    cold_s.family = "cold_error_formatter";
    cold_s.tu_count = 10;
    cold_s.redundant_compile_bytes = 25000;
    cold_s.max_bytes = 2500;
    dup.repeated_specializations.push_back(cold_s);

    bssan::DupRepeatedSpecialization hot_s;
    hot_s.mangled_name = "_Z8hot_loopv";
    hot_s.demangled_name = "hot_loop()";
    hot_s.family = "hot_loop";
    hot_s.tu_count = 6;
    hot_s.redundant_compile_bytes = 12000;
    hot_s.max_bytes = 2000;
    dup.repeated_specializations.push_back(hot_s);
    art.dup = dup;

    bssan::RecommendOptions ro;
    ro.runtime_profile = prof;
    auto adv = bssan::generate_recommendations({art}, nullptr, ro);

    bool found_cold_rec = false;
    bool found_hot_warn = false;
    for (const auto& r : adv.recommendations) {
        if (r.id == "rec:cold-code-extract") {
            found_cold_rec = true;
            BSSAN_CHECK(!r.targets.symbols.empty());
            BSSAN_CHECK(r.targets.symbols[0].find("cold_error_formatter") != std::string::npos);
        }
        if (r.id == "rec:hot-path-inline-protect") {
            found_hot_warn = true;
            BSSAN_CHECK(!r.targets.symbols.empty());
            BSSAN_CHECK(r.targets.symbols[0].find("hot_loop") != std::string::npos);
        }
    }
    BSSAN_CHECK(found_cold_rec);
    BSSAN_CHECK(found_hot_warn);
}

void test_runtime_abba_regression_gate_blocks_compile_win() {
    // Compile matrix with clear -10% wall_s improvement (N=6 samples)
    bssan::MatrixReport mr;
    mr.schema_version = 1;
    mr.tool = "bssan";
    mr.subcommand = "matrix";
    mr.variants = {{"base", "base=aaa", "aaa", "git"}, {"cand", "cand=bbb", "bbb", "git"}};
    mr.compilers = {"clang++:-O2"};
    mr.tus = {"inputs"};
    mr.rounds = 6;

    bssan::MatrixRow rb, rc;
    rb.variant = "base"; rb.compiler = "clang++:-O2"; rb.tu = "inputs"; rb.ok = true; rb.status = "OK";
    rb.wall_s = 10.0; rb.wall_samples_s = {10.0, 10.1, 9.9, 10.0, 10.05, 9.95};
    rb.rss_mb = 200.0; rb.rss_samples_mb = {200.0, 200.0, 200.0, 200.0, 200.0, 200.0};
    rb.strip_tool = "strip";
    rb.stripped_obj_bytes = 100000;
    rb.obj_bytes = 200000;
    rc.variant = "cand"; rc.compiler = "clang++:-O2"; rc.tu = "inputs"; rc.ok = true; rc.status = "OK";
    rc.wall_s = 9.0; rc.wall_samples_s = {9.0, 9.05, 8.95, 9.0, 9.02, 8.98};
    rc.rss_mb = 195.0; rc.rss_samples_mb = {195.0, 195.0, 195.0, 195.0, 195.0, 195.0};
    rc.strip_tool = "strip";
    rc.stripped_obj_bytes = 92000;
    rc.obj_bytes = 184000;
    mr.rows = {rb, rc};

    bssan::ParsedArtifact mart;
    mart.label = "ab.json";
    mart.path = "ab.json";
    mart.subcommand = "matrix";
    mart.matrix = mr;

    // 1. Confirmed +6% runtime latency regression -> MUST reject with exit 1 (`runtime_regression`)!
    const std::string bad_rt_json = R"({
      "unit": "ns",
      "higher_is_better": false,
      "paired": true,
      "benchmarks": [
        {
          "name": "obs_dispatch_req",
          "base_samples": [100.0, 100.4, 99.8, 100.2, 100.1, 99.9],
          "cand_samples": [106.0, 106.5, 105.8, 106.2, 106.1, 105.9]
        }
      ]
    })";
    bssan::RuntimeAbInput bad_rt;
    std::string err;
    BSSAN_CHECK(bssan::parse_runtime_ab_json_str(bad_rt_json, "bad_rt.json", bad_rt, err));

    bssan::RegressionReportOptions opts;
    opts.runtime_ab = bad_rt;
    opts.max_runtime_regression_pct = 2.0;
    auto rep_bad = bssan::build_regression_report({mart}, nullptr, nullptr, nullptr, nullptr, {}, {}, opts);
    BSSAN_CHECK_EQ(rep_bad.decision.exit_code, bssan::kExitRegress);
    BSSAN_CHECK_EQ(rep_bad.decision.verdict, "regress");
    BSSAN_CHECK(rep_bad.runtime_gate.has_value());
    BSSAN_CHECK(!rep_bad.runtime_gate->passed);
    bool has_rt_reason = false;
    for (const auto& r : rep_bad.decision.reasons) {
        if (r.code == "runtime_regression") has_rt_reason = true;
    }
    BSSAN_CHECK(has_rt_reason);

    const std::string js = bssan::write_regression_report_json(rep_bad, true);
    BSSAN_CHECK(js.find("\"runtime_gate\"") != std::string::npos);
    BSSAN_CHECK(js.find("\"runtime_regression\"") != std::string::npos);

    // 2. Zero runtime regression -> compile win passes (exit 0)!
    const std::string ok_rt_json = R"({
      "unit": "ns",
      "higher_is_better": false,
      "paired": true,
      "benchmarks": [
        {
          "name": "obs_dispatch_req",
          "base_samples": [100.0, 100.4, 99.8, 100.2, 100.1, 99.9],
          "cand_samples": [100.1, 100.3, 99.7, 100.2, 100.0, 99.9]
        }
      ]
    })";
    bssan::RuntimeAbInput ok_rt;
    BSSAN_CHECK(bssan::parse_runtime_ab_json_str(ok_rt_json, "ok_rt.json", ok_rt, err));
    opts.runtime_ab = ok_rt;
    auto rep_ok = bssan::build_regression_report({mart}, nullptr, nullptr, nullptr, nullptr, {}, {}, opts);
    BSSAN_CHECK_EQ(rep_ok.decision.exit_code, bssan::kExitPass);
    BSSAN_CHECK(rep_ok.runtime_gate.has_value());
    BSSAN_CHECK(rep_ok.runtime_gate->passed);
}

void test_perf_report_and_script_parsers() {
    const std::string perf_rep =
        "# Samples: 1K of event 'cycles'\n"
        "  62.50%  app  app  [.] hot_encode\n"
        "  37.50%  app  app  [.] parse_json\n";
    auto p1 = bssan::parse_runtime_profile(perf_rep, "perf_report.txt");
    BSSAN_CHECK_EQ(p1.format, "perf_report");
    BSSAN_CHECK_EQ(p1.symbols.size(), 2u);
    BSSAN_CHECK_EQ(p1.symbols[0].symbol, "hot_encode");

    const std::string perf_scr =
        "app 1234 100.001: cycles:\n"
        "\t7f1000 hot_leaf+0x12 (app)\n"
        "\t7f2000 caller_fn+0x4 (app)\n"
        "\n"
        "app 1234 100.002: cycles:\n"
        "\t7f1000 hot_leaf+0x18 (app)\n"
        "\t7f2000 caller_fn+0x4 (app)\n";
    auto p2 = bssan::parse_runtime_profile(perf_scr, "perf_script.txt");
    BSSAN_CHECK_EQ(p2.format, "perf_script");
    BSSAN_CHECK_NEAR(p2.total_samples, 2.0, 0.1);
}

}  // namespace

int main() {
    test_runtime_profile_cold_hot_advise();
    test_runtime_abba_regression_gate_blocks_compile_win();
    test_perf_report_and_script_parsers();
    return bssan::test::finish("test_runtime_gate");
}
