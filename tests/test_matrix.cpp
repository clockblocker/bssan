#include "test_harness.hpp"

#include <filesystem>
#include <fstream>
#include <string>

#include "bssan/analysis/matrix_runner.hpp"
#include "bssan/analysis/regression.hpp"
#include "bssan/io/matrix_json.hpp"
#include "bssan/io/report_json.hpp"
#include "bssan/io/trace_json.hpp"
#include "bssan/llvm/object_inspector.hpp"

int main() {
    namespace fs = std::filesystem;
    const fs::path tmp = fs::temp_directory_path() / "bssan_test_matrix";
    fs::remove_all(tmp);
    const fs::path v_base = tmp / "base";
    const fs::path v_cand = tmp / "cand";
    fs::create_directories(v_base / "include");
    fs::create_directories(v_cand / "include");

    {
        std::ofstream f(v_base / "include" / "api.hpp");
        f << "#pragma once\ninline int api_val(int x) { return x * 2 + 1; }\n";
    }
    {
        std::ofstream f(v_cand / "include" / "api.hpp");
        f << "#pragma once\ninline int api_val(int x) { return x + 1; }\n";
    }
    {
        std::ofstream f(v_base / "main_tu.cpp");
        f << "#include \"api.hpp\"\nint f(int x) { return api_val(x); }\n";
    }
    {
        std::ofstream f(v_cand / "main_tu.cpp");
        f << "#include \"api.hpp\"\nint f(int x) { return api_val(x); }\n";
    }
    // extra_tu.cpp ONLY exists in cand (tests ABSENT TU handling!)
    {
        std::ofstream f(v_cand / "extra_tu.cpp");
        f << "#include \"api.hpp\"\nint g(int x) { return api_val(x) + 3; }\n";
    }

    bssan::MatrixRunOptions opts;
    opts.ref_specs = {{"base", v_base.string()}, {"cand", v_cand.string()}};
    opts.compiler_specs = {{"clang++:-O2", "clang++", {"-O2"}}};
    opts.custom_tus = {{"main", "{ref}/main_tu.cpp"}, {"extra", "{ref}/extra_tu.cpp"}};
    opts.strip_tool = "strip";
    opts.rounds = 2;
    opts.collect_stats = false;
    opts.progress = false;

    const fs::path json_path = tmp / "mat.json";
    int checkpoints = 0;
    std::string err;
    auto rep = bssan::run_matrix_benchmark(
        opts, bssan::inspect_object_file_llvm, bssan::parse_raw_trace_json_file,
        [&](const bssan::MatrixFullReport& cur) {
            ++checkpoints;
            std::string cerr;
            (void)bssan::write_matrix_checkpoint_atomic(json_path, cur, cerr);
        },
        err);

    BSSAN_CHECK(err.empty());
    BSSAN_CHECK(!rep.preflight_failed);
    BSSAN_CHECK(checkpoints >= 2);
    BSSAN_CHECK_EQ(rep.rows.size(), 4u);
    BSSAN_CHECK(rep.totals.has_value());
    if (rep.totals.has_value()) {
        BSSAN_CHECK_EQ(rep.totals->size(), 2u);
        BSSAN_CHECK((*rep.totals)[0].ok);
        BSSAN_CHECK((*rep.totals)[1].ok);
        BSSAN_CHECK_EQ((*rep.totals)[0].tu_count, 1);
        BSSAN_CHECK_EQ((*rep.totals)[1].tu_count, 2);
        BSSAN_CHECK((*rep.totals)[1].added_tus.has_value());
    }

    // Verify ABSENT row exists for (extra, base)
    bool saw_absent = false;
    bool saw_stripped = false;
    for (const auto& r : rep.rows) {
        if (r.tu == "extra" && r.variant == "base" && r.status == "ABSENT") saw_absent = true;
        if (r.tu == "main" && r.ok && r.stripped_obj_bytes.has_value() && *r.stripped_obj_bytes > 0) {
            saw_stripped = true;
        }
    }
    BSSAN_CHECK(saw_absent);
    BSSAN_CHECK(saw_stripped);

    // Pipe the checkpointed matrix JSON straight into `load_bssan_artifact_file` + `build_regression_report`!
    bssan::ReportError rerr;
    auto art = bssan::load_bssan_artifact_file(json_path, rerr);
    BSSAN_CHECK(art.has_value());
    if (art.has_value()) {
        auto reg = bssan::build_regression_report({*art});
        BSSAN_CHECK(reg.tu_accounting.has_value());
        if (reg.tu_accounting.has_value()) {
            BSSAN_CHECK(reg.tu_accounting->moved_cost_detected);
            BSSAN_CHECK_EQ(reg.tu_accounting->added_tus.size(), 1u);
        }
    }

    fs::remove_all(tmp);
    return bssan::test::finish("test_matrix");
}
