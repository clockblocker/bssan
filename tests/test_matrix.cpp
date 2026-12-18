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
    opts.rounds = 3;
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
        BSSAN_CHECK((*rep.totals)[0].strip_tool.has_value());
        BSSAN_CHECK((*rep.totals)[1].strip_tool.has_value());
        BSSAN_CHECK((*rep.totals)[0].delta_stripped_obj_pct.has_value());
        BSSAN_CHECK((*rep.totals)[1].delta_stripped_obj_pct.has_value());
        BSSAN_CHECK((*rep.totals)[1].wall_confidence.has_value());
        BSSAN_CHECK((*rep.totals)[0].round_wall_totals_s.has_value());
        BSSAN_CHECK_EQ((*rep.totals)[0].round_wall_totals_s->size(), 3u);
    }

    // Verify ABSENT row AND non-moved baseline strip_tool / wall_samples_s / cand delta_stripped_obj_pct & wall_confidence!
    bool saw_absent = false;
    bool saw_base_main = false;
    bool saw_cand_main = false;
    for (const auto& r : rep.rows) {
        if (r.tu == "extra" && r.variant == "base" && r.status == "ABSENT") saw_absent = true;
        if (r.tu == "main" && r.variant == "base") {
            saw_base_main = true;
            BSSAN_CHECK(r.ok);
            BSSAN_CHECK(r.strip_tool.has_value());
            BSSAN_CHECK_EQ(*r.strip_tool, "strip");
            BSSAN_CHECK(r.stripped_obj_bytes.has_value() && *r.stripped_obj_bytes > 0);
            BSSAN_CHECK(r.delta_stripped_obj_pct.has_value());
            BSSAN_CHECK_NEAR(*r.delta_stripped_obj_pct, 0.0, 1e-6);
            BSSAN_CHECK(r.wall_samples_s.has_value());
            BSSAN_CHECK_EQ(r.wall_samples_s->size(), 3u);
        }
        if (r.tu == "main" && r.variant == "cand") {
            saw_cand_main = true;
            BSSAN_CHECK(r.ok);
            BSSAN_CHECK(r.strip_tool.has_value());
            BSSAN_CHECK_EQ(*r.strip_tool, "strip");
            BSSAN_CHECK(r.stripped_obj_bytes.has_value() && *r.stripped_obj_bytes > 0);
            // Regression guard for use-after-move bug in recompute_matrix_deltas:
            BSSAN_CHECK(r.delta_stripped_obj_pct.has_value());
            BSSAN_CHECK(r.wall_confidence.has_value());
            BSSAN_CHECK(r.wall_samples_s.has_value());
            BSSAN_CHECK_EQ(r.wall_samples_s->size(), 3u);
        }
    }
    BSSAN_CHECK(saw_absent);
    BSSAN_CHECK(saw_base_main);
    BSSAN_CHECK(saw_cand_main);

    // Deterministic unit check on recompute_matrix_deltas with known 2-variant stripped bytes & 5-round samples
    {
        bssan::MatrixFullReport synthetic;
        synthetic.variants = {{"r4", "r4=aaa", "aaa", "dir"}, {"layout", "layout=bbb", "bbb", "dir"}};
        synthetic.compilers = {"clang++:-O2"};
        synthetic.tus = {"inputs", "protocol"};
        synthetic.rounds = 5;

        auto mk = [](const std::string& tu, const std::string& var, double w,
                     std::vector<double> ws, int64_t sb) {
            bssan::MatrixFullRow row;
            row.tu = tu; row.variant = var; row.compiler = "clang++:-O2";
            row.ok = true; row.status = "OK";
            row.wall_s = w; row.wall_samples_s = std::move(ws);
            row.rss_mb = 200.0; row.obj_bytes = sb * 2;
            row.strip_tool = "strip"; row.stripped_obj_bytes = sb;
            row.text_bytes = sb / 2; row.strtab_bytes = sb / 4;
            return row;
        };
        synthetic.rows = {
            mk("inputs", "r4", 10.0, {10.0, 10.1, 9.9, 10.0, 10.0}, 995424),
            mk("inputs", "layout", 9.0, {9.0, 9.1, 8.9, 9.0, 9.0}, 992360),
            mk("protocol", "r4", 5.0, {5.0, 5.1, 4.9, 5.0, 5.0}, 200000),
            mk("protocol", "layout", 4.5, {4.5, 4.6, 4.4, 4.5, 4.5}, 190000),
        };
        bssan::recompute_matrix_deltas(synthetic);
        const auto& cand_in = synthetic.rows[1];
        BSSAN_CHECK(cand_in.delta_stripped_obj_pct.has_value());
        BSSAN_CHECK_NEAR(*cand_in.delta_stripped_obj_pct, -0.3, 0.05);
        BSSAN_CHECK(cand_in.wall_confidence.has_value());
        BSSAN_CHECK_EQ(cand_in.wall_confidence->classification, "confirmed_improvement");
        BSSAN_CHECK(synthetic.rows[0].wall_samples_s.has_value());
        BSSAN_CHECK_EQ(synthetic.rows[0].wall_samples_s->size(), 5u);
        BSSAN_CHECK(synthetic.totals.has_value());
        BSSAN_CHECK_EQ(synthetic.totals->size(), 2u);
        BSSAN_CHECK((*synthetic.totals)[1].delta_stripped_obj_pct.has_value());
        BSSAN_CHECK((*synthetic.totals)[1].wall_confidence.has_value());
        BSSAN_CHECK_EQ((*synthetic.totals)[1].wall_confidence->classification, "confirmed_improvement");
    }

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
