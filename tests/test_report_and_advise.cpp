#include "test_harness.hpp"

#include <string>
#include <vector>

#include "bssan/analysis/recommend.hpp"
#include "bssan/analysis/regression.hpp"
#include "bssan/core/sha256.hpp"
#include "bssan/io/report_json.hpp"

namespace {

bssan::ParsedArtifact make_matrix_art(
    const std::string& label,
    const std::string& base_rev,
    const std::string& cand_rev,
    const std::vector<double>& base_wall,
    const std::vector<double>& cand_wall,
    int64_t base_strip,
    int64_t cand_strip,
    bool add_extra_tu = false) {
    bssan::MatrixReport m;
    m.schema_version = 1;
    m.tool = "bssan";
    m.subcommand = "matrix";
    m.variants = {{"base", "base=" + base_rev, base_rev, "git"},
                  {"cand", "cand=" + cand_rev, cand_rev, "git"}};
    m.compilers = {"clang++:-O2"};
    m.tus = {"inputs"};
    if (add_extra_tu) m.tus.push_back("codec");
    m.rounds = static_cast<int>(base_wall.size());

    auto make_row = [](const std::string& tu, const std::string& var,
                       const std::vector<double>& w, int64_t strip_b) {
        bssan::MatrixRow r;
        r.tu = tu;
        r.variant = var;
        r.compiler = "clang++:-O2";
        r.ok = true;
        r.status = "OK";
        r.wall_s = w[w.size() / 2];
        r.wall_samples_s = w;
        r.rss_mb = 200.0;
        r.rss_samples_mb = std::vector<double>(w.size(), 200.0);
        r.strip_tool = "strip";
        r.stripped_obj_bytes = strip_b;
        r.obj_bytes = strip_b * 2;
        return r;
    };

    m.rows.push_back(make_row("inputs", "base", base_wall, base_strip));
    m.rows.push_back(make_row("inputs", "cand", cand_wall, cand_strip));

    if (add_extra_tu) {
        bssan::MatrixRow absent;
        absent.tu = "codec";
        absent.variant = "base";
        absent.compiler = "clang++:-O2";
        absent.ok = false;
        absent.status = "ABSENT";
        m.rows.push_back(absent);
        m.rows.push_back(make_row("codec", "cand",
                                  std::vector<double>(cand_wall.size(), 2.0), 40000));
    }

    bssan::ParsedArtifact art;
    art.label = label;
    art.path = label;
    art.subcommand = "matrix";
    art.sha256 = bssan::sha256_hex(label);
    art.matrix = std::move(m);
    return art;
}

}  // namespace

int main() {
    // 1. SHA-256 NIST standard vector check
    BSSAN_CHECK_EQ(bssan::sha256_hex("abc"),
                   "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // 2. Exit 0 (improve): 5-round clear win on both wall and size
    {
        auto art = make_matrix_art(
            "win.json", "aaaa", "bbbb",
            {10.0, 10.1, 10.0, 9.9, 10.0},
            {8.0, 8.1, 8.0, 7.9, 8.0},
            100000, 85000);
        auto rep = bssan::build_regression_report({art});
        BSSAN_CHECK_EQ(rep.decision.exit_code, bssan::kExitPass);
        BSSAN_CHECK_EQ(rep.decision.verdict, "improve");
        BSSAN_CHECK_EQ(rep.decision.action, "accept");
        BSSAN_CHECK(rep.decision.confirmed_wall_improvement);
        BSSAN_CHECK(rep.decision.confirmed_size_improvement);
        const std::string js = bssan::write_regression_report_json(rep, true);
        BSSAN_CHECK(js.find("\"report_schema_version\": \"1.0\"") != std::string::npos);
        BSSAN_CHECK(js.find("\"engine\": \"bssan-native\"") != std::string::npos);
    }

    // 3. Exit 1 (regress): deterministic stripped_obj_bytes +10% regression
    {
        auto art = make_matrix_art(
            "reg.json", "aaaa", "bbbb",
            {10.0, 10.0, 10.0, 10.0, 10.0},
            {10.0, 10.0, 10.0, 10.0, 10.0},
            100000, 110000);
        auto rep = bssan::build_regression_report({art});
        BSSAN_CHECK_EQ(rep.decision.exit_code, bssan::kExitRegress);
        BSSAN_CHECK_EQ(rep.decision.verdict, "regress");
        BSSAN_CHECK_EQ(rep.decision.action, "reject");
    }

    // 4. Exit 2 (error): mismatched baseline SHA across reruns
    {
        auto r1 = make_matrix_art("r1.json", "aaaa", "bbbb",
                                  {10.0, 10.0, 10.0}, {9.5, 9.5, 9.5}, 100000, 90000);
        auto r2 = make_matrix_art("r2.json", "cccc", "bbbb",
                                  {10.0, 10.0, 10.0}, {9.5, 9.5, 9.5}, 100000, 90000);
        auto rep = bssan::build_regression_report({r1, r2});
        BSSAN_CHECK_EQ(rep.decision.exit_code, bssan::kExitError);
        BSSAN_CHECK_EQ(rep.decision.verdict, "error");
        BSSAN_CHECK_EQ(rep.decision.action, "fix_error");
        BSSAN_CHECK(!rep.errors.empty());
    }

    // 5. Exit 3 (inconclusive) balanced vs Exit 0 (--objective size): L1 vanished-on-rerun repro
    {
        auto r1 = make_matrix_art("l1_r1.json", "e6fdb9ab", "2ec430aa",
                                  {10.0, 10.1, 9.9}, {9.4, 9.5, 9.5}, 100000, 91400);
        auto r2 = make_matrix_art("l1_r2.json", "e6fdb9ab", "2ec430aa",
                                  {10.0, 10.0, 10.1}, {9.98, 10.0, 9.96}, 100000, 91400);
        auto rep_bal = bssan::build_regression_report({r1, r2});
        BSSAN_CHECK_EQ(rep_bal.decision.exit_code, bssan::kExitInconclusive);
        BSSAN_CHECK_EQ(rep_bal.decision.verdict, "inconclusive");
        BSSAN_CHECK_EQ(rep_bal.decision.action, "remeasure");

        bssan::RegressionReportOptions size_opts;
        size_opts.objective = "size";
        auto rep_size = bssan::build_regression_report({r1, r2}, nullptr, nullptr, nullptr,
                                                       nullptr, {}, {}, size_opts);
        BSSAN_CHECK_EQ(rep_size.decision.exit_code, bssan::kExitPass);
        BSSAN_CHECK_EQ(rep_size.decision.verdict, "improve");
        BSSAN_CHECK(rep_size.decision.confirmed_size_improvement);
    }

    // 6. Moved TU accounting triggers rec:moved-tu-cost-accounting recommendation
    {
        auto art = make_matrix_art(
            "moved.json", "aaaa", "bbbb",
            {10.0, 10.0, 10.0, 10.0, 10.0},
            {7.5, 7.5, 7.5, 7.5, 7.5},
            100000, 70000, true);
        auto adv = bssan::generate_recommendations({art});
        bool found_moved = false;
        for (const auto& r : adv.recommendations) {
            if (r.id == "rec:moved-tu-cost-accounting") found_moved = true;
        }
        BSSAN_CHECK(found_moved);
        const std::string js = bssan::write_advise_report_json(adv, true);
        BSSAN_CHECK(js.find("rec:moved-tu-cost-accounting") != std::string::npos);
        BSSAN_CHECK(js.find("value_text") == std::string::npos);  // wire DTO uses unified "value"
    }

    return bssan::test::finish("test_report_and_advise");
}
