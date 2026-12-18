#include "test_harness.hpp"

#include "bssan/analysis/statistics.hpp"

#include <cmath>
#include <vector>

using namespace bssan;

int main() {
    // 1. Exact Student-t p-values & critical values
    BSSAN_CHECK_NEAR(student_t_two_sided_p(0.0, 10.0), 1.0, 1e-12);
    // df=10, t=2.228139 -> two-sided p = 0.05
    BSSAN_CHECK_NEAR(student_t_two_sided_p(2.228139, 10.0), 0.05, 1e-5);
    BSSAN_CHECK_NEAR(student_t_critical(0.05, 10.0), 2.228139, 1e-5);
    BSSAN_CHECK_NEAR(normal_two_sided_p(1.959964), 0.05, 1e-5);

    // 2. Exact Mann-Whitney U for n=3 vs n=3 (minimum achievable p = 2/C(6,3) = 0.10)
    {
        auto mw = mann_whitney_u_test({10.0, 10.1, 10.2}, {8.0, 8.1, 8.2});
        BSSAN_CHECK_EQ(mw.method, std::string("exact_permutation"));
        BSSAN_CHECK(mw.p_value.has_value());
        BSSAN_CHECK_NEAR(*mw.p_value, 0.10, 1e-6);
        BSSAN_CHECK(mw.min_achievable_p.has_value());
        BSSAN_CHECK_NEAR(*mw.min_achievable_p, 0.10, 1e-6);
    }

    // 3. Low sample size (n=3) NEVER claims high certainty on stochastic timing
    {
        auto cmp = compare_stochastic_samples({8.79, 8.62, 8.49}, {8.18, 8.20, 8.17}, "wall_s", "s", true);
        BSSAN_CHECK(cmp.classification != "confirmed_improvement");
        BSSAN_CHECK(cmp.noisy);
        BSSAN_CHECK(cmp.confidence != "high");
    }

    // 4. Sufficient clean samples (n=6) confirm improvement and regression
    {
        auto win = compare_stochastic_samples(
            {10.00, 10.05, 9.98, 10.02, 10.01, 9.99},
            {9.00, 9.04, 8.98, 9.01, 9.02, 8.99},
            "wall_s", "s", true);
        BSSAN_CHECK_EQ(win.classification, std::string("confirmed_improvement"));
        BSSAN_CHECK_EQ(win.confidence, std::string("high"));
        BSSAN_CHECK(!win.noisy);

        auto reg = compare_stochastic_samples(
            {9.00, 9.04, 8.98, 9.01, 9.02, 8.99},
            {10.00, 10.05, 9.98, 10.02, 10.01, 9.99},
            "wall_s", "s", true);
        BSSAN_CHECK_EQ(reg.classification, std::string("confirmed_regression"));
        BSSAN_CHECK_EQ(reg.confidence, std::string("high"));
    }

    // 5. Zero-variance samples produce strictly finite outputs (never NaN/Inf)
    {
        auto w = welch_t_test_and_ci({5.0, 5.0, 5.0}, {4.0, 4.0, 4.0});
        BSSAN_CHECK(w.zero_variance.value_or(false));
        BSSAN_CHECK(!w.t_stat.has_value());
        BSSAN_CHECK_NEAR(*w.p_value, 0.0, 1e-12);
        BSSAN_CHECK(std::isfinite(*w.ci_low) && std::isfinite(*w.ci_high));
    }

    // 6. Synthetic L1 vanished-gain repro + deterministic stripped savings replication
    {
        auto make_rep = [](std::vector<double> b_wall, std::vector<double> c_wall) {
            MatrixReport r;
            r.subcommand = "matrix";
            r.variants = {{"base", "e6fdb9ab", "e6fdb9abf445"}, {"l1", "2ec430aa", "2ec430aa851c"}};
            r.compilers = {"clang++:-O2"};
            r.tus = {"inputs"};
            MatrixRow br;
            br.tu = "inputs"; br.variant = "base"; br.compiler = "clang++:-O2"; br.ok = true;
            br.wall_s = b_wall[1]; br.wall_samples_s = b_wall; br.rss_mb = 510.0; br.rss_samples_mb = {510.0, 510.0, 510.0};
            br.strip_tool = "/usr/bin/strip"; br.stripped_obj_bytes = 1302816; br.obj_bytes = 7723448;
            br.text_bytes = 343546; br.strtab_bytes = 242548;
            MatrixRow cr = br;
            cr.variant = "l1"; cr.wall_s = c_wall[1]; cr.wall_samples_s = c_wall;
            cr.stripped_obj_bytes = 1190752; cr.obj_bytes = 7321312;
            r.rows = {br, cr};
            return r;
        };
        MatrixReport run1 = make_rep({8.79, 8.62, 8.49}, {8.19, 8.18, 8.17});  // ~-5.1%
        MatrixReport run2 = make_rep({8.12, 8.10, 8.11}, {8.09, 8.08, 8.07});  // ~-0.3%
        auto conf = analyze_matrix_confidence({run1, run2});
        BSSAN_CHECK(conf.comparable);
        BSSAN_CHECK_EQ(conf.per_tu.size(), 1u);
        const auto& wall = *conf.per_tu[0].metrics.wall_s;
        BSSAN_CHECK_EQ(wall.sub_status, std::string("vanished_on_rerun"));
        BSSAN_CHECK(wall.cross_run.has_value() && wall.cross_run->vanished_gain);
        const auto& strip = *conf.per_tu[0].metrics.stripped_obj_bytes;
        BSSAN_CHECK_EQ(strip.classification, std::string("confirmed_improvement"));
        BSSAN_CHECK(strip.cross_run.has_value() && strip.cross_run->replicated);
    }

    // 7. Mismatched baselines detected as incomparable
    {
        MatrixReport r1, r2;
        r1.subcommand = "matrix"; r2.subcommand = "matrix";
        r1.variants = {{"base", "aaaa1111", "aaaa11112222"}, {"cand", "bbbb1111", "bbbb11112222"}};
        r2.variants = {{"base", "cccc1111", "cccc11112222"}, {"cand", "bbbb1111", "bbbb11112222"}};
        r1.compilers = {"clang++:-O2"}; r2.compilers = {"clang++:-O2"};
        auto chk = check_runs_comparability({r1, r2});
        BSSAN_CHECK(!chk.comparable);
        BSSAN_CHECK(!chk.issues.empty());
        BSSAN_CHECK_EQ(chk.issues[0].code, std::string("baseline_mismatch"));
    }

    return bssan::test::finish("test_statistics");
}
