#include "test_harness.hpp"

#include <filesystem>
#include <fstream>

#include "bssan/analysis/ninja_build.hpp"
#include "bssan/io/build_json.hpp"

int main() {
    namespace fs = std::filesystem;
    const fs::path tmp = fs::temp_directory_path() / "bssan_test_ninja_build";
    fs::remove_all(tmp);
    fs::create_directories(tmp);

    // Write a synthetic multi-run v5 .ninja_log
    {
        std::ofstream out(tmp / ".ninja_log");
        out << "# ninja log v5\n";
        // Run 1 (older epoch)
        out << "0\t500\t1700000000\tCMakeFiles/app.dir/src/old.cpp.o\taaaa1111\n";
        // Run 2 (latest epoch: Ninja logs entries in completion / end_ms order)
        out << "100\t900\t1700001000\tCMakeFiles/app.dir/src/beta.cpp.o\tbbbb2222\n";
        out << "0\t1200\t1700001001\tCMakeFiles/app.dir/src/alpha.cpp.o\tbbbb1111\n";
        out << "1200\t1600\t1700001001\tapp\tbbbb3333\n";
    }

    auto rep = bssan::analyze_ninja_log(tmp);
    BSSAN_CHECK(rep.ok);
    BSSAN_CHECK_EQ(rep.ninja_log_version, 5);
    BSSAN_CHECK_EQ(rep.runs_detected, 2);
    BSSAN_CHECK_EQ(rep.selected_run_index, 1);
    BSSAN_CHECK_EQ(rep.tu_count, 2);
    BSSAN_CHECK_EQ(rep.link_count, 1);
    BSSAN_CHECK_EQ(rep.total_targets, 3);
    BSSAN_CHECK_EQ(rep.wall_ms, 1600);
    BSSAN_CHECK_EQ(rep.compile_cpu_ms, 2000);
    BSSAN_CHECK_EQ(rep.link_cpu_ms, 400);
    BSSAN_CHECK_EQ(rep.total_cpu_ms, 2400);
    BSSAN_CHECK_NEAR(rep.effective_parallelism, 1.5, 0.01);
    BSSAN_CHECK_EQ(rep.peak_concurrency, 2);
    BSSAN_CHECK(rep.max_tu.has_value());
    if (rep.max_tu.has_value()) {
        BSSAN_CHECK_EQ(rep.max_tu->dur_ms, 1200);
        BSSAN_CHECK_EQ(rep.max_tu->source_rel, "src/alpha.cpp");
    }

    // Compare against a slightly faster second build
    const fs::path tmp2 = fs::temp_directory_path() / "bssan_test_ninja_build_after";
    fs::remove_all(tmp2);
    fs::create_directories(tmp2);
    {
        std::ofstream out(tmp2 / ".ninja_log");
        out << "# ninja log v6\n";
        out << "100\t800\t1700002000\tCMakeFiles/app.dir/src/beta.cpp.o\tcccc2222\n";
        out << "0\t900\t1700002001\tCMakeFiles/app.dir/src/alpha.cpp.o\tcccc1111\n";
        out << "900\t1200\t1700002001\tapp\tcccc3333\n";
    }
    auto rep2 = bssan::analyze_ninja_log(tmp2);
    BSSAN_CHECK(rep2.ok);
    BSSAN_CHECK_EQ(rep2.ninja_log_version, 6);
    auto cmp = bssan::compare_ninja_builds(rep, rep2);
    BSSAN_CHECK_EQ(cmp.delta_wall_ms, -400);
    BSSAN_CHECK_EQ(cmp.delta_compile_cpu_ms, -400);
    BSSAN_CHECK(!cmp.biggest_wins.empty());

    const std::string js = bssan::write_ninja_build_json(rep2, &cmp, true);
    BSSAN_CHECK(js.find("\"subcommand\": \"build\"") != std::string::npos);
    BSSAN_CHECK(js.find("\"comparison\"") != std::string::npos);
    BSSAN_CHECK(js.find("\"filter\": null") != std::string::npos);

    fs::remove_all(tmp);
    fs::remove_all(tmp2);
    return bssan::test::finish("test_ninja_build");
}
