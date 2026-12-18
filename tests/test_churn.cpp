#include "test_harness.hpp"

#include "bssan/analysis/churn.hpp"
#include "bssan/analysis/recommend.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/process.hpp"
#include "bssan/core/sha256.hpp"
#include "bssan/io/churn_json.hpp"
#include "bssan/io/report_json.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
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

void write_file_checked(const std::filesystem::path& p, const std::string& content) {
    std::filesystem::create_directories(p.parent_path());
    std::string err;
    if (!bssan::write_string_to_file(p, content, err)) {
        throw std::runtime_error("write_string_to_file failed: " + err);
    }
}

void run_checked(const std::vector<std::string>& cmd, const std::filesystem::path& cwd) {
    auto res = bssan::run_subprocess_guarded(cmd, cwd, std::nullopt, 60.0);
    if (res.timed_out || res.returncode != 0) {
        throw std::runtime_error("command failed (" + cmd[0] + "): " + res.stderr_text + " " + res.stdout_text);
    }
}

void test_git_numstat_parser_and_dag_wall() {
    const std::string log =
        "@@@1700000000\n"
        "10\t2\tinclude/Obs.h\n"
        "5\t1\tsrc/SceneItems.cpp\n"
        "\n"
        "@@@1700086400\n"
        "3\t0\tsrc/{old => new}/Moved.cpp\n"
        "-\t-\tassets/icon.png\n";
    auto s = bssan::parse_git_log_numstat(log, 1700086400, 30.0);
    BSSAN_CHECK_EQ(s.commits_analyzed, 2);
    BSSAN_CHECK_EQ(s.files["include/Obs.h"].commits, 1);
    BSSAN_CHECK_EQ(s.files["include/Obs.h"].lines_added, 10);
    BSSAN_CHECK_EQ(s.files["include/Obs.h"].lines_deleted, 2);
    BSSAN_CHECK(s.files.count("src/new/Moved.cpp") == 1);

    // Parallel DAG list scheduling: 4 TUs of 1000 ms each + 1 link of 500 ms.
    // At -j4: wall = 1000 + 500 = 1500 ms (CPU = 4500 ms).
    // At -j2: wall = 2000 + 500 = 2500 ms.
    std::set<std::string> affected = {"a.o", "b.o", "c.o", "d.o", "app"};
    std::map<std::string, std::set<std::string>> fg = {
        {"a.o", {"app"}}, {"b.o", {"app"}}, {"c.o", {"app"}}, {"d.o", {"app"}},
    };
    std::map<std::string, int64_t> hist = {
        {"a.o", 1000}, {"b.o", 1000}, {"c.o", 1000}, {"d.o", 1000}, {"app", 500},
    };
    auto w4 = bssan::estimate_dag_wall_ms(affected, fg, hist, 4);
    auto w2 = bssan::estimate_dag_wall_ms(affected, fg, hist, 2);
    BSSAN_CHECK(w4.has_value());
    BSSAN_CHECK(w2.has_value());
    BSSAN_CHECK_NEAR(*w4, 1500.0, 1.0);
    BSSAN_CHECK_NEAR(*w2, 2500.0, 1.0);

    // Missing timings -> nullopt (never fabricate 0!)
    std::map<std::string, int64_t> empty_hist;
    auto w_missing = bssan::estimate_dag_wall_ms(affected, fg, empty_hist, 4);
    BSSAN_CHECK(!w_missing.has_value());
}

void test_obs_like_umbrella_vs_leaf_churn() {
    auto root = make_temp_dir("bssan-churn-test-");
    auto repo = root / "repo";
    auto bld = root / "build";
    std::filesystem::create_directories(repo / "include");
    std::filesystem::create_directories(repo / "src");
    std::filesystem::create_directories(bld);

    // 12 TUs: 10 include umbrella.hpp, 1 is leaf.cpp (no umbrella), 1 is isolated.cpp
    write_file_checked(repo / "include" / "umbrella.hpp", "#pragma once\ninline int kUmbrellaVal = 0;\n");
    for (int i = 0; i < 10; ++i) {
        write_file_checked(repo / "src" / ("mod_" + std::to_string(i) + ".cpp"),
                           "#include \"umbrella.hpp\"\nint fn_" + std::to_string(i) + "() { return kUmbrellaVal + " +
                               std::to_string(i) + "; }\n");
    }
    write_file_checked(repo / "src" / "leaf.cpp", "int leaf_fn() { return 0; }\n");
    write_file_checked(repo / "src" / "main.cpp",
                       "int fn_0(); int leaf_fn(); int main() { return fn_0() + leaf_fn(); }\n");

    // Initialize git repo and create commits:
    // - umbrella.hpp touched 8 times (affecting 10/12 TUs)
    // - leaf.cpp touched 12 times (affecting 1/12 TUs)
    run_checked({"git", "init", "-b", "main"}, repo);
    run_checked({"git", "config", "user.name", "Test"}, repo);
    run_checked({"git", "config", "user.email", "test@example.com"}, repo);
    run_checked({"git", "add", "-A"}, repo);
    run_checked({"git", "commit", "-m", "initial"}, repo);

    for (int i = 1; i <= 7; ++i) {
        write_file_checked(repo / "include" / "umbrella.hpp",
                           "#pragma once\ninline int kUmbrellaVal = " + std::to_string(i) + ";\n");
        run_checked({"git", "add", "include/umbrella.hpp"}, repo);
        run_checked({"git", "commit", "-m", "touch umbrella " + std::to_string(i)}, repo);
    }
    for (int i = 1; i <= 11; ++i) {
        write_file_checked(repo / "src" / "leaf.cpp",
                           "int leaf_fn() { return " + std::to_string(i) + "; }\n");
        run_checked({"git", "add", "src/leaf.cpp"}, repo);
        run_checked({"git", "commit", "-m", "touch leaf " + std::to_string(i)}, repo);
    }

    // Build with Ninja using real clang++ and depfiles so `.ninja_deps` + `.ninja_log` exist.
    std::string ninja_file =
        "rule cxx\n"
        "  depfile = $out.d\n"
        "  deps = gcc\n"
        "  command = clang++ -std=c++20 -I" + (repo / "include").string() + " -MMD -MF $out.d -c $in -o $out\n"
        "rule link\n"
        "  command = clang++ $in -o $out\n\n";
    std::string objs;
    for (int i = 0; i < 10; ++i) {
        std::string obj = "mod_" + std::to_string(i) + ".o";
        ninja_file += "build " + obj + ": cxx " + (repo / "src" / ("mod_" + std::to_string(i) + ".cpp")).string() + "\n";
        objs += " " + obj;
    }
    ninja_file += "build leaf.o: cxx " + (repo / "src" / "leaf.cpp").string() + "\n";
    ninja_file += "build main.o: cxx " + (repo / "src" / "main.cpp").string() + "\n";
    objs += " leaf.o main.o";
    ninja_file += "build app: link" + objs + "\n";
    ninja_file += "default app\n";
    write_file_checked(bld / "build.ninja", ninja_file);
    run_checked({"ninja", "-C", bld.string()}, bld);

    // Overwrite `.ninja_log` with deterministic realistic timings so parallel wall vs CPU is unambiguous:
    // Every TU takes 1000 ms, link takes 400 ms.
    std::string fake_log = "# ninja log v5\n";
    int64_t t = 0;
    for (int i = 0; i < 10; ++i) {
        fake_log += std::to_string(t) + "\t" + std::to_string(t + 1000) + "\t1700000000\tmod_" +
                    std::to_string(i) + ".o\taaaa" + std::to_string(i) + "\n";
        t += 1000;
    }
    fake_log += std::to_string(t) + "\t" + std::to_string(t + 1000) + "\t1700000000\tleaf.o\tbbbb1\n";
    t += 1000;
    fake_log += std::to_string(t) + "\t" + std::to_string(t + 1000) + "\t1700000000\tmain.o\tbbbb2\n";
    t += 1000;
    fake_log += std::to_string(t) + "\t" + std::to_string(t + 400) + "\t1700000000\tapp\tcccc1\n";
    write_file_checked(bld / ".ninja_log", fake_log);

    // Record hashes before running churn (verify working tree is never mutated).
    std::string umb_before, leaf_before, rerr;
    BSSAN_CHECK(bssan::read_file_to_string(repo / "include" / "umbrella.hpp", umb_before, rerr));
    BSSAN_CHECK(bssan::read_file_to_string(repo / "src" / "leaf.cpp", leaf_before, rerr));
    const std::string umb_hash_before = bssan::sha256_hex(umb_before);
    const std::string leaf_hash_before = bssan::sha256_hex(leaf_before);

    bssan::ChurnOptions opts;
    opts.repo_dir = repo;
    opts.parallelism_j = 4;
    auto rep = bssan::analyze_git_churn(bld, opts);

    BSSAN_CHECK(rep.ok);
    BSSAN_CHECK_EQ(rep.total_tus, 12);
    BSSAN_CHECK(!rep.ranked_by_developer_wait.empty());
    BSSAN_CHECK(!rep.ranked_by_compiler_cpu.empty());
    BSSAN_CHECK(!rep.ranked_by_raw_commits.empty());

    // Raw commits: leaf.cpp (12) > umbrella.hpp (8)
    BSSAN_CHECK_EQ(rep.ranked_by_raw_commits[0].path, "src/leaf.cpp");
    BSSAN_CHECK_EQ(rep.ranked_by_raw_commits[0].commits, 12);

    // Developer wait & fleet compiler CPU: umbrella.hpp (8 x 10/12 TUs) MUST rank #1 above leaf.cpp (12 x 1/12 TUs)!
    BSSAN_CHECK_EQ(rep.ranked_by_developer_wait[0].path, "include/umbrella.hpp");
    BSSAN_CHECK_EQ(rep.ranked_by_developer_wait[0].commits, 8);
    BSSAN_CHECK_EQ(rep.ranked_by_developer_wait[0].affected_tus, 10);
    BSSAN_CHECK_EQ(rep.ranked_by_compiler_cpu[0].path, "include/umbrella.hpp");

    // Verify separation of developer wait time (parallel -j4: 3*1000 + 400 = 3400ms/edit) vs fleet CPU (10*1000 + 400 = 10400ms/edit)
    const auto& u = rep.ranked_by_developer_wait[0];
    BSSAN_CHECK(u.est_inc_wall_ms.has_value());
    BSSAN_CHECK(u.est_inc_cpu_ms.has_value());
    BSSAN_CHECK_NEAR(*u.est_inc_wall_ms, 3400.0, 1.0);
    BSSAN_CHECK_NEAR(*u.est_inc_cpu_ms, 10400.0, 1.0);
    BSSAN_CHECK(*u.developer_wait_score_ms < *u.total_compiler_cpu_ms);

    // Verify JSON serialization + advise ingestion
    const std::string js = bssan::write_churn_report_json(rep, true);
    BSSAN_CHECK(js.find("\"subcommand\": \"churn\"") != std::string::npos);
    BSSAN_CHECK(js.find("\"developer_wait_score_ms\"") != std::string::npos);
    bssan::ReportError aerr;
    auto parsed = bssan::parse_bssan_artifact_json(js, "churn.json", "churn.json", aerr);
    BSSAN_CHECK(parsed.has_value());
    BSSAN_CHECK_EQ(parsed->subcommand, "churn");
    auto adv = bssan::generate_recommendations({*parsed});
    BSSAN_CHECK(!adv.recommendations.empty());
    BSSAN_CHECK_EQ(adv.recommendations[0].id, "rec:churn-header-decouple");

    // Verify missing `.ninja_log` honesty: remove `.ninja_log`, timings MUST be null!
    std::filesystem::remove(bld / ".ninja_log");
    auto rep_nolog = bssan::analyze_git_churn(bld, opts);
    BSSAN_CHECK(rep_nolog.ok);
    BSSAN_CHECK(!rep_nolog.ranked_by_developer_wait.empty());
    BSSAN_CHECK(!rep_nolog.ranked_by_developer_wait[0].est_inc_wall_ms.has_value());
    BSSAN_CHECK(!rep_nolog.ranked_by_developer_wait[0].developer_wait_score_ms.has_value());
    const std::string js_nolog = bssan::write_churn_report_json(rep_nolog, false);
    BSSAN_CHECK(js_nolog.find("\"est_inc_wall_ms\":null") != std::string::npos);

    // Verify working tree was NEVER mutated.
    std::string umb_after, leaf_after;
    BSSAN_CHECK(bssan::read_file_to_string(repo / "include" / "umbrella.hpp", umb_after, rerr));
    BSSAN_CHECK(bssan::read_file_to_string(repo / "src" / "leaf.cpp", leaf_after, rerr));
    BSSAN_CHECK_EQ(bssan::sha256_hex(umb_after), umb_hash_before);
    BSSAN_CHECK_EQ(bssan::sha256_hex(leaf_after), leaf_hash_before);

    std::filesystem::remove_all(root);
}

}  // namespace

int main() {
    test_git_numstat_parser_and_dag_wall();
    test_obs_like_umbrella_vs_leaf_churn();
    return bssan::test::finish("test_churn");
}
