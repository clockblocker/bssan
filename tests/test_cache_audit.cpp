#include "test_harness.hpp"

#include "bssan/analysis/cache_audit.hpp"
#include "bssan/analysis/statistics.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/process.hpp"
#include "bssan/io/cache_json.hpp"

#include <cstdlib>
#include <filesystem>
#include <map>
#include <string>
#include <unistd.h>

namespace {

std::filesystem::path make_temp_dir(const char* prefix) {
    std::string tmpl = (std::filesystem::temp_directory_path() / (std::string(prefix) + "XXXXXX")).string();
    char* d = ::mkdtemp(tmpl.data());
    if (!d) throw std::runtime_error("mkdtemp failed");
    return std::filesystem::path(d);
}

void test_parsers_and_miss_diagnosis() {
    const std::string before_tsv =
        "direct_cache_hit\t10\n"
        "preprocessed_cache_hit\t2\n"
        "cache_miss\t5\n"
        "called_for_link\t1\n";
    const std::string after_tsv =
        "direct_cache_hit\t10\n"
        "preprocessed_cache_hit\t2\n"
        "cache_miss\t9\n"
        "called_for_link\t2\n";
    auto b = bssan::parse_ccache_print_stats(before_tsv);
    auto a = bssan::parse_ccache_print_stats(after_tsv);
    auto d = bssan::diff_cache_snapshots(b, a);
    BSSAN_CHECK(d.available);
    BSSAN_CHECK_EQ(d.total_hits, 0);
    BSSAN_CHECK_EQ(d.misses, 4);
    BSSAN_CHECK_EQ(bssan::classify_cache_state(d, true), "cold_cache");
    BSSAN_CHECK_EQ(bssan::classify_cache_state(d, false), "uncached");

    const std::string scc =
        "Compile requests                     20\n"
        "Cache hits                           19\n"
        "Cache misses                          1\n"
        "Non-cacheable calls                   0\n"
        "Cache errors                          0\n";
    auto sc = bssan::parse_sccache_stats(scc);
    BSSAN_CHECK(sc.available);
    BSSAN_CHECK_EQ(sc.total_hits, 19);
    BSSAN_CHECK_EQ(sc.misses, 1);
    BSSAN_CHECK_EQ(bssan::classify_cache_state(sc, true), "warm_cache");

    // Miss-cause diff: flag/define change + path leak
    const std::string in_a =
        "=== CCACHE INPUT TEXT ===\n"
        "actual_cwd /tmp/build_worktree_a\n"
        "-DFOO=0\n"
        "-I/tmp/build_worktree_a/include\n";
    const std::string in_b =
        "=== CCACHE INPUT TEXT ===\n"
        "actual_cwd /tmp/build_worktree_b\n"
        "-DFOO=1\n"
        "-I/tmp/build_worktree_b/include\n";
    auto causes = bssan::diagnose_ccache_input_diff(in_a, in_b);
    bool has_path = false, has_flag = false;
    for (const auto& c : causes) {
        if (c.category == "path_mismatch") has_path = true;
        if (c.category == "flag_or_define_change") has_flag = true;
    }
    BSSAN_CHECK(has_path);
    BSSAN_CHECK(has_flag);
    // Verify comparability flags `cache_state_mismatch` (warm_cache vs uncached -> incomparable!)
    bssan::MatrixReport m1, m2;
    m1.schema_version = 1;
    m1.tool = "bssan";
    m1.subcommand = "matrix";
    m1.variants = {{"base", "base=aaa", "aaa", "git"}, {"cand", "cand=bbb", "bbb", "git"}};
    m1.compilers = {"clang++:-O2"};
    m1.tus = {"inputs"};
    bssan::MatrixRow rb, rc;
    rb.tu = "inputs"; rb.variant = "base"; rb.compiler = "clang++:-O2"; rb.ok = true; rb.status = "OK"; rb.wall_s = 1.0;
    rc.tu = "inputs"; rc.variant = "cand"; rc.compiler = "clang++:-O2"; rc.ok = true; rc.status = "OK"; rc.wall_s = 1.0;
    m1.rows = {rb, rc};
    m1.cache_state = "uncached";
    m2 = m1;
    m2.cache_state = "warm_cache";
    auto cmp = bssan::check_runs_comparability({m1, m2});
    BSSAN_CHECK(!cmp.comparable);
    bool has_cs_mismatch = false;
    for (const auto& iss : cmp.issues) {
        if (iss.code == "cache_state_mismatch") has_cs_mismatch = true;
    }
    BSSAN_CHECK(has_cs_mismatch);
}

void test_live_isolated_ccache_cold_warm_miss() {
    auto cc = bssan::find_executable("ccache");
    if (!cc.has_value()) return;  // skip cleanly if ccache absent

    auto dir = make_temp_dir("bssan-ccache-test-");
    auto cdir = dir / "ccache_store";
    std::filesystem::create_directories(cdir);
    const auto src = dir / "unit.cpp";
    const auto obj = dir / "unit.o";
    std::string err;
    BSSAN_CHECK(bssan::write_string_to_file(src,
        "#ifndef FOO\n#define FOO 0\n#endif\nint get_val() { return FOO + 42; }\n", err));

    // 1. Cold cache compile
    auto s0 = bssan::snapshot_ccache_stats(cdir);
    auto r1 = bssan::run_subprocess_guarded(
        {"env", "CCACHE_DIR=" + cdir.string(), "CCACHE_DEBUG=1", *cc, "clang++", "-std=c++20", "-c", src.string(), "-o", obj.string()},
        dir, std::nullopt, 30.0);
    BSSAN_CHECK_EQ(r1.returncode, 0);
    auto s1 = bssan::snapshot_ccache_stats(cdir);
    auto d1 = bssan::diff_cache_snapshots(s0, s1);
    BSSAN_CHECK_EQ(bssan::classify_cache_state(d1, true), "cold_cache");
    BSSAN_CHECK_EQ(d1.total_hits, 0);
    BSSAN_CHECK_EQ(d1.misses, 1);

    // 2. Warm rebuild -> 100% cache hit
    auto r2 = bssan::run_subprocess_guarded(
        {"env", "CCACHE_DIR=" + cdir.string(), "CCACHE_DEBUG=1", *cc, "clang++", "-std=c++20", "-c", src.string(), "-o", obj.string()},
        dir, std::nullopt, 30.0);
    BSSAN_CHECK_EQ(r2.returncode, 0);
    auto s2 = bssan::snapshot_ccache_stats(cdir);
    auto d2 = bssan::diff_cache_snapshots(s1, s2);
    BSSAN_CHECK_EQ(bssan::classify_cache_state(d2, true), "warm_cache");
    BSSAN_CHECK_EQ(d2.total_hits, 1);
    BSSAN_CHECK_EQ(d2.misses, 0);

    // 3. Rebuild with changed -DFOO=1 -> cache miss + diagnose flag_or_define_change
    const auto obj2 = dir / "unit2.o";
    auto r3 = bssan::run_subprocess_guarded(
        {"env", "CCACHE_DIR=" + cdir.string(), "CCACHE_DEBUG=1", *cc, "clang++", "-std=c++20", "-DFOO=1", "-c", src.string(), "-o", obj2.string()},
        dir, std::nullopt, 30.0);
    BSSAN_CHECK_EQ(r3.returncode, 0);
    auto s3 = bssan::snapshot_ccache_stats(cdir);
    auto d3 = bssan::diff_cache_snapshots(s2, s3);
    BSSAN_CHECK_EQ(d3.misses, 1);

    // Verify JSON output
    bssan::CacheAuditReport rep;
    rep.cache_tool = "ccache";
    rep.cache_state = bssan::classify_cache_state(d2, true);
    rep.stats = d2;
    const std::string js = bssan::write_cache_audit_report_json(rep, true);
    BSSAN_CHECK(js.find("\"cache_state\": \"warm_cache\"") != std::string::npos);

    std::filesystem::remove_all(dir);
}

}  // namespace

int main() {
    test_parsers_and_miss_diagnosis();
    test_live_isolated_ccache_cold_warm_miss();
    return bssan::test::finish("test_cache_audit");
}
