#include "test_harness.hpp"

#include <filesystem>
#include <fstream>
#include <string>

#include "bssan/analysis/rebuild.hpp"
#include "bssan/core/process.hpp"
#include "bssan/core/sha256.hpp"
#include "bssan/core/string_utils.hpp"
#include "bssan/io/rebuild_json.hpp"

int main() {
    namespace fs = std::filesystem;
    const fs::path tmp = fs::temp_directory_path() / "bssan_test_rebuild";
    fs::remove_all(tmp);
    const fs::path src = tmp / "src";
    const fs::path bld = tmp / "build";
    fs::create_directories(src);
    fs::create_directories(bld);

    // Test DOT graph parser ignores style=dotted order-only edges
    {
        const std::string dot = R"dot(
digraph ninja {
"1" [label="a.o"]
"2" [label="a.cpp"]
"3" [label="gen.h"]
"4" [label="rule", shape=ellipse]
"2" -> "4" [arrowhead=none]
"3" -> "4" [style=dotted]
"4" -> "1"
}
)dot";
        auto g = bssan::parse_ninja_graph_dot(dot);
        BSSAN_CHECK(g.count("a.cpp") == 1 && g["a.cpp"].count("a.o") == 1);
        BSSAN_CHECK(g.count("gen.h") == 0);
    }

    // Create a portable relative-path Ninja C++ project with:
    //   - docs.hpp (NOT included by runtime.cpp, included by docs_tool.cpp)
    //   - core.hpp (included by runtime.cpp)
    {
        std::ofstream f(src / "docs.hpp");
        f << "#pragma once\ninline constexpr const char* kDoc = \"v1\";\n";
    }
    {
        std::ofstream f(src / "core.hpp");
        f << "#pragma once\nstruct Core { int x = 1; };\n";
    }
    {
        std::ofstream f(src / "runtime.cpp");
        f << "#include \"core.hpp\"\nint rt() { Core c; return c.x; }\n";
    }
    {
        std::ofstream f(src / "docs_tool.cpp");
        f << "#include \"docs.hpp\"\nconst char* doc_str() { return kDoc; }\n";
    }
    {
        std::ofstream f(src / "main.cpp");
        f << "int rt(); const char* doc_str();\nint main() { return rt() + (doc_str()[0] == 'v' ? 0 : 1); }\n";
    }
    {
        std::ofstream f(bld / "build.ninja");
        f << "rule cxx\n"
             "  command = clang++ -std=c++20 -MD -MF $out.d -I../src -c $in -o $out\n"
             "  depfile = $out.d\n"
             "  deps = gcc\n"
             "rule link\n"
             "  command = clang++ $in -o $out\n"
             "build runtime.o: cxx ../src/runtime.cpp\n"
             "build docs_tool.o: cxx ../src/docs_tool.cpp\n"
             "build main.o: cxx ../src/main.cpp\n"
             "build app: link runtime.o docs_tool.o main.o\n"
             "default app\n";
    }

    auto warm = bssan::run_subprocess_guarded({"ninja", "-C", bld.string()});
    BSSAN_CHECK(warm.returncode == 0);

    // Verify native binary .ninja_deps reader directly!
    std::map<std::string, std::vector<fs::path>> bin_deps;
    const bool bin_ok = bssan::read_ninja_deps_binary(bld, bin_deps);
    BSSAN_CHECK(bin_ok);
    BSSAN_CHECK(bin_deps.count("runtime.o") == 1);
    BSSAN_CHECK(bin_deps.count("docs_tool.o") == 1);

    // Record working-tree hash before sandbox rebuild
    const auto docs_hash_before = bssan::sha256_file_hex(src / "docs.hpp");
    BSSAN_CHECK(docs_hash_before.has_value());

    // 1. Doc-only edit: docs_tool.o rebuilds, runtime.o MUST NOT rebuild!
    bssan::RebuildOptions opts;
    opts.source_dir = src;
    opts.comment_files = {"docs.hpp"};
    opts.forbid_rebuild = {"runtime.o"};
    auto rep = bssan::analyze_incremental_rebuild(bld, opts);
    BSSAN_CHECK(rep.ok);
    BSSAN_CHECK_EQ(rep.mode, "sandbox_copy");
    BSSAN_CHECK(!rep.working_tree_modified);
    BSSAN_CHECK(rep.passed);
    BSSAN_CHECK(rep.unexpected_rebuilds.empty());
    BSSAN_CHECK(rep.actual.has_value());
    if (rep.actual.has_value()) {
        BSSAN_CHECK(rep.actual->ok);
        BSSAN_CHECK_EQ(rep.actual->compile_count, 1);  // only docs_tool.o
        BSSAN_CHECK_EQ(rep.actual->link_count, 1);     // app
    }

    // Working tree must be byte-for-byte untouched!
    const auto docs_hash_after = bssan::sha256_file_hex(src / "docs.hpp");
    BSSAN_CHECK(docs_hash_after == docs_hash_before);

    // 2. Edit core.hpp while forbidding runtime.o -> MUST flag unexpected_rebuilds with dependency chain!
    bssan::RebuildOptions opts_fail;
    opts_fail.source_dir = src;
    opts_fail.comment_files = {"core.hpp"};
    opts_fail.forbid_rebuild = {"runtime.o"};
    auto rep_fail = bssan::analyze_incremental_rebuild(bld, opts_fail);
    BSSAN_CHECK(rep_fail.ok);
    BSSAN_CHECK(!rep_fail.passed);
    BSSAN_CHECK(!rep_fail.unexpected_rebuilds.empty());
    if (!rep_fail.unexpected_rebuilds.empty()) {
        BSSAN_CHECK(!rep_fail.unexpected_rebuilds[0].dependency_chain.empty());
    }

    // 3. Dry-run static fanout (zero compiles)
    bssan::RebuildOptions opts_dry;
    opts_dry.source_dir = src;
    opts_dry.comment_files = {"core.hpp"};
    opts_dry.dry_run = true;
    auto rep_dry = bssan::analyze_incremental_rebuild(bld, opts_dry);
    BSSAN_CHECK(rep_dry.ok);
    BSSAN_CHECK_EQ(rep_dry.mode, "dry_run");
    BSSAN_CHECK(!rep_dry.actual.has_value());
    BSSAN_CHECK_EQ(rep_dry.predicted.compile_count, 1);

    const std::string js = bssan::write_rebuild_report_json(rep, true);
    BSSAN_CHECK(js.find("\"subcommand\": \"rebuild\"") != std::string::npos);
    BSSAN_CHECK(js.find("\"working_tree_modified\": false") != std::string::npos);

    fs::remove_all(tmp);
    return bssan::test::finish("test_rebuild");
}
