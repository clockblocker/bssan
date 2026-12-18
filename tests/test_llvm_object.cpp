#include "test_harness.hpp"

#include "bssan/analysis/elf_diff.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/process.hpp"
#include "bssan/core/string_utils.hpp"
#include "bssan/io/object_json.hpp"
#include "bssan/llvm/demangler.hpp"
#include "bssan/llvm/object_inspector.hpp"

#include <cstdlib>
#include <filesystem>
#include <string>
#include <unistd.h>
#include <vector>

using namespace bssan;

int main() {
    // 1. In-process LLVM demangling check (C++20 template + generic lambda)
    BSSAN_CHECK_EQ(demangle_symbol("_Z3fooi"), std::string("foo(int)"));
    BSSAN_CHECK_EQ(demangle_symbol("plain_c_sym"), std::string("plain_c_sym"));

    // 2. Compile two tiny portable C++20 objects and verify in-process LLVM inspection + elf-diff
    auto clang = find_executable("clang++");
    BSSAN_CHECK(clang.has_value());
    if (!clang) return bssan::test::finish("test_llvm_object");

    std::string tmpl = (std::filesystem::temp_directory_path() / "bssan-native-objtest-XXXXXX").string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    char* created = ::mkdtemp(buf.data());
    BSSAN_CHECK(created != nullptr);
    std::filesystem::path tmp(created);

    const std::string src_before = R"(
        namespace demo {
            template <int N> __attribute__((noinline)) int calc(int x) { return x * N + 1; }
            int run(int x) { return calc<4>(x); }
        }
    )";
    const std::string src_after = R"(
        namespace demo {
            template <int N> __attribute__((noinline)) int calc(int x) { return x * N + 1; }
            int run(int x) { return calc<4>(x) + calc<8>(x); }
        }
    )";
    std::string err;
    BSSAN_CHECK(write_string_to_file(tmp / "before.cpp", src_before, err));
    BSSAN_CHECK(write_string_to_file(tmp / "after.cpp", src_after, err));

    auto r1 = run_subprocess_guarded({*clang, "-O2", "-std=c++20", "-c",
                                      (tmp / "before.cpp").string(), "-o", (tmp / "before.o").string()});
    auto r2 = run_subprocess_guarded({*clang, "-O2", "-std=c++20", "-c",
                                      (tmp / "after.cpp").string(), "-o", (tmp / "after.o").string()});
    BSSAN_CHECK_EQ(r1.returncode, 0);
    BSSAN_CHECK_EQ(r2.returncode, 0);

    auto raw_b = inspect_object_file_llvm(tmp / "before.o");
    auto raw_a = inspect_object_file_llvm(tmp / "after.o");
    BSSAN_CHECK(raw_b.ok);
    BSSAN_CHECK(raw_a.ok);
    BSSAN_CHECK(raw_b.sections.count(".text") > 0);
    BSSAN_CHECK(raw_a.defined_symbols.size() > raw_b.defined_symbols.size());

    // Verify COMDAT group detection on template instantiation `demo::calc<4>`
    bool saw_calc_comdat = false;
    for (const auto& s : raw_a.defined_symbols) {
        if (s.demangled.find("demo::calc<4>") != std::string::npos) {
            BSSAN_CHECK(s.size > 0);
            BSSAN_CHECK_EQ(s.binding, std::string("WEAK"));
            if (s.in_comdat.value_or(false)) saw_calc_comdat = true;
        }
    }
    BSSAN_CHECK(saw_calc_comdat);

    auto sum_a = summarize_object_inspection(raw_a, 10, true);
    BSSAN_CHECK(sum_a.populated);
    bool saw_calc_fam = false;
    for (const auto& f : sum_a.top_code_symbol_families) {
        if (f.full_family.find("demo::calc<...>") != std::string::npos) {
            saw_calc_fam = true;
            BSSAN_CHECK_EQ(f.count, 2);
            BSSAN_CHECK(f.total_code_bytes > 0);
        }
    }
    BSSAN_CHECK(saw_calc_fam);

    auto diff = compute_elf_diff(raw_b, raw_a, 15);
    BSSAN_CHECK(diff.delta.defined_symbols > 0);
    BSSAN_CHECK(!diff.grown_families.empty());
    const std::string diff_json = write_elf_diff_report_json(diff, true);
    BSSAN_CHECK(diff_json.find("\"subcommand\": \"elf-diff\"") != std::string::npos);

    // Non-existent object fails honestly
    auto missing = inspect_object_file_llvm(tmp / "does-not-exist.o");
    BSSAN_CHECK(!missing.ok);

    std::error_code ec;
    std::filesystem::remove_all(tmp, ec);
    return bssan::test::finish("test_llvm_object");
}
