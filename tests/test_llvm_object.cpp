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

namespace {

const ElfSectionDiff* find_sec(const ElfDiffReport& rep, const std::string& name) {
    for (const auto& s : rep.sections) {
        if (s.section == name) return &s;
    }
    return nullptr;
}

}  // namespace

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

    auto compile_obj = [&](const std::string& name, const std::string& src,
                           const std::vector<std::string>& extra_flags = {}) -> std::filesystem::path {
        std::string err;
        const auto cpp_p = tmp / (name + ".cpp");
        const auto obj_p = tmp / (name + ".o");
        BSSAN_CHECK(write_string_to_file(cpp_p, src, err));
        std::vector<std::string> cmd = {*clang, "-O2", "-std=c++20", "-c"};
        cmd.insert(cmd.end(), extra_flags.begin(), extra_flags.end());
        cmd.push_back(cpp_p.string());
        cmd.push_back("-o");
        cmd.push_back(obj_p.string());
        auto res = run_subprocess_guarded(cmd);
        BSSAN_CHECK_EQ(res.returncode, 0);
        return obj_p;
    };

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
    const auto obj_b = compile_obj("before", src_before);
    const auto obj_a = compile_obj("after", src_after);

    auto raw_b = inspect_object_file_llvm(obj_b);
    auto raw_a = inspect_object_file_llvm(obj_a);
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
    BSSAN_CHECK(diff.delta.total_code_bytes > 0);
    BSSAN_CHECK(!diff.grown_families.empty());
    const std::string diff_json = write_elf_diff_report_json(diff, true);
    BSSAN_CHECK(diff_json.find("\"schema_version\": 1") != std::string::npos);
    BSSAN_CHECK(diff_json.find("\"subcommand\": \"elf-diff\"") != std::string::npos);
    BSSAN_CHECK(diff_json.find("\"total_code_bytes\":") != std::string::npos);
    BSSAN_CHECK(diff_json.find("\"total_data_bytes\":") != std::string::npos);
    BSSAN_CHECK(diff_json.find("\"total_named_symbol_bytes\":") != std::string::npos);
    BSSAN_CHECK(diff_json.find("\"unique_code_bytes\":") != std::string::npos);
    BSSAN_CHECK(diff_json.find("\"code_alias_overlap_bytes\":") != std::string::npos);
    BSSAN_CHECK(diff_json.find("\"text_padding_or_unnamed_bytes\":") != std::string::npos);
    BSSAN_CHECK(diff_json.find("\"grown_data_families\":") != std::string::npos);
    BSSAN_CHECK(diff_json.find("\"shrunk_data_families\":") != std::string::npos);
    BSSAN_CHECK(diff_json.find("\"grown_code_symbols\":") != std::string::npos);
    BSSAN_CHECK(diff_json.find("\"grown_data_symbols\":") != std::string::npos);

    // 3. Identical functions, changing data: code bytes & code families MUST NOT move!
    const std::string data_only_before = R"(
        #include <cstdint>
        namespace data_case {
            extern const uint8_t kBundle[2048] = {1, 2, 3, 4};
            extern const uint8_t kDiagBlob[64] = {5, 6};
            int g_mutable_buf[16] = {7};
            __attribute__((noinline)) int keep_fn(int x) { return x * 3 + 11; }
        }
    )";
    const std::string data_only_after = R"(
        #include <cstdint>
        namespace data_case {
            extern const uint8_t kBundle[256] = {1, 2, 3, 4};
            extern const uint8_t kDiagBlob[1024] = {5, 6};
            int g_mutable_buf[128] = {7};
            __attribute__((noinline)) int keep_fn(int x) { return x * 3 + 11; }
        }
    )";
    const auto do_b = inspect_object_file_llvm(compile_obj("data_only_b", data_only_before));
    const auto do_a = inspect_object_file_llvm(compile_obj("data_only_a", data_only_after));
    BSSAN_CHECK(do_b.ok && do_a.ok);
    const auto do_diff = compute_elf_diff(do_b, do_a, 15);
    BSSAN_CHECK_EQ(do_diff.delta.total_code_bytes, 0);
    BSSAN_CHECK_EQ(do_diff.delta.unique_code_bytes, 0);
    BSSAN_CHECK_EQ(do_diff.delta.text_section_bytes, 0);
    BSSAN_CHECK(do_diff.grown_families.empty());
    BSSAN_CHECK(do_diff.shrunk_families.empty());
    BSSAN_CHECK(do_diff.grown_code_symbols.empty());
    BSSAN_CHECK(do_diff.shrunk_code_symbols.empty());
    // Data delta: kBundle -1792, kDiagBlob +960, g_mutable_buf +448 -> net -384 B
    BSSAN_CHECK_EQ(do_diff.delta.total_data_bytes, -384);
    BSSAN_CHECK_EQ(do_diff.delta.total_named_symbol_bytes, -384);
    BSSAN_CHECK_EQ(do_diff.before.total_named_symbol_bytes,
                   do_diff.before.total_code_bytes + do_diff.before.total_data_bytes + do_diff.before.total_other_bytes);
    BSSAN_CHECK_EQ(do_diff.after.total_named_symbol_bytes,
                   do_diff.after.total_code_bytes + do_diff.after.total_data_bytes + do_diff.after.total_other_bytes);
    BSSAN_CHECK(!do_diff.grown_data_families.empty());
    BSSAN_CHECK(!do_diff.shrunk_data_families.empty());
    BSSAN_CHECK(do_diff.shrunk_data_families[0].family.find("kBundle") != std::string::npos);
    BSSAN_CHECK_EQ(do_diff.shrunk_data_families[0].delta_bytes, -1792);
    BSSAN_CHECK(do_diff.grown_data_families[0].family.find("kDiagBlob") != std::string::npos);
    BSSAN_CHECK_EQ(do_diff.grown_data_families[0].delta_bytes, 960);
    // Legacy grown_symbols/shrunk_symbols still work for prior readers, now tagged kind="data"
    BSSAN_CHECK(!do_diff.grown_symbols.empty());
    BSSAN_CHECK_EQ(do_diff.grown_symbols[0].kind, std::string("data"));
    BSSAN_CHECK(!do_diff.grown_data_symbols.empty());
    BSSAN_CHECK_EQ(do_diff.grown_data_symbols[0].kind, std::string("data"));

    // ObjectSummary must also keep kBundle/kDiagBlob out of top_code_symbol_families!
    const auto do_sum = summarize_object_inspection(do_a, 10, true);
    for (const auto& cf : do_sum.top_code_symbol_families) {
        BSSAN_CHECK(cf.full_family.find("kBundle") == std::string::npos);
        BSSAN_CHECK(cf.full_family.find("kDiagBlob") == std::string::npos);
    }
    BSSAN_CHECK(!do_sum.top_data_symbol_families.empty());
    BSSAN_CHECK(do_sum.total_data_bytes > 0);
    BSSAN_CHECK(do_sum.total_code_bytes > 0);

    // 4. Identical data, changing functions: data bytes & data families MUST NOT move!
    const std::string code_only_before = R"(
        #include <cstdint>
        namespace code_case {
            extern const uint8_t kTable[512] = {1, 2, 3, 4};
            __attribute__((noinline)) int work(int x) { return x + 1; }
        }
    )";
    const std::string code_only_after = R"(
        #include <cstdint>
        namespace code_case {
            extern const uint8_t kTable[512] = {1, 2, 3, 4};
            __attribute__((noinline)) int work(int x) {
                int s = x;
                for (int i = 0; i < 8; ++i) s = (s * 33) ^ (i + x);
                return s + kTable[x & 511];
            }
            __attribute__((noinline)) int extra_work(int a, int b) {
                return work(a) + work(b) + (a ^ b);
            }
        }
    )";
    const auto co_b = inspect_object_file_llvm(compile_obj("code_only_b", code_only_before));
    const auto co_a = inspect_object_file_llvm(compile_obj("code_only_a", code_only_after));
    BSSAN_CHECK(co_b.ok && co_a.ok);
    const auto co_diff = compute_elf_diff(co_b, co_a, 15);
    BSSAN_CHECK_EQ(co_diff.delta.total_data_bytes, 0);
    BSSAN_CHECK_EQ(co_diff.delta.unique_data_bytes, 0);
    BSSAN_CHECK(co_diff.grown_data_families.empty());
    BSSAN_CHECK(co_diff.shrunk_data_families.empty());
    BSSAN_CHECK(co_diff.grown_data_symbols.empty());
    BSSAN_CHECK(co_diff.shrunk_data_symbols.empty());
    BSSAN_CHECK(co_diff.delta.total_code_bytes > 0);
    BSSAN_CHECK(co_diff.delta.unique_code_bytes > 0);
    BSSAN_CHECK_EQ(co_diff.delta.total_named_symbol_bytes, co_diff.delta.total_code_bytes);
    BSSAN_CHECK(!co_diff.grown_families.empty());
    BSSAN_CHECK(!co_diff.grown_code_symbols.empty());
    BSSAN_CHECK_EQ(co_diff.grown_code_symbols[0].kind, std::string("code"));
    BSSAN_CHECK_EQ(co_diff.grown_code_symbols[0].section, std::string(".text"));

    // 5. Aliasing vs section padding distinction
    // 5a. Adding a function alias increases raw total_code_bytes & code_alias_overlap_bytes,
    //     while unique_code_bytes and .text section size remain unchanged!
    const std::string alias_before = R"(
        extern "C" __attribute__((noinline)) int aliased_target(int x) {
            return (x * 17) ^ (x + 31);
        }
    )";
    const std::string alias_after = R"(
        extern "C" __attribute__((noinline)) int aliased_target(int x) {
            return (x * 17) ^ (x + 31);
        }
        extern "C" int aliased_copy(int x) __attribute__((alias("aliased_target")));
    )";
    const auto al_b = inspect_object_file_llvm(compile_obj("alias_b", alias_before));
    const auto al_a = inspect_object_file_llvm(compile_obj("alias_a", alias_after));
    BSSAN_CHECK(al_b.ok && al_a.ok);
    const auto al_diff = compute_elf_diff(al_b, al_a, 15);
    BSSAN_CHECK_EQ(al_diff.delta.text_section_bytes, 0);
    BSSAN_CHECK_EQ(al_diff.delta.unique_code_bytes, 0);
    BSSAN_CHECK(al_diff.delta.total_code_bytes > 0);
    BSSAN_CHECK_EQ(al_diff.delta.code_alias_overlap_bytes, al_diff.delta.total_code_bytes);
    BSSAN_CHECK_EQ(al_diff.delta.code_alias_symbol_count, 1);
    BSSAN_CHECK_EQ(al_diff.after.total_code_bytes,
                   al_diff.after.unique_code_bytes + al_diff.after.code_alias_overlap_bytes);

    // 5b. Increasing alignment padding grows .text & text_padding_or_unnamed_bytes
    //     while symbol code totals stay 0-delta!
    const std::string pad_before = R"(
        extern "C" __attribute__((noinline)) int pad_a(int x) { return x + 1; }
        extern "C" __attribute__((noinline)) int pad_b(int x) { return x + 2; }
    )";
    const std::string pad_after = R"(
        extern "C" __attribute__((noinline)) int pad_a(int x) { return x + 1; }
        extern "C" __attribute__((noinline, aligned(256))) int pad_b(int x) { return x + 2; }
    )";
    const auto pd_b = inspect_object_file_llvm(compile_obj("pad_b", pad_before));
    const auto pd_a = inspect_object_file_llvm(compile_obj("pad_a", pad_after));
    BSSAN_CHECK(pd_b.ok && pd_a.ok);
    const auto pd_diff = compute_elf_diff(pd_b, pd_a, 15);
    BSSAN_CHECK_EQ(pd_diff.delta.total_code_bytes, 0);
    BSSAN_CHECK_EQ(pd_diff.delta.unique_code_bytes, 0);
    BSSAN_CHECK_EQ(pd_diff.delta.code_alias_overlap_bytes, 0);
    BSSAN_CHECK(pd_diff.delta.text_section_bytes > 0);
    BSSAN_CHECK_EQ(pd_diff.delta.text_padding_or_unnamed_bytes, pd_diff.delta.text_section_bytes);
    const auto* pd_text_sec = find_sec(pd_diff, ".text");
    BSSAN_CHECK(pd_text_sec != nullptr);
    if (pd_text_sec != nullptr) {
        BSSAN_CHECK(pd_text_sec->delta_unique_symbol_bytes.has_value());
        BSSAN_CHECK_EQ(*pd_text_sec->delta_unique_symbol_bytes, 0);
        BSSAN_CHECK(pd_text_sec->delta_padding_or_unnamed_bytes.has_value());
        BSSAN_CHECK_EQ(*pd_text_sec->delta_padding_or_unnamed_bytes, pd_text_sec->delta_bytes);
    }

    // 6. Linked shared library with .data.rel.ro + .rela.dyn visibility
    const std::string relro_before = R"(
        extern "C" __attribute__((noinline)) int target0(int x) { return x + 1; }
        extern "C" __attribute__((noinline)) int target1(int x) { return x + 2; }
        using Fn = int(*)(int);
        extern "C" const Fn kRelroDispatch[] = {
            &target0, &target1, &target0, &target1
        };
    )";
    const std::string relro_after = R"(
        extern "C" __attribute__((noinline)) int target0(int x) { return x + 1; }
        extern "C" __attribute__((noinline)) int target1(int x) { return x + 2; }
        using Fn = int(*)(int);
        extern "C" const Fn kRelroDispatch[] = {
            &target0, &target1, &target0, &target1,
            &target0, &target1, &target0, &target1,
            &target0, &target1, &target0, &target1,
            &target0, &target1, &target0, &target1,
            &target0, &target1, &target0, &target1,
            &target0, &target1, &target0, &target1
        };
    )";
    auto compile_so = [&](const std::string& name, const std::string& src) -> std::filesystem::path {
        std::string err;
        const auto cpp_p = tmp / (name + ".cpp");
        const auto so_p = tmp / ("lib" + name + ".so");
        BSSAN_CHECK(write_string_to_file(cpp_p, src, err));
        auto res = run_subprocess_guarded({
            *clang, "-O2", "-std=c++20", "-fPIC", "-shared", "-Wl,-z,relro",
            cpp_p.string(), "-o", so_p.string()
        });
        BSSAN_CHECK_EQ(res.returncode, 0);
        return so_p;
    };
    const auto so_b = inspect_object_file_llvm(compile_so("relro_b", relro_before));
    const auto so_a = inspect_object_file_llvm(compile_so("relro_a", relro_after));
    BSSAN_CHECK(so_b.ok && so_a.ok);
    const auto relro_diff = compute_elf_diff(so_b, so_a, 15);
    const auto* relro_sec = find_sec(relro_diff, ".data.rel.ro");
    const auto* rela_dyn_sec = find_sec(relro_diff, ".rela.dyn");
    BSSAN_CHECK(relro_sec != nullptr);
    BSSAN_CHECK(rela_dyn_sec != nullptr);
    if (relro_sec != nullptr) {
        BSSAN_CHECK(relro_sec->delta_bytes > 0);
        BSSAN_CHECK(relro_sec->delta_unique_symbol_bytes.has_value());
        BSSAN_CHECK(*relro_sec->delta_unique_symbol_bytes > 0);
    }
    if (rela_dyn_sec != nullptr) {
        BSSAN_CHECK(rela_dyn_sec->delta_bytes > 0);
        // Relocation table is not a symbol-bearing code/data section.
        BSSAN_CHECK(!rela_dyn_sec->before_padding_or_unnamed_bytes.has_value());
    }
    BSSAN_CHECK_EQ(relro_diff.delta.total_code_bytes, 0);
    BSSAN_CHECK(relro_diff.delta.total_data_bytes > 0);

    // Non-existent object fails honestly
    auto missing = inspect_object_file_llvm(tmp / "does-not-exist.o");
    BSSAN_CHECK(!missing.ok);

    std::error_code ec;
    std::filesystem::remove_all(tmp, ec);
    return bssan::test::finish("test_llvm_object");
}
