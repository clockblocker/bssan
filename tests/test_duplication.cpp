#include "test_harness.hpp"

#include <filesystem>
#include <fstream>
#include <string>

#include "bssan/analysis/duplication.hpp"
#include "bssan/core/process.hpp"
#include "bssan/io/dup_json.hpp"
#include "bssan/llvm/object_inspector.hpp"

int main() {
    namespace fs = std::filesystem;
    const fs::path tmp = fs::temp_directory_path() / "bssan_test_duplication";
    fs::remove_all(tmp);
    fs::create_directories(tmp);

    // Header with COMDAT template + static local helper + distinct specializations
    {
        std::ofstream hdr(tmp / "shared.hpp");
        hdr << R"cpp(
#pragma once
#include <cstdint>

template <typename T>
__attribute__((noinline))
T heavy_compute(T x) {
    volatile T acc = x;
    for (int i = 0; i < 64; ++i) {
        acc = static_cast<T>(acc * 3 + i);
    }
    return acc;
}

static __attribute__((noinline))
int local_dup_helper(int v) {
    volatile int acc = v;
    for (int i = 0; i < 40; ++i) acc += (i ^ v);
    return acc;
}
)cpp";
    }
    {
        std::ofstream tu1(tmp / "tu1.cpp");
        tu1 << "#include \"shared.hpp\"\n"
               "int f1(int x) { return heavy_compute<int>(x) + local_dup_helper(x); }\n"
               "long f1_l(long x) { return heavy_compute<long>(x); }\n";
    }
    {
        std::ofstream tu2(tmp / "tu2.cpp");
        tu2 << "#include \"shared.hpp\"\n"
               "int f2(int x) { return heavy_compute<int>(x) + local_dup_helper(x); }\n"
               "short f2_s(short x) { return heavy_compute<short>(x); }\n";
    }
    {
        std::ofstream main_cpp(tmp / "main.cpp");
        main_cpp << "int f1(int); long f1_l(long); int f2(int); short f2_s(short);\n"
                    "int main() { return f1(1) + f2(2) + (int)f1_l(3) + (int)f2_s(4); }\n";
    }

    const fs::path o1 = tmp / "tu1.o";
    const fs::path o2 = tmp / "tu2.o";
    const fs::path om = tmp / "main.o";
    const fs::path bin = tmp / "app";

    auto c1 = bssan::run_subprocess_guarded({"clang++", "-O1", "-std=c++20", "-c", (tmp / "tu1.cpp").string(), "-o", o1.string()});
    auto c2 = bssan::run_subprocess_guarded({"clang++", "-O1", "-std=c++20", "-c", (tmp / "tu2.cpp").string(), "-o", o2.string()});
    auto cm = bssan::run_subprocess_guarded({"clang++", "-O1", "-std=c++20", "-c", (tmp / "main.cpp").string(), "-o", om.string()});
    BSSAN_CHECK(c1.returncode == 0);
    BSSAN_CHECK(c2.returncode == 0);
    BSSAN_CHECK(cm.returncode == 0);

    auto lnk = bssan::run_subprocess_guarded({"clang++", o1.string(), o2.string(), om.string(), "-o", bin.string()});
    BSSAN_CHECK(lnk.returncode == 0);

    // Also drop a bogus non-ELF file to test unavailable_objects handling
    {
        std::ofstream junk(tmp / "broken.o");
        junk << "not an elf object file\n";
    }

    auto i1 = bssan::inspect_object_file_llvm(o1);
    auto i2 = bssan::inspect_object_file_llvm(o2);
    auto ib = bssan::inspect_object_file_llvm(tmp / "broken.o");
    auto ilink = bssan::inspect_object_file_llvm(bin);

    BSSAN_CHECK(i1.ok);
    BSSAN_CHECK(i2.ok);
    BSSAN_CHECK(!ib.ok);
    BSSAN_CHECK(ilink.ok);

    bssan::DupOptions opts;
    opts.min_tu_count = 2;
    auto rep = bssan::analyze_cross_tu_duplication(
        {tmp.string()}, {i1, i2, ib}, ilink, opts);

    BSSAN_CHECK_EQ(rep.summary.object_count, 2);
    BSSAN_CHECK_EQ(rep.summary.unavailable_count, 1);
    BSSAN_CHECK(rep.tool_info.comdat_info_available);
    BSSAN_CHECK(rep.summary.repeated_compile_work.comdat_weak_redundant_bytes > 0);
    BSSAN_CHECK(rep.summary.repeated_compile_work.local_duplicate_bytes > 0);
    BSSAN_CHECK(!rep.repeated_specializations.empty());
    BSSAN_CHECK(!rep.repeated_families.empty());
    BSSAN_CHECK(!rep.ambiguous_matches.local_name_collisions.empty());
    BSSAN_CHECK(rep.tool_info.linked_binary.inspected);

    // Verify exact COMDAT specialization detected heavy_compute<int> with linker_dedup_expected=true
    bool found_heavy_int = false;
    for (const auto& s : rep.repeated_specializations) {
        if (s.demangled_name.find("heavy_compute<int>") != std::string::npos) {
            found_heavy_int = true;
            BSSAN_CHECK_EQ(s.tu_count, 2);
            BSSAN_CHECK(s.linker_dedup_expected);
            BSSAN_CHECK(s.linked_binary_bytes.has_value());
        }
    }
    BSSAN_CHECK(found_heavy_int);

    // Verify template family aggregates int/long/short (3 distinct specializations)
    bool found_family = false;
    for (const auto& f : rep.repeated_families) {
        if (f.family.find("heavy_compute") != std::string::npos) {
            found_family = true;
            BSSAN_CHECK_EQ(f.distinct_specializations, 3);
            BSSAN_CHECK(f.unique_specialization_bytes > 0);
        }
    }
    BSSAN_CHECK(found_family);

    // Verify JSON output
    const std::string js = bssan::write_dup_report_json(rep, true);
    BSSAN_CHECK(js.find("\"subcommand\": \"dup\"") != std::string::npos);
    BSSAN_CHECK(js.find("comdat_weak_redundant_bytes") != std::string::npos);

    fs::remove_all(tmp);
    return bssan::test::finish("test_duplication");
}
