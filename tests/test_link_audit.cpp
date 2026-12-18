#include "test_harness.hpp"

#include "bssan/analysis/link_audit.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/process.hpp"
#include "bssan/io/link_json.hpp"
#include "bssan/io/trace_json.hpp"
#include "bssan/llvm/demangler.hpp"
#include "bssan/llvm/object_inspector.hpp"

#include <cstdlib>
#include <filesystem>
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

void write_checked(const std::filesystem::path& p, const std::string& s) {
    std::string err;
    if (!bssan::write_string_to_file(p, s, err)) throw std::runtime_error(err);
}

bssan::SubprocessOutcome run_checked(const std::vector<std::string>& cmd, const std::filesystem::path& cwd) {
    auto r = bssan::run_subprocess_guarded(cmd, cwd, std::nullopt, 60.0);
    if (r.timed_out || r.returncode != 0) {
        throw std::runtime_error("failed (" + cmd[0] + "): " + r.stderr_text + "\n" + r.stdout_text);
    }
    return r;
}

void test_real_archive_and_lld_pipeline() {
    auto dir = make_temp_dir("bssan-link-audit-");

    // Shared header with a non-trivial COMDAT inline function emitted into all 3 archive members
    // (modeling Error::format_missing_fields_into repeated across archive members -> 1 copy after link).
    write_checked(dir / "shared.hpp",
                  "#pragma once\n"
                  "__attribute__((noinline)) inline int repeated_comdat_helper(int x) {\n"
                  "    volatile int acc = x;\n"
                  "    for (int i = 0; i < 8; ++i) acc = (acc * 33) ^ (i + x);\n"
                  "    return acc;\n"
                  "}\n");

    // 3 archive members:
    // - m1.cpp: calls repeated_comdat_helper + defines dead_unused_fn (GC target) + icf_copy_a
    write_checked(dir / "m1.cpp",
                  "#include \"shared.hpp\"\n"
                  "__attribute__((noinline)) int dead_unused_fn(int x) {\n"
                  "    volatile int v = x * 17 + 42;\n"
                  "    return v ^ (v >> 3);\n"
                  "}\n"
                  "__attribute__((noinline)) int icf_copy_a(int a, int b) {\n"
                  "    int s = a + b;\n"
                  "    return (s * 31) ^ (a - b);\n"
                  "}\n"
                  "int entry_m1(int x) { return repeated_comdat_helper(x) + icf_copy_a(x, 7); }\n");

    // - m2.cpp: calls repeated_comdat_helper + defines icf_copy_b (byte-identical to icf_copy_a -> ICF!)
    write_checked(dir / "m2.cpp",
                  "#include \"shared.hpp\"\n"
                  "__attribute__((noinline)) int icf_copy_b(int a, int b) {\n"
                  "    int s = a + b;\n"
                  "    return (s * 31) ^ (a - b);\n"
                  "}\n"
                  "int entry_m2(int x) { return repeated_comdat_helper(x + 1) + icf_copy_b(x, 9); }\n");

    // - m3.cpp: calls repeated_comdat_helper (3rd COMDAT emission)
    write_checked(dir / "m3.cpp",
                  "#include \"shared.hpp\"\n"
                  "int entry_m3(int x) { return repeated_comdat_helper(x + 2); }\n");

    write_checked(dir / "main.cpp",
                  "int entry_m1(int); int entry_m2(int); int entry_m3(int);\n"
                  "int main(int argc, char**) { return entry_m1(argc) + entry_m2(argc) + entry_m3(argc); }\n");

    // Compile all objects with -ffunction-sections so GC and ICF operate cleanly at function granularity.
    for (const char* name : {"m1", "m2", "m3", "main"}) {
        run_checked({"clang++", "-std=c++20", "-O2", "-ffunction-sections", "-fdata-sections",
                     "-c", (dir / (std::string(name) + ".cpp")).string(),
                     "-o", (dir / (std::string(name) + ".o")).string()},
                    dir);
    }

    // Create static archive libdemo.a with 3 members.
    const auto arc_path = dir / "libdemo.a";
    run_checked({"ar", "rcs", arc_path.string(),
                 (dir / "m1.o").string(), (dir / "m2.o").string(), (dir / "m3.o").string()},
                dir);

    // Link with LLD emitting --time-trace, -Map, --why-extract, --print-gc-sections, --print-icf-sections.
    const auto exe_path = dir / "demo_exe";
    const auto tt_path = dir / "link_trace.json";
    const auto map_path = dir / "demo.map";
    const auto why_path = dir / "why_extract.txt";
    auto lld_res = run_checked({
        "clang++", "-fuse-ld=lld",
        "-Wl,--gc-sections",
        "-Wl,--print-gc-sections",
        "-Wl,--icf=all",
        "-Wl,--print-icf-sections",
        "-Wl,--time-trace=" + tt_path.string(),
        "-Wl,-Map=" + map_path.string(),
        "-Wl,--why-extract=" + why_path.string(),
        (dir / "main.o").string(),
        arc_path.string(),
        "-o", exe_path.string(),
    }, dir);

    // 1. Verify in-process LLVM Archive member inspection (zero `ar` spawns).
    auto arc_insps = bssan::inspect_object_or_archive_llvm(arc_path);
    BSSAN_CHECK_EQ(arc_insps.size(), 3u);
    for (const auto& m : arc_insps) {
        BSSAN_CHECK(m.ok);
        BSSAN_CHECK(m.is_archive_member);
    }

    // 2. Parse LLD diagnostics + time-trace + final binary.
    bssan::LinkAuditInputs in;
    in.input_objects = arc_insps;
    in.input_objects.push_back(bssan::inspect_object_file_llvm(dir / "main.o"));
    in.linked_binary = bssan::inspect_object_file_llvm(exe_path);
    BSSAN_CHECK(in.linked_binary->ok);

    std::string err;
    bssan::RawTraceDocument tt_doc = bssan::parse_raw_trace_json_file(tt_path);
    BSSAN_CHECK(tt_doc.ok);
    in.link_time = bssan::analyze_lld_time_trace(tt_doc, tt_path.string());
    BSSAN_CHECK(in.link_time->total_link_ms > 0.0);
    BSSAN_CHECK(!in.link_time->phases.empty());

    std::string why_txt, map_txt;
    BSSAN_CHECK(bssan::read_file_to_string(why_path, why_txt, err));
    BSSAN_CHECK(bssan::read_file_to_string(map_path, map_txt, err));

    auto dem = [](std::string_view s) { return bssan::demangle_symbol(s); };
    const std::string lld_combined = lld_res.stdout_text + "\n" + lld_res.stderr_text;
    in.why_extract = bssan::parse_lld_why_extract(why_txt, dem);
    in.gc_sections = bssan::parse_lld_gc_sections(lld_combined);
    in.icf_groups = bssan::parse_lld_icf_sections(lld_combined);
    in.map_entries = bssan::parse_lld_map(map_txt);

    BSSAN_CHECK(in.why_extract.size() >= 3u);
    BSSAN_CHECK(!in.gc_sections.empty());
    BSSAN_CHECK(!in.icf_groups.empty());
    BSSAN_CHECK(!in.map_entries.empty());

    // 3. Run unified LinkAudit and verify exact COMDAT vs GC vs ICF vs surviving attribution!
    in.top_n = 50;
    auto rep = bssan::analyze_link_audit(in);
    BSSAN_CHECK(rep.ok);
    BSSAN_CHECK_EQ(rep.summary.archive_members_inspected, 3);
    BSSAN_CHECK(rep.summary.total_comdat_folded_bytes > 0);
    BSSAN_CHECK(rep.summary.total_gc_discarded_bytes > 0);
    BSSAN_CHECK(rep.summary.total_icf_folded_bytes > 0);
    BSSAN_CHECK(rep.summary.total_linked_surviving_bytes > 0);

    bool found_comdat = false;
    bool found_gc = false;
    bool found_icf = false;
    for (const auto& lc : rep.symbol_lifecycle) {
        if (lc.demangled_name.find("repeated_comdat_helper") != std::string::npos) {
            found_comdat = true;
            BSSAN_CHECK_EQ(lc.archive_member_count, 3);
            BSSAN_CHECK(lc.comdat_folded_bytes > 0);
            BSSAN_CHECK_EQ(lc.linked_instance_count, 1);
            BSSAN_CHECK_EQ(lc.emitted_bytes, lc.comdat_folded_bytes + lc.linked_surviving_bytes);
            BSSAN_CHECK_EQ(lc.disposition, "comdat_folded");
        }
        if (lc.demangled_name.find("dead_unused_fn") != std::string::npos) {
            found_gc = true;
            BSSAN_CHECK(lc.gc_discarded_bytes > 0);
            BSSAN_CHECK_EQ(lc.linked_surviving_bytes, 0);
            BSSAN_CHECK_EQ(lc.disposition, "gc_discarded");
        }
        if (lc.demangled_name.find("icf_copy_") != std::string::npos && lc.icf_folded_bytes > 0) {
            found_icf = true;
            BSSAN_CHECK_EQ(lc.linked_surviving_bytes, 0);
            BSSAN_CHECK_EQ(lc.disposition, "icf_folded");
        }
    }
    BSSAN_CHECK(found_comdat);
    BSSAN_CHECK(found_gc);
    BSSAN_CHECK(found_icf);

    // 4. Verify strict JSON serialization
    const std::string js = bssan::write_link_audit_report_json(rep, true);
    BSSAN_CHECK(js.find("\"subcommand\": \"link-audit\"") != std::string::npos);
    BSSAN_CHECK(js.find("\"total_comdat_folded_bytes\"") != std::string::npos);
    BSSAN_CHECK(js.find("\"total_gc_discarded_bytes\"") != std::string::npos);
    BSSAN_CHECK(js.find("\"total_icf_folded_bytes\"") != std::string::npos);

    std::filesystem::remove_all(dir);
}

void test_cref_parser() {
    const std::string sample =
        "Cross Reference Table\n\n"
        "Symbol                                            File\n"
        "_Z3foov                                           a.o\n"
        "                                                  b.o\n"
        "                                                  c.o\n";
    auto refs = bssan::parse_lld_cref(sample, [](std::string_view s) { return bssan::demangle_symbol(s); });
    BSSAN_CHECK_EQ(refs.size(), 1u);
    BSSAN_CHECK_EQ(refs[0].defining_file, "a.o");
    BSSAN_CHECK_EQ(refs[0].referencing_files.size(), 2u);
    BSSAN_CHECK(refs[0].demangled_symbol.find("foo") != std::string::npos);
}

}  // namespace

int main() {
    test_cref_parser();
    test_real_archive_and_lld_pipeline();
    return bssan::test::finish("test_link_audit");
}
