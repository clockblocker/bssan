#include "test_harness.hpp"

#include <filesystem>
#include <fstream>
#include <string>

#include "bssan/analysis/diff_engine.hpp"
#include "bssan/analysis/scan_engine.hpp"
#include "bssan/io/diff_json.hpp"
#include "bssan/io/scan_json.hpp"
#include "bssan/io/trace_json.hpp"
#include "bssan/llvm/demangler.hpp"
#include "bssan/llvm/object_inspector.hpp"

int main() {
    namespace fs = std::filesystem;
    const fs::path tmp = fs::temp_directory_path() / "bssan_test_scan_whatif";
    fs::remove_all(tmp);
    const fs::path inc = tmp / "include";
    fs::create_directories(inc);

    // 1. Create clean header + heavy banned-pulling header with HeaderBS pitfall
    {
        std::ofstream f(inc / "thin.hpp");
        f << "#pragma once\n#include <cstdint>\nstruct Thin { int32_t id = 0; };\n";
    }
    {
        std::ofstream f(inc / "heavy.hpp");
        f << "#pragma once\n#include <iostream>\n#include \"thin.hpp\"\n"
             "using namespace std;\n"
             "inline int heavy_val(const Thin& t) { return t.id + 1; }\n";
    }
    {
        std::ofstream f(inc / "consumer.hpp");
        f << "#pragma once\n#include \"heavy.hpp\"\ninline int use_h() { Thin t; return heavy_val(t); }\n";
    }

    // 2. Run 3-pass scan (Pass 1 + Pass 2 + Pass 3 synthetic TU)
    bssan::ScanOptions sopts;
    sopts.header_root = inc;
    sopts.include_dirs = {inc};
    sopts.tu_from_headers = 1;
    sopts.use_cache = false;

    auto rep = bssan::run_scan_engine(
        sopts, bssan::inspect_object_file_llvm, bssan::parse_raw_trace_json_file,
        &bssan::demangle_symbol);

    BSSAN_CHECK(rep.pass1.has_value());
    if (rep.pass1.has_value()) {
        BSSAN_CHECK_EQ(rep.pass1->total_headers, 3);
        BSSAN_CHECK_EQ(rep.pass1->failed_headers, 0);
        // consumer.hpp and heavy.hpp both pull <iostream> -> banned!
        int banned_hdrs = 0;
        for (const auto& h : rep.pass1->headers) {
            if (h.banned.count("iostream")) ++banned_hdrs;
        }
        BSSAN_CHECK_EQ(banned_hdrs, 2);
        // Cut-edge dominator ranking should identify heavy.hpp -> <iostream> or consumer -> heavy
        BSSAN_CHECK(!rep.pass1->cut_edge_ranking.empty());
    }

    BSSAN_CHECK(rep.pass2.has_value());
    if (rep.pass2.has_value()) {
        BSSAN_CHECK_EQ(rep.pass2->non_self_contained, 0);
        bool saw_using_ns = false;
        for (const auto& f : rep.pass2->findings) {
            if (f.check == "headerbs-using-namespace") saw_using_ns = true;
        }
        BSSAN_CHECK(saw_using_ns);
    }

    BSSAN_CHECK(rep.pass3.has_value());
    if (rep.pass3.has_value()) {
        BSSAN_CHECK_EQ(rep.pass3->tus.size(), 1u);
        BSSAN_CHECK(rep.pass3->tus[0].ok);
        BSSAN_CHECK(rep.pass3->tus[0].object.obj_bytes > 0);
    }

    // 3. Test what-if-drop: drop <iostream> from heavy.hpp in-memory -> massive PP LOC drop & eliminates banned <iostream>!
    bssan::WhatIfDropOptions wopts;
    wopts.header_root = inc;
    wopts.include_dirs = {inc};
    auto wi = bssan::run_what_if_drop(inc / "heavy.hpp", {"iostream"}, wopts);
    BSSAN_CHECK(wi.before_ok);
    BSSAN_CHECK(wi.after_ok);
    BSSAN_CHECK_EQ(wi.dropped_includes.size(), 1u);
    BSSAN_CHECK(wi.pp_loc.delta < -10000);
    BSSAN_CHECK(!wi.default_banned.eliminated.empty());

    // 4. Verify scan JSON round-trips cleanly into `bssan diff`!
    const std::string scan_js = bssan::write_scan_report_json(rep, true);
    BSSAN_CHECK(scan_js.find("\"subcommand\": \"scan\"") != std::string::npos);
    BSSAN_CHECK(scan_js.find("\"std\": \"c++20\"") != std::string::npos);
    bssan::DiffSnapshotInput ds;
    std::string derr;
    BSSAN_CHECK(bssan::read_diff_snapshot_json_str(scan_js, ds, derr));
    BSSAN_CHECK(ds.has_pass1);
    BSSAN_CHECK_EQ(ds.pass1_headers.size(), 3u);
    BSSAN_CHECK(!ds.pass2_findings.empty());
    BSSAN_CHECK_EQ(ds.pass3_tus.size(), 1u);

    const std::string wi_js = bssan::write_what_if_drop_json(wi, true);
    BSSAN_CHECK(wi_js.find("\"subcommand\": \"what-if-drop\"") != std::string::npos);

    fs::remove_all(tmp);
    return bssan::test::finish("test_scan_and_whatif");
}
