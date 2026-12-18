#include "test_harness.hpp"

#include "bssan/analysis/diff_engine.hpp"
#include "bssan/io/diff_json.hpp"

int main() {
    // 1. Canonicalize banned keys
    BSSAN_CHECK_EQ(bssan::canonicalize_banned_key("<iostream>").value_or(""), "iostream");
    BSSAN_CHECK_EQ(bssan::canonicalize_banned_key(" ./foo\\bar.hpp ").value_or(""), "foo/bar.hpp");
    BSSAN_CHECK(!bssan::canonicalize_banned_key("<unbalanced").has_value());

    // 2. Multi-snapshot Pass 1 + Pass 2 + Pass 3 diff with MaxCFG cliff + regression gate
    const std::string snap0 = R"json({
  "pass1": {
    "headers": [
      {"header": "a.hpp", "ok": true, "pp_loc": 1000, "banned": {}},
      {"header": "b.hpp", "ok": true, "pp_loc": 2000, "banned": {"iostream": ["b.hpp", "<iostream>"]}}
    ]
  },
  "pass2": {
    "total_findings": 1,
    "findings": [
      {"file": "a.hpp", "line": 10, "col": 1, "check": "headerbs-inline", "message": "large (50-line function at line 10)"}
    ]
  },
  "pass3": {
    "tus": [
      {"tu": "main.cpp", "ok": true, "ast_stats": {"ast_alloc_bytes": 1000000, "max_cfg_blocks": 100}, "object": {"obj_bytes": 4000}}
    ]
  }
})json";

    const std::string snap1 = R"json({
  "pass1": {
    "headers": [
      {"header": "a.hpp", "ok": true, "pp_loc": 1500, "banned": {"<regex>": ["a.hpp", "<regex>"]}},
      {"header": "b.hpp", "ok": true, "pp_loc": 1000, "banned": {}}
    ]
  },
  "pass2": {
    "total_findings": 2,
    "findings": [
      {"file": "a.hpp", "line": 14, "col": 1, "check": "headerbs-inline", "message": "large (52-line function at line 14)"},
      {"file": "b.hpp", "line": 5, "col": 1, "check": "headerbs-using-ns", "message": "using namespace std in header"}
    ]
  },
  "pass3": {
    "tus": [
      {"tu": "main.cpp", "ok": true, "ast_stats": {"ast_alloc_bytes": 1200000, "max_cfg_blocks": 260}, "object": {"obj_bytes": 4800}}
    ]
  }
})json";

    bssan::DiffSnapshotInput s0, s1;
    std::string err;
    BSSAN_CHECK(bssan::read_diff_snapshot_json_str(snap0, s0, err));
    BSSAN_CHECK(bssan::read_diff_snapshot_json_str(snap1, s1, err));

    auto rep = bssan::compute_multi_diff({s0, s1}, {"base", "cand"});
    BSSAN_CHECK_EQ(rep.pass1.total_changed_headers, 2);
    BSSAN_CHECK_EQ(rep.pass1.banned_changes.size(), 2u);
    // Multiset Pass 2: line-shifted finding matched existing (0 fixed, 1 new!)
    BSSAN_CHECK_EQ(rep.pass2.comparisons.size(), 1u);
    BSSAN_CHECK_EQ(rep.pass2.comparisons[0].new_count, 1);
    BSSAN_CHECK_EQ(rep.pass2.comparisons[0].fixed_count, 0);
    // Pass 3 MaxCFG >2x cliff alert triggered
    BSSAN_CHECK_EQ(rep.pass3.alerts.size(), 1u);
    BSSAN_CHECK_EQ(rep.pass3.alerts[0].id, "max-cfg-cliff");

    auto regs = bssan::evaluate_diff_regressions(rep, 5.0);
    BSSAN_CHECK(!regs.empty());
    rep.passed = regs.empty();
    rep.regressions = regs;

    const std::string js = bssan::write_multi_diff_report_json(rep, true);
    BSSAN_CHECK(js.find("\"subcommand\": \"diff\"") != std::string::npos);
    BSSAN_CHECK(js.find("\"max-cfg-cliff\"") != std::string::npos);
    BSSAN_CHECK(js.find("\"passed\": false") != std::string::npos);

    return bssan::test::finish("test_diff");
}
