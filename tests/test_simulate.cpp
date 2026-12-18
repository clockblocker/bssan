#include "test_harness.hpp"

#include "bssan/analysis/simulate.hpp"
#include "bssan/io/simulate_json.hpp"

#include <map>
#include <set>
#include <string>

namespace {

void test_critical_path_and_whatif_split_and_pch() {
    // Synthetic 6-node Ninja DAG:
    //   5 compile TUs: long_pole.o (4000ms), t1.o (1000ms), t2.o (1000ms), t3.o (1000ms), t4.o (1000ms)
    //   1 link step: app (1000ms) depending on all 5 TUs.
    // At -j4:
    //   - Baseline wall = 4000 + 1000 = 5000 ms (CPU = 9000 ms)
    //   - Split long_pole.o into k=2 with 200ms parse overhead -> 2 x 2200ms shards:
    //     Workers run [2200, 2200, 1000+1000, 1000+1000] -> compiles finish at 2200ms, link finishes at 3200ms!
    //     CPU increases by +400ms (9000 -> 9400ms), wall drops by -1800ms (5000 -> 3200ms)!
    std::set<std::string> nodes = {"long_pole.o", "t1.o", "t2.o", "t3.o", "t4.o", "app"};
    std::map<std::string, std::set<std::string>> fg = {
        {"long_pole.o", {"app"}},
        {"t1.o", {"app"}},
        {"t2.o", {"app"}},
        {"t3.o", {"app"}},
        {"t4.o", {"app"}},
    };
    std::map<std::string, double> dur = {
        {"long_pole.o", 4000.0},
        {"t1.o", 1000.0},
        {"t2.o", 1000.0},
        {"t3.o", 1000.0},
        {"t4.o", 1000.0},
        {"app", 1000.0},
    };

    auto base = bssan::simulate_dag_schedule(nodes, fg, dur, 4);
    BSSAN_CHECK_NEAR(base.wall_ms, 5000.0, 0.5);
    BSSAN_CHECK_NEAR(base.total_cpu_ms, 9000.0, 0.5);
    BSSAN_CHECK_EQ(base.critical_path.size(), 2u);
    BSSAN_CHECK_EQ(base.critical_path[0], "long_pole.o");
    BSSAN_CHECK_EQ(base.critical_path[1], "app");

    bssan::SplitTuScenarioSpec sp;
    sp.target_match = "long_pole.o";
    sp.shards_k = 2;
    sp.parse_overhead_ms = 200.0;
    auto split_res = bssan::simulate_split_tu_whatif(nodes, fg, dur, 4, base, sp);
    BSSAN_CHECK_EQ(split_res.evidence_kind, "estimated_simulation");
    BSSAN_CHECK_NEAR(split_res.wall_ms, 3200.0, 0.5);
    BSSAN_CHECK_NEAR(split_res.delta_wall_ms, -1800.0, 0.5);
    BSSAN_CHECK_NEAR(split_res.delta_cpu_ms, 400.0, 0.5);

    // Model PCH introduction (pch=600ms, saves 400ms on each of the 5 TUs -> saves 2000ms CPU net +1400ms saved)
    bssan::PchScenarioSpec ps{600.0, 400.0, 500.0};
    auto pch_res = bssan::simulate_pch_whatif(nodes, fg, dur, 4, base, ps);
    BSSAN_CHECK_EQ(pch_res.evidence_kind, "estimated_simulation");
    BSSAN_CHECK_NEAR(pch_res.delta_cpu_ms, -1400.0, 0.5);
    // Wall: 600 (pch) + 3600 (long_pole) + 1000 (app) = 5200ms (proves PCH hurts critical path when 1 huge TU dominates!)
    BSSAN_CHECK_NEAR(pch_res.wall_ms, 5200.0, 0.5);

    // Header extraction reducing long_pole.o + t1.o by 500ms each -> wall drops 5000 -> 4500ms
    auto hdr_res = bssan::simulate_header_extract_whatif(
        nodes, fg, dur, 4, base, "heavy.hpp", {"long_pole.o", "t1.o"}, 500.0);
    BSSAN_CHECK_NEAR(hdr_res.wall_ms, 4500.0, 0.5);
    BSSAN_CHECK_NEAR(hdr_res.delta_cpu_ms, -1000.0, 0.5);

    // Verify strict JSON labeling
    bssan::SimulateReport rep;
    rep.build_dir = "synth";
    rep.parallelism_j = 4;
    rep.baseline.wall_ms = base.wall_ms;
    rep.scenarios = {split_res, pch_res, hdr_res};
    const std::string js = bssan::write_simulate_report_json(rep, true);
    BSSAN_CHECK(js.find("\"evidence_kind\": \"estimated_simulation\"") != std::string::npos);
    BSSAN_CHECK(js.find("\"subcommand\": \"simulate\"") != std::string::npos);
}

}  // namespace

int main() {
    test_critical_path_and_whatif_split_and_pch();
    return bssan::test::finish("test_simulate");
}
