#include "test_harness.hpp"

#include "bssan/analysis/host_telemetry.hpp"
#include "bssan/io/telemetry_json.hpp"

#include <string>

namespace {

void test_psi_snapshot_and_delta() {
    const std::string before_txt =
        "some avg10=0.05 avg60=0.10 avg300=0.02 total=100000\n"
        "full avg10=0.00 avg60=0.00 avg300=0.00 total=2000\n";
    const std::string after_txt =
        "some avg10=1.25 avg60=0.40 avg300=0.10 total=250500\n"
        "full avg10=0.10 avg60=0.05 avg300=0.01 total=7500\n";

    auto b = bssan::parse_psi_content(before_txt);
    auto a = bssan::parse_psi_content(after_txt);
    BSSAN_CHECK(b.available);
    BSSAN_CHECK(a.available);

    auto d = bssan::compute_psi_delta(b, a);
    BSSAN_CHECK_EQ(d.status, "ok");
    BSSAN_CHECK(d.some_total_delta_us.has_value());
    BSSAN_CHECK_EQ(*d.some_total_delta_us, 150500);
    BSSAN_CHECK(d.full_total_delta_us.has_value());
    BSSAN_CHECK_EQ(*d.full_total_delta_us, 5500);
    BSSAN_CHECK_NEAR(*d.some_avg10_after, 1.25, 0.001);

    // Unavailable PSI stays unavailable + nullopt (never 0!)
    bssan::PsiResourceSnapshot unavail;
    auto d_unavail = bssan::compute_psi_delta(unavail, a);
    BSSAN_CHECK_EQ(d_unavail.status, "unavailable");
    BSSAN_CHECK(!d_unavail.some_total_delta_us.has_value());
    BSSAN_CHECK(!d_unavail.full_total_delta_us.has_value());
}

void test_perf_stat_csv_honest_nulls() {
    // Typical WSL / restricted PMU output: HW counters `<not supported>`, SW counters present.
    const std::string csv =
        "<not supported>,,cycles,0,100.00,,\n"
        "<not counted>,,instructions,0,0.00,,\n"
        "<not supported>,,cache-misses,0,100.00,,\n"
        "4215,,page-faults,123456,100.00,,\n"
        "17,,context-switches,123456,100.00,,\n"
        "3,,cpu-migrations,123456,100.00,,\n";

    auto p = bssan::parse_perf_stat_csv(csv);
    BSSAN_CHECK_EQ(p.status, "partial");
    BSSAN_CHECK_EQ(p.cycles.status, "not_supported");
    BSSAN_CHECK(!p.cycles.value.has_value());
    BSSAN_CHECK_EQ(p.instructions.status, "not_counted");
    BSSAN_CHECK(!p.instructions.value.has_value());
    BSSAN_CHECK_EQ(p.cache_misses.status, "not_supported");
    BSSAN_CHECK(!p.cache_misses.value.has_value());
    BSSAN_CHECK_EQ(p.page_faults.status, "ok");
    BSSAN_CHECK_EQ(*p.page_faults.value, 4215);
    BSSAN_CHECK_EQ(p.context_switches.status, "ok");
    BSSAN_CHECK_EQ(*p.context_switches.value, 17);
    BSSAN_CHECK_EQ(p.cpu_migrations.status, "ok");
    BSSAN_CHECK_EQ(*p.cpu_migrations.value, 3);

    // Verify strict JSON emits explicit `null` for missing counters (NEVER 0!)
    bssan::HostTelemetrySample sample;
    sample.mode = "auto";
    sample.perf = p;
    const std::string js = bssan::write_host_telemetry_sample_json(sample, false);
    BSSAN_CHECK(js.find("\"cycles\":{\"status\":\"not_supported\",\"value\":null}") != std::string::npos);
    BSSAN_CHECK(js.find("\"instructions\":{\"status\":\"not_counted\",\"value\":null}") != std::string::npos);
    BSSAN_CHECK(js.find("\"page_faults\":{\"status\":\"ok\",\"value\":4215}") != std::string::npos);
}

void test_live_host_probe_graceful() {
    auto rep = bssan::run_host_telemetry_probe();
    BSSAN_CHECK(rep.ok);
    BSSAN_CHECK(!rep.capabilities.perf_hw.empty());
    BSSAN_CHECK(!rep.capabilities.psi_cpu.empty());
    const std::string js = bssan::write_host_telemetry_probe_json(rep, true);
    BSSAN_CHECK(js.find("\"subcommand\": \"host-telemetry\"") != std::string::npos);
}

}  // namespace

int main() {
    test_psi_snapshot_and_delta();
    test_perf_stat_csv_honest_nulls();
    test_live_host_probe_graceful();
    return bssan::test::finish("test_host_telemetry");
}
