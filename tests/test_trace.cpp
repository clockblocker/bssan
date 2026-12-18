#include "test_harness.hpp"

#include "bssan/analysis/attribution.hpp"
#include "bssan/analysis/trace_analyzer.hpp"
#include "bssan/io/trace_json.hpp"
#include "bssan/llvm/demangler.hpp"

#include <string>

using namespace bssan;

int main() {
    // 1. Nested interval-stack self vs inclusive, Source b/e, OptFunction demangle, attribution
    {
        const std::string json = R"json({
          "traceEvents": [
            {"name": "ExecuteCompiler", "ph": "X", "ts": 0, "dur": 40000000},
            {"name": "Frontend", "ph": "X", "ts": 0, "dur": 25000000},
            {"name": "Backend", "ph": "X", "ts": 25000000, "dur": 15000000},
            {"name": "Source", "ph": "b", "pid": 1, "tid": 1, "id": 0, "ts": 100, "args": {"detail": "outer.hpp"}},
            {"name": "Source", "ph": "b", "pid": 1, "tid": 1, "id": 0, "ts": 200, "args": {"detail": "inner.hpp"}},
            {"name": "Source", "ph": "e", "pid": 1, "tid": 1, "id": 0, "ts": 500},
            {"name": "Source", "ph": "e", "pid": 1, "tid": 1, "id": 0, "ts": 700},
            {"name": "InstantiateFunction", "ph": "X", "ts": 1000, "dur": 10000, "args": {"detail": "rfl::Writers<S>::write<int>"}},
            {"name": "InstantiateFunction", "ph": "X", "ts": 2000, "dur": 4000, "args": {"detail": "ns::helper"}},
            {"name": "InstantiateFunction", "ph": "X", "ts": 20000, "dur": 4000, "args": {"detail": "rfl::Writers<S>::write<int>"}},
            {"name": "OptFunction", "ph": "X", "ts": 30000, "dur": 12000, "args": {"detail": "void rfl::Writers<S>::write<int>(S&)"}},
            {"name": "OptFunction", "ph": "X", "ts": 50000, "dur": 6000, "args": {"detail": "void rfl::Writers<S>::write<int>(S&)"}},
            {"name": "OptFunction", "ph": "X", "ts": 60000, "dur": 4000, "args": {"detail": "ns::helper"}},
            {"name": "OptFunction", "ph": "X", "ts": 70000, "dur": 2000, "args": {"detail": "_Z3fooi"}}
          ]
        })json";

        auto doc = parse_raw_trace_json_str(json);
        BSSAN_CHECK(doc.ok);
        TraceAnalyzeOptions opts;
        opts.all_families = true;
        auto tr = analyze_raw_trace(doc, opts, &demangle_symbol);
        BSSAN_CHECK(tr.populated);
        BSSAN_CHECK_EQ(tr.max_instantiation_depth, 2);

        // Source b/e self/inclusive: outer=600us incl / 300us self, inner=300us incl / 300us self
        BSSAN_CHECK_EQ(tr.top_parsed_headers.size(), 2u);
        BSSAN_CHECK_EQ(tr.top_parsed_headers[0].file, std::string("outer.hpp"));
        BSSAN_CHECK_NEAR(tr.top_parsed_headers[0].total_ms, 0.6, 1e-6);
        BSSAN_CHECK_NEAR(tr.top_parsed_headers[0].self_ms, 0.3, 1e-6);

        // Cross-stage attribution
        ObjectSummary empty_obj;
        auto rows = attribute_families(tr, empty_obj);
        bool saw_writer = false, saw_foo = false;
        for (const auto& r : rows) {
            if (r.family == "rfl::Writers<...>::write<...>") {
                saw_writer = true;
                BSSAN_CHECK_EQ(r.match, std::string("normalized"));
                BSSAN_CHECK(r.self.has_value() && r.inclusive.has_value() && r.optimizer.has_value());
                BSSAN_CHECK_NEAR(*r.self->after, 10.0, 1e-6);
                BSSAN_CHECK_NEAR(*r.inclusive->after, 14.0, 1e-6);
                BSSAN_CHECK_NEAR(*r.self->after_avg, 5.0, 1e-6);
                BSSAN_CHECK_NEAR(*r.optimizer->after_avg, 9.0, 1e-6);
                BSSAN_CHECK(!r.elf.has_value());
            }
            if (r.family == "foo(...)") {
                saw_foo = true;
                BSSAN_CHECK(r.optimizer.has_value());
                BSSAN_CHECK_NEAR(*r.optimizer->after, 2.0, 1e-6);
            }
        }
        BSSAN_CHECK(saw_writer);
        BSSAN_CHECK(saw_foo);

        // Serialization via reflect-cpp round-trip sanity
        TraceReport rep;
        rep.ok = true;
        rep.trace = tr;
        rep.family_attribution = rows;
        const std::string out_json = write_trace_report_json(rep, true);
        BSSAN_CHECK(out_json.find("\"family_attribution\"") != std::string::npos);
        BSSAN_CHECK(out_json.find("\"elf\": null") != std::string::npos);
    }

    // 2. Microsecond events survive family aggregation + fallback handles malformed bool dur
    {
        const std::string json = R"({
          "traceEvents": [
            {"name": "ExecuteCompiler", "ph": "X", "ts": 0, "dur": 10000},
            {"name": "InstantiateClass", "ph": "X", "ts": 10, "dur": 1, "args": {"detail": "brief"}},
            {"name": "InstantiateClass", "ph": "X", "ts": 20, "dur": true, "args": {"detail": "bogus"}}
          ]
        })";
        auto doc = parse_raw_trace_json_str(json);
        BSSAN_CHECK(doc.ok);
        auto tr = analyze_raw_trace(doc, {15, true, {}}, &demangle_symbol);
        BSSAN_CHECK_EQ(tr.top_families_by_self_time.size(), 1u);
        BSSAN_CHECK_NEAR(tr.top_families_by_self_time[0].self_ms, 0.001, 1e-9);
    }

    // 3. Wrong schema fails cleanly (no traceEvents)
    {
        auto doc = parse_raw_trace_json_str(R"({"trace": {}})");
        BSSAN_CHECK(!doc.ok);
        BSSAN_CHECK(doc.error.find("traceEvents") != std::string::npos);
    }

    return bssan::test::finish("test_trace");
}
