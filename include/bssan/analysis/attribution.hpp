#pragma once

#include <optional>
#include <vector>

#include "bssan/model/trace_types.hpp"

namespace bssan {

// Join recorded family measurements across stages (self, inclusive, optimizer, elf)
// without summing their costs. Exact port of Python bssan.attribution.attribute_families.
std::vector<AttributionRow> attribute_families(
    const TraceAnalysis& after_trace,
    const ObjectSummary& after_obj,
    const TraceAnalysis* before_trace = nullptr,
    const ObjectSummary* before_obj = nullptr);

// Compare recorded family measurements between two runs.
// Exact port of Python bssan.trace.compare_trace_families.
FamilyDiffs compare_trace_families(
    const TraceAnalysis& before_trace,
    const ObjectSummary& before_obj,
    const TraceAnalysis& after_trace,
    const ObjectSummary& after_obj);

}  // namespace bssan
