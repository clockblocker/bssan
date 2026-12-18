#pragma once

#include <cstddef>

#include "bssan/model/object_types.hpp"

namespace bssan {

// Build ObjectSummary matching Python `inspect_object_symbols` from RawObjectInspection.
ObjectSummary summarize_object_inspection(
    const RawObjectInspection& raw,
    std::size_t top_n = 8,
    bool all_families = false);

// Compare two object inspections for section, symbol, and template-family bloat.
// Matches Python `compute_elf_diff`.
ElfDiffReport compute_elf_diff(
    const RawObjectInspection& before,
    const RawObjectInspection& after,
    std::size_t top_n = 15);

}  // namespace bssan
