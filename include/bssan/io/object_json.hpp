#pragma once

#include <string>

#include "bssan/model/object_types.hpp"

namespace bssan {

std::string write_object_summary_json(const ObjectSummary& summary, bool pretty = true);
std::string write_elf_diff_report_json(const ElfDiffReport& report, bool pretty = true);

}  // namespace bssan
