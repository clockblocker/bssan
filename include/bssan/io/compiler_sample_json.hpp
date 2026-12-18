#pragma once

#include <string>

#include "bssan/model/compiler_sample_types.hpp"

namespace bssan {

std::string write_compiler_sample_report_json(const CompilerSampleReport& rep, bool pretty = true);

}  // namespace bssan
