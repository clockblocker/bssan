#pragma once

#include <string>

#include "bssan/model/build_types.hpp"

namespace bssan {

std::string write_ninja_build_json(const NinjaBuildAnalysis& analysis,
                                   const NinjaBuildComparison* vs = nullptr,
                                   bool pretty = true);

}  // namespace bssan
