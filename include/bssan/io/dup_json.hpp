#pragma once

#include <string>

#include "bssan/model/dup_types.hpp"

namespace bssan {

std::string write_dup_report_json(const DupReport& report, bool pretty = true);

}  // namespace bssan
