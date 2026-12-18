#pragma once

#include <string>

#include "bssan/model/churn_types.hpp"

namespace bssan {

std::string write_churn_report_json(const ChurnReport& report, bool pretty = true);

}  // namespace bssan
