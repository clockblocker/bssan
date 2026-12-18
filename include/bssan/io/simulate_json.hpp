#pragma once

#include <string>

#include "bssan/model/simulate_types.hpp"

namespace bssan {

std::string write_simulate_report_json(const SimulateReport& rep, bool pretty = true);

}  // namespace bssan
