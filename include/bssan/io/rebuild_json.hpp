#pragma once

#include <string>

#include "bssan/model/rebuild_types.hpp"

namespace bssan {

std::string write_rebuild_report_json(const RebuildReport& report, bool pretty = true);

}  // namespace bssan
