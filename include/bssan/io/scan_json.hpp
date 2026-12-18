#pragma once

#include <string>

#include "bssan/model/scan_types.hpp"

namespace bssan {

std::string write_scan_report_json(const ScanReport& report, bool pretty = true);
std::string write_what_if_drop_json(const WhatIfDropReport& report, bool pretty = true);

}  // namespace bssan
