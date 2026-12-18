#pragma once

#include <string>

#include "bssan/model/link_types.hpp"

namespace bssan {

std::string write_link_audit_report_json(const LinkAuditReport& report, bool pretty = true);

}  // namespace bssan
