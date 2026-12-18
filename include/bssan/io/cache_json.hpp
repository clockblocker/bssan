#pragma once

#include <string>

#include "bssan/model/cache_types.hpp"

namespace bssan {

std::string write_cache_audit_report_json(const CacheAuditReport& rep, bool pretty = true);

}  // namespace bssan
