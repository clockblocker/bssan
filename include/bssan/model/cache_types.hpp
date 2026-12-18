#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace bssan {

struct CacheStatsSnapshot {
    std::string cache_tool = "none";  // "ccache", "sccache", "none"
    bool available = false;
    int64_t direct_hits = 0;
    int64_t preprocessed_hits = 0;
    int64_t total_hits = 0;
    int64_t misses = 0;
    int64_t uncacheable = 0;
    int64_t errors = 0;
    double hit_rate_pct = 0.0;
    std::map<std::string, int64_t> uncacheable_reasons;
};

struct CacheMissCause {
    std::string category;  // "path_mismatch", "flag_or_define_change", "pch_mismatch",
                           // "header_content_change", "compiler_version_change",
                           // "volatile_macro_date_time", "uncacheable_invocation", "unknown"
    std::string detail;
    std::string left_sample;
    std::string right_sample;
};

struct CacheAuditReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "cache-audit";
    bool ok = true;
    std::string error;
    std::string cache_tool = "none";
    std::string cache_state = "unknown";  // "uncached", "cold_cache", "warm_cache", "mixed", "unknown"
    CacheStatsSnapshot stats;
    std::vector<CacheMissCause> miss_causes;
    std::vector<std::string> notes;
};

}  // namespace bssan
