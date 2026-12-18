#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "bssan/model/cache_types.hpp"

namespace bssan {

// Parse `ccache --print-stats` TSV output (ccache 3.x & 4.x).
CacheStatsSnapshot parse_ccache_print_stats(std::string_view tsv_text);

// Parse `sccache --show-stats` (text or JSON output).
CacheStatsSnapshot parse_sccache_stats(std::string_view text);

// Compute delta between two snapshots (`after - before`).
CacheStatsSnapshot diff_cache_snapshots(const CacheStatsSnapshot& before,
                                        const CacheStatsSnapshot& after);

// Classify build cache state: "uncached", "cold_cache", "warm_cache", "mixed", "unknown".
std::string classify_cache_state(const CacheStatsSnapshot& delta, bool cache_launcher_active = true);

// Diff two `CCACHE_DEBUG` `.ccache-input-text` files (or raw invocation descriptions)
// to pinpoint exact miss causes (path leak, flag/define drift, PCH mismatch, header hash, etc.).
std::vector<CacheMissCause> diagnose_ccache_input_diff(std::string_view text_a,
                                                       std::string_view text_b);

// Live read-only snapshot helpers (zero cache mutations).
CacheStatsSnapshot snapshot_ccache_stats(const std::optional<std::filesystem::path>& ccache_dir = std::nullopt,
                                         const std::string& ccache_bin = "ccache");
CacheStatsSnapshot snapshot_sccache_stats(const std::string& sccache_bin = "sccache");

std::string format_cache_audit_report(const CacheAuditReport& rep, bool markdown = false);

}  // namespace bssan
