#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "bssan/model/object_types.hpp"
#include "bssan/model/process_types.hpp"
#include "bssan/model/trace_types.hpp"

namespace bssan {

struct ScanPass1Header {
    std::string header;
    std::string abs_path;
    bool ok = false;
    bool timed_out = false;
    std::string error;
    int64_t raw_loc = 0;
    int64_t pp_loc = 0;
    int64_t pp_tokens = 0;
    int64_t pp_bytes = 0;
    double amplification = 0.0;
    int64_t unique_includes = 0;
    int64_t project_includes = 0;
    int64_t system_includes = 0;
    int64_t max_include_depth = 0;
    std::vector<std::string> project_include_list;
    std::map<std::string, std::vector<std::string>> banned;
    std::map<std::string, std::string> banned_culprits;
};

struct ScanCutEdgeRow {
    std::string edge;
    std::string from_header;
    std::string header;  // target header B (used by advise)
    bool is_system = false;
    int64_t freed_includes = 0;
    int64_t exclusive_pp_loc = 0;
    int64_t affected_headers = 0;
    int64_t leverage = 0;
    std::vector<std::string> freed_banned;
};

struct ScanPass1Report {
    int64_t total_headers = 0;
    int64_t failed_headers = 0;
    int64_t cache_hits = 0;
    std::vector<ScanPass1Header> headers;
    std::vector<ScanCutEdgeRow> cut_edge_ranking;
};

struct ScanFlagMatrixEntry {
    std::string flag;
    int64_t total_pp_loc = 0;
    int64_t delta_pp_loc = 0;
    int64_t headers_with_banned = 0;
};

struct ScanHygieneFinding {
    std::string file;
    int line = 0;
    int col = 1;
    std::string check;
    std::string severity = "warning";
    std::string message;
};

struct ScanPass2Report {
    int64_t total_headers = 0;
    int64_t non_self_contained = 0;
    int64_t broken_guards = 0;
    int64_t guard_collisions = 0;
    int64_t total_findings = 0;
    int64_t cache_hits = 0;
    std::vector<ScanHygieneFinding> findings;
};

struct ScanPass3Tu {
    std::string tu;
    std::string abs_path;
    bool ok = false;
    bool timed_out = false;
    std::string error;
    std::optional<TimingMetrics> timing;
    AstStats ast_stats;
    TraceAnalysis trace;
    ObjectSummary object;
    std::vector<Pass3Smell> smells;
};

struct ScanPass3Report {
    std::vector<ScanPass3Tu> tus;
};

struct ScanReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "scan";
    std::string std_ver = "c++20";
    std::vector<std::string> passes;
    std::optional<ScanPass1Report> pass1;
    std::optional<std::vector<ScanFlagMatrixEntry>> pass1_flag_matrix;
    std::optional<ScanPass2Report> pass2;
    std::optional<ScanPass3Report> pass3;
    std::vector<std::string> violations;
};

// `bssan what-if-drop` DTOs
struct WhatIfDropLine {
    int line = 0;
    std::string raw_line;
    std::string matched_pattern;
};

struct WhatIfDelta {
    int64_t before = 0;
    int64_t after = 0;
    int64_t delta = 0;
    double pct = 0.0;
};

struct WhatIfBannedDelta {
    std::vector<std::string> before;
    std::vector<std::string> after;
    std::vector<std::string> eliminated;
    std::map<std::string, std::vector<std::string>> eliminated_chains;
};

struct WhatIfDropReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "what-if-drop";
    std::string header;
    std::string abs_path;
    std::vector<std::string> drop_patterns;
    bool transitive = false;
    std::vector<WhatIfDropLine> dropped_includes;
    std::vector<std::string> shadowed_headers;
    std::vector<std::string> transitive_hint_matches;
    bool before_ok = false;
    bool after_ok = false;
    bool timed_out = false;
    std::string before_error;
    std::string after_error;
    WhatIfDelta pp_loc;
    WhatIfDelta pp_tokens;
    WhatIfDelta pp_bytes;
    WhatIfDelta unique_includes;
    WhatIfDelta project_includes;
    WhatIfDelta system_includes;
    WhatIfBannedDelta default_banned;
    WhatIfBannedDelta strict_banned;
    std::vector<std::string> eliminated_project_includes;
};

}  // namespace bssan
