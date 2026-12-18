#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "bssan/model/stats_types.hpp"

namespace bssan {

struct MatrixPreflightRow {
    std::string variant;
    std::string tu;
    std::string compiler;
    bool ok = false;
    bool timed_out = false;
    std::string error;
};

struct MatrixCompactWallConf {
    std::string classification;
    std::string sub_status;
    std::string confidence;
    std::optional<double> p_value;
    std::optional<double> ci_low_pct;
    std::optional<double> ci_high_pct;
};

struct MatrixFullRow {
    std::string tu;
    std::string variant;
    std::string compiler;
    bool ok = false;
    bool timed_out = false;
    std::string status;  // "OK", "FAIL", "TIMEOUT", "ABSENT", "N/A"
    std::string error;
    std::optional<double> wall_s;
    std::optional<double> user_s;
    std::optional<double> sys_s;
    std::optional<double> rss_mb;
    std::optional<int64_t> obj_bytes;
    std::optional<std::string> strip_tool;
    std::optional<int64_t> stripped_obj_bytes;
    std::optional<std::map<std::string, int64_t>> sections;
    std::optional<int64_t> text_bytes;
    std::optional<int64_t> strtab_bytes;
    std::optional<int64_t> debug_bytes;
    std::optional<int64_t> ast_alloc_bytes;
    std::optional<int64_t> class_tpl_specs;
    std::optional<int64_t> template_spec_types;
    std::optional<int64_t> subst_tpl_parm_types;
    std::optional<int64_t> max_cfg_blocks;
    std::optional<int64_t> max_instantiation_depth;
    std::optional<double> fe_ms;
    std::optional<double> be_ms;
    std::optional<double> exec_ms;
    std::optional<int> rounds;
    std::optional<std::vector<double>> wall_samples_s;
    std::optional<std::vector<double>> rss_samples_mb;
    std::optional<double> wall_spread_pct;
    std::optional<double> noise_floor_pct;
    std::optional<bool> noisy_wall;
    std::optional<double> delta_wall_pct;
    std::optional<double> delta_rss_pct;
    std::optional<double> delta_obj_pct;
    std::optional<double> delta_stripped_obj_pct;
    std::optional<MatrixCompactWallConf> wall_confidence;
};

struct MatrixTotalRow {
    std::string compiler;
    std::string variant;
    bool ok = false;
    int tu_count = 0;
    std::optional<double> wall_s;
    std::optional<double> max_rss_mb;
    std::optional<int64_t> obj_bytes;
    std::optional<int64_t> text_bytes;
    std::optional<int64_t> strtab_bytes;
    std::optional<std::string> strip_tool;
    std::optional<int64_t> stripped_obj_bytes;
    std::optional<std::vector<double>> round_wall_totals_s;
    std::optional<double> delta_wall_pct;
    std::optional<double> delta_rss_pct;
    std::optional<double> delta_obj_pct;
    std::optional<double> delta_text_pct;
    std::optional<double> delta_strtab_pct;
    std::optional<double> delta_stripped_obj_pct;
    std::optional<std::vector<std::string>> added_tus;
    std::optional<std::vector<std::string>> removed_tus;
    std::optional<MatrixCompactWallConf> wall_confidence;
};

struct MatrixFullReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "matrix";
    std::string generated_at_utc;
    std::string suite_kind = "generic";
    bool stats_enabled = true;
    int rounds = 1;
    bool preflight_failed = false;
    std::vector<MatrixPreflightRow> preflight;
    std::vector<MatrixVariant> variants;
    std::vector<std::string> compilers;
    std::vector<std::string> tus;
    std::vector<MatrixFullRow> rows;
    std::optional<std::vector<MatrixTotalRow>> totals;
};

}  // namespace bssan
