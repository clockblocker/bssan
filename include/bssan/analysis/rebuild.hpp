#pragma once

#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "bssan/model/rebuild_types.hpp"

namespace bssan {

struct ReplaceSpec {
    std::string file;
    std::string old_text;
    std::string new_text;
};

struct RebuildOptions {
    std::optional<std::filesystem::path> source_dir;
    std::vector<std::string> targets;
    std::vector<std::string> touch_files;
    std::vector<std::string> comment_files;
    std::vector<ReplaceSpec> replace_specs;
    std::optional<std::filesystem::path> patch_file;
    bool dry_run = false;
    bool in_place_restore = false;
    std::optional<std::string> configure_cmd;
    std::vector<std::string> cmake_args;
    std::vector<std::string> forbid_rebuild;
    std::vector<std::string> expect_rebuild;
    std::optional<int64_t> max_recompiles;
    std::optional<int64_t> max_relinks;
    std::optional<int> jobs;
    std::string ninja_bin = "ninja";
    double timeout_s = 120.0;
};

// Native binary `.ninja_deps` reader (v3 & v4) — avoids spawning `ninja -t deps`.
// Returns false if file missing or unsupported format (caller can fall back to `ninja -t deps`).
bool read_ninja_deps_binary(
    const std::filesystem::path& build_dir,
    std::map<std::string, std::vector<std::filesystem::path>>& deps_by_out);

// Parse `ninja -t deps` text output (fallback when binary `.ninja_deps` unavailable).
std::map<std::string, std::vector<std::filesystem::path>> parse_ninja_deps_text(
    std::string_view text, const std::filesystem::path& build_dir);

// Parse `ninja -t graph` DOT output, collapsing ellipse rule nodes and ignoring `style=dotted` order-only edges.
std::map<std::string, std::set<std::string>> parse_ninja_graph_dot(std::string_view text);

// Parse `FILE::OLD::NEW` replacement specification.
bool parse_replace_spec(std::string_view raw, ReplaceSpec& out, std::string& err);

// Run full incremental rebuild analysis (dry-run, isolated sandbox copy/CMake reconfigure, or --in-place-restore).
RebuildReport analyze_incremental_rebuild(
    const std::filesystem::path& build_dir,
    const RebuildOptions& opts);

}  // namespace bssan
