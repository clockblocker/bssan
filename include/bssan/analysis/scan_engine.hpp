#pragma once

#include <cstddef>
#include <filesystem>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "bssan/model/object_types.hpp"
#include "bssan/model/scan_types.hpp"
#include "bssan/model/trace_types.hpp"

namespace bssan {

struct ScanOptions {
    std::filesystem::path header_root;
    std::vector<std::string> explicit_headers;
    std::vector<std::string> exclude_globs;
    std::vector<std::filesystem::path> include_dirs;
    std::vector<std::string> defines;
    std::vector<std::string> extra_flags;
    std::vector<std::filesystem::path> tus;
    int tu_from_headers = 0;
    std::set<std::string> passes = {"includes", "hygiene", "stats"};
    std::string clang = "clang++";
    std::string std_ver = "c++20";
    bool strict_banned = false;
    std::vector<std::string> flag_matrix;
    bool use_cache = true;
    std::optional<std::filesystem::path> cache_dir;
    std::size_t top_n = 15;
    int granularity_us = 25;
    double timeout_s = 120.0;
    std::optional<int64_t> max_pp_loc;
    bool fail_on_banned = false;
    bool fail_on_hygiene = false;
};

struct WhatIfDropOptions {
    std::string clang = "clang++";
    std::string std_ver = "c++20";
    std::optional<std::filesystem::path> header_root;
    std::vector<std::filesystem::path> include_dirs;
    std::vector<std::string> defines;
    std::vector<std::string> extra_flags;
    bool transitive = false;
    double timeout_s = 120.0;
};

using ScanInspectObjFn = std::function<RawObjectInspection(const std::filesystem::path&)>;
using ScanParseTraceFn = std::function<RawTraceDocument(const std::filesystem::path&)>;
using ScanDemangleFn = std::function<std::string(std::string_view)>;

std::vector<std::filesystem::path> collect_scan_headers(
    const std::filesystem::path& root,
    const std::vector<std::string>& explicit_headers,
    const std::vector<std::string>& exclude_globs);

ScanReport run_scan_engine(
    const ScanOptions& opts,
    const ScanInspectObjFn& inspect_obj,
    const ScanParseTraceFn& parse_trace,
    const ScanDemangleFn& demangle);

WhatIfDropReport run_what_if_drop(
    const std::filesystem::path& header_path,
    const std::vector<std::string>& drop_patterns,
    const WhatIfDropOptions& opts);

std::string format_scan_report(const ScanReport& rep, std::size_t top_n = 15, bool markdown = false);
std::string format_what_if_drop_report(const WhatIfDropReport& rep, bool markdown = false);

}  // namespace bssan
