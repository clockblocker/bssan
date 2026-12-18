#pragma once

#include <filesystem>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "bssan/model/matrix_run_types.hpp"
#include "bssan/model/object_types.hpp"
#include "bssan/model/trace_types.hpp"

namespace bssan {

struct MatrixRefSpec {
    std::string label;
    std::string spec;
};

struct MatrixCompilerSpec {
    std::string label;
    std::string bin;
    std::vector<std::string> flags;
};

struct MatrixTuSpec {
    std::string label;
    std::string path_template;  // may contain `{ref}`
};

struct MatrixRunOptions {
    std::vector<MatrixRefSpec> ref_specs;
    std::vector<MatrixCompilerSpec> compiler_specs;
    std::vector<std::string> suites;
    std::vector<MatrixTuSpec> custom_tus;
    std::optional<std::filesystem::path> repo_path;
    std::string suite_kind = "generic";
    std::optional<std::string> suite_header;
    std::string std_ver = "c++20";
    std::string preset = "default";
    std::vector<std::string> extra_includes;  // may contain `{ref}`
    std::vector<std::string> defines;
    std::vector<std::string> extra_flags;
    std::vector<std::string> tu_flags;
    bool collect_stats = true;
    int granularity_us = 25;
    bool keep_tmp = false;
    std::optional<std::string> strip_tool;
    int rounds = 1;
    bool preflight = true;
    std::set<std::string> only_variants;
    std::optional<MatrixFullReport> existing_report;
    double timeout_s = 120.0;
    bool progress = true;
};

using InspectObjectFn = std::function<RawObjectInspection(const std::filesystem::path&)>;
using ParseTraceFileFn = std::function<RawTraceDocument(const std::filesystem::path&)>;
using CheckpointFn = std::function<void(const MatrixFullReport&)>;

bool parse_ref_specs(const std::vector<std::string>& raw,
                     std::vector<MatrixRefSpec>& out,
                     std::string& err);
bool parse_compiler_specs(std::string_view raw,
                          std::vector<MatrixCompilerSpec>& out,
                          std::string& err);
bool parse_suite_selection(std::string_view raw,
                           std::vector<std::string>& out,
                           std::string& err);
bool parse_tu_specs(const std::vector<std::string>& raw,
                    std::vector<MatrixTuSpec>& out,
                    std::string& err);

std::string generate_suite_tu(const std::string& suite_name,
                              const std::string& backend,
                              const std::optional<std::string>& suite_header = std::nullopt);

void recompute_matrix_deltas(MatrixFullReport& report);
MatrixFullReport merge_matrix_reports(const MatrixFullReport& existing,
                                      const MatrixFullReport& incoming);

MatrixFullReport run_matrix_benchmark(
    const MatrixRunOptions& opts,
    const InspectObjectFn& inspect_obj,
    const ParseTraceFileFn& parse_trace,
    const CheckpointFn& on_checkpoint,
    std::string& err);

std::string format_matrix_report(const MatrixFullReport& report, bool markdown = false);

}  // namespace bssan
