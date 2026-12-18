#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace bssan {
struct TraceReport;
struct ElfDiffReport;
struct ObjectSummary;
struct MatrixConfidenceReport;
}  // namespace bssan

namespace bssan::cli {

// Milestone 1 commands
int run_trace_cmd(const std::vector<std::string>& args);
int run_elf_diff_cmd(const std::vector<std::string>& args);
int run_inspect_obj_cmd(const std::vector<std::string>& args);
int run_stats_cmd(const std::vector<std::string>& args);

// Increment 2A commands (Ninja build + 5 reliability priorities)
int run_build_cmd(const std::vector<std::string>& args);
int run_dup_cmd(const std::vector<std::string>& args);
int run_link_audit_cmd(const std::vector<std::string>& args);
int run_rebuild_cmd(const std::vector<std::string>& args);
int run_churn_cmd(const std::vector<std::string>& args);
int run_advise_cmd(const std::vector<std::string>& args);
int run_report_cmd(const std::vector<std::string>& args);

// Increment 2B commands
int run_diff_cmd(const std::vector<std::string>& args);
int run_matrix_cmd(const std::vector<std::string>& args);
int run_scan_cmd(const std::vector<std::string>& args);
int run_whatif_cmd(const std::vector<std::string>& args);
int run_explore_cmd(const std::vector<std::string>& args);

// Backlog Priority 5–8 commands
int run_host_telemetry_cmd(const std::vector<std::string>& args);
int run_simulate_cmd(const std::vector<std::string>& args);
int run_cache_audit_cmd(const std::vector<std::string>& args);
int run_sample_compiler_cmd(const std::vector<std::string>& args);

std::string format_trace_report(const TraceReport& rep, std::size_t top_n = 15, bool markdown = false);
std::string format_elf_diff_report(const ElfDiffReport& rep, bool markdown = false);
std::string format_object_summary_report(const std::string& path, const ObjectSummary& summary);
std::string format_matrix_confidence_report(const MatrixConfidenceReport& rep);

}  // namespace bssan::cli
