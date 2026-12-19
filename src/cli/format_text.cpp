#include "cli_commands.hpp"

#include "bssan/analysis/opt_remarks.hpp"
#include "bssan/analysis/trace_analyzer.hpp"
#include "bssan/core/string_utils.hpp"
#include "bssan/model/object_types.hpp"
#include "bssan/model/stats_types.hpp"
#include "bssan/model/trace_types.hpp"

#include <algorithm>
#include <cstdio>
#include <sstream>

namespace bssan::cli {

namespace {

std::string fmt_delta_paren(std::optional<double> before, std::optional<double> after) {
    auto dp = pct_delta(before, after, 1);
    if (!dp.has_value()) return "";
    char buf[32];
    std::snprintf(buf, sizeof(buf), " (%+.1f%%)", *dp);
    return buf;
}

}  // namespace

std::string format_trace_report(const TraceReport& rep, std::size_t top_n, bool markdown) {
    std::ostringstream os;
    if (!rep.ok) {
        os << "ERROR: trace failed for " << (rep.label.empty() ? rep.input : rep.label)
           << ":\n" << rep.error << "\n";
        return os.str();
    }

    const std::string& label = rep.label.empty() ? rep.input : rep.label;
    const auto& tr = rep.trace;
    const bool has_vs = rep.before_trace.has_value();

    std::optional<double> exec_ms;
    if (auto it = tr.totals_ms.find("ExecuteCompiler"); it != tr.totals_ms.end()) exec_ms = it->second;
    std::optional<double> b_exec_ms;
    if (has_vs) {
        if (auto it = rep.before_trace->totals_ms.find("ExecuteCompiler"); it != rep.before_trace->totals_ms.end()) {
            b_exec_ms = it->second;
        }
    }
    const auto pib = extract_parse_inst_be_ms(tr);

    if (markdown) {
        os << "## BSSan Trace: `" << label << "`";
        if (has_vs) os << " (vs `" << rep.before_label.value_or("before") << "`)";
        os << "\n\n";
    } else {
        os << "=== BSSan Trace: " << label;
        if (exec_ms.has_value()) {
            char buf[96];
            std::snprintf(buf, sizeof(buf), " (ExecuteCompiler = %.1f ms", *exec_ms);
            os << buf;
            if (b_exec_ms.has_value()) {
                char bbuf[64];
                std::snprintf(bbuf, sizeof(bbuf), ", vs %.1f ms", *b_exec_ms);
                os << bbuf << fmt_delta_paren(b_exec_ms, exec_ms);
            }
            os << ")";
        }
        os << " ===\n";
    }

    if (pib.parse_ms || pib.inst_ms || pib.be_ms) {
        os << "  Parse / Inst / BE : "
           << "Parse=" << (pib.parse_ms ? fmt_ms(*pib.parse_ms) : "-")
           << " | Inst=" << (pib.inst_ms ? fmt_ms(*pib.inst_ms) : "-")
           << " | BE=" << (pib.be_ms ? fmt_ms(*pib.be_ms) : "-") << "\n";
    }

    if (rep.timing.has_value()) {
        const auto& t = *rep.timing;
        os << "  Timing / RSS      :";
        if (t.wall_s) { char b[32]; std::snprintf(b, sizeof(b), " Wall=%.2fs", *t.wall_s); os << b; }
        if (t.user_s) { char b[32]; std::snprintf(b, sizeof(b), " | User=%.2fs", *t.user_s); os << b; }
        if (t.sys_s) { char b[32]; std::snprintf(b, sizeof(b), " | Sys=%.2fs", *t.sys_s); os << b; }
        if (t.rss_mb) { char b[32]; std::snprintf(b, sizeof(b), " | PeakRSS=%.1f MB", *t.rss_mb); os << b; }
        os << "\n";
    }

    if (rep.object.populated) {
        os << "  Object & Symbols  : .o=" << fmt_kb(rep.object.obj_bytes)
           << " (" << fmt_int(rep.object.defined_symbols) << " syms)"
           << " | Mangled=" << fmt_kb(rep.object.total_mangled_name_bytes)
           << " | MaxSym=" << fmt_int(rep.object.max_mangled_name_len) << "B\n";
    }

    if (!tr.phase_breakdown.empty()) {
        os << "\nPhase Breakdown:\n";
        for (const auto& row : tr.phase_breakdown) {
            char line[160];
            std::snprintf(line, sizeof(line), "  %-36s %9.1f ms (%5.1f%%)",
                          row.phase.c_str(), row.ms, row.pct);
            os << line;
            if (has_vs) {
                auto it = rep.before_trace->totals_ms.find(row.phase);
                if (it != rep.before_trace->totals_ms.end()) {
                    char db[64];
                    std::snprintf(db, sizeof(db), "  [was %8.1f ms%s]",
                                  it->second, fmt_delta_paren(it->second, row.ms).c_str());
                    os << db;
                }
            }
            os << "\n";
        }
    }

    if (!tr.top_families_by_self_time.empty()) {
        const std::size_t n = std::min(top_n, tr.top_families_by_self_time.size());
        os << "\nTop " << n << " Template Families (SELF/exclusive time):\n";
        for (std::size_t i = 0; i < n; ++i) {
            const auto& r = tr.top_families_by_self_time[i];
            char line[256];
            std::snprintf(line, sizeof(line), "  %8.1f ms (%4.1f%%)  %6lldx  [%s] %s\n",
                          r.self_ms, r.pct, static_cast<long long>(r.count),
                          r.kind.c_str(), shorten(r.family, 100).c_str());
            os << line;
        }
    }

    if (!tr.top_opt_function_families.empty()) {
        const std::size_t n = std::min(top_n, tr.top_opt_function_families.size());
        os << "\nTop " << n << " Backend OptFunction Families (demangled):\n";
        for (std::size_t i = 0; i < n; ++i) {
            const auto& r = tr.top_opt_function_families[i];
            char line[256];
            std::snprintf(line, sizeof(line), "  %8.1f ms (%4.1f%%)  %5lldx  %s\n",
                          r.total_ms, r.pct, static_cast<long long>(r.count),
                          shorten(r.family, 105).c_str());
            os << line;
        }
    }

    if (!tr.top_parsed_headers.empty()) {
        const std::size_t n = std::min(top_n, tr.top_parsed_headers.size());
        os << "\nTop " << n << " Parsed Headers (Source, inclusive):\n";
        for (std::size_t i = 0; i < n; ++i) {
            const auto& r = tr.top_parsed_headers[i];
            char line[256];
            std::snprintf(line, sizeof(line), "  %8.1f ms  self=%7.1f ms  (%3lldx)  %s\n",
                          r.total_ms, r.self_ms, static_cast<long long>(r.count), r.file.c_str());
            os << line;
        }
    }

    if (!rep.smells.empty()) {
        os << "\nDetected Pass 3 Smells:\n";
        for (const auto& sm : rep.smells) {
            os << "  [" << sm.id << "] " << sm.summary << "\n";
        }
    } else {
        os << "\nPass 3 Smells: none detected.\n";
    }

    if (rep.opt_remarks.has_value()) {
        os << format_opt_remarks_section(*rep.opt_remarks, markdown, static_cast<int>(top_n));
    }

    return os.str();
}

std::string format_elf_diff_report(const ElfDiffReport& rep, bool markdown) {
    std::ostringstream os;
    const auto b_name = std::filesystem::path(rep.before.path).filename().string();
    const auto a_name = std::filesystem::path(rep.after.path).filename().string();

    if (markdown) {
        os << "## BSSan ELF Diff: `" << b_name << "` -> `" << a_name << "`\n\n";
        os << "- **Binary size**: " << fmt_kb(rep.before.obj_bytes) << " -> " << fmt_kb(rep.after.obj_bytes)
           << " (" << fmt_signed_bytes(rep.delta.obj_bytes);
        if (rep.delta.obj_pct) { char b[32]; std::snprintf(b, sizeof(b), " %+.1f%%", *rep.delta.obj_pct); os << b; }
        os << ")\n";
        os << "- **Code symbols (exec)**: " << fmt_int(rep.before.code_symbols) << " -> " << fmt_int(rep.after.code_symbols)
           << " | Raw=" << fmt_kb(rep.before.total_code_bytes) << " -> " << fmt_kb(rep.after.total_code_bytes)
           << " (" << fmt_signed_bytes(rep.delta.total_code_bytes) << ")"
           << " | Unique=" << fmt_kb(rep.before.unique_code_bytes) << " -> " << fmt_kb(rep.after.unique_code_bytes)
           << " (" << fmt_signed_bytes(rep.delta.unique_code_bytes) << ")"
           << " | Alias=" << fmt_kb(rep.before.code_alias_overlap_bytes) << " -> " << fmt_kb(rep.after.code_alias_overlap_bytes)
           << " (" << fmt_signed_bytes(rep.delta.code_alias_overlap_bytes) << ")"
           << " | `.text` pad/unnamed=" << fmt_kb(rep.before.text_padding_or_unnamed_bytes)
           << " -> " << fmt_kb(rep.after.text_padding_or_unnamed_bytes)
           << " (" << fmt_signed_bytes(rep.delta.text_padding_or_unnamed_bytes) << ")\n";
        os << "- **Data symbols (obj/tls)**: " << fmt_int(rep.before.data_symbols) << " -> " << fmt_int(rep.after.data_symbols)
           << " | Raw=" << fmt_kb(rep.before.total_data_bytes) << " -> " << fmt_kb(rep.after.total_data_bytes)
           << " (" << fmt_signed_bytes(rep.delta.total_data_bytes) << ")"
           << " | DataSec pad/unnamed=" << fmt_kb(rep.before.data_padding_or_unnamed_bytes)
           << " -> " << fmt_kb(rep.after.data_padding_or_unnamed_bytes)
           << " (" << fmt_signed_bytes(rep.delta.data_padding_or_unnamed_bytes) << ")\n";
        os << "- **All named symbols**: " << fmt_int(rep.before.defined_symbols) << " -> " << fmt_int(rep.after.defined_symbols)
           << " | Named=" << fmt_kb(rep.before.total_named_symbol_bytes) << " -> " << fmt_kb(rep.after.total_named_symbol_bytes)
           << " (" << fmt_signed_bytes(rep.delta.total_named_symbol_bytes) << ")"
           << " | Mangled=" << fmt_kb(rep.before.total_mangled_name_bytes) << " -> " << fmt_kb(rep.after.total_mangled_name_bytes)
           << " (" << fmt_signed_bytes(rep.delta.total_mangled_name_bytes) << ")\n\n";
        if (!rep.sections.empty()) {
            os << "| Section | Before | After | Delta | % |\n|---|---:|---:|---:|---:|\n";
            for (const auto& s : rep.sections) {
                os << "| `" << s.section << "` | " << fmt_kb(s.before_bytes) << " | "
                   << fmt_kb(s.after_bytes) << " | " << fmt_signed_bytes(s.delta_bytes) << " | ";
                if (s.delta_pct) { char pb[32]; std::snprintf(pb, sizeof(pb), "%+.1f%%", *s.delta_pct); os << pb; }
                else { os << "-"; }
                os << " |\n";
            }
            os << "\n";
        }
        auto md_code_fams = [&](const char* heading, const std::vector<ElfFamilyDiff>& rows) {
            if (rows.empty()) return;
            os << "### " << heading << "\n\n| Delta | Count | Before -> After | Family |\n|---:|---:|---:|---|\n";
            for (const auto& r : rows) {
                os << "| " << fmt_signed_bytes(r.delta_code_bytes) << " | "
                   << r.before_count << "->" << r.after_count << " | "
                   << fmt_kb(r.before_code_bytes) << " -> " << fmt_kb(r.after_code_bytes) << " | `"
                   << r.short_family << "` |\n";
            }
            os << "\n";
        };
        auto md_data_fams = [&](const char* heading, const std::vector<ElfDataFamilyDiff>& rows) {
            if (rows.empty()) return;
            os << "### " << heading << "\n\n| Delta | Count | Before -> After | Family |\n|---:|---:|---:|---|\n";
            for (const auto& r : rows) {
                os << "| " << fmt_signed_bytes(r.delta_bytes) << " | "
                   << r.before_count << "->" << r.after_count << " | "
                   << fmt_kb(r.before_bytes) << " -> " << fmt_kb(r.after_bytes) << " | `"
                   << r.short_family << "` |\n";
            }
            os << "\n";
        };
        md_code_fams("Top Grown Code Symbol Families (Executable Bytes)", rep.grown_families);
        md_code_fams("Top Shrunk Code Symbol Families (Executable Bytes)", rep.shrunk_families);
        md_data_fams("Top Grown Data Symbol Families (Data Bytes)", rep.grown_data_families);
        md_data_fams("Top Shrunk Data Symbol Families (Data Bytes)", rep.shrunk_data_families);
        return os.str();
    }

    os << "=== BSSan ELF Diff: " << b_name << " -> " << a_name << " ===\n";
    os << "  Binary    : " << fmt_kb(rep.before.obj_bytes) << " -> " << fmt_kb(rep.after.obj_bytes)
       << "  " << fmt_signed_bytes(rep.delta.obj_bytes);
    if (rep.delta.obj_pct) { char b[32]; std::snprintf(b, sizeof(b), " (%+.1f%%)", *rep.delta.obj_pct); os << b; }
    os << "\n";
    os << "  Symbols   : " << fmt_int(rep.before.defined_symbols) << " -> " << fmt_int(rep.after.defined_symbols)
       << " (" << (rep.delta.defined_symbols >= 0 ? "+" : "") << rep.delta.defined_symbols << ")"
       << " | Named=" << fmt_kb(rep.before.total_named_symbol_bytes)
       << " -> " << fmt_kb(rep.after.total_named_symbol_bytes)
       << " (" << fmt_signed_bytes(rep.delta.total_named_symbol_bytes) << ")"
       << " | Mangled=" << fmt_kb(rep.before.total_mangled_name_bytes)
       << " -> " << fmt_kb(rep.after.total_mangled_name_bytes)
       << " (" << fmt_signed_bytes(rep.delta.total_mangled_name_bytes) << ")\n";
    os << "  Code syms : " << fmt_int(rep.before.code_symbols) << " -> " << fmt_int(rep.after.code_symbols)
       << " (" << (rep.delta.code_symbols >= 0 ? "+" : "") << rep.delta.code_symbols << ")"
       << " | Exec=" << fmt_kb(rep.before.total_code_bytes)
       << " -> " << fmt_kb(rep.after.total_code_bytes)
       << " (" << fmt_signed_bytes(rep.delta.total_code_bytes) << ")"
       << " | Unique=" << fmt_kb(rep.before.unique_code_bytes)
       << " -> " << fmt_kb(rep.after.unique_code_bytes)
       << " (" << fmt_signed_bytes(rep.delta.unique_code_bytes) << ")";
    if (rep.before.code_alias_overlap_bytes > 0 || rep.after.code_alias_overlap_bytes > 0) {
        os << " | Alias=" << fmt_kb(rep.before.code_alias_overlap_bytes)
           << "(" << rep.before.code_alias_symbol_count << ")"
           << " -> " << fmt_kb(rep.after.code_alias_overlap_bytes)
           << "(" << rep.after.code_alias_symbol_count << ")"
           << " (" << fmt_signed_bytes(rep.delta.code_alias_overlap_bytes) << ")";
    }
    if (rep.before.text_section_bytes > 0 || rep.after.text_section_bytes > 0) {
        os << " | .text pad/unnamed=" << fmt_kb(rep.before.text_padding_or_unnamed_bytes)
           << " -> " << fmt_kb(rep.after.text_padding_or_unnamed_bytes)
           << " (" << fmt_signed_bytes(rep.delta.text_padding_or_unnamed_bytes) << ")";
    }
    os << "\n";
    os << "  Data syms : " << fmt_int(rep.before.data_symbols) << " -> " << fmt_int(rep.after.data_symbols)
       << " (" << (rep.delta.data_symbols >= 0 ? "+" : "") << rep.delta.data_symbols << ")"
       << " | Data=" << fmt_kb(rep.before.total_data_bytes)
       << " -> " << fmt_kb(rep.after.total_data_bytes)
       << " (" << fmt_signed_bytes(rep.delta.total_data_bytes) << ")"
       << " | Unique=" << fmt_kb(rep.before.unique_data_bytes)
       << " -> " << fmt_kb(rep.after.unique_data_bytes)
       << " (" << fmt_signed_bytes(rep.delta.unique_data_bytes) << ")";
    if (rep.before.data_alias_overlap_bytes > 0 || rep.after.data_alias_overlap_bytes > 0) {
        os << " | Alias=" << fmt_kb(rep.before.data_alias_overlap_bytes)
           << " -> " << fmt_kb(rep.after.data_alias_overlap_bytes)
           << " (" << fmt_signed_bytes(rep.delta.data_alias_overlap_bytes) << ")";
    }
    if (rep.before.data_section_bytes > 0 || rep.after.data_section_bytes > 0) {
        os << " | DataSec pad/unnamed=" << fmt_kb(rep.before.data_padding_or_unnamed_bytes)
           << " -> " << fmt_kb(rep.after.data_padding_or_unnamed_bytes)
           << " (" << fmt_signed_bytes(rep.delta.data_padding_or_unnamed_bytes) << ")";
    }
    os << "\n";

    if (!rep.sections.empty()) {
        os << "\nELF Sections:\n";
        for (const auto& s : rep.sections) {
            char line[160];
            std::snprintf(line, sizeof(line), "  %-18s %10s -> %10s  %10s",
                          s.section.c_str(), fmt_kb(s.before_bytes).c_str(),
                          fmt_kb(s.after_bytes).c_str(), fmt_signed_bytes(s.delta_bytes).c_str());
            os << line;
            if (s.delta_pct) { char pb[32]; std::snprintf(pb, sizeof(pb), " (%+6.1f%%)", *s.delta_pct); os << pb; }
            else { os << "          "; }
            if (s.before_unique_symbol_bytes.has_value() && s.after_unique_symbol_bytes.has_value()) {
                os << "  [syms=" << fmt_kb(*s.before_unique_symbol_bytes)
                   << "->" << fmt_kb(*s.after_unique_symbol_bytes)
                   << " (" << fmt_signed_bytes(s.delta_unique_symbol_bytes.value_or(0)) << ")";
                if (s.before_alias_overlap_bytes.value_or(0) > 0 ||
                    s.after_alias_overlap_bytes.value_or(0) > 0) {
                    os << ", alias=" << fmt_kb(s.before_alias_overlap_bytes.value_or(0))
                       << "->" << fmt_kb(s.after_alias_overlap_bytes.value_or(0))
                       << " (" << fmt_signed_bytes(s.delta_alias_overlap_bytes.value_or(0)) << ")";
                }
                os << ", pad/unnamed=" << fmt_kb(s.before_padding_or_unnamed_bytes.value_or(0))
                   << "->" << fmt_kb(s.after_padding_or_unnamed_bytes.value_or(0))
                   << " (" << fmt_signed_bytes(s.delta_padding_or_unnamed_bytes.value_or(0)) << ")]";
            }
            os << "\n";
        }
    }

    auto print_code_fams = [&](const char* heading, const std::vector<ElfFamilyDiff>& rows) {
        if (rows.empty()) return;
        os << "\n" << heading << "\n";
        for (const auto& r : rows) {
            char line[256];
            std::snprintf(line, sizeof(line), "  %10s  %4lld->%-4lldx  (%s -> %s)  %s\n",
                          fmt_signed_bytes(r.delta_code_bytes).c_str(),
                          static_cast<long long>(r.before_count),
                          static_cast<long long>(r.after_count),
                          fmt_kb(r.before_code_bytes).c_str(),
                          fmt_kb(r.after_code_bytes).c_str(),
                          r.short_family.c_str());
            os << line;
        }
    };
    auto print_data_fams = [&](const char* heading, const std::vector<ElfDataFamilyDiff>& rows) {
        if (rows.empty()) return;
        os << "\n" << heading << "\n";
        for (const auto& r : rows) {
            char line[256];
            std::snprintf(line, sizeof(line), "  %10s  %4lld->%-4lldx  (%s -> %s)  %s\n",
                          fmt_signed_bytes(r.delta_bytes).c_str(),
                          static_cast<long long>(r.before_count),
                          static_cast<long long>(r.after_count),
                          fmt_kb(r.before_bytes).c_str(),
                          fmt_kb(r.after_bytes).c_str(),
                          r.short_family.c_str());
            os << line;
        }
    };
    print_code_fams("Top Grown Code Symbol Families (Executable Bytes):", rep.grown_families);
    print_code_fams("Top Shrunk Code Symbol Families (Executable Bytes):", rep.shrunk_families);
    print_data_fams("Top Grown Data Symbol Families (Data Bytes):", rep.grown_data_families);
    print_data_fams("Top Shrunk Data Symbol Families (Data Bytes):", rep.shrunk_data_families);

    return os.str();
}

std::string format_object_summary_report(const std::string& path, const ObjectSummary& summary) {
    std::ostringstream os;
    os << "=== BSSan Object Inspection: " << path << " ===\n";
    os << "  .o size : " << fmt_kb(summary.obj_bytes) << " (" << fmt_int(summary.obj_bytes) << " B)\n";
    os << "  Symbols : " << fmt_int(summary.defined_symbols)
       << " (code=" << fmt_int(summary.code_symbols)
       << ", data=" << fmt_int(summary.data_symbols) << ")"
       << " | Code=" << fmt_kb(summary.total_code_bytes)
       << " (uniq=" << fmt_kb(summary.unique_code_bytes) << ")"
       << " | Data=" << fmt_kb(summary.total_data_bytes)
       << " | Named=" << fmt_kb(summary.total_named_symbol_bytes)
       << " | Mangled=" << fmt_kb(summary.total_mangled_name_bytes)
       << " | MaxSym=" << fmt_int(summary.max_mangled_name_len) << "B\n";
    if (!summary.sections.empty()) {
        os << "  Sections:";
        for (const auto& [k, v] : summary.sections) {
            os << " " << k << "=" << fmt_kb(v);
        }
        os << "\n";
    }
    if (!summary.top_code_symbol_families.empty()) {
        os << "\nTop Code Symbol Families (Executable Bytes):\n";
        const std::size_t n = std::min<std::size_t>(12, summary.top_code_symbol_families.size());
        for (std::size_t i = 0; i < n; ++i) {
            const auto& f = summary.top_code_symbol_families[i];
            char line[256];
            std::snprintf(line, sizeof(line), "  %10s  %5lldx  avg=%8s  %s\n",
                          fmt_kb(f.total_code_bytes).c_str(),
                          static_cast<long long>(f.count),
                          fmt_kb(f.avg_code_bytes).c_str(),
                          f.family.c_str());
            os << line;
        }
    }
    if (!summary.top_data_symbol_families.empty()) {
        os << "\nTop Data Symbol Families (Data Bytes):\n";
        const std::size_t n = std::min<std::size_t>(12, summary.top_data_symbol_families.size());
        for (std::size_t i = 0; i < n; ++i) {
            const auto& f = summary.top_data_symbol_families[i];
            char line[256];
            std::snprintf(line, sizeof(line), "  %10s  %5lldx  avg=%8s  %s\n",
                          fmt_kb(f.total_data_bytes).c_str(),
                          static_cast<long long>(f.count),
                          fmt_kb(f.avg_data_bytes).c_str(),
                          f.family.c_str());
            os << line;
        }
    }
    return os.str();
}

std::string format_matrix_confidence_report(const MatrixConfidenceReport& rep) {
    std::ostringstream os;
    os << "=== BSSan Statistical Confidence Report ===\n";
    if (!rep.comparable) {
        os << "  STATUS: INCOMPARABLE\n";
        for (const auto& iss : rep.comparability.issues) {
            os << "  - [" << iss.code << "] " << iss.message << "\n";
        }
        return os.str();
    }
    os << "  Compiler : " << rep.compiler.value_or("")
       << " | Variants: " << rep.base_variant.value_or("") << " (" << rep.base_rev.value_or("") << ")"
       << " vs " << rep.cand_variant.value_or("") << " (" << rep.cand_rev.value_or("") << ")"
       << " | Runs: " << rep.run_count << "\n";

    if (rep.tu_accounting.has_value() && rep.tu_accounting->moved_cost_detected) {
        const auto& ta = *rep.tu_accounting;
        os << "  TU Accounting: base=" << ta.base_tu_count << " cand=" << ta.cand_tu_count
           << " (added=" << ta.added_tus.size() << ", removed=" << ta.removed_tus.size() << ")";
        if (ta.shared_only_wall_delta_pct && ta.net_total_wall_delta_pct) {
            char b[128];
            std::snprintf(b, sizeof(b), " | shared wall=%+.2f%% vs net=%+.2f%%",
                          *ta.shared_only_wall_delta_pct, *ta.net_total_wall_delta_pct);
            os << b;
        }
        os << "\n";
    }

    if (rep.aggregate.has_value()) {
        const auto& am = rep.aggregate->metrics;
        char b[256];
        std::snprintf(b, sizeof(b), "  Aggregate Wall    : %+.2f%% [%s / %s, confidence=%s]\n",
                      am.wall_s.delta_median_pct.value_or(0.0),
                      am.wall_s.classification.c_str(),
                      am.wall_s.sub_status.c_str(),
                      am.wall_s.confidence.c_str());
        os << b;
        if (am.stripped_obj_bytes.has_value()) {
            const auto& sb = *am.stripped_obj_bytes;
            std::snprintf(b, sizeof(b), "  Aggregate Stripped: %+.2f%% [%s / %s]\n",
                          sb.delta_pct.value_or(0.0),
                          sb.classification.c_str(),
                          sb.sub_status.c_str());
            os << b;
        }
    }

    os << "\nPer-TU Breakdown:\n";
    for (const auto& t : rep.per_tu) {
        if (t.status != "comparable") {
            os << "  " << t.tu << "  [" << t.status << "]  verdict=" << t.verdict << "\n";
            continue;
        }
        char line[256];
        const double wp = t.metrics.wall_s ? t.metrics.wall_s->delta_median_pct.value_or(0.0) : 0.0;
        const std::string wcls = t.metrics.wall_s ? t.metrics.wall_s->sub_status : "missing";
        const double sp = t.metrics.stripped_obj_bytes ? t.metrics.stripped_obj_bytes->delta_pct.value_or(0.0) : 0.0;
        std::snprintf(line, sizeof(line), "  %-16s wall=%+6.2f%% (%-34s)  strip=%+6.2f%%  verdict=%s\n",
                      t.tu.c_str(), wp, wcls.c_str(), sp, t.verdict.c_str());
        os << line;
    }
    return os.str();
}

}  // namespace bssan::cli
