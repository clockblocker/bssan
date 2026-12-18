#include "bssan/analysis/cache_audit.hpp"

#include "bssan/core/process.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <iomanip>
#include <set>
#include <sstream>

namespace bssan {

namespace {

void recompute_hit_rate(CacheStatsSnapshot& s) {
    s.total_hits = std::max(s.total_hits, s.direct_hits + s.preprocessed_hits);
    const int64_t denom = s.total_hits + s.misses;
    s.hit_rate_pct = denom > 0
        ? round_to((static_cast<double>(s.total_hits) / static_cast<double>(denom)) * 100.0, 2)
        : 0.0;
}

bool is_ccache_uncacheable_key(std::string_view k) {
    return k == "called_for_link" || k == "called_for_preprocessing" ||
           k == "multiple_source_files" || k == "compiler_produced_stdout" ||
           k == "compiler_produced_no_output" || k == "compiler_produced_empty_output" ||
           k == "compile_failed" || k == "bad_compiler_arguments" ||
           k == "unsupported_source_language" || k == "unsupported_compiler_option" ||
           k == "unsupported_code_directive" || k == "preprocessor_error" ||
           k == "no_input_file" || k == "recache" || k == "disabled";
}

bool parse_i64_sv(std::string_view sv, int64_t& out) {
    sv = trim_sv(sv);
    if (sv.empty()) return false;
    try {
        std::size_t idx = 0;
        std::string s(sv);
        int64_t v = std::stoll(s, &idx);
        if (idx == 0) return false;
        out = v;
        return true;
    } catch (...) {
        return false;
    }
}

std::vector<std::string> split_lines_trimmed(std::string_view text) {
    std::vector<std::string> lines;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view ln = text.substr(pos, nl - pos);
        if (!ln.empty() && ln.back() == '\r') ln.remove_suffix(1);
        pos = nl + 1;
        std::string t = trim(ln);
        if (!t.empty()) lines.push_back(std::move(t));
    }
    return lines;
}

}  // namespace

CacheStatsSnapshot parse_ccache_print_stats(std::string_view tsv_text) {
    CacheStatsSnapshot s;
    s.cache_tool = "ccache";
    bool parsed_any = false;

    std::size_t pos = 0;
    while (pos < tsv_text.size()) {
        std::size_t nl = tsv_text.find('\n', pos);
        if (nl == std::string_view::npos) nl = tsv_text.size();
        std::string_view line = trim_sv(tsv_text.substr(pos, nl - pos));
        pos = nl + 1;
        if (line.empty()) continue;

        auto tab = line.find('\t');
        if (tab == std::string_view::npos) continue;
        std::string_view key = trim_sv(line.substr(0, tab));
        int64_t val = 0;
        if (!parse_i64_sv(line.substr(tab + 1), val)) continue;
        parsed_any = true;

        if (key == "direct_cache_hit") {
            s.direct_hits = val;
        } else if (key == "preprocessed_cache_hit") {
            s.preprocessed_hits = val;
        } else if (key == "cache_miss") {
            s.misses = val;
        } else if (key == "error_hashing_extra_file" || key == "internal_error" ||
                   key == "could_not_use_precompiled_header") {
            s.errors += val;
            if (val > 0) s.uncacheable_reasons[std::string(key)] += val;
        } else if (is_ccache_uncacheable_key(key)) {
            s.uncacheable += val;
            if (val > 0) s.uncacheable_reasons[std::string(key)] += val;
        }
    }
    s.available = parsed_any;
    s.total_hits = s.direct_hits + s.preprocessed_hits;
    recompute_hit_rate(s);
    return s;
}

CacheStatsSnapshot parse_sccache_stats(std::string_view text) {
    CacheStatsSnapshot s;
    s.cache_tool = "sccache";
    bool parsed_any = false;

    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view line = trim_sv(text.substr(pos, nl - pos));
        pos = nl + 1;
        if (line.empty()) continue;

        std::string low = to_lower_ascii(line);
        // Extract trailing integer token on the line (handles both `Cache hits   12` and `"cache_hits": 12`)
        auto extract_last_int = [](std::string_view ln, int64_t& val) -> bool {
            std::size_t end = ln.size();
            while (end > 0 && !std::isdigit(static_cast<unsigned char>(ln[end - 1]))) --end;
            if (end == 0) return false;
            std::size_t start = end;
            while (start > 0 && std::isdigit(static_cast<unsigned char>(ln[start - 1]))) --start;
            return parse_i64_sv(ln.substr(start, end - start), val);
        };

        int64_t val = 0;
        if (low.starts_with("cache hits") && low.find("rate") == std::string::npos &&
            low.find("(") == std::string::npos) {
            if (extract_last_int(line, val)) { s.total_hits = val; parsed_any = true; }
        } else if (low.starts_with("cache misses") && low.find("(") == std::string::npos) {
            if (extract_last_int(line, val)) { s.misses = val; parsed_any = true; }
        } else if (low.starts_with("non-cacheable calls") || low.starts_with("not cacheable")) {
            if (extract_last_int(line, val)) { s.uncacheable += val; parsed_any = true; }
        } else if (low.starts_with("cache errors")) {
            if (extract_last_int(line, val)) { s.errors += val; parsed_any = true; }
        } else if (low.find("\"cache_hits\"") != std::string::npos) {
            if (extract_last_int(line, val)) { s.total_hits = val; parsed_any = true; }
        } else if (low.find("\"cache_misses\"") != std::string::npos) {
            if (extract_last_int(line, val)) { s.misses = val; parsed_any = true; }
        } else if (low.find("\"not_cached\"") != std::string::npos) {
            if (extract_last_int(line, val)) { s.uncacheable += val; parsed_any = true; }
        } else if (low.find("\"cache_errors\"") != std::string::npos) {
            if (extract_last_int(line, val)) { s.errors += val; parsed_any = true; }
        }
    }
    s.available = parsed_any;
    recompute_hit_rate(s);
    return s;
}

CacheStatsSnapshot diff_cache_snapshots(const CacheStatsSnapshot& before,
                                        const CacheStatsSnapshot& after) {
    CacheStatsSnapshot d;
    d.cache_tool = after.cache_tool != "none" ? after.cache_tool : before.cache_tool;
    d.available = before.available && after.available;
    d.direct_hits = std::max<int64_t>(0, after.direct_hits - before.direct_hits);
    d.preprocessed_hits = std::max<int64_t>(0, after.preprocessed_hits - before.preprocessed_hits);
    d.total_hits = std::max<int64_t>(0, after.total_hits - before.total_hits);
    d.misses = std::max<int64_t>(0, after.misses - before.misses);
    d.uncacheable = std::max<int64_t>(0, after.uncacheable - before.uncacheable);
    d.errors = std::max<int64_t>(0, after.errors - before.errors);
    for (const auto& [k, v] : after.uncacheable_reasons) {
        int64_t bv = 0;
        if (auto it = before.uncacheable_reasons.find(k); it != before.uncacheable_reasons.end()) {
            bv = it->second;
        }
        if (v > bv) d.uncacheable_reasons[k] = v - bv;
    }
    recompute_hit_rate(d);
    return d;
}

std::string classify_cache_state(const CacheStatsSnapshot& delta, bool cache_launcher_active) {
    if (!cache_launcher_active) return "uncached";
    if (!delta.available) return "unknown";
    const int64_t total = delta.total_hits + delta.misses;
    if (total == 0) {
        return delta.uncacheable > 0 ? "uncached" : "unknown";
    }
    if (delta.total_hits == 0 && delta.misses > 0) return "cold_cache";
    if (delta.misses == 0 && delta.total_hits > 0) return "warm_cache";
    if (delta.hit_rate_pct >= 90.0) return "warm_cache";
    if (delta.hit_rate_pct <= 10.0) return "cold_cache";
    return "mixed";
}

std::vector<CacheMissCause> diagnose_ccache_input_diff(std::string_view text_a,
                                                       std::string_view text_b) {
    const auto la = split_lines_trimmed(text_a);
    const auto lb = split_lines_trimmed(text_b);

    std::set<std::string> set_a(la.begin(), la.end());
    std::set<std::string> set_b(lb.begin(), lb.end());

    std::vector<std::string> only_a, only_b;
    for (const auto& s : la) if (!set_b.count(s)) only_a.push_back(s);
    for (const auto& s : lb) if (!set_a.count(s)) only_b.push_back(s);

    std::vector<CacheMissCause> causes;
    std::set<std::string> seen_cats;
    auto push_cause = [&](const std::string& cat, const std::string& detail,
                          const std::string& a, const std::string& b) {
        if (seen_cats.insert(cat + "|" + detail).second) {
            causes.push_back({cat, detail, shorten(a, 140), shorten(b, 140)});
        }
    };

    // Inspect mismatched lines by CCACHE_DEBUG section / content patterns.
    const std::size_t pairs = std::max(only_a.size(), only_b.size());
    for (std::size_t i = 0; i < pairs && causes.size() < 20; ++i) {
        const std::string a = i < only_a.size() ? only_a[i] : "";
        const std::string b = i < only_b.size() ? only_b[i] : "";
        const std::string combined = a + " " + b;
        const std::string low = to_lower_ascii(combined);

        if (combined.find("__DATE__") != std::string::npos ||
            combined.find("__TIME__") != std::string::npos ||
            combined.find("__TIMESTAMP__") != std::string::npos) {
            push_cause("volatile_macro_date_time",
                       "Source or preprocessor contains __DATE__/__TIME__/__TIMESTAMP__ macro.", a, b);
        } else if (low.find(".pch") != std::string::npos || low.find(".gch") != std::string::npos ||
                   low.find("-include-pch") != std::string::npos) {
            push_cause("pch_mismatch", "Precompiled header path or hash differs between builds.", a, b);
        } else if (low.find("compiler version") != std::string::npos ||
                   low.find("compiler mtime") != std::string::npos ||
                   low.find("compiler size") != std::string::npos) {
            push_cause("compiler_version_change", "Compiler binary metadata/version differs.", a, b);
        } else if (a.starts_with("-D") || b.starts_with("-D") ||
                   a.starts_with("-U") || b.starts_with("-U") ||
                   a.starts_with("-O") || b.starts_with("-O") ||
                   a.starts_with("-f") || b.starts_with("-f") ||
                   a.starts_with("-std=") || b.starts_with("-std=") ||
                   a.starts_with("-W") || b.starts_with("-W") ||
                   low.find("arg -d") != std::string::npos ||
                   low.find("arg -o") != std::string::npos ||
                   low.find("arg -f") != std::string::npos) {
            push_cause("flag_or_define_change", "Compiler flag or preprocessor define differs.", a, b);
        } else if (low.find("cwd") != std::string::npos ||
                   a.starts_with("-I/") || b.starts_with("-I/") ||
                   a.starts_with("-isystem") || b.starts_with("-isystem") ||
                   low.find("/tmp/") != std::string::npos ||
                   low.find("actual_cwd") != std::string::npos ||
                   (a.find('/') != std::string::npos && b.find('/') != std::string::npos &&
                    std::filesystem::path(a).filename() == std::filesystem::path(b).filename())) {
            push_cause("path_mismatch",
                       "Absolute working/build/include path differs (consider -fdebug-prefix-map / ccache base_dir).",
                       a, b);
        } else if (low.find(".h") != std::string::npos || low.find(".hpp") != std::string::npos ||
                   low.find("included file") != std::string::npos ||
                   low.find("file hash") != std::string::npos) {
            push_cause("header_content_change", "Included header or source file content hash differs.", a, b);
        } else if (!a.empty() || !b.empty()) {
            push_cause("unknown", "Cache hash input line differs.", a, b);
        }
    }
    return causes;
}

CacheStatsSnapshot snapshot_ccache_stats(const std::optional<std::filesystem::path>& ccache_dir,
                                         const std::string& ccache_bin) {
    auto exe = find_executable(ccache_bin);
    if (!exe.has_value()) return {};
    std::vector<std::string> cmd;
    if (ccache_dir.has_value()) {
        cmd = {"env", "CCACHE_DIR=" + ccache_dir->string(), *exe, "--print-stats"};
    } else {
        cmd = {*exe, "--print-stats"};
    }
    auto res = run_subprocess_guarded(cmd, std::nullopt, std::nullopt, 15.0);
    if (res.timed_out || res.returncode != 0) return {};
    return parse_ccache_print_stats(res.stdout_text);
}

CacheStatsSnapshot snapshot_sccache_stats(const std::string& sccache_bin) {
    auto exe = find_executable(sccache_bin);
    if (!exe.has_value()) return {};
    auto res = run_subprocess_guarded({*exe, "--show-stats", "--stats-format", "json"}, std::nullopt, std::nullopt, 15.0);
    if (!res.timed_out && res.returncode == 0) {
        auto snap = parse_sccache_stats(res.stdout_text);
        if (snap.available) return snap;
    }
    auto res2 = run_subprocess_guarded({*exe, "--show-stats"}, std::nullopt, std::nullopt, 15.0);
    if (res2.timed_out || res2.returncode != 0) return {};
    return parse_sccache_stats(res2.stdout_text);
}

std::string format_cache_audit_report(const CacheAuditReport& rep, bool markdown) {
    std::ostringstream os;
    if (!rep.ok) {
        os << "error: " << rep.error << "\n";
        return os.str();
    }
    const auto& s = rep.stats;
    if (markdown) {
        os << "## BSSan Compiler Cache Audit (`" << rep.cache_tool << "`)\n\n"
           << "- **Cache state**: `" << rep.cache_state << "`\n"
           << "- **Hits**: " << s.total_hits << " (direct=" << s.direct_hits
           << ", preprocessed=" << s.preprocessed_hits << ") | **Misses**: " << s.misses
           << " | **Hit rate**: " << std::fixed << std::setprecision(1) << s.hit_rate_pct << "%\n"
           << "- **Uncacheable**: " << s.uncacheable << " | **Errors**: " << s.errors << "\n";
        if (!rep.miss_causes.empty()) {
            os << "\n### Diagnosed Cache Miss Causes\n\n| Category | Detail |\n| --- | --- |\n";
            for (const auto& c : rep.miss_causes) {
                os << "| `" << c.category << "` | " << c.detail << " |\n";
            }
        }
        return os.str();
    }

    os << "=== BSSan Compiler Cache Audit (" << rep.cache_tool << ") ===\n"
       << "  Cache State : " << rep.cache_state << "\n"
       << "  Stats       : hits=" << s.total_hits << " (direct=" << s.direct_hits
       << ", pp=" << s.preprocessed_hits << ") | misses=" << s.misses
       << " | hit_rate=" << std::fixed << std::setprecision(1) << s.hit_rate_pct << "%\n"
       << "  Uncacheable : " << s.uncacheable << " | errors=" << s.errors << "\n";
    for (const auto& [k, v] : s.uncacheable_reasons) {
        os << "    - " << k << ": " << v << "\n";
    }
    if (!rep.miss_causes.empty()) {
        os << "\nDiagnosed Cache Miss Causes (" << rep.miss_causes.size() << "):\n";
        for (const auto& c : rep.miss_causes) {
            os << "  [" << c.category << "] " << c.detail << "\n";
            if (!c.left_sample.empty() || !c.right_sample.empty()) {
                os << "      A: " << c.left_sample << "\n"
                   << "      B: " << c.right_sample << "\n";
            }
        }
    }
    return os.str();
}

}  // namespace bssan
