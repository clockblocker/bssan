#include "bssan/analysis/opt_remarks.hpp"

#include "bssan/analysis/identity.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <iomanip>
#include <map>
#include <sstream>
#include <unordered_map>

namespace bssan {

namespace {

std::string unquote_yaml_scalar(std::string_view sv) {
    sv = trim_sv(sv);
    if (sv.size() >= 2 && sv.front() == '\'' && sv.back() == '\'') {
        std::string out;
        out.reserve(sv.size() - 2);
        for (std::size_t i = 1; i + 1 < sv.size(); ++i) {
            if (sv[i] == '\'' && i + 2 < sv.size() && sv[i + 1] == '\'') {
                out.push_back('\'');
                ++i;
            } else {
                out.push_back(sv[i]);
            }
        }
        return out;
    }
    if (sv.size() >= 2 && sv.front() == '"' && sv.back() == '"') {
        std::string out;
        out.reserve(sv.size() - 2);
        for (std::size_t i = 1; i + 1 < sv.size(); ++i) {
            if (sv[i] == '\\' && i + 2 < sv.size()) {
                ++i;
                out.push_back(sv[i]);
            } else {
                out.push_back(sv[i]);
            }
        }
        return out;
    }
    return std::string(sv);
}

void parse_debug_loc(std::string_view val, std::string& file, int& line, int& col) {
    // Example: { File: '/tmp/t.cpp', Line: 6, Column: 40 }
    if (auto fp = val.find("File:"); fp != std::string_view::npos) {
        auto rest = trim_sv(val.substr(fp + 5));
        if (!rest.empty() && (rest.front() == '\'' || rest.front() == '"')) {
            char q = rest.front();
            std::size_t end = 1;
            while (end < rest.size()) {
                if (rest[end] == q) {
                    if (q == '\'' && end + 1 < rest.size() && rest[end + 1] == '\'') {
                        end += 2;
                        continue;
                    }
                    break;
                }
                ++end;
            }
            file = unquote_yaml_scalar(rest.substr(0, std::min(end + 1, rest.size())));
        } else {
            auto comma = rest.find(',');
            file = std::string(trim_sv(rest.substr(0, comma)));
        }
    }
    auto parse_int_key = [&](std::string_view key, int& dst) {
        if (auto p = val.find(key); p != std::string_view::npos) {
            auto rest = trim_sv(val.substr(p + key.size()));
            std::size_t end = 0;
            while (end < rest.size() && std::isdigit(static_cast<unsigned char>(rest[end]))) ++end;
            if (end > 0) {
                try { dst = std::stoi(std::string(rest.substr(0, end))); } catch (...) {}
            }
        }
    };
    parse_int_key("Line:", line);
    parse_int_key("Column:", col);
}

std::string maybe_dem(std::string_view s, const OptRemarkDemangleFn& demangle) {
    if (!demangle || s.empty()) return std::string(s);
    auto d = demangle(s);
    return d.empty() ? std::string(s) : d;
}

bool is_vectorize_pass(std::string_view pass) {
    return pass == "loop-vectorize" || pass == "slp-vectorizer" || pass == "vector-combine";
}

}  // namespace

std::vector<OptRemarkRecord> parse_opt_remarks_yaml(
    std::string_view yaml_text,
    const OptRemarkDemangleFn& demangle) {
    std::vector<OptRemarkRecord> out;
    OptRemarkRecord cur;
    bool in_doc = false;
    bool in_args = false;

    auto flush = [&]() {
        if (!in_doc) return;
        if (!cur.pass.empty() || !cur.function_mangled.empty()) {
            cur.function_demangled = maybe_dem(cur.function_mangled, demangle);
            cur.family = normalize_family_name(strip_template_args(cur.function_demangled));
            if (!cur.callee_mangled.empty()) {
                cur.callee_demangled = maybe_dem(cur.callee_mangled, demangle);
            }
            cur.message = trim(cur.message);
            out.push_back(std::move(cur));
        }
        cur = OptRemarkRecord{};
        in_doc = false;
        in_args = false;
    };

    std::size_t pos = 0;
    while (pos < yaml_text.size()) {
        std::size_t nl = yaml_text.find('\n', pos);
        if (nl == std::string_view::npos) nl = yaml_text.size();
        std::string_view line = yaml_text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        pos = nl + 1;

        std::string_view trimmed = trim_sv(line);
        if (trimmed.empty()) continue;

        if (trimmed.starts_with("---")) {
            flush();
            in_doc = true;
            in_args = false;
            std::string_view tag = trim_sv(trimmed.substr(3));
            if (tag.starts_with("!Passed")) cur.kind = "Passed";
            else if (tag.starts_with("!Missed")) cur.kind = "Missed";
            else if (tag.starts_with("!Analysis")) cur.kind = "Analysis";
            else if (!tag.empty() && tag.front() == '!') cur.kind = std::string(tag.substr(1));
            else cur.kind = "Analysis";
            continue;
        }
        if (trimmed == "...") {
            flush();
            continue;
        }
        if (!in_doc) continue;

        // Top-level keys have no leading indentation
        const bool indented = !line.empty() && (line[0] == ' ' || line[0] == '\t');
        if (!indented) {
            in_args = false;
            auto colon = line.find(':');
            if (colon == std::string_view::npos) continue;
            std::string_view key = trim_sv(line.substr(0, colon));
            std::string_view val = trim_sv(line.substr(colon + 1));
            if (key == "Pass") {
                cur.pass = unquote_yaml_scalar(val);
            } else if (key == "Name") {
                cur.name = unquote_yaml_scalar(val);
            } else if (key == "Function") {
                cur.function_mangled = unquote_yaml_scalar(val);
            } else if (key == "DebugLoc") {
                parse_debug_loc(val, cur.file, cur.line, cur.column);
            } else if (key == "Args") {
                in_args = true;
            }
            continue;
        }

        if (in_args) {
            // Args entries look like: `  - String: '...'` or `  - Callee: _Z...`
            std::string_view item = trimmed;
            if (item.starts_with("- ")) item = trim_sv(item.substr(2));
            auto colon = item.find(':');
            if (colon == std::string_view::npos) continue;
            std::string_view key = trim_sv(item.substr(0, colon));
            std::string_view val = trim_sv(item.substr(colon + 1));
            if (key == "DebugLoc") continue;
            std::string sval = unquote_yaml_scalar(val);
            if (key == "Callee" && cur.callee_mangled.empty()) {
                cur.callee_mangled = sval;
            }
            if (cur.message.size() < 240) {
                cur.message += sval;
            }
        }
    }
    flush();
    return out;
}

OptRemarksSummary analyze_and_join_opt_remarks(
    const std::vector<OptRemarkRecord>& remarks,
    std::string_view remarks_path,
    const RawTraceDocument* raw_trace,
    const RawObjectInspection* obj_insp,
    const OptRemarkDemangleFn& demangle,
    int top_n) {
    OptRemarksSummary sum;
    sum.remarks_path = std::string(remarks_path);
    sum.total_remarks = static_cast<int64_t>(remarks.size());

    // Build lookup indices for OptFunction ms (exact mangled, demangled, family) from RawTraceDocument.
    std::unordered_map<std::string, double> opt_by_mangled_us;
    std::unordered_map<std::string, double> opt_by_dem_us;
    std::unordered_map<std::string, double> opt_by_family_us;
    if (raw_trace != nullptr && raw_trace->ok) {
        for (const auto& ev : raw_trace->events) {
            if (ev.ph != "X" || ev.dur_us <= 0.0 || ev.name != "OptFunction" || ev.detail.empty()) {
                continue;
            }
            opt_by_mangled_us[ev.detail] += ev.dur_us;
            const std::string dem = maybe_dem(ev.detail, demangle);
            opt_by_dem_us[dem] += ev.dur_us;
            const std::string fam = normalize_family_name(strip_template_args(dem));
            if (!fam.empty()) opt_by_family_us[fam] += ev.dur_us;
        }
    }

    // Build lookup indices for ELF symbol sizes (exact mangled, demangled, family).
    std::unordered_map<std::string, int64_t> elf_by_mangled;
    std::unordered_map<std::string, int64_t> elf_by_dem;
    std::unordered_map<std::string, int64_t> elf_by_family;
    if (obj_insp != nullptr && obj_insp->ok) {
        for (const auto& s : obj_insp->defined_symbols) {
            if (s.size <= 0) continue;
            elf_by_mangled[s.mangled] += s.size;
            const std::string dem = s.demangled.empty() ? maybe_dem(s.mangled, demangle) : s.demangled;
            elf_by_dem[dem] += s.size;
            const std::string fam = normalize_family_name(strip_template_args(dem));
            if (!fam.empty()) elf_by_family[fam] += s.size;
        }
    }

    std::map<std::string, OptRemarkPassCount> by_pass;
    std::map<std::string, OptRemarkFunctionSummary> by_fn;

    for (const auto& r : remarks) {
        auto& pc = by_pass[r.pass];
        if (pc.pass.empty()) pc.pass = r.pass;
        pc.total += 1;

        const std::string fn_key = !r.function_mangled.empty() ? r.function_mangled : "<unknown>";
        auto& fs = by_fn[fn_key];
        if (fs.function_mangled.empty()) {
            fs.function_mangled = fn_key;
            fs.function_demangled = r.function_demangled.empty() ? fn_key : r.function_demangled;
            fs.family = r.family;
        }
        if (fs.source_loc.empty() && !r.file.empty()) {
            fs.source_loc = r.line > 0 ? (r.file + ":" + std::to_string(r.line)) : r.file;
        }
        fs.total_remarks += 1;

        const bool is_pass = (r.kind == "Passed");
        const bool is_miss = (r.kind == "Missed");
        if (is_pass) {
            sum.passed_count += 1;
            pc.passed += 1;
            fs.passed_count += 1;
        } else if (is_miss) {
            sum.missed_count += 1;
            pc.missed += 1;
            fs.missed_count += 1;
        } else {
            sum.analysis_count += 1;
            pc.analysis += 1;
            fs.analysis_count += 1;
        }

        if (r.pass == "inline") {
            if (is_pass) { sum.inline_passed += 1; fs.inline_passed += 1; }
            else if (is_miss) { sum.inline_missed += 1; fs.inline_missed += 1; }
        } else if (is_vectorize_pass(r.pass)) {
            if (is_pass) { sum.vectorize_passed += 1; fs.vectorize_passed += 1; }
            else if (is_miss) { sum.vectorize_missed += 1; fs.vectorize_missed += 1; }
        } else if (r.pass == "loop-unroll") {
            if (is_pass) { sum.unroll_passed += 1; fs.unroll_passed += 1; }
            else if (is_miss) { sum.unroll_missed += 1; fs.unroll_missed += 1; }
        }
    }

    for (auto& [k, pc] : by_pass) sum.by_pass.push_back(std::move(pc));
    std::sort(sum.by_pass.begin(), sum.by_pass.end(), [](const OptRemarkPassCount& a, const OptRemarkPassCount& b) {
        if (a.total != b.total) return a.total > b.total;
        return a.pass < b.pass;
    });

    sum.functions_with_remarks = static_cast<int64_t>(by_fn.size());
    std::vector<OptRemarkFunctionSummary> fns;
    fns.reserve(by_fn.size());

    for (auto& [k, fs] : by_fn) {
        // Join OptFunction ms: exact mangled -> demangled -> family -> nullopt
        if (auto it = opt_by_mangled_us.find(fs.function_mangled); it != opt_by_mangled_us.end()) {
            fs.opt_function_ms = round_to(it->second / 1000.0, 3);
            fs.join_match_kind = "exact_mangled";
        } else if (auto it2 = opt_by_dem_us.find(fs.function_demangled); it2 != opt_by_dem_us.end()) {
            fs.opt_function_ms = round_to(it2->second / 1000.0, 3);
            fs.join_match_kind = "demangled";
        } else if (!fs.family.empty()) {
            if (auto it3 = opt_by_family_us.find(fs.family); it3 != opt_by_family_us.end()) {
                fs.opt_function_ms = round_to(it3->second / 1000.0, 3);
                fs.join_match_kind = "family";
            }
        }
        if (fs.opt_function_ms.has_value()) sum.joined_opt_function_count += 1;

        // Join ELF symbol bytes: exact mangled -> demangled -> family -> nullopt
        if (auto it = elf_by_mangled.find(fs.function_mangled); it != elf_by_mangled.end()) {
            fs.elf_symbol_bytes = it->second;
            if (fs.join_match_kind == "none") fs.join_match_kind = "exact_mangled";
        } else if (auto it2 = elf_by_dem.find(fs.function_demangled); it2 != elf_by_dem.end()) {
            fs.elf_symbol_bytes = it2->second;
            if (fs.join_match_kind == "none") fs.join_match_kind = "demangled";
        } else if (!fs.family.empty()) {
            if (auto it3 = elf_by_family.find(fs.family); it3 != elf_by_family.end()) {
                fs.elf_symbol_bytes = it3->second;
                if (fs.join_match_kind == "none") fs.join_match_kind = "family";
            }
        }
        if (fs.elf_symbol_bytes.has_value()) sum.joined_elf_symbol_count += 1;

        fns.push_back(std::move(fs));
    }

    // Rank by OptFunction ms (when joined), then inline_passed + unroll_passed + total_remarks.
    std::sort(fns.begin(), fns.end(), [](const OptRemarkFunctionSummary& a, const OptRemarkFunctionSummary& b) {
        const double ams = a.opt_function_ms.value_or(-1.0);
        const double bms = b.opt_function_ms.value_or(-1.0);
        if (ams != bms) return ams > bms;
        if (a.total_remarks != b.total_remarks) return a.total_remarks > b.total_remarks;
        return a.function_mangled < b.function_mangled;
    });
    const std::size_t cap = static_cast<std::size_t>(std::max(1, top_n));
    if (fns.size() > cap) fns.resize(cap);
    sum.top_functions = std::move(fns);
    return sum;
}

std::string format_opt_remarks_section(const OptRemarksSummary& s, bool markdown, int top_n) {
    std::ostringstream os;
    const std::size_t lim = static_cast<std::size_t>(std::max(1, top_n));
    if (markdown) {
        os << "\n### LLVM Optimization Remarks (`-fsave-optimization-record`)\n\n"
           << "- **Remarks**: " << s.total_remarks << " (" << s.passed_count << " passed, "
           << s.missed_count << " missed, " << s.analysis_count << " analysis)\n"
           << "- **Inline**: " << s.inline_passed << " passed / " << s.inline_missed << " missed"
           << " | **Vectorize**: " << s.vectorize_passed << " passed / " << s.vectorize_missed << " missed"
           << " | **Unroll**: " << s.unroll_passed << " passed / " << s.unroll_missed << " missed\n\n"
           << "| Function | OptFn ms | ELF B | Inl P/M | Vec P/M | Unr P/M | Match |\n"
           << "| --- | ---: | ---: | ---: | ---: | ---: | --- |\n";
        for (std::size_t i = 0; i < std::min(lim, s.top_functions.size()); ++i) {
            const auto& f = s.top_functions[i];
            os << "| `" << shorten(f.function_demangled, 48) << "` | "
               << (f.opt_function_ms ? fmt_ms(*f.opt_function_ms) : "null") << " | "
               << (f.elf_symbol_bytes ? std::to_string(*f.elf_symbol_bytes) : "null") << " | "
               << f.inline_passed << "/" << f.inline_missed << " | "
               << f.vectorize_passed << "/" << f.vectorize_missed << " | "
               << f.unroll_passed << "/" << f.unroll_missed << " | `" << f.join_match_kind << "` |\n";
        }
        return os.str();
    }

    os << "\nLLVM Optimization Remarks (" << s.total_remarks << " total: "
       << s.passed_count << " passed, " << s.missed_count << " missed, " << s.analysis_count << " analysis):\n"
       << "  Inline: " << s.inline_passed << " passed / " << s.inline_missed << " missed"
       << " | Vectorize: " << s.vectorize_passed << " passed / " << s.vectorize_missed << " missed"
       << " | Unroll: " << s.unroll_passed << " passed / " << s.unroll_missed << " missed\n";
    for (std::size_t i = 0; i < std::min(lim, s.top_functions.size()); ++i) {
        const auto& f = s.top_functions[i];
        os << "  " << std::right << std::setw(8)
           << (f.opt_function_ms ? fmt_ms(*f.opt_function_ms) : "n/a") << "  "
           << std::setw(7) << (f.elf_symbol_bytes ? (std::to_string(*f.elf_symbol_bytes) + "B") : "n/a")
           << "  inl=" << f.inline_passed << "/" << f.inline_missed
           << " vec=" << f.vectorize_passed << "/" << f.vectorize_missed
           << " unr=" << f.unroll_passed << "/" << f.unroll_missed
           << "  " << shorten(f.function_demangled, 52) << "\n";
    }
    return os.str();
}

}  // namespace bssan
