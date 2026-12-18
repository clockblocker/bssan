#include "bssan/analysis/scan_engine.hpp"

#include "bssan/analysis/elf_diff.hpp"
#include "bssan/analysis/trace_analyzer.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/process.hpp"
#include "bssan/core/sha256.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <fnmatch.h>
#include <map>
#include <set>
#include <sstream>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>

namespace bssan {

namespace {

const std::unordered_set<std::string>& default_banned_set() {
    static const std::unordered_set<std::string> s = {
        "iostream", "istream", "ostream", "fstream", "sstream", "iomanip", "locale",
        "regex", "ranges", "format", "print", "thread", "mutex", "shared_mutex",
        "condition_variable", "future", "filesystem", "random", "valarray", "complex",
        "codecvt", "syncstream", "spanstream",
        // SIMD intrinsic headers
        "immintrin.h", "x86intrin.h", "avxintrin.h", "avx2intrin.h", "avx512fintrin.h",
        "emmintrin.h", "xmmintrin.h", "pmmintrin.h", "tmmintrin.h", "smmintrin.h",
        "nmmintrin.h", "arm_neon.h", "arm_sve.h",
    };
    return s;
}

const std::unordered_set<std::string>& strict_extra_banned_set() {
    static const std::unordered_set<std::string> s = {
        "functional", "algorithm", "chrono", "tuple", "stdexcept",
        "map", "set", "unordered_map", "unordered_set",
    };
    return s;
}

const std::unordered_set<std::string>& post_cpp20_std_headers() {
    static const std::unordered_set<std::string> s = {
        "expected", "flat_map", "flat_set", "generator", "mdspan", "print",
        "spanstream", "stacktrace", "stdfloat", "debugging", "hazard_pointer",
        "hive", "inplace_vector", "linalg", "rcu", "text_encoding",
    };
    return s;
}

const std::unordered_set<std::string>& header_exts() {
    static const std::unordered_set<std::string> s = {".h", ".hpp", ".hh", ".hxx", ".h++"};
    return s;
}

const std::unordered_set<std::string>& pruned_walk_dirs() {
    static const std::unordered_set<std::string> s = {
        ".git", ".work", "build", "out", "dist", "_deps", "CMakeFiles",
        "vcpkg_installed", "node_modules", "__pycache__", ".venv", ".cache",
    };
    return s;
}

std::string canon_path_str(const std::filesystem::path& p) {
    std::error_code ec;
    auto c = std::filesystem::weakly_canonical(p, ec);
    return ec ? p.lexically_normal().generic_string() : c.generic_string();
}

bool is_under_any_root(const std::string& canon_p, const std::vector<std::string>& root_prefixes) {
    for (const auto& r : root_prefixes) {
        if (canon_p == r) return true;
        if (canon_p.size() > r.size() && canon_p.starts_with(r) && canon_p[r.size()] == '/') {
            return true;
        }
    }
    return false;
}

std::string display_system_header(const std::string& norm_p) {
    const std::string fname = std::filesystem::path(norm_p).filename().string();
    return "<" + fname + ">";
}

std::optional<std::string> extract_banned_match(const std::string& norm_p,
                                                const std::unordered_set<std::string>& banned) {
    const std::string fname = std::filesystem::path(norm_p).filename().string();
    if (banned.count(fname)) return fname;
    return std::nullopt;
}

bool matches_glob_or_sub(const std::string& val, const std::vector<std::string>& pats) {
    const std::string low = to_lower_ascii(val);
    for (const auto& p : pats) {
        if (p.empty()) continue;
        if (p.find_first_of("*?[") != std::string::npos) {
            if (::fnmatch(p.c_str(), val.c_str(), 0) == 0 ||
                ::fnmatch(to_lower_ascii(p).c_str(), low.c_str(), 0) == 0) {
                return true;
            }
        } else if (val == p || low.find(to_lower_ascii(p)) != std::string::npos) {
            return true;
        }
    }
    return false;
}

// Count non-blank lines, rough C++ tokens, and bytes in clang -E -P stdout (matching Python core.py).
void count_pp_metrics(std::string_view pp_stdout, int64_t& pp_loc, int64_t& pp_tokens, int64_t& pp_bytes) {
    pp_loc = 0;
    pp_tokens = 0;
    pp_bytes = static_cast<int64_t>(pp_stdout.size());
    std::size_t pos = 0;
    while (pos < pp_stdout.size()) {
        std::size_t nl = pp_stdout.find('\n', pos);
        if (nl == std::string_view::npos) nl = pp_stdout.size();
        std::string_view ln = trim_sv(pp_stdout.substr(pos, nl - pos));
        pos = nl + 1;
        if (ln.empty()) continue;
        ++pp_loc;
        bool in_tok = false;
        for (char c : ln) {
            const bool is_ws = (c == ' ' || c == '\t' || c == '\r');
            if (is_ws) {
                in_tok = false;
            } else {
                const bool is_alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                                      (c >= '0' && c <= '9') || c == '_';
                if (!is_alnum) {
                    ++pp_tokens;
                    in_tok = false;
                } else if (!in_tok) {
                    ++pp_tokens;
                    in_tok = true;
                }
            }
        }
    }
}

struct PreprocessedDetail {
    ScanPass1Header pub;
    std::set<std::string> system_include_set;
    std::set<std::string> project_include_abs_set;
    std::vector<std::string> direct_project_includes;
    std::map<std::string, std::set<std::string>> direct_sys_subtrees;
};

PreprocessedDetail analyze_preprocessed_source(
    const std::string& stdin_src,
    const std::string& rel_label,
    const std::filesystem::path& abs_hdr,
    int64_t raw_loc,
    const std::string& clang,
    const std::string& std_ver,
    const std::vector<std::filesystem::path>& include_dirs,
    const std::vector<std::string>& defines,
    const std::vector<std::string>& extra_flags,
    const std::vector<std::filesystem::path>& display_roots,
    const std::vector<std::string>& proj_root_prefixes,
    const std::unordered_set<std::string>& banned_set,
    double timeout_s) {
    PreprocessedDetail det;
    det.pub.header = rel_label;
    det.pub.abs_path = abs_hdr.string();
    det.pub.raw_loc = raw_loc;

    std::vector<std::string> cmd = {clang, "-E", "-P", "-H", "-x", "c++", "-std=" + std_ver};
    for (const auto& inc : include_dirs) cmd.push_back("-I" + inc.string());
    for (const auto& d : defines) cmd.push_back("-D" + d);
    for (const auto& ef : extra_flags) cmd.push_back(ef);
    cmd.push_back("-");

    auto proc = run_subprocess_guarded(cmd, std::nullopt, std::string_view(stdin_src), timeout_s);
    det.pub.timed_out = proc.timed_out;
    if (proc.timed_out || proc.returncode != 0) {
        det.pub.ok = false;
        det.pub.error = shorten(trim(proc.stderr_text), 500);
        return det;
    }

    det.pub.ok = true;
    count_pp_metrics(proc.stdout_text, det.pub.pp_loc, det.pub.pp_tokens, det.pub.pp_bytes);
    det.pub.amplification = raw_loc > 0 ? round_to(static_cast<double>(det.pub.pp_loc) / static_cast<double>(raw_loc), 1) : 0.0;

    // Parse `-H` include tree on stderr: lines starting with `.+ <path>`
    const std::string self_canon = canon_path_str(abs_hdr);
    std::set<std::string> uniq_inc;
    std::set<std::string> proj_rel_set;
    std::vector<std::string> stack_disp;
    std::vector<std::string> stack_canon;
    std::vector<bool> stack_is_proj;
    std::string active_direct_sys;
    int64_t active_direct_sys_depth = 0;

    std::size_t pos = 0;
    while (pos < proc.stderr_text.size()) {
        std::size_t nl = proc.stderr_text.find('\n', pos);
        if (nl == std::string::npos) nl = proc.stderr_text.size();
        std::string_view ln(proc.stderr_text.data() + pos, nl - pos);
        pos = nl + 1;
        if (ln.empty() || ln[0] != '.') continue;
        std::size_t dots = 0;
        while (dots < ln.size() && ln[dots] == '.') ++dots;
        if (dots >= ln.size() || ln[dots] != ' ') continue;

        std::string raw_p = trim(ln.substr(dots + 1));
        if (raw_p.empty()) continue;
        const std::string cp = canon_path_str(raw_p);
        const int64_t depth = static_cast<int64_t>(dots);
        if (depth > det.pub.max_include_depth) det.pub.max_include_depth = depth;

        const bool is_proj = is_under_any_root(cp, proj_root_prefixes);
        std::string disp = is_proj ? rel_display(cp, display_roots) : display_system_header(cp);

        // Adjust stack to depth-1
        while (static_cast<int64_t>(stack_disp.size()) >= depth) {
            stack_disp.pop_back();
            stack_canon.pop_back();
            stack_is_proj.pop_back();
        }
        if (depth <= active_direct_sys_depth) {
            active_direct_sys.clear();
            active_direct_sys_depth = 0;
        }

        // Skip root wrapper self-entry if stdin `#include "<hdr>"` is depth 1
        const bool is_self = (cp == self_canon);
        if (!is_self) {
            uniq_inc.insert(cp);
            if (is_proj) {
                det.project_include_abs_set.insert(cp);
                proj_rel_set.insert(disp);
            } else {
                det.system_include_set.insert(cp);
            }
        }

        // Detect direct includes of this header (depth == 1 in direct stdin mode, or parent == self)
        const bool parent_is_self =
            (stack_canon.empty() && !is_self) ||
            (!stack_canon.empty() && stack_canon.back() == self_canon);
        if (parent_is_self && !is_self) {
            if (is_proj) {
                if (std::find(det.direct_project_includes.begin(), det.direct_project_includes.end(), disp) ==
                    det.direct_project_includes.end()) {
                    det.direct_project_includes.push_back(disp);
                }
            } else {
                active_direct_sys = cp;
                active_direct_sys_depth = depth;
                det.direct_sys_subtrees[cp].insert(cp);
            }
        } else if (!active_direct_sys.empty() && !is_proj && !is_self) {
            det.direct_sys_subtrees[active_direct_sys].insert(cp);
        }

        // Check banned match
        if (!is_proj) {
            if (auto b = extract_banned_match(cp, banned_set)) {
                if (!det.pub.banned.count(*b)) {
                    std::vector<std::string> chain;
                    if (stack_disp.empty() || stack_disp[0] != rel_label) chain.push_back(rel_label);
                    for (const auto& s : stack_disp) {
                        if (chain.empty() || chain.back() != s) chain.push_back(s);
                    }
                    chain.push_back(disp);
                    det.pub.banned[*b] = chain;
                    // Culprit = nearest project header on stack
                    std::string cul = rel_label;
                    for (std::size_t si = stack_disp.size(); si-- > 0;) {
                        if (stack_is_proj[si]) {
                            cul = stack_disp[si];
                            break;
                        }
                    }
                    det.pub.banned_culprits[*b] = cul;
                }
            }
        }

        stack_disp.push_back(std::move(disp));
        stack_canon.push_back(cp);
        stack_is_proj.push_back(is_proj);
    }

    det.pub.unique_includes = static_cast<int64_t>(uniq_inc.size());
    det.pub.project_includes = static_cast<int64_t>(proj_rel_set.size());
    det.pub.system_includes = static_cast<int64_t>(det.system_include_set.size());
    det.pub.project_include_list.assign(proj_rel_set.begin(), proj_rel_set.end());
    return det;
}

// Bitset helper for arbitrary number of project/system headers (no 64-bit cap!).
struct DynBitset {
    std::vector<uint64_t> words;
    void set(std::size_t idx) {
        const std::size_t w = idx / 64;
        if (w >= words.size()) words.resize(w + 1, 0);
        words[w] |= (1ULL << (idx % 64));
    }
    void or_with(const DynBitset& o) {
        if (o.words.size() > words.size()) words.resize(o.words.size(), 0);
        for (std::size_t i = 0; i < o.words.size(); ++i) words[i] |= o.words[i];
    }
    DynBitset diff(const DynBitset& sub) const {
        DynBitset r;
        r.words.resize(words.size(), 0);
        for (std::size_t i = 0; i < words.size(); ++i) {
            const uint64_t sw = (i < sub.words.size()) ? sub.words[i] : 0;
            r.words[i] = words[i] & ~sw;
        }
        return r;
    }
    int64_t count() const {
        int64_t c = 0;
        for (uint64_t w : words) c += __builtin_popcountll(w);
        return c;
    }
};

std::vector<ScanCutEdgeRow> compute_cut_edges(
    const std::vector<PreprocessedDetail>& details,
    const std::unordered_set<std::string>& banned_set,
    std::size_t top_n) {
    std::vector<const PreprocessedDetail*> ok;
    std::unordered_map<std::string, std::size_t> hdr_idx;
    for (const auto& d : details) {
        if (!d.pub.ok) continue;
        hdr_idx[d.pub.header] = ok.size();
        ok.push_back(&d);
    }
    if (ok.empty()) return {};

    std::unordered_map<std::string, std::size_t> sys_idx;
    std::vector<std::string> sys_disp;
    std::vector<std::optional<std::string>> sys_banned;
    auto get_sys_idx = [&](const std::string& p) -> std::size_t {
        auto it = sys_idx.find(p);
        if (it != sys_idx.end()) return it->second;
        const std::size_t id = sys_disp.size();
        sys_idx[p] = id;
        sys_disp.push_back(display_system_header(p));
        sys_banned.push_back(extract_banned_match(p, banned_set));
        return id;
    };

    std::vector<DynBitset> reach_proj(ok.size()), reach_sys(ok.size());
    std::vector<std::map<std::string, DynBitset>> direct_sys_masks(ok.size());
    std::unordered_map<std::string, int64_t> fan_in_map;

    for (std::size_t i = 0; i < ok.size(); ++i) {
        const auto* d = ok[i];
        reach_proj[i].set(i);
        fan_in_map[d->pub.header] += 1;
        for (const auto& dep : d->pub.project_include_list) {
            if (auto it = hdr_idx.find(dep); it != hdr_idx.end()) reach_proj[i].set(it->second);
            fan_in_map[dep] += 1;
        }
        for (const auto& sp : d->system_include_set) reach_sys[i].set(get_sys_idx(sp));
        for (const auto& [d_sp, sub] : d->direct_sys_subtrees) {
            DynBitset m;
            for (const auto& s : sub) m.set(get_sys_idx(s));
            direct_sys_masks[i][d_sp] = std::move(m);
        }
    }

    std::vector<ScanCutEdgeRow> cands;
    for (std::size_t i = 0; i < ok.size(); ++i) {
        const auto* d = ok[i];
        const int64_t net_pp = std::max<int64_t>(0, d->pub.pp_loc - d->pub.raw_loc);
        const int64_t denom_inc = std::max<int64_t>(1, d->pub.unique_includes);
        const int64_t fan_in = fan_in_map[d->pub.header];

        DynBitset all_dsys;
        for (const auto& [_, m] : direct_sys_masks[i]) all_dsys.or_with(m);

        // 1. Project -> Project edges
        for (const auto& b : d->direct_project_includes) {
            auto bit = hdr_idx.find(b);
            if (bit == hdr_idx.end() || bit->second == i) continue;
            DynBitset alt_p, alt_s = all_dsys;
            alt_p.set(i);
            for (const auto& other : d->direct_project_includes) {
                if (other == b) continue;
                if (auto oit = hdr_idx.find(other); oit != hdr_idx.end()) {
                    alt_p.or_with(reach_proj[oit->second]);
                    alt_s.or_with(reach_sys[oit->second]);
                }
            }
            const DynBitset freed_p = reach_proj[bit->second].diff(alt_p);
            const DynBitset freed_s = reach_sys[bit->second].diff(alt_s);
            const int64_t freed_cnt = freed_p.count() + freed_s.count();
            if (freed_cnt <= 0) continue;
            const int64_t est_loc = static_cast<int64_t>(std::llround(
                static_cast<double>(net_pp) * (static_cast<double>(freed_cnt) / static_cast<double>(denom_inc))));
            std::set<std::string> fb;
            for (std::size_t w = 0; w < freed_s.words.size(); ++w) {
                uint64_t mask = freed_s.words[w];
                while (mask) {
                    const std::size_t bitpos = w * 64 + static_cast<std::size_t>(__builtin_ctzll(mask));
                    if (bitpos < sys_banned.size() && sys_banned[bitpos].has_value()) {
                        fb.insert(*sys_banned[bitpos]);
                    }
                    mask &= (mask - 1);
                }
            }
            cands.push_back({
                d->pub.header + " -> " + b,
                d->pub.header,
                b,
                false,
                freed_cnt,
                est_loc,
                fan_in,
                est_loc * fan_in,
                std::vector<std::string>(fb.begin(), fb.end()),
            });
        }

        // 2. Project -> System edges
        for (const auto& [d_sp, m] : direct_sys_masks[i]) {
            DynBitset alt_s;
            for (const auto& [other_sp, om] : direct_sys_masks[i]) {
                if (other_sp != d_sp) alt_s.or_with(om);
            }
            for (const auto& other : d->direct_project_includes) {
                if (auto oit = hdr_idx.find(other); oit != hdr_idx.end()) {
                    alt_s.or_with(reach_sys[oit->second]);
                }
            }
            const DynBitset freed_s = m.diff(alt_s);
            const int64_t freed_cnt = freed_s.count();
            if (freed_cnt <= 0) continue;
            const int64_t est_loc = static_cast<int64_t>(std::llround(
                static_cast<double>(net_pp) * (static_cast<double>(freed_cnt) / static_cast<double>(denom_inc))));
            std::set<std::string> fb;
            for (std::size_t w = 0; w < freed_s.words.size(); ++w) {
                uint64_t mask = freed_s.words[w];
                while (mask) {
                    const std::size_t bitpos = w * 64 + static_cast<std::size_t>(__builtin_ctzll(mask));
                    if (bitpos < sys_banned.size() && sys_banned[bitpos].has_value()) {
                        fb.insert(*sys_banned[bitpos]);
                    }
                    mask &= (mask - 1);
                }
            }
            const std::string sdisp = display_system_header(d_sp);
            cands.push_back({
                d->pub.header + " -> " + sdisp,
                d->pub.header,
                sdisp,
                true,
                freed_cnt,
                est_loc,
                fan_in,
                est_loc * fan_in,
                std::vector<std::string>(fb.begin(), fb.end()),
            });
        }
    }

    std::sort(cands.begin(), cands.end(), [](const ScanCutEdgeRow& a, const ScanCutEdgeRow& b) {
        if (a.leverage != b.leverage) return a.leverage > b.leverage;
        if (a.exclusive_pp_loc != b.exclusive_pp_loc) return a.exclusive_pp_loc > b.exclusive_pp_loc;
        return a.edge < b.edge;
    });
    if (top_n > 0 && cands.size() > top_n) cands.resize(top_n);
    return cands;
}

// Strip C/C++ comments while preserving exact newline line numbers.
std::vector<std::string> strip_comments_lines(std::string_view src) {
    std::string cleaned;
    cleaned.reserve(src.size());
    bool in_block = false, in_line = false, in_str = false, in_chr = false;
    for (std::size_t i = 0; i < src.size(); ++i) {
        char c = src[i];
        char next = (i + 1 < src.size()) ? src[i + 1] : '\0';
        if (in_block) {
            if (c == '*' && next == '/') {
                cleaned.push_back(' ');
                cleaned.push_back(' ');
                ++i;
                in_block = false;
            } else if (c == '\n') {
                cleaned.push_back('\n');
            } else {
                cleaned.push_back(' ');
            }
        } else if (in_line) {
            if (c == '\n') {
                cleaned.push_back('\n');
                in_line = false;
            } else {
                cleaned.push_back(' ');
            }
        } else if (in_str) {
            cleaned.push_back(c);
            if (c == '\\' && i + 1 < src.size()) cleaned.push_back(src[++i]);
            else if (c == '"') in_str = false;
        } else if (in_chr) {
            cleaned.push_back(c);
            if (c == '\\' && i + 1 < src.size()) cleaned.push_back(src[++i]);
            else if (c == '\'') in_chr = false;
        } else {
            if (c == '/' && next == '*') {
                cleaned.push_back(' ');
                cleaned.push_back(' ');
                ++i;
                in_block = true;
            } else if (c == '/' && next == '/') {
                cleaned.push_back(' ');
                cleaned.push_back(' ');
                ++i;
                in_line = true;
            } else {
                if (c == '"') in_str = true;
                else if (c == '\'') in_chr = true;
                cleaned.push_back(c);
            }
        }
    }

    std::vector<std::string> lines;
    std::size_t pos = 0;
    while (pos <= cleaned.size()) {
        std::size_t nl = cleaned.find('\n', pos);
        if (nl == std::string::npos) nl = cleaned.size();
        lines.emplace_back(cleaned.substr(pos, nl - pos));
        if (nl == cleaned.size()) break;
        pos = nl + 1;
    }
    return lines;
}

// Pass 2 static HeaderBS & guard check on one header.
void inspect_header_static_hygiene(
    const std::string& rel_hdr,
    std::string_view src,
    bool& has_guard,
    std::string& guard_macro,
    std::vector<ScanHygieneFinding>& findings) {
    const auto lines = strip_comments_lines(src);
    has_guard = false;
    guard_macro.clear();
    std::string pending_ifndef;
    int brace_depth = 0;

    for (std::size_t idx = 0; idx < lines.size(); ++idx) {
        const int lineno = static_cast<int>(idx + 1);
        const std::string t = trim(lines[idx]);
        if (t.empty()) continue;

        if (t == "#pragma once" || t.starts_with("#pragma once ")) {
            has_guard = true;
        } else if (!has_guard && pending_ifndef.empty() && t.starts_with("#ifndef ")) {
            pending_ifndef = trim(std::string_view(t).substr(8));
        } else if (!has_guard && !pending_ifndef.empty() && t.starts_with("#define ")) {
            std::string rest = trim(std::string_view(t).substr(8));
            std::size_t sp = rest.find_first_of(" \t(");
            std::string mac = sp == std::string::npos ? rest : rest.substr(0, sp);
            if (mac == pending_ifndef) {
                has_guard = true;
                guard_macro = mac;
            }
        }

        // Check `using namespace` at file/namespace scope (brace_depth <= 1)
        if (brace_depth <= 1 && (t.starts_with("using namespace ") || t.find(" using namespace ") != std::string::npos)) {
            findings.push_back({
                rel_hdr, lineno, 1, "headerbs-using-namespace", "warning",
                "Namespace pollution in header (`using namespace ...`): " + shorten(t, 80),
            });
        }

        // Check anonymous namespace in header
        if (t.starts_with("namespace {") || t == "namespace{" ||
            t.find("namespace {") != std::string::npos) {
            findings.push_back({
                rel_hdr, lineno, 1, "headerbs-anonymous-namespace", "warning",
                "Anonymous namespace in header duplicates internal linkage symbols across every TU",
            });
        }

        // Check bare `__has_include(<post_cpp20>)` without __cplusplus guard (MSVC STL4038)
        if (auto pos = t.find("__has_include("); pos != std::string::npos) {
            auto lt = t.find('<', pos);
            auto gt = lt != std::string::npos ? t.find('>', lt + 1) : std::string::npos;
            if (lt != std::string::npos && gt != std::string::npos) {
                std::string hdr = trim(std::string_view(t).substr(lt + 1, gt - lt - 1));
                if (post_cpp20_std_headers().count(hdr) &&
                    t.find("__cplusplus") == std::string::npos) {
                    findings.push_back({
                        rel_hdr, lineno, 1, "headerbs-post-cpp20-has-include", "warning",
                        "Bare __has_include(<" + hdr + ">) without __cplusplus >= 202302L guard breaks MSVC /std:c++20 /WX",
                    });
                }
            }
        }

        for (char c : t) {
            if (c == '{') ++brace_depth;
            else if (c == '}' && brace_depth > 0) --brace_depth;
        }
    }
}

WhatIfDelta make_wi_delta(int64_t b, int64_t a) {
    const int64_t d = a - b;
    const double pct = (b != 0) ? round_to((static_cast<double>(d) / static_cast<double>(b)) * 100.0, 2) : 0.0;
    return {b, a, d, pct};
}

}  // namespace

std::vector<std::filesystem::path> collect_scan_headers(
    const std::filesystem::path& root,
    const std::vector<std::string>& explicit_headers,
    const std::vector<std::string>& exclude_globs) {
    std::vector<std::filesystem::path> out;
    std::set<std::string> seen;

    auto add_file = [&](const std::filesystem::path& p) {
        if (!std::filesystem::is_regular_file(p)) return;
        const std::string ext = to_lower_ascii(p.extension().string());
        if (!header_exts().count(ext)) return;
        const std::string cp = canon_path_str(p);
        if (!exclude_globs.empty() && matches_glob_or_sub(cp, exclude_globs)) return;
        if (seen.insert(cp).second) out.emplace_back(cp);
    };

    if (!explicit_headers.empty()) {
        for (const auto& h : explicit_headers) {
            std::filesystem::path p(h);
            if (!p.is_absolute() && !root.empty() && std::filesystem::is_regular_file(root / p)) {
                p = root / p;
            }
            add_file(p);
        }
    } else if (!root.empty()) {
        if (std::filesystem::is_regular_file(root)) {
            add_file(root);
        } else if (std::filesystem::is_directory(root)) {
            std::error_code ec;
            for (auto it = std::filesystem::recursive_directory_iterator(
                     root, std::filesystem::directory_options::skip_permission_denied, ec);
                 it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
                if (ec) {
                    ec.clear();
                    continue;
                }
                if (it->is_directory()) {
                    const std::string dname = it->path().filename().string();
                    if (pruned_walk_dirs().count(dname)) it.disable_recursion_pending();
                    continue;
                }
                if (it->is_regular_file()) add_file(it->path());
            }
        }
    }

    std::sort(out.begin(), out.end());
    return out;
}

WhatIfDropReport run_what_if_drop(
    const std::filesystem::path& header_path,
    const std::vector<std::string>& drop_patterns,
    const WhatIfDropOptions& opts) {
    WhatIfDropReport rep;
    const std::filesystem::path hdr_abs(canon_path_str(header_path));
    std::vector<std::filesystem::path> inc_dirs = opts.include_dirs;
    if (opts.header_root.has_value()) {
        const std::filesystem::path hr(canon_path_str(*opts.header_root));
        if (std::find(inc_dirs.begin(), inc_dirs.end(), hr) == inc_dirs.end()) {
            inc_dirs.insert(inc_dirs.begin(), hr);
        }
    }
    if (std::find(inc_dirs.begin(), inc_dirs.end(), hdr_abs.parent_path()) == inc_dirs.end()) {
        inc_dirs.push_back(hdr_abs.parent_path());
    }

    std::vector<std::filesystem::path> display_roots = inc_dirs;
    display_roots.push_back(std::filesystem::current_path());

    std::vector<std::string> proj_prefixes;
    for (const auto& d : inc_dirs) proj_prefixes.push_back(canon_path_str(d));

    const std::string rel = rel_display(hdr_abs, display_roots);
    rep.header = rel;
    rep.abs_path = hdr_abs.string();
    rep.drop_patterns = drop_patterns;
    rep.transitive = opts.transitive;

    std::string orig_src, err;
    if (!read_file_to_string(hdr_abs, orig_src, err)) {
        rep.before_error = err;
        return rep;
    }

    // Count raw lines & drop matching #include lines in-memory
    int64_t raw_loc = 0;
    std::ostringstream modified;
    std::size_t pos = 0;
    int lineno = 0;
    while (pos <= orig_src.size()) {
        std::size_t nl = orig_src.find('\n', pos);
        const bool has_nl = (nl != std::string::npos);
        if (!has_nl) nl = orig_src.size();
        std::string_view line(orig_src.data() + pos, nl - pos);
        ++lineno;
        if (!trim_sv(line).empty()) ++raw_loc;

        bool matched_drop = false;
        std::string matched_pat;
        const std::string_view t = trim_sv(line);
        if (t.starts_with("#include")) {
            auto q1 = t.find_first_of("\"<");
            auto q2 = (q1 != std::string_view::npos) ? t.find_first_of("\">", q1 + 1) : std::string_view::npos;
            if (q1 != std::string_view::npos && q2 != std::string_view::npos) {
                std::string inc_target(t.substr(q1 + 1, q2 - q1 - 1));
                for (const auto& pat : drop_patterns) {
                    if (matches_glob_or_sub(inc_target, {pat})) {
                        matched_drop = true;
                        matched_pat = pat;
                        break;
                    }
                }
            }
        }

        if (matched_drop) {
            rep.dropped_includes.push_back({lineno, std::string(trim_sv(line)), matched_pat});
            modified << "/* [bssan what-if-drop] removed */\n";
        } else {
            modified << line;
            if (has_nl) modified << "\n";
        }
        if (!has_nl) break;
        pos = nl + 1;
    }

    // Combined strict banned set so we report both default and strict banned deltas
    std::unordered_set<std::string> strict_set = default_banned_set();
    for (const auto& x : strict_extra_banned_set()) strict_set.insert(x);

    const std::string before_stdin = "#include \"" + hdr_abs.string() + "\"\n";
    auto before_det = analyze_preprocessed_source(
        before_stdin, rel, hdr_abs, raw_loc, opts.clang, opts.std_ver, inc_dirs,
        opts.defines, opts.extra_flags, display_roots, proj_prefixes, strict_set, opts.timeout_s);

    // Check transitive hints if nothing dropped directly
    if (rep.dropped_includes.empty()) {
        for (const auto& p : before_det.pub.project_include_list) {
            if (matches_glob_or_sub(p, drop_patterns)) rep.transitive_hint_matches.push_back(p);
        }
        for (const auto& s : before_det.system_include_set) {
            const std::string sd = display_system_header(s);
            if (matches_glob_or_sub(sd, drop_patterns)) rep.transitive_hint_matches.push_back(sd);
        }
    }

    // Optional transitive shadowing via temp stub overlay (zero disk edits to repo!)
    std::vector<std::filesystem::path> after_inc_dirs = inc_dirs;
    std::filesystem::path shadow_dir;
    struct ShadowGuard {
        std::filesystem::path d;
        ~ShadowGuard() {
            if (!d.empty()) {
                std::error_code ec;
                std::filesystem::remove_all(d, ec);
            }
        }
    } sguard;

    if (opts.transitive) {
        std::string tmpl = (std::filesystem::temp_directory_path() / "bssan-shadow-XXXXXX").string();
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        if (char* created = ::mkdtemp(buf.data())) {
            shadow_dir = created;
            sguard.d = shadow_dir;
            for (const auto& sp : before_det.system_include_set) {
                const std::string fname = std::filesystem::path(sp).filename().string();
                if (matches_glob_or_sub(fname, drop_patterns)) {
                    std::string werr;
                    (void)write_string_to_file(shadow_dir / fname, "#pragma once\n", werr);
                    rep.shadowed_headers.push_back("<" + fname + ">");
                }
            }
            for (const auto& pp : before_det.pub.project_include_list) {
                if (matches_glob_or_sub(pp, drop_patterns)) {
                    std::string werr;
                    (void)write_string_to_file(shadow_dir / pp, "#pragma once\n", werr);
                    rep.shadowed_headers.push_back(pp);
                }
            }
            if (!rep.shadowed_headers.empty()) {
                after_inc_dirs.insert(after_inc_dirs.begin(), shadow_dir);
            }
        }
    }

    auto after_det = analyze_preprocessed_source(
        modified.str(), rel, hdr_abs, raw_loc, opts.clang, opts.std_ver, after_inc_dirs,
        opts.defines, opts.extra_flags, display_roots, proj_prefixes, strict_set, opts.timeout_s);

    rep.before_ok = before_det.pub.ok;
    rep.after_ok = after_det.pub.ok;
    rep.timed_out = before_det.pub.timed_out || after_det.pub.timed_out;
    rep.before_error = before_det.pub.error;
    rep.after_error = after_det.pub.error;

    rep.pp_loc = make_wi_delta(before_det.pub.pp_loc, after_det.pub.pp_loc);
    rep.pp_tokens = make_wi_delta(before_det.pub.pp_tokens, after_det.pub.pp_tokens);
    rep.pp_bytes = make_wi_delta(before_det.pub.pp_bytes, after_det.pub.pp_bytes);
    rep.unique_includes = make_wi_delta(before_det.pub.unique_includes, after_det.pub.unique_includes);
    rep.project_includes = make_wi_delta(before_det.pub.project_includes, after_det.pub.project_includes);
    rep.system_includes = make_wi_delta(before_det.pub.system_includes, after_det.pub.system_includes);

    auto fill_banned = [](const std::map<std::string, std::vector<std::string>>& b_all,
                          const std::map<std::string, std::vector<std::string>>& a_all,
                          const std::unordered_set<std::string>& filter,
                          WhatIfBannedDelta& out) {
        std::set<std::string> bs, as;
        for (const auto& [k, _] : b_all) if (filter.count(k)) bs.insert(k);
        for (const auto& [k, _] : a_all) if (filter.count(k)) as.insert(k);
        out.before.assign(bs.begin(), bs.end());
        out.after.assign(as.begin(), as.end());
        for (const auto& k : bs) {
            if (!as.count(k)) {
                out.eliminated.push_back(k);
                out.eliminated_chains[k] = b_all.at(k);
            }
        }
    };
    fill_banned(before_det.pub.banned, after_det.pub.banned, default_banned_set(), rep.default_banned);
    fill_banned(before_det.pub.banned, after_det.pub.banned, strict_extra_banned_set(), rep.strict_banned);

    std::set<std::string> b_proj(before_det.pub.project_include_list.begin(),
                                 before_det.pub.project_include_list.end());
    std::set<std::string> a_proj(after_det.pub.project_include_list.begin(),
                                 after_det.pub.project_include_list.end());
    for (const auto& p : b_proj) {
        if (!a_proj.count(p)) rep.eliminated_project_includes.push_back(p);
    }
    return rep;
}

ScanReport run_scan_engine(
    const ScanOptions& opts,
    const ScanInspectObjFn& inspect_obj,
    const ScanParseTraceFn& parse_trace,
    const ScanDemangleFn& demangle) {
    ScanReport rep;
    rep.std_ver = opts.std_ver;
    rep.passes.assign(opts.passes.begin(), opts.passes.end());

    std::vector<std::filesystem::path> inc_dirs = opts.include_dirs;
    if (!opts.header_root.empty()) {
        std::filesystem::path hr(canon_path_str(opts.header_root));
        if (std::find(inc_dirs.begin(), inc_dirs.end(), hr) == inc_dirs.end()) {
            inc_dirs.insert(inc_dirs.begin(), hr);
        }
    }
    std::vector<std::filesystem::path> display_roots = inc_dirs;
    display_roots.push_back(std::filesystem::current_path());

    std::vector<std::string> proj_prefixes;
    for (const auto& d : inc_dirs) proj_prefixes.push_back(canon_path_str(d));

    const auto headers = collect_scan_headers(opts.header_root, opts.explicit_headers, opts.exclude_globs);

    std::unordered_set<std::string> banned_set = default_banned_set();
    if (opts.strict_banned) {
        for (const auto& x : strict_extra_banned_set()) banned_set.insert(x);
    }

    // Pass 1: includes + cut-edge dominators + optional flag-matrix
    std::vector<PreprocessedDetail> p1_details;
    if (opts.passes.count("includes") && !headers.empty()) {
        ScanPass1Report p1;
        p1.total_headers = static_cast<int64_t>(headers.size());
        p1_details.reserve(headers.size());

        for (const auto& hdr : headers) {
            const std::string rel = rel_display(hdr, display_roots);
            std::string src, err;
            int64_t raw_loc = 0;
            if (read_file_to_string(hdr, src, err)) {
                std::size_t pos = 0;
                while (pos < src.size()) {
                    std::size_t nl = src.find('\n', pos);
                    if (nl == std::string::npos) nl = src.size();
                    if (!trim_sv(std::string_view(src.data() + pos, nl - pos)).empty()) ++raw_loc;
                    pos = nl + 1;
                }
            }
            const std::string wrapper = "#include \"" + hdr.string() + "\"\n";
            auto det = analyze_preprocessed_source(
                wrapper, rel, hdr, raw_loc, opts.clang, opts.std_ver, inc_dirs,
                opts.defines, opts.extra_flags, display_roots, proj_prefixes, banned_set, opts.timeout_s);
            if (!det.pub.ok) ++p1.failed_headers;
            p1.headers.push_back(det.pub);
            p1_details.push_back(std::move(det));
        }

        std::sort(p1.headers.begin(), p1.headers.end(), [](const ScanPass1Header& a, const ScanPass1Header& b) {
            if (a.pp_loc != b.pp_loc) return a.pp_loc > b.pp_loc;
            return a.header < b.header;
        });
        p1.cut_edge_ranking = compute_cut_edges(p1_details, banned_set, 10);

        // Optional Pass 1 --flag-matrix
        if (!opts.flag_matrix.empty()) {
            int64_t base_total_loc = 0;
            for (const auto& h : p1.headers) base_total_loc += h.pp_loc;
            std::vector<ScanFlagMatrixEntry> fm;
            for (const auto& fl : opts.flag_matrix) {
                if (fl == "default" || fl.empty()) {
                    int64_t b_cnt = 0;
                    for (const auto& h : p1.headers) if (!h.banned.empty()) ++b_cnt;
                    fm.push_back({"default", base_total_loc, 0, b_cnt});
                    continue;
                }
                auto ef = opts.extra_flags;
                ef.push_back(fl);
                int64_t tot_loc = 0, b_cnt = 0;
                for (const auto& hdr : headers) {
                    const std::string rel = rel_display(hdr, display_roots);
                    const std::string wrapper = "#include \"" + hdr.string() + "\"\n";
                    auto d = analyze_preprocessed_source(
                        wrapper, rel, hdr, 0, opts.clang, opts.std_ver, inc_dirs,
                        opts.defines, ef, display_roots, proj_prefixes, banned_set, opts.timeout_s);
                    tot_loc += d.pub.pp_loc;
                    if (!d.pub.banned.empty()) ++b_cnt;
                }
                fm.push_back({fl, tot_loc, tot_loc - base_total_loc, b_cnt});
            }
            rep.pass1_flag_matrix = std::move(fm);
        }

        // Evaluate Pass 1 budgets
        for (const auto& h : p1.headers) {
            if (opts.max_pp_loc.has_value() && h.ok && h.pp_loc > *opts.max_pp_loc) {
                rep.violations.push_back("Pass 1: " + h.header + " pp_loc=" + fmt_int(h.pp_loc) +
                                         " exceeds --max-pp-loc " + fmt_int(*opts.max_pp_loc));
            }
            if (opts.fail_on_banned && !h.banned.empty()) {
                rep.violations.push_back("Pass 1: " + h.header + " pulls banned header(s)");
            }
        }
        rep.pass1 = std::move(p1);
    }

    // Pass 2: self-containment + guards + HeaderBS static findings (+ SHA-256 content cache)
    if (opts.passes.count("hygiene") && !headers.empty()) {
        ScanPass2Report p2;
        p2.total_headers = static_cast<int64_t>(headers.size());

        std::filesystem::path cache_root;
        if (opts.use_cache) {
            cache_root = opts.cache_dir.has_value()
                             ? *opts.cache_dir
                             : (std::filesystem::temp_directory_path() / "bssan-native-cache");
            std::error_code ec;
            std::filesystem::create_directories(cache_root, ec);
        }

        std::map<std::string, std::vector<std::string>> guard_macro_owners;
        for (const auto& hdr : headers) {
            const std::string rel = rel_display(hdr, display_roots);
            std::string src, err;
            if (!read_file_to_string(hdr, src, err)) continue;

            // Static HeaderBS & guard check
            bool has_guard = false;
            std::string gmac;
            inspect_header_static_hygiene(rel, src, has_guard, gmac, p2.findings);
            if (!has_guard) {
                ++p2.broken_guards;
                p2.findings.push_back({
                    rel, 1, 1, "headerbs-missing-guard", "warning",
                    "Header lacks `#pragma once` or `#ifndef/#define` include guard",
                });
            } else if (!gmac.empty()) {
                guard_macro_owners[gmac].push_back(rel);
            }

            // Self-containment check via `clang++ -fsyntax-only` (cached by SHA-256 of header + flags)
            std::string cache_key;
            bool self_ok = false;
            bool from_cache = false;
            if (opts.use_cache && !cache_root.empty()) {
                std::string key_mat = opts.clang + "|" + opts.std_ver + "|" + rel + "|" + src;
                for (const auto& d : opts.defines) key_mat += "|D" + d;
                for (const auto& ef : opts.extra_flags) key_mat += "|F" + ef;
                cache_key = sha256_hex(key_mat);
                const std::filesystem::path cfile = cache_root / ("p2_" + cache_key + ".ok");
                if (std::filesystem::is_regular_file(cfile)) {
                    self_ok = true;
                    from_cache = true;
                    ++p2.cache_hits;
                }
            }

            if (!from_cache) {
                const std::string probe = "#include \"" + hdr.string() + "\"\n";
                std::vector<std::string> cmd = {opts.clang, "-fsyntax-only", "-x", "c++", "-std=" + opts.std_ver};
                for (const auto& inc : inc_dirs) cmd.push_back("-I" + inc.string());
                for (const auto& d : opts.defines) cmd.push_back("-D" + d);
                for (const auto& ef : opts.extra_flags) cmd.push_back(ef);
                cmd.push_back("-");
                auto proc = run_subprocess_guarded(cmd, std::nullopt, std::string_view(probe), opts.timeout_s);
                self_ok = (!proc.timed_out && proc.returncode == 0);
                if (self_ok && opts.use_cache && !cache_root.empty()) {
                    std::string werr;
                    (void)write_string_to_file(cache_root / ("p2_" + cache_key + ".ok"), "1\n", werr);
                } else if (!self_ok) {
                    ++p2.non_self_contained;
                    p2.findings.push_back({
                        rel, 1, 1, "headerbs-self-containment", "error",
                        "Header fails standalone `-fsyntax-only` compile: " + shorten(trim(proc.stderr_text), 160),
                    });
                }
            }
        }

        for (const auto& [mac, owners] : guard_macro_owners) {
            if (owners.size() > 1) {
                ++p2.guard_collisions;
                for (const auto& ow : owners) {
                    p2.findings.push_back({
                        ow, 1, 1, "headerbs-guard-collision", "error",
                        "Include guard macro `" + mac + "` collides across " +
                            std::to_string(owners.size()) + " headers",
                    });
                }
            }
        }

        p2.total_findings = static_cast<int64_t>(p2.findings.size());
        if (opts.fail_on_hygiene && p2.total_findings > 0) {
            rep.violations.push_back("Pass 2: " + std::to_string(p2.total_findings) +
                                     " header hygiene finding(s) detected");
        }
        rep.pass2 = std::move(p2);
    }

    // Pass 3: AST stats + -ftime-trace + in-process LLVM ELF + smells
    if (opts.passes.count("stats")) {
        std::vector<std::filesystem::path> tu_list = opts.tus;
        std::vector<std::filesystem::path> synth_hdrs;
        if (tu_list.empty() && opts.tu_from_headers > 0 && !headers.empty()) {
            const int n_synth = std::min<int>(opts.tu_from_headers, static_cast<int>(headers.size()));
            if (rep.pass1.has_value()) {
                for (const auto& h : rep.pass1->headers) {
                    if (h.ok && static_cast<int>(synth_hdrs.size()) < n_synth) {
                        synth_hdrs.emplace_back(h.abs_path);
                    }
                }
            } else {
                for (int i = 0; i < n_synth; ++i) synth_hdrs.push_back(headers[static_cast<std::size_t>(i)]);
            }
        }

        if (!tu_list.empty() || !synth_hdrs.empty()) {
            ScanPass3Report p3;
            std::string tmpl = (std::filesystem::temp_directory_path() / "bssan-scan-p3-XXXXXX").string();
            std::vector<char> buf(tmpl.begin(), tmpl.end());
            buf.push_back('\0');
            char* made = ::mkdtemp(buf.data());
            const std::filesystem::path tmp_dir = made ? std::filesystem::path(made) : std::filesystem::temp_directory_path();
            struct TmpGuard {
                std::filesystem::path d;
                bool active;
                ~TmpGuard() {
                    if (active) {
                        std::error_code ec;
                        std::filesystem::remove_all(d, ec);
                    }
                }
            } tguard{tmp_dir, made != nullptr};

            auto run_one_tu = [&](const std::filesystem::path& tu_p, const std::string& label, std::size_t idx) {
                ScanPass3Tu res_tu;
                res_tu.tu = label;
                res_tu.abs_path = tu_p.string();
                const auto obj_p = tmp_dir / ("p3_" + std::to_string(idx) + ".o");
                const auto tr_p = tmp_dir / ("p3_" + std::to_string(idx) + ".json");

                std::vector<std::string> cmd = {opts.clang, "-O2", "-std=" + opts.std_ver};
                cmd.push_back("-I" + tu_p.parent_path().string());
                for (const auto& inc : inc_dirs) cmd.push_back("-I" + inc.string());
                for (const auto& d : opts.defines) cmd.push_back("-D" + d);
                for (const auto& ef : opts.extra_flags) cmd.push_back(ef);
                cmd.push_back("-Xclang");
                cmd.push_back("-print-stats");
                cmd.push_back("-ftime-trace=" + tr_p.string());
                cmd.push_back("-ftime-trace-granularity=" + std::to_string(opts.granularity_us));
                cmd.push_back("-c");
                cmd.push_back(tu_p.string());
                cmd.push_back("-o");
                cmd.push_back(obj_p.string());

                auto r = run_timed_subprocess(cmd, std::nullopt, std::nullopt, opts.timeout_s);
                res_tu.timing = r.timing;
                res_tu.timed_out = r.outcome.timed_out;
                if (r.outcome.timed_out || r.outcome.returncode != 0) {
                    res_tu.ok = false;
                    res_tu.error = shorten(trim(r.outcome.stderr_text), 500);
                    return res_tu;
                }
                res_tu.ok = true;
                res_tu.ast_stats = parse_clang_print_stats(r.outcome.stderr_text);
                if (parse_trace && std::filesystem::is_regular_file(tr_p)) {
                    auto doc = parse_trace(tr_p);
                    if (doc.ok) {
                        TraceAnalyzeOptions topts;
                        topts.top_n = 10;
                        topts.display_roots = display_roots;
                        res_tu.trace = analyze_raw_trace(doc, topts, demangle);
                    }
                }
                if (inspect_obj && std::filesystem::is_regular_file(obj_p)) {
                    auto raw_o = inspect_obj(obj_p);
                    if (raw_o.ok) res_tu.object = summarize_object_inspection(raw_o, 10, false);
                }
                res_tu.smells = analyze_pass3_smells(&res_tu.trace, &res_tu.object, &res_tu.ast_stats);
                return res_tu;
            };

            std::size_t idx = 0;
            for (const auto& tu_p : tu_list) {
                p3.tus.push_back(run_one_tu(tu_p, rel_display(tu_p, display_roots), idx++));
            }
            for (const auto& hdr : synth_hdrs) {
                const auto syn_p = tmp_dir / ("synth_" + std::to_string(idx) + ".cpp");
                std::string werr;
                (void)write_string_to_file(syn_p, "#include \"" + hdr.string() + "\"\nint _bssan_synth(){return 0;}\n", werr);
                p3.tus.push_back(run_one_tu(syn_p, "synth:" + rel_display(hdr, display_roots), idx++));
            }
            rep.pass3 = std::move(p3);
        }
    }

    return rep;
}

std::string format_scan_report(const ScanReport& rep, std::size_t top_n, bool markdown) {
    std::ostringstream out;
    out << (markdown ? "## BSSan 3-Pass Scan Report\n\n" : "=== BSSan 3-Pass Scan Report ===\n");
    if (rep.pass1.has_value()) {
        const auto& p1 = *rep.pass1;
        out << "\n[Pass 1] Include Weight & Cut-Edge Dominators (" << p1.total_headers
            << " headers, " << p1.failed_headers << " failed)\n";
        for (std::size_t i = 0; i < p1.headers.size() && i < top_n; ++i) {
            const auto& h = p1.headers[i];
            char ln[256];
            std::snprintf(ln, sizeof(ln), "  %-40s %8s pp_loc (%5.1fx)  %4lld incs  banned=%zu\n",
                          shorten(h.header, 40).c_str(), fmt_int(h.pp_loc).c_str(),
                          h.amplification, static_cast<long long>(h.unique_includes), h.banned.size());
            out << ln;
        }
        if (!p1.cut_edge_ranking.empty()) {
            out << "\n  Top Cut-Edge Dominators:\n";
            for (std::size_t i = 0; i < p1.cut_edge_ranking.size() && i < 10; ++i) {
                const auto& c = p1.cut_edge_ranking[i];
                char ln[256];
                std::snprintf(ln, sizeof(ln), "  %-44s freed=%8s pp_loc  fan_in=%3lld  lev=%10s\n",
                              shorten(c.edge, 44).c_str(), fmt_int(c.exclusive_pp_loc).c_str(),
                              static_cast<long long>(c.affected_headers), fmt_int(c.leverage).c_str());
                out << ln;
            }
        }
    }
    if (rep.pass2.has_value()) {
        const auto& p2 = *rep.pass2;
        out << "\n[Pass 2] Header Hygiene & Self-Containment\n"
            << "  Headers: " << p2.total_headers << " | Non-self-contained: " << p2.non_self_contained
            << " | Broken guards: " << p2.broken_guards << " | Guard collisions: " << p2.guard_collisions
            << " | Findings: " << p2.total_findings << " (cache hits: " << p2.cache_hits << ")\n";
        for (std::size_t i = 0; i < p2.findings.size() && i < top_n; ++i) {
            const auto& f = p2.findings[i];
            out << "  [" << f.check << "] " << f.file << ":" << f.line << " — " << f.message << "\n";
        }
    }
    if (rep.pass3.has_value()) {
        out << "\n[Pass 3] AST / Trace / ELF Stats\n";
        for (const auto& t : rep.pass3->tus) {
            if (!t.ok) {
                out << "  " << t.tu << ": FAIL (" << shorten(t.error, 100) << ")\n";
            } else {
                out << "  " << t.tu << ": wall=" << (t.timing && t.timing->wall_s ? *t.timing->wall_s : 0.0)
                    << "s  .o=" << fmt_kb(t.object.obj_bytes)
                    << "  AST=" << fmt_mb(t.ast_stats.ast_alloc_bytes.value_or(0))
                    << "  smells=" << t.smells.size() << "\n";
            }
        }
    }
    out << "\nVERDICT: " << (rep.violations.empty() ? "PASS" : "FAIL") << "\n";
    for (const auto& v : rep.violations) out << "  ! " << v << "\n";
    out << "\n";
    return out.str();
}

std::string format_what_if_drop_report(const WhatIfDropReport& rep, bool markdown) {
    std::ostringstream out;
    out << (markdown ? "## BSSan What-If-Drop: `" : "=== BSSan What-If-Drop: ")
        << rep.header << (markdown ? "`\n\n" : " ===\n");
    out << "  Dropped includes : " << rep.dropped_includes.size()
        << " | Shadowed: " << rep.shadowed_headers.size() << "\n";
    auto fmt_row = [&](const char* lbl, const WhatIfDelta& d) {
        char buf[160];
        std::snprintf(buf, sizeof(buf), "  %-18s %10s -> %10s  (%+lld, %+.2f%%)\n",
                      lbl, fmt_int(d.before).c_str(), fmt_int(d.after).c_str(),
                      static_cast<long long>(d.delta), d.pct);
        out << buf;
    };
    fmt_row("PP LOC", rep.pp_loc);
    fmt_row("PP Tokens", rep.pp_tokens);
    fmt_row("Unique Includes", rep.unique_includes);
    fmt_row("System Includes", rep.system_includes);
    if (!rep.default_banned.eliminated.empty()) {
        out << "  Eliminated banned:";
        for (const auto& b : rep.default_banned.eliminated) out << " <" << b << ">";
        out << "\n";
    }
    out << "\n";
    return out.str();
}

}  // namespace bssan
