#include "bssan/analysis/rebuild.hpp"

#include "bssan/analysis/ninja_build.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/process.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <fnmatch.h>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>
#include <utime.h>

namespace bssan {

namespace {

uint32_t read_u32_le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

std::filesystem::path canonical_or_norm(const std::filesystem::path& p) {
    std::error_code ec;
    auto r = std::filesystem::weakly_canonical(p, ec);
    return ec ? p.lexically_normal() : r;
}

std::filesystem::path canonical_rel_to(std::string_view raw, const std::filesystem::path& base_dir) {
    std::filesystem::path p(trim_sv(raw));
    if (p.is_absolute()) return canonical_or_norm(p);
    return canonical_or_norm(base_dir / p);
}

std::string norm_rel(const std::filesystem::path& p,
                     const std::filesystem::path& base_dir,
                     const std::filesystem::path& source_dir) {
    auto res = canonical_or_norm(p);
    for (const auto& root : {source_dir, base_dir}) {
        if (root.empty()) continue;
        auto rr = canonical_or_norm(root);
        auto rel = res.lexically_relative(rr);
        const std::string rs = rel.generic_string();
        if (!rs.empty() && rs != ".." && !rs.starts_with("../")) return rs;
    }
    return res.generic_string();
}

std::string extract_dot_attr(std::string_view attrs, std::string_view key, bool quoted) {
    std::string needle = std::string(key) + "=";
    if (quoted) needle.push_back('"');
    auto pos = attrs.find(needle);
    if (pos == std::string_view::npos) return {};
    pos += needle.size();
    if (quoted) {
        auto end = attrs.find('"', pos);
        if (end == std::string_view::npos) return {};
        return std::string(attrs.substr(pos, end - pos));
    }
    std::size_t end = pos;
    while (end < attrs.size() &&
           (std::isalnum(static_cast<unsigned char>(attrs[end])) || attrs[end] == '_')) {
        ++end;
    }
    return std::string(attrs.substr(pos, end - pos));
}

bool query_ninja_graph_and_deps(
    const std::filesystem::path& build_dir,
    const std::vector<std::string>& targets,
    const std::string& ninja_bin,
    double timeout_s,
    std::map<std::string, std::vector<std::filesystem::path>>& deps_by_out,
    std::map<std::string, std::set<std::string>>& forward_graph,
    std::string& err) {
    // 1. Prefer native zero-subprocess binary `.ninja_deps` reader; fall back to `ninja -t deps`.
    if (!read_ninja_deps_binary(build_dir, deps_by_out)) {
        auto dp = run_subprocess_guarded({ninja_bin, "-C", build_dir.string(), "-t", "deps"},
                                         std::nullopt, std::nullopt, timeout_s);
        if (dp.timed_out || dp.returncode != 0) {
            err = "ninja -t deps failed: " + shorten(dp.stderr_text.empty() ? dp.stdout_text : dp.stderr_text, 240);
            return false;
        }
        deps_by_out = parse_ninja_deps_text(dp.stdout_text, build_dir);
    }

    // 2. Query `ninja -t graph`
    std::vector<std::string> gcmd = {ninja_bin, "-C", build_dir.string(), "-t", "graph"};
    for (const auto& t : targets) gcmd.push_back(t);
    auto gp = run_subprocess_guarded(gcmd, std::nullopt, std::nullopt, timeout_s);
    if (gp.timed_out || gp.returncode != 0) {
        err = "ninja -t graph failed: " + shorten(gp.stderr_text.empty() ? gp.stdout_text : gp.stderr_text, 240);
        return false;
    }
    forward_graph = parse_ninja_graph_dot(gp.stdout_text);
    return true;
}

std::map<std::string, std::vector<std::string>> parse_ninja_explain(std::string_view stderr_text) {
    std::map<std::string, std::vector<std::string>> reasons;
    std::size_t pos = 0;
    while (pos < stderr_text.size()) {
        std::size_t nl = stderr_text.find('\n', pos);
        if (nl == std::string_view::npos) nl = stderr_text.size();
        std::string_view line = trim_sv(stderr_text.substr(pos, nl - pos));
        pos = nl + 1;
        if (!line.starts_with("ninja explain:")) continue;
        std::string_view rest = trim_sv(line.substr(14));

        if (rest.starts_with("output ")) {
            auto r = rest.substr(7);
            if (auto p = r.find(" older than most recent input "); p != std::string_view::npos) {
                std::string out = trim(r.substr(0, p));
                std::string_view inp = r.substr(p + 30);
                if (auto par = inp.find(" ("); par != std::string_view::npos) inp = inp.substr(0, par);
                reasons[out].push_back("older than input " + trim(inp));
                continue;
            }
            if (r.ends_with(" doesn't exist")) {
                std::string out = trim(r.substr(0, r.size() - 14));
                reasons[out].push_back("output missing");
                continue;
            }
        }
        if (rest.starts_with("command line changed for ")) {
            reasons[trim(rest.substr(25))].push_back("command line changed");
            continue;
        }
        if (rest.ends_with(" is dirty")) {
            reasons[trim(rest.substr(0, rest.size() - 9))].push_back("dirty");
        }
    }
    return reasons;
}

struct NinjaLogEntry {
    int64_t mtime = 0;
    int64_t start_ms = 0;
    int64_t end_ms = 0;
    std::string cmd_hash;
    bool operator==(const NinjaLogEntry& o) const = default;
};

std::map<std::string, NinjaLogEntry> snapshot_ninja_log(const std::filesystem::path& build_dir) {
    std::map<std::string, NinjaLogEntry> snap;
    std::string txt, err;
    if (!read_file_to_string(build_dir / ".ninja_log", txt, err)) return snap;
    std::size_t pos = 0;
    while (pos < txt.size()) {
        std::size_t nl = txt.find('\n', pos);
        if (nl == std::string::npos) nl = txt.size();
        std::string_view ln = std::string_view(txt).substr(pos, nl - pos);
        if (!ln.empty() && ln.back() == '\r') ln.remove_suffix(1);
        pos = nl + 1;
        if (ln.empty() || ln[0] == '#') continue;
        std::size_t t1 = ln.find('\t');
        if (t1 == std::string_view::npos) continue;
        std::size_t t2 = ln.find('\t', t1 + 1);
        if (t2 == std::string_view::npos) continue;
        std::size_t t3 = ln.find('\t', t2 + 1);
        if (t3 == std::string_view::npos) continue;
        std::size_t t4 = ln.find('\t', t3 + 1);
        try {
            int64_t st = std::stoll(std::string(ln.substr(0, t1)));
            int64_t en = std::stoll(std::string(ln.substr(t1 + 1, t2 - t1 - 1)));
            int64_t mt = std::stoll(std::string(ln.substr(t2 + 1, t3 - t2 - 1)));
            std::string out = trim(t4 == std::string_view::npos
                                       ? ln.substr(t3 + 1)
                                       : ln.substr(t3 + 1, t4 - t3 - 1));
            std::string ch = (t4 == std::string_view::npos) ? "" : trim(ln.substr(t4 + 1));
            if (!out.empty()) snap[std::move(out)] = {mt, st, en, std::move(ch)};
        } catch (...) {
        }
    }
    return snap;
}

std::filesystem::path detect_source_dir(const std::filesystem::path& build_dir,
                                        const std::optional<std::filesystem::path>& explicit_src) {
    if (explicit_src.has_value()) return canonical_or_norm(*explicit_src);
    std::string txt, err;
    if (read_file_to_string(build_dir / "CMakeCache.txt", txt, err)) {
        std::size_t pos = 0;
        while (pos < txt.size()) {
            std::size_t nl = txt.find('\n', pos);
            if (nl == std::string::npos) nl = txt.size();
            std::string_view ln = trim_sv(std::string_view(txt).substr(pos, nl - pos));
            pos = nl + 1;
            if (ln.starts_with("CMAKE_HOME_DIRECTORY:")) {
                if (auto eq = ln.find('='); eq != std::string_view::npos) {
                    std::filesystem::path p(trim_sv(ln.substr(eq + 1)));
                    std::error_code ec;
                    if (std::filesystem::is_directory(p, ec)) return canonical_or_norm(p);
                }
            }
        }
    }
    return canonical_or_norm(build_dir);
}

std::map<std::string, std::string> parse_cmake_cache_vars(const std::filesystem::path& build_dir) {
    std::map<std::string, std::string> vars;
    std::string txt, err;
    if (!read_file_to_string(build_dir / "CMakeCache.txt", txt, err)) return vars;
    std::size_t pos = 0;
    while (pos < txt.size()) {
        std::size_t nl = txt.find('\n', pos);
        if (nl == std::string::npos) nl = txt.size();
        std::string_view ln = trim_sv(std::string_view(txt).substr(pos, nl - pos));
        pos = nl + 1;
        if (ln.empty() || ln[0] == '#' || ln.starts_with("//")) continue;
        auto col = ln.find(':');
        auto eq = ln.find('=');
        if (col != std::string_view::npos && eq != std::string_view::npos && col < eq) {
            vars[std::string(ln.substr(0, col))] = std::string(ln.substr(eq + 1));
        }
    }
    return vars;
}

bool build_ninja_has_hardcoded_paths(const std::filesystem::path& build_dir,
                                     const std::filesystem::path& source_dir) {
    std::string txt, err;
    if (!read_file_to_string(build_dir / "build.ninja", txt, err)) return false;
    return txt.find(canonical_or_norm(build_dir).string()) != std::string::npos ||
           txt.find(canonical_or_norm(source_dir).string()) != std::string::npos;
}

void copy_tree_excluding(const std::filesystem::path& src,
                         const std::filesystem::path& dst,
                         const std::set<std::filesystem::path>& exclude_paths) {
    std::error_code ec;
    std::filesystem::create_directories(dst, ec);
    const auto src_can = canonical_or_norm(src);
    for (auto it = std::filesystem::recursive_directory_iterator(
             src_can, std::filesystem::directory_options::skip_permission_denied, ec);
         it != std::filesystem::recursive_directory_iterator(); ++it) {
        const auto cur = it->path();
        const auto name = cur.filename().string();
        if (name == ".git" || name == "__pycache__" || name == ".mypy_cache" || name == ".pytest_cache") {
            it.disable_recursion_pending();
            continue;
        }
        const auto cur_can = canonical_or_norm(cur);
        if (exclude_paths.count(cur_can)) {
            it.disable_recursion_pending();
            continue;
        }
        auto rel = cur.lexically_relative(src_can);
        auto target = dst / rel;
        if (it->is_symlink(ec)) {
            auto sym_t = std::filesystem::read_symlink(cur, ec);
            std::filesystem::create_symlink(sym_t, target, ec);
        } else if (it->is_directory(ec)) {
            std::filesystem::create_directories(target, ec);
        } else if (it->is_regular_file(ec)) {
            std::filesystem::create_directories(target.parent_path(), ec);
            std::filesystem::copy_file(cur, target, std::filesystem::copy_options::overwrite_existing, ec);
            struct stat st {};
            if (::stat(cur.c_str(), &st) == 0) {
                struct timespec ts[2] = {st.st_atim, st.st_mtim};
                ::utimensat(AT_FDCWD, target.c_str(), ts, 0);
            }
        }
    }
}

void bump_mtime_above(const std::filesystem::path& target_file, const std::filesystem::path& build_dir) {
    struct timespec now {};
    ::clock_gettime(CLOCK_REALTIME, &now);
    int64_t max_sec = now.tv_sec;

    auto check_path = [&](const std::filesystem::path& p) {
        struct stat st {};
        if (::stat(p.c_str(), &st) == 0 && st.st_mtim.tv_sec > max_sec) {
            max_sec = st.st_mtim.tv_sec;
        }
    };
    check_path(build_dir / ".ninja_log");
    std::error_code ec;
    for (const auto& ent : std::filesystem::recursive_directory_iterator(
             build_dir, std::filesystem::directory_options::skip_permission_denied, ec)) {
        if (ent.is_regular_file(ec) && ent.path().extension() == ".o") {
            check_path(ent.path());
        }
    }
    struct timespec ts[2];
    ts[0].tv_sec = max_sec + 2;
    ts[0].tv_nsec = 0;
    ts[1].tv_sec = max_sec + 2;
    ts[1].tv_nsec = 0;
    ::utimensat(AT_FDCWD, target_file.c_str(), ts, 0);
}

bool resolve_file_in_root(std::string_view raw_path,
                          const std::filesystem::path& source_root,
                          const std::filesystem::path& orig_source_root,
                          std::filesystem::path& out,
                          std::string& err) {
    std::filesystem::path p(raw_path);
    const auto sr_can = canonical_or_norm(source_root);
    const auto osr_can = canonical_or_norm(orig_source_root);
    if (p.is_absolute()) {
        auto res = canonical_or_norm(p);
        auto rel = res.lexically_relative(osr_can);
        const std::string rs = rel.generic_string();
        if (rs.empty() || rs == ".." || rs.starts_with("../")) {
            err = "Edit target '" + std::string(raw_path) + "' lies outside source directory " + osr_can.string();
            return false;
        }
        out = canonical_or_norm(sr_can / rel);
        return true;
    }
    auto cand = canonical_or_norm(sr_can / p);
    auto rel = cand.lexically_relative(sr_can);
    const std::string rs = rel.generic_string();
    if (rs == ".." || rs.starts_with("../")) {
        err = "Edit target '" + std::string(raw_path) + "' escapes source directory " + sr_can.string();
        return false;
    }
    out = cand;
    return true;
}

bool matches_any_pattern(const std::string& output,
                         const std::string& display_name,
                         const std::string& target,
                         const std::string& source_rel,
                         const std::vector<std::string>& patterns) {
    if (patterns.empty()) return false;
    const std::string* cands[] = {&output, &display_name, &target, &source_rel};
    for (const auto& raw_pat : patterns) {
        std::string p = trim(raw_pat);
        if (p.empty()) continue;
        const bool has_glob = p.find_first_of("*?[") != std::string::npos;
        const std::string low_p = to_lower_ascii(p);
        for (const auto* c : cands) {
            if (c->empty()) continue;
            if (has_glob) {
                if (::fnmatch(p.c_str(), c->c_str(), 0) == 0 ||
                    ::fnmatch(low_p.c_str(), to_lower_ascii(*c).c_str(), 0) == 0) {
                    return true;
                }
            } else {
                if (p == *c || to_lower_ascii(*c).find(low_p) != std::string::npos) return true;
            }
        }
    }
    return false;
}

struct PredictedCalc {
    RebuildPredictedSummary summary;
    std::map<std::string, std::vector<std::string>> chains_by_output;
};

PredictedCalc compute_predicted_fanout(
    const std::vector<std::filesystem::path>& edited_files,
    const std::filesystem::path& build_dir,
    const std::map<std::string, std::vector<std::filesystem::path>>& deps_by_out,
    const std::map<std::string, std::set<std::string>>& forward_graph,
    const std::filesystem::path& source_dir,
    const std::map<std::string, int64_t>& hist_ms) {
    std::map<std::filesystem::path, std::set<std::string>> canon_to_outputs;
    for (const auto& [out_node, dep_paths] : deps_by_out) {
        for (const auto& dp : dep_paths) canon_to_outputs[dp].insert(out_node);
    }

    std::map<std::filesystem::path, std::set<std::string>> canon_to_graph_inputs;
    for (const auto& [inp_node, _] : forward_graph) {
        canon_to_graph_inputs[canonical_rel_to(inp_node, build_dir)].insert(inp_node);
    }

    std::map<std::string, std::vector<std::string>> chains;
    std::deque<std::string> q;

    for (const auto& ef : edited_files) {
        const auto ef_res = canonical_or_norm(ef);
        const std::string ef_disp = norm_rel(ef_res, build_dir, source_dir);
        if (auto it = canon_to_outputs.find(ef_res); it != canon_to_outputs.end()) {
            for (const auto& out_node : it->second) {
                if (!chains.count(out_node)) {
                    chains[out_node] = {ef_disp, out_node};
                    q.push_back(out_node);
                }
            }
        }
        if (auto it = canon_to_graph_inputs.find(ef_res); it != canon_to_graph_inputs.end()) {
            for (const auto& inp_node : it->second) {
                if (auto fit = forward_graph.find(inp_node); fit != forward_graph.end()) {
                    for (const auto& dst : fit->second) {
                        if (!chains.count(dst)) {
                            chains[dst] = {ef_disp, dst};
                            q.push_back(dst);
                        }
                    }
                }
            }
        }
    }

    while (!q.empty()) {
        std::string cur = std::move(q.front());
        q.pop_front();
        if (auto fit = forward_graph.find(cur); fit != forward_graph.end()) {
            for (const auto& nxt : fit->second) {
                if (!chains.count(nxt)) {
                    auto nch = chains[cur];
                    nch.push_back(nxt);
                    chains[nxt] = std::move(nch);
                    q.push_back(nxt);
                }
            }
        }
    }

    PredictedCalc calc;
    int64_t est_cpu = 0, est_cov = 0;
    for (const auto& [node, ch] : chains) {
        const std::string kind = classify_ninja_target(node);
        const auto di = parse_ninja_output_display(node);
        if (kind == "compile") ++calc.summary.compile_count;
        else if (kind == "pch") ++calc.summary.pch_count;
        else if (kind == "link") ++calc.summary.link_count;
        else ++calc.summary.other_count;

        std::optional<int64_t> hms;
        if (auto it = hist_ms.find(node); it != hist_ms.end()) {
            hms = it->second;
            est_cpu += it->second;
            ++est_cov;
        }
        calc.summary.targets.push_back({
            node, di.display_name, di.target, di.directory, di.source_rel, kind, ch, hms,
        });
    }
    calc.summary.total_targets = static_cast<int64_t>(calc.summary.targets.size());
    if (est_cov > 0) calc.summary.estimated_cpu_ms = est_cpu;
    calc.summary.estimated_coverage_pct = calc.summary.total_targets > 0
        ? round_to((static_cast<double>(est_cov) / static_cast<double>(calc.summary.total_targets)) * 100.0, 1)
        : 100.0;
    calc.chains_by_output = std::move(chains);
    return calc;
}

void evaluate_unexpected_and_policy(
    const RebuildPredictedSummary& predicted,
    const std::optional<RebuildActualSummary>& actual,
    const std::map<std::string, std::vector<std::string>>& chains,
    const std::map<std::string, std::vector<std::string>>& explain_map,
    const RebuildOptions& opts,
    const std::vector<RebuildUnpredictedItem>& unpredicted,
    std::vector<RebuildUnexpectedItem>& unexpected_out,
    std::vector<RebuildPolicyViolation>& violations_out) {
    std::set<std::string> seen;
    int64_t comp_cnt = 0, link_cnt = 0;

    auto check_item = [&](const std::string& output, const std::string& disp,
                          const std::string& target, const std::string& src_rel,
                          const std::string& kind, std::optional<int64_t> dur_ms) {
        if (kind == "compile") ++comp_cnt;
        else if (kind == "link") ++link_cnt;

        std::vector<std::string> reasons;
        if (!opts.forbid_rebuild.empty() &&
            matches_any_pattern(output, disp, target, src_rel, opts.forbid_rebuild)) {
            reasons.emplace_back("matched_forbid_rebuild");
        }
        if (!opts.expect_rebuild.empty() &&
            !matches_any_pattern(output, disp, target, src_rel, opts.expect_rebuild)) {
            reasons.emplace_back("outside_expect_rebuild");
        }
        if (!reasons.empty() && seen.insert(output).second) {
            std::vector<std::string> ch;
            if (auto it = chains.find(output); it != chains.end()) ch = it->second;
            std::vector<std::string> exp;
            if (auto it = explain_map.find(output); it != explain_map.end()) exp = it->second;
            unexpected_out.push_back({output, disp, target, kind, dur_ms, std::move(reasons),
                                      std::move(ch), std::move(exp)});
        }
    };

    if (actual.has_value()) {
        for (const auto& t : actual->targets) {
            check_item(t.output, t.display_name, t.target, t.source_rel, t.kind, t.dur_ms);
        }
    } else {
        for (const auto& t : predicted.targets) {
            check_item(t.output, t.display_name, t.target, t.source_rel, t.kind, std::nullopt);
        }
    }

    for (const auto& u : unpredicted) {
        if (seen.insert(u.output).second) {
            unexpected_out.push_back({u.output, u.display_name, u.target, u.kind, u.dur_ms,
                                      {"unpredicted_rebuild"}, {}, u.explain});
        }
    }

    if (opts.max_recompiles.has_value() && comp_cnt > *opts.max_recompiles) {
        violations_out.push_back({
            "max_recompiles_exceeded", *opts.max_recompiles, comp_cnt,
            "recompiled " + std::to_string(comp_cnt) + " TU(s), exceeding --max-recompiles=" +
                std::to_string(*opts.max_recompiles),
        });
    }
    if (opts.max_relinks.has_value() && link_cnt > *opts.max_relinks) {
        violations_out.push_back({
            "max_relinks_exceeded", *opts.max_relinks, link_cnt,
            "relinked " + std::to_string(link_cnt) + " target(s), exceeding --max-relinks=" +
                std::to_string(*opts.max_relinks),
        });
    }
}

bool apply_edits_to_tree(
    const std::filesystem::path& source_root,
    const std::filesystem::path& orig_source_root,
    const std::filesystem::path& build_root,
    const RebuildOptions& opts,
    std::vector<std::filesystem::path>& edited_out,
    std::string& err) {
    std::set<std::filesystem::path> seen;
    auto record = [&](const std::filesystem::path& fp) {
        if (seen.insert(fp).second) edited_out.push_back(fp);
    };

    for (const auto& tf : opts.touch_files) {
        std::filesystem::path fp;
        if (!resolve_file_in_root(tf, source_root, orig_source_root, fp, err)) return false;
        if (!std::filesystem::is_regular_file(fp)) {
            err = "edit target not found: " + fp.string();
            return false;
        }
        bump_mtime_above(fp, build_root);
        record(fp);
    }

    for (const auto& cf : opts.comment_files) {
        std::filesystem::path fp;
        if (!resolve_file_in_root(cf, source_root, orig_source_root, fp, err)) return false;
        std::string txt;
        if (!read_file_to_string(fp, txt, err)) return false;
        if (!txt.empty() && txt.back() != '\n') txt.push_back('\n');
        txt += "// bssan-rebuild-probe\n";
        if (!write_string_to_file(fp, txt, err)) return false;
        bump_mtime_above(fp, build_root);
        record(fp);
    }

    for (const auto& rs : opts.replace_specs) {
        std::filesystem::path fp;
        if (!resolve_file_in_root(rs.file, source_root, orig_source_root, fp, err)) return false;
        std::string txt;
        if (!read_file_to_string(fp, txt, err)) return false;
        auto pos = txt.find(rs.old_text);
        if (pos == std::string::npos) {
            err = "--replace substring not found in " + rs.file + ": '" + rs.old_text + "'";
            return false;
        }
        txt.replace(pos, rs.old_text.size(), rs.new_text);
        if (!write_string_to_file(fp, txt, err)) return false;
        bump_mtime_above(fp, build_root);
        record(fp);
    }

    if (opts.patch_file.has_value()) {
        std::string patch_txt;
        if (!read_file_to_string(*opts.patch_file, patch_txt, err)) return false;
        std::vector<std::string> rels;
        std::size_t pos = 0;
        while (pos < patch_txt.size()) {
            std::size_t nl = patch_txt.find('\n', pos);
            if (nl == std::string::npos) nl = patch_txt.size();
            std::string_view ln = std::string_view(patch_txt).substr(pos, nl - pos);
            pos = nl + 1;
            if (ln.starts_with("+++ ")) {
                auto tab = ln.find('\t', 4);
                std::string rel = trim(tab == std::string_view::npos ? ln.substr(4) : ln.substr(4, tab - 4));
                if (rel.starts_with("b/")) rel.erase(0, 2);
                if (!rel.empty() && rel != "/dev/null") rels.push_back(std::move(rel));
            }
        }
        const auto patch_abs = canonical_or_norm(*opts.patch_file);
        SubprocessOutcome proc;
        if (auto pbin = find_executable("patch")) {
            proc = run_subprocess_guarded({*pbin, "-p1", "--batch", "--forward", "-i", patch_abs.string()},
                                          source_root, std::nullopt, opts.timeout_s);
        } else if (auto gbin = find_executable("git")) {
            proc = run_subprocess_guarded({*gbin, "apply", patch_abs.string()},
                                          source_root, std::nullopt, opts.timeout_s);
        } else {
            err = "neither 'patch' nor 'git' found on PATH to apply --patch";
            return false;
        }
        if (proc.timed_out || proc.returncode != 0) {
            err = "failed to apply patch: " + shorten(proc.stderr_text.empty() ? proc.stdout_text : proc.stderr_text, 240);
            return false;
        }
        for (const auto& rel : rels) {
            auto fp = canonical_or_norm(source_root / rel);
            if (std::filesystem::is_regular_file(fp)) {
                bump_mtime_above(fp, build_root);
                record(fp);
            }
        }
    }

    return true;
}

RebuildReport execute_edit_and_measure(
    const std::filesystem::path& sb_src,
    const std::filesystem::path& orig_source,
    const std::filesystem::path& sb_build,
    const std::filesystem::path& orig_build,
    const std::string& mode,
    bool working_tree_modified,
    const RebuildOptions& opts,
    const std::map<std::string, int64_t>& hist_ms,
    std::vector<std::string> limitations) {
    RebuildReport rep;
    rep.mode = mode;
    rep.working_tree_modified = working_tree_modified;
    rep.source_dir = orig_source.string();
    rep.build_dir = orig_build.string();
    rep.targets = opts.targets;
    rep.limitations = std::move(limitations);

    std::map<std::string, std::vector<std::filesystem::path>> deps;
    std::map<std::string, std::set<std::string>> fwd;
    if (!query_ninja_graph_and_deps(sb_build, opts.targets, opts.ninja_bin, opts.timeout_s, deps, fwd, rep.error)) {
        rep.ok = false;
        return rep;
    }
    const auto before_log = snapshot_ninja_log(sb_build);

    std::vector<std::filesystem::path> edited_paths;
    if (!apply_edits_to_tree(sb_src, orig_source, sb_build, opts, edited_paths, rep.error)) {
        rep.ok = false;
        return rep;
    }
    for (const auto& p : edited_paths) rep.edited_files.push_back(norm_rel(p, sb_build, sb_src));

    auto pred = compute_predicted_fanout(edited_paths, sb_build, deps, fwd, sb_src, hist_ms);
    rep.predicted = std::move(pred.summary);

    // Ninja dry-run explain
    std::vector<std::string> dry_cmd = {opts.ninja_bin, "-C", sb_build.string(), "-n", "-d", "explain"};
    for (const auto& t : opts.targets) dry_cmd.push_back(t);
    auto dry_proc = run_subprocess_guarded(dry_cmd, std::nullopt, std::nullopt, opts.timeout_s);
    if (dry_proc.timed_out || dry_proc.returncode != 0) {
        rep.ok = false;
        rep.error = "ninja dry-run failed: " + shorten(dry_proc.stderr_text.empty() ? dry_proc.stdout_text : dry_proc.stderr_text, 240);
        return rep;
    }
    auto explain_map = parse_ninja_explain(dry_proc.stderr_text);

    int64_t planned_steps = 0;
    {
        std::size_t pos = 0;
        const auto& s = dry_proc.stdout_text;
        while (pos < s.size()) {
            std::size_t nl = s.find('\n', pos);
            if (nl == std::string::npos) nl = s.size();
            auto ln = trim_sv(std::string_view(s).substr(pos, nl - pos));
            pos = nl + 1;
            if (ln.size() >= 5 && ln[0] == '[') {
                auto slash = ln.find('/');
                auto close = ln.find(']');
                if (slash != std::string_view::npos && close != std::string_view::npos && slash < close) {
                    ++planned_steps;
                }
            }
        }
    }

    // Actual incremental rebuild
    std::vector<std::string> run_cmd = {opts.ninja_bin, "-C", sb_build.string(), "-d", "explain"};
    if (opts.jobs.has_value()) {
        run_cmd.push_back("-j");
        run_cmd.push_back(std::to_string(*opts.jobs));
    }
    for (const auto& t : opts.targets) run_cmd.push_back(t);

    const auto t0 = std::chrono::steady_clock::now();
    auto build_proc = run_subprocess_guarded(run_cmd, std::nullopt, std::nullopt, opts.timeout_s);
    const double wall_ms = round_to(
        std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count(), 2);

    auto actual_explain = parse_ninja_explain(build_proc.stderr_text);
    for (const auto& [k, vals] : actual_explain) {
        auto& dst = explain_map[k];
        for (const auto& v : vals) {
            if (std::find(dst.begin(), dst.end(), v) == dst.end()) dst.push_back(v);
        }
    }

    RebuildPlannedSummary planned;
    planned.step_count = planned_steps;
    for (const auto& [k, _] : explain_map) planned.explain_outputs.push_back(k);
    planned.explain = explain_map;
    rep.planned = std::move(planned);

    const bool build_ok = !build_proc.timed_out && build_proc.returncode == 0;
    const auto after_log = snapshot_ninja_log(sb_build);

    RebuildActualSummary act;
    act.ok = build_ok;
    act.timed_out = build_proc.timed_out;
    act.returncode = build_proc.returncode;
    if (!build_ok) {
        act.error = shorten(build_proc.stderr_text.empty() ? build_proc.stdout_text : build_proc.stderr_text, 400);
    }
    act.wall_ms = wall_ms;

    std::set<std::string> pred_set, actual_set;
    for (const auto& t : rep.predicted.targets) pred_set.insert(t.output);

    for (const auto& [out, cur] : after_log) {
        auto pit = before_log.find(out);
        if (pit != before_log.end() && pit->second == cur) continue;
        if (pit != before_log.end() &&
            pit->second.mtime == cur.mtime &&
            pit->second.start_ms == cur.start_ms &&
            pit->second.end_ms == cur.end_ms) {
            continue;
        }
        actual_set.insert(out);
        const std::string kind = classify_ninja_target(out);
        const auto di = parse_ninja_output_display(out);
        RebuildActualItem item;
        item.output = out;
        item.display_name = di.display_name;
        item.target = di.target;
        item.directory = di.directory;
        item.source_rel = di.source_rel;
        item.kind = kind;
        item.start_ms = cur.start_ms;
        item.end_ms = cur.end_ms;
        item.dur_ms = std::max<int64_t>(0, cur.end_ms - cur.start_ms);
        item.mtime = cur.mtime;
        item.cmd_hash = cur.cmd_hash;
        item.in_predicted_fanout = pred.chains_by_output.count(out) > 0;
        if (auto cit = pred.chains_by_output.find(out); cit != pred.chains_by_output.end()) {
            item.dependency_chain = cit->second;
        }
        if (auto eit = explain_map.find(out); eit != explain_map.end()) {
            item.explain = eit->second;
        }
        act.targets.push_back(std::move(item));
    }

    std::sort(act.targets.begin(), act.targets.end(), [](const RebuildActualItem& a, const RebuildActualItem& b) {
        if (a.start_ms != b.start_ms) return a.start_ms < b.start_ms;
        if (a.end_ms != b.end_ms) return a.end_ms < b.end_ms;
        return a.output < b.output;
    });

    for (const auto& item : act.targets) {
        act.total_cpu_ms += item.dur_ms;
        if (item.kind == "compile") { act.compile_cpu_ms += item.dur_ms; act.recompiles.push_back(item); }
        else if (item.kind == "pch") { act.pch_cpu_ms += item.dur_ms; act.pch_rebuilds.push_back(item); }
        else if (item.kind == "link") { act.link_cpu_ms += item.dur_ms; act.relinks.push_back(item); }
        else { act.other_cpu_ms += item.dur_ms; act.other_rebuilds.push_back(item); }

        if (!pred_set.count(item.output)) {
            rep.unpredicted_rebuilds.push_back({
                item.output, item.display_name, item.target, item.kind,
                item.dur_ms, item.explain, "rebuilt_outside_static_dep_fanout",
            });
        }
    }
    act.total_rebuilt = static_cast<int64_t>(act.targets.size());
    act.compile_count = static_cast<int64_t>(act.recompiles.size());
    act.pch_count = static_cast<int64_t>(act.pch_rebuilds.size());
    act.link_count = static_cast<int64_t>(act.relinks.size());
    act.other_count = static_cast<int64_t>(act.other_rebuilds.size());

    for (const auto& t : rep.predicted.targets) {
        if (!actual_set.count(t.output)) {
            rep.skipped_from_predicted.push_back({
                t.output, t.display_name, t.target, t.kind, "skipped_or_pruned_by_restat",
            });
        }
    }

    rep.actual = std::move(act);
    evaluate_unexpected_and_policy(rep.predicted, rep.actual, pred.chains_by_output, explain_map,
                                   opts, rep.unpredicted_rebuilds, rep.unexpected_rebuilds, rep.policy_violations);
    rep.passed = build_ok && rep.unexpected_rebuilds.empty() && rep.policy_violations.empty();
    rep.ok = true;
    return rep;
}

}  // namespace

bool read_ninja_deps_binary(
    const std::filesystem::path& build_dir,
    std::map<std::string, std::vector<std::filesystem::path>>& deps_by_out) {
    const auto deps_path = build_dir / ".ninja_deps";
    std::string raw, err;
    if (!read_file_to_string(deps_path, raw, err)) return false;
    if (raw.size() < 16) return false;
    if (std::memcmp(raw.data(), "# ninjadeps\n", 12) != 0) return false;

    const auto* bytes = reinterpret_cast<const uint8_t*>(raw.data());
    const uint32_t version = read_u32_le(bytes + 12);
    if (version != 3 && version != 4) return false;

    std::vector<std::string> paths;
    std::map<uint32_t, std::vector<uint32_t>> raw_deps;

    std::size_t off = 16;
    while (off + 4 <= raw.size()) {
        const uint32_t header = read_u32_le(bytes + off);
        off += 4;
        const bool is_dep = (header & 0x80000000U) != 0;
        const uint32_t size = header & 0x7fffffffU;
        if (size < 4 || (size % 4) != 0 || off + size > raw.size()) break;

        if (!is_dep) {
            const std::size_t str_bytes = size - 4;
            const uint32_t checksum = read_u32_le(bytes + off + str_bytes);
            const uint32_t expected_id = ~checksum;
            std::size_t actual_len = str_bytes;
            while (actual_len > 0 && bytes[off + actual_len - 1] == 0) --actual_len;
            std::string pstr(reinterpret_cast<const char*>(bytes + off), actual_len);
            if (expected_id == paths.size()) {
                paths.push_back(std::move(pstr));
            } else {
                if (expected_id >= paths.size()) paths.resize(expected_id + 1);
                paths[expected_id] = std::move(pstr);
            }
        } else {
            const std::size_t meta_bytes = (version == 3) ? 8U : 12U;
            if (size >= meta_bytes) {
                const uint32_t out_id = read_u32_le(bytes + off);
                std::vector<uint32_t> dep_ids;
                const std::size_t count = (size - meta_bytes) / 4;
                dep_ids.reserve(count);
                for (std::size_t i = 0; i < count; ++i) {
                    dep_ids.push_back(read_u32_le(bytes + off + meta_bytes + i * 4));
                }
                raw_deps[out_id] = std::move(dep_ids);
            }
        }
        off += size;
    }

    deps_by_out.clear();
    for (const auto& [out_id, dep_ids] : raw_deps) {
        if (out_id >= paths.size() || paths[out_id].empty()) continue;
        std::vector<std::filesystem::path> resolved;
        resolved.reserve(dep_ids.size());
        for (uint32_t did : dep_ids) {
            if (did < paths.size() && !paths[did].empty()) {
                resolved.push_back(canonical_rel_to(paths[did], build_dir));
            }
        }
        deps_by_out[paths[out_id]] = std::move(resolved);
    }
    return true;
}

std::map<std::string, std::vector<std::filesystem::path>> parse_ninja_deps_text(
    std::string_view text, const std::filesystem::path& build_dir) {
    std::map<std::string, std::vector<std::filesystem::path>> deps;
    std::string cur_out;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view ln = text.substr(pos, nl - pos);
        if (!ln.empty() && ln.back() == '\r') ln.remove_suffix(1);
        pos = nl + 1;
        if (trim_sv(ln).empty()) { cur_out.clear(); continue; }
        if (ln[0] != ' ' && ln[0] != '\t') {
            auto idx = ln.find(": #deps ");
            if (idx != std::string_view::npos) {
                cur_out = trim(ln.substr(0, idx));
                deps[cur_out];
            } else {
                cur_out.clear();
            }
        } else if (!cur_out.empty()) {
            std::string_view ds = trim_sv(ln);
            if (!ds.empty()) deps[cur_out].push_back(canonical_rel_to(ds, build_dir));
        }
    }
    return deps;
}

std::map<std::string, std::set<std::string>> parse_ninja_graph_dot(std::string_view text) {
    std::map<std::string, std::string> labels;
    std::set<std::string> rule_nodes;
    std::vector<std::pair<std::string, std::string>> raw_edges;

    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view ln = trim_sv(text.substr(pos, nl - pos));
        pos = nl + 1;
        if (ln.empty() || ln[0] != '"') continue;

        auto q1_end = ln.find('"', 1);
        if (q1_end == std::string_view::npos) continue;
        std::string id1(ln.substr(1, q1_end - 1));
        std::string_view rest = trim_sv(ln.substr(q1_end + 1));

        if (rest.starts_with("->")) {
            rest = trim_sv(rest.substr(2));
            if (!rest.starts_with("\"")) continue;
            auto q2_end = rest.find('"', 1);
            if (q2_end == std::string_view::npos) continue;
            std::string id2(rest.substr(1, q2_end - 1));
            std::string_view tail = rest.substr(q2_end + 1);
            // Ignore order-only (||) edges marked style=dotted by Ninja
            if (tail.find("style=dotted") != std::string_view::npos) continue;
            raw_edges.emplace_back(std::move(id1), std::move(id2));
        } else if (rest.starts_with("[")) {
            auto br_end = rest.rfind(']');
            std::string_view attrs = (br_end != std::string_view::npos) ? rest.substr(1, br_end - 1) : rest.substr(1);
            labels[id1] = extract_dot_attr(attrs, "label", true);
            if (extract_dot_attr(attrs, "shape", false) == "ellipse") {
                rule_nodes.insert(id1);
            }
        }
    }

    std::map<std::string, std::vector<std::string>> rule_inputs, rule_outputs;
    std::map<std::string, std::set<std::string>> forward;
    for (const auto& [src, dst] : raw_edges) {
        if (rule_nodes.count(dst)) {
            rule_inputs[dst].push_back(src);
        } else if (rule_nodes.count(src)) {
            rule_outputs[src].push_back(dst);
        } else {
            const std::string& sl = labels[src];
            const std::string& dl = labels[dst];
            if (!sl.empty() && !dl.empty()) forward[sl].insert(dl);
        }
    }
    for (const auto& rn : rule_nodes) {
        for (const auto& src : rule_inputs[rn]) {
            const std::string& sl = labels[src];
            if (sl.empty()) continue;
            for (const auto& dst : rule_outputs[rn]) {
                const std::string& dl = labels[dst];
                if (!dl.empty()) forward[sl].insert(dl);
            }
        }
    }
    return forward;
}

bool parse_replace_spec(std::string_view raw, ReplaceSpec& out, std::string& err) {
    auto p1 = raw.find("::");
    if (p1 == std::string_view::npos) {
        err = "Invalid --replace spec; expected 'FILE::OLD::NEW'";
        return false;
    }
    auto p2 = raw.find("::", p1 + 2);
    if (p2 == std::string_view::npos) {
        err = "Invalid --replace spec; expected 'FILE::OLD::NEW'";
        return false;
    }
    std::string f = trim(raw.substr(0, p1));
    std::string old_s(raw.substr(p1 + 2, p2 - (p1 + 2)));
    std::string new_s(raw.substr(p2 + 2));
    if (f.empty() || old_s.empty()) {
        err = "Invalid --replace spec; FILE and OLD must be non-empty";
        return false;
    }
    out = {std::move(f), std::move(old_s), std::move(new_s)};
    return true;
}

RebuildReport analyze_incremental_rebuild(
    const std::filesystem::path& build_dir,
    const RebuildOptions& opts) {
    RebuildReport rep;
    const auto orig_build = canonical_or_norm(build_dir);
    if (!std::filesystem::is_directory(orig_build) || !std::filesystem::is_regular_file(orig_build / "build.ninja")) {
        rep.ok = false;
        rep.error = "build.ninja not found in build directory: " + orig_build.string();
        return rep;
    }
    if (!find_executable(opts.ninja_bin).has_value()) {
        rep.ok = false;
        rep.error = "ninja executable '" + opts.ninja_bin + "' not found on PATH";
        return rep;
    }
    if (opts.touch_files.empty() && opts.comment_files.empty() &&
        opts.replace_specs.empty() && !opts.patch_file.has_value()) {
        rep.ok = false;
        rep.error = "Specify at least one edit: --comment FILE, --replace FILE::OLD::NEW, --touch FILE, or --patch FILE";
        return rep;
    }

    const auto orig_source = detect_source_dir(orig_build, opts.source_dir);

    std::map<std::string, int64_t> hist_ms;
    if (std::filesystem::is_regular_file(orig_build / ".ninja_log")) {
        auto parsed = analyze_ninja_log(orig_build, 15, std::nullopt, true);
        if (parsed.ok) {
            for (const auto& e : parsed.events) hist_ms[e.output] = e.dur_ms;
        }
    }

    if (opts.dry_run) {
        std::vector<std::filesystem::path> dry_edited;
        std::set<std::filesystem::path> seen;
        auto add_edit = [&](const std::string& raw) -> bool {
            std::filesystem::path fp;
            if (!resolve_file_in_root(raw, orig_source, orig_source, fp, rep.error)) return false;
            if (seen.insert(fp).second) dry_edited.push_back(fp);
            return true;
        };
        for (const auto& f : opts.touch_files) if (!add_edit(f)) { rep.ok = false; return rep; }
        for (const auto& f : opts.comment_files) if (!add_edit(f)) { rep.ok = false; return rep; }
        for (const auto& r : opts.replace_specs) if (!add_edit(r.file)) { rep.ok = false; return rep; }

        std::map<std::string, std::vector<std::filesystem::path>> deps;
        std::map<std::string, std::set<std::string>> fwd;
        if (!query_ninja_graph_and_deps(orig_build, opts.targets, opts.ninja_bin, opts.timeout_s, deps, fwd, rep.error)) {
            rep.ok = false;
            return rep;
        }
        auto pred = compute_predicted_fanout(dry_edited, orig_build, deps, fwd, orig_source, hist_ms);
        rep.mode = "dry_run";
        rep.working_tree_modified = false;
        rep.source_dir = orig_source.string();
        rep.build_dir = orig_build.string();
        rep.targets = opts.targets;
        for (const auto& p : dry_edited) rep.edited_files.push_back(norm_rel(p, orig_build, orig_source));
        rep.predicted = std::move(pred.summary);
        evaluate_unexpected_and_policy(rep.predicted, std::nullopt, pred.chains_by_output, {},
                                       opts, {}, rep.unexpected_rebuilds, rep.policy_violations);
        rep.passed = rep.unexpected_rebuilds.empty() && rep.policy_violations.empty();
        rep.limitations.push_back(
            "dry_run mode predicts fanout statically from .ninja_deps and build.ninja without running Ninja; "
            "content-unchanged restat pruning and actual wall/CPU cost are only measured in sandbox mode.");
        rep.ok = true;
        return rep;
    }

    if (opts.in_place_restore) {
        if (opts.patch_file.has_value()) {
            rep.ok = false;
            rep.error = "--in-place-restore supports --touch, --comment, and --replace only (use sandbox for --patch)";
            return rep;
        }
        struct Backup {
            std::filesystem::path path;
            std::string bytes;
            struct timespec atim;
            struct timespec mtim;
        };
        std::vector<Backup> backups;
        std::set<std::filesystem::path> seen;
        auto backup_one = [&](const std::string& raw) -> bool {
            std::filesystem::path fp;
            if (!resolve_file_in_root(raw, orig_source, orig_source, fp, rep.error)) return false;
            if (!seen.insert(fp).second) return true;
            std::string content;
            if (!read_file_to_string(fp, content, rep.error)) return false;
            struct stat st {};
            if (::stat(fp.c_str(), &st) != 0) {
                rep.error = "cannot stat " + fp.string();
                return false;
            }
            backups.push_back({fp, std::move(content), st.st_atim, st.st_mtim});
            return true;
        };
        for (const auto& f : opts.touch_files) if (!backup_one(f)) { rep.ok = false; return rep; }
        for (const auto& f : opts.comment_files) if (!backup_one(f)) { rep.ok = false; return rep; }
        for (const auto& r : opts.replace_specs) if (!backup_one(r.file)) { rep.ok = false; return rep; }

        auto res = execute_edit_and_measure(
            orig_source, orig_source, orig_build, orig_build, "in_place_restore", false,
            opts, hist_ms,
            {"in_place_restore restored original working source bytes and mtimes after measurement, "
             "but build artifacts inside build_dir were updated by Ninja."});

        for (const auto& bk : backups) {
            std::string werr;
            (void)write_string_to_file(bk.path, bk.bytes, werr);
            struct timespec ts[2] = {bk.atim, bk.mtim};
            ::utimensat(AT_FDCWD, bk.path.c_str(), ts, 0);
        }
        return res;
    }

    // Default safe isolated sandbox mode
    std::string tmpl = (std::filesystem::temp_directory_path() / "bssan-native-rebuild-XXXXXX").string();
    std::vector<char> tbuf(tmpl.begin(), tmpl.end());
    tbuf.push_back('\0');
    char* created = ::mkdtemp(tbuf.data());
    if (!created) {
        rep.ok = false;
        rep.error = "failed to create temporary sandbox directory";
        return rep;
    }
    const std::filesystem::path tmp_root(created);
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() { std::error_code e; std::filesystem::remove_all(p, e); }
    } cleanup{tmp_root};

    const bool in_source = (orig_build == orig_source);
    const bool hardcoded = build_ninja_has_hardcoded_paths(orig_build, orig_source);

    std::filesystem::path sb_src, sb_build;
    std::string mode = "sandbox_copy";
    std::vector<std::string> limitations;

    if (!hardcoded) {
        if (in_source) {
            sb_src = tmp_root / "work";
            copy_tree_excluding(orig_source, sb_src, {});
            sb_build = sb_src;
        } else {
            auto rel_b = orig_build.lexically_relative(orig_source);
            const std::string rs = rel_b.generic_string();
            sb_src = tmp_root / "src";
            if (!rs.empty() && rs != ".." && !rs.starts_with("../")) {
                copy_tree_excluding(orig_source, sb_src, {orig_build});
                sb_build = sb_src / rel_b;
                copy_tree_excluding(orig_build, sb_build, {});
            } else {
                sb_build = tmp_root / "build";
                copy_tree_excluding(orig_source, sb_src, {});
                copy_tree_excluding(orig_build, sb_build, {});
            }
        }
    } else {
        sb_src = tmp_root / "src";
        sb_build = tmp_root / "build";
        copy_tree_excluding(orig_source, sb_src, {orig_build});
        std::error_code ec;
        std::filesystem::create_directories(sb_build, ec);

        if (opts.configure_cmd.has_value() && !opts.configure_cmd->empty()) {
            mode = "sandbox_configure_cmd";
            std::string cmd_s = *opts.configure_cmd;
            auto replace_all = [&](std::string_view from, std::string_view to) {
                std::size_t p = 0;
                while ((p = cmd_s.find(from, p)) != std::string::npos) {
                    cmd_s.replace(p, from.size(), to);
                    p += to.size();
                }
            };
            replace_all("{src}", sb_src.string());
            replace_all("{build}", sb_build.string());
            auto cproc = run_subprocess_guarded({"/bin/sh", "-c", cmd_s}, sb_build, std::nullopt, opts.timeout_s);
            if (cproc.timed_out || cproc.returncode != 0) {
                rep.ok = false;
                rep.error = "sandbox configure command failed: " + shorten(cproc.stderr_text.empty() ? cproc.stdout_text : cproc.stderr_text, 240);
                return rep;
            }
        } else if (std::filesystem::is_regular_file(sb_src / "CMakeLists.txt") && find_executable("cmake").has_value()) {
            mode = "sandbox_cmake_reconfigure";
            auto vars = parse_cmake_cache_vars(orig_build);
            std::vector<std::string> ccmd = {"cmake", "-G", "Ninja", "-S", sb_src.string(), "-B", sb_build.string()};
            for (const char* k : {"CMAKE_C_COMPILER", "CMAKE_CXX_COMPILER", "CMAKE_BUILD_TYPE", "CMAKE_CXX_FLAGS", "CMAKE_C_FLAGS"}) {
                if (auto it = vars.find(k); it != vars.end() && !it->second.empty()) {
                    ccmd.push_back(std::string("-D") + k + "=" + it->second);
                }
            }
            for (const auto& a : opts.cmake_args) ccmd.push_back(a);
            auto cproc = run_subprocess_guarded(ccmd, std::nullopt, std::nullopt, opts.timeout_s);
            if (cproc.timed_out || cproc.returncode != 0) {
                rep.ok = false;
                rep.error = "sandbox CMake configure failed: " + shorten(cproc.stderr_text.empty() ? cproc.stdout_text : cproc.stderr_text, 240);
                return rep;
            }
        } else {
            rep.ok = false;
            rep.error = "sandbox_not_relocatable: build.ninja contains hardcoded absolute paths and no CMakeLists.txt or --configure-cmd was found";
            return rep;
        }

        // Warm initial build in sandbox
        std::vector<std::string> wcmd = {opts.ninja_bin, "-C", sb_build.string()};
        if (opts.jobs.has_value()) { wcmd.push_back("-j"); wcmd.push_back(std::to_string(*opts.jobs)); }
        for (const auto& t : opts.targets) wcmd.push_back(t);
        auto wproc = run_subprocess_guarded(wcmd, std::nullopt, std::nullopt, opts.timeout_s);
        if (wproc.timed_out || wproc.returncode != 0) {
            rep.ok = false;
            rep.error = "sandbox initial warm build failed: " + shorten(wproc.stderr_text.empty() ? wproc.stdout_text : wproc.stderr_text, 240);
            return rep;
        }
        limitations.push_back(
            "Sandbox reconfigured and warmed cleanly inside an isolated temporary directory; "
            "working sources and original build directory were never modified.");
    }

    // Ensure sandbox is clean before applying edit
    std::vector<std::string> chk_cmd = {opts.ninja_bin, "-C", sb_build.string(), "-n"};
    for (const auto& t : opts.targets) chk_cmd.push_back(t);
    auto chk_proc = run_subprocess_guarded(chk_cmd, std::nullopt, std::nullopt, opts.timeout_s);
    if (chk_proc.returncode == 0 && to_lower_ascii(chk_proc.stdout_text).find("no work to do") == std::string::npos) {
        std::vector<std::string> wcmd = {opts.ninja_bin, "-C", sb_build.string()};
        if (opts.jobs.has_value()) { wcmd.push_back("-j"); wcmd.push_back(std::to_string(*opts.jobs)); }
        for (const auto& t : opts.targets) wcmd.push_back(t);
        auto wproc = run_subprocess_guarded(wcmd, std::nullopt, std::nullopt, opts.timeout_s);
        if (wproc.timed_out || wproc.returncode != 0) {
            rep.ok = false;
            rep.error = "sandbox warm-up build failed: " + shorten(wproc.stderr_text.empty() ? wproc.stdout_text : wproc.stderr_text, 240);
            return rep;
        }
    }

    std::map<std::string, int64_t> sb_hist = hist_ms;
    if (std::filesystem::is_regular_file(sb_build / ".ninja_log")) {
        auto parsed = analyze_ninja_log(sb_build, 15, std::nullopt, true);
        if (parsed.ok) {
            for (const auto& e : parsed.events) sb_hist[e.output] = e.dur_ms;
        }
    }

    return execute_edit_and_measure(sb_src, orig_source, sb_build, orig_build, mode, false,
                                    opts, sb_hist, std::move(limitations));
}

}  // namespace bssan
