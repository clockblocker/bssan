#include "bssan/analysis/churn.hpp"

#include "bssan/analysis/ninja_build.hpp"
#include "bssan/analysis/rebuild.hpp"
#include "bssan/core/process.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <cmath>
#include <ctime>
#include <deque>
#include <iomanip>
#include <sstream>
#include <thread>

namespace bssan {

namespace {

std::filesystem::path canonical_or_norm(const std::filesystem::path& p) {
    std::error_code ec;
    auto r = std::filesystem::weakly_canonical(p, ec);
    return ec ? p.lexically_normal() : r;
}

std::string classify_source_file_kind(std::string_view path) {
    auto dot = path.rfind('.');
    if (dot != std::string_view::npos) {
        std::string ext = to_lower_ascii(path.substr(dot));
        if (ext == ".h" || ext == ".hpp" || ext == ".hh" || ext == ".hxx" ||
            ext == ".inl" || ext == ".tpp" || ext == ".ipp") {
            return "header";
        }
        if (ext == ".c" || ext == ".cc" || ext == ".cpp" || ext == ".cxx" ||
            ext == ".mm" || ext == ".m" || ext == ".ixx" || ext == ".cppm") {
            return "source";
        }
        if (ext == ".cmake" || ext == ".ninja" || ext == ".in") {
            return "build";
        }
    }
    auto slash = path.rfind('/');
    std::string_view base = (slash == std::string_view::npos) ? path : path.substr(slash + 1);
    if (base == "CMakeLists.txt" || base == "build.ninja" || base == "Makefile") return "build";
    return "other";
}

bool is_build_target_compile_or_pch(std::string_view kind) {
    return kind == "compile" || kind == "pch";
}

std::string to_repo_relative(const std::filesystem::path& p, const std::filesystem::path& repo_root) {
    auto cp = canonical_or_norm(p);
    auto rel = cp.lexically_relative(repo_root);
    const std::string rs = rel.generic_string();
    if (!rs.empty() && rs != ".." && !rs.starts_with("../")) return rs;
    return {};
}

// Compute cache-miss likelihood in [0.05, 1.0]:
// - Without an external cache hit rate, every edit to a tracked build file invalidates
//   downstream compilation on a clean/local developer build -> high miss likelihood.
// - Shared headers (large blast radius) and files frequently co-changed with others
//   exhibit higher cache-miss likelihood across branches/CI than isolated leaf TUs.
double estimate_cache_miss_likelihood(
    const std::string& kind,
    int64_t affected_tus,
    int64_t total_tus,
    const GitFileChurnStat& stat,
    std::optional<double> base_cache_hit_rate) {
    if (affected_tus <= 0) return 0.0;
    const double fanout_frac = total_tus > 0
        ? std::clamp(static_cast<double>(affected_tus) / static_cast<double>(total_tus), 0.0, 1.0)
        : 0.0;
    if (!base_cache_hit_rate.has_value()) {
        // On a typical local developer edit (fresh unsaved edit to a file), the edited
        // target itself always misses cache (1.0); for headers with wide fanout, nearly all
        // dependents also miss. Keep explicit and bounded in [0.5, 1.0].
        if (kind == "header" || kind == "build") {
            return round_to(std::clamp(0.85 + 0.15 * fanout_frac, 0.5, 1.0), 3);
        }
        return 1.0;
    }
    const double hit = std::clamp(*base_cache_hit_rate, 0.0, 0.99);
    const double base_miss = 1.0 - hit;
    const double avg_cochange = stat.commits > 0
        ? static_cast<double>(stat.cochange_sum) / static_cast<double>(stat.commits)
        : 1.0;
    const double volatility = std::clamp(avg_cochange / 10.0, 0.0, 1.0);
    // Wide-fanout headers + volatile co-changed files defeat shared caches much more often.
    const double boost = (kind == "header" || kind == "build")
        ? (0.55 * fanout_frac + 0.20 * volatility)
        : (0.15 * volatility);
    return round_to(std::clamp(base_miss + (1.0 - base_miss) * boost, 0.05, 1.0), 3);
}

std::optional<std::filesystem::path> detect_git_root(
    const std::filesystem::path& start_dir,
    const std::string& git_bin,
    double timeout_s) {
    auto res = run_subprocess_guarded(
        {git_bin, "-C", start_dir.string(), "rev-parse", "--show-toplevel"},
        std::nullopt, std::nullopt, timeout_s);
    if (res.timed_out || res.returncode != 0) return std::nullopt;
    std::string out = trim(res.stdout_text);
    if (out.empty()) return std::nullopt;
    return canonical_or_norm(std::filesystem::path(out));
}

bool detect_shallow_clone(const std::filesystem::path& repo_root, const std::string& git_bin, double timeout_s) {
    auto res = run_subprocess_guarded(
        {git_bin, "-C", repo_root.string(), "rev-parse", "--is-shallow-repository"},
        std::nullopt, std::nullopt, timeout_s);
    if (res.timed_out || res.returncode != 0) return false;
    return trim(res.stdout_text) == "true";
}

}  // namespace

GitChurnLogSummary parse_git_log_numstat(
    std::string_view text,
    int64_t now_epoch_s,
    double half_life_days) {
    GitChurnLogSummary out;
    const double hl_s = std::max(1.0, half_life_days) * 86400.0;
    const double ln2 = 0.6931471805599453;

    int64_t cur_epoch = now_epoch_s;
    double cur_weight = 1.0;
    std::vector<std::string> cur_commit_files;

    auto flush_commit = [&]() {
        if (cur_commit_files.empty()) return;
        const int64_t sz = static_cast<int64_t>(cur_commit_files.size());
        for (const auto& f : cur_commit_files) {
            out.files[f].cochange_sum += sz;
        }
        cur_commit_files.clear();
    };

    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view line = text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        pos = nl + 1;

        if (line.empty()) continue;
        if (line.starts_with("@@@")) {
            flush_commit();
            ++out.commits_analyzed;
            std::string_view ts_sv = trim_sv(line.substr(3));
            try {
                cur_epoch = std::stoll(std::string(ts_sv));
            } catch (...) {
                cur_epoch = now_epoch_s;
            }
            const double age_s = std::max(0.0, static_cast<double>(now_epoch_s - cur_epoch));
            cur_weight = std::exp(-ln2 * age_s / hl_s);
            continue;
        }

        // numstat format: <added>\t<deleted>\t<path>
        auto t1 = line.find('\t');
        if (t1 == std::string_view::npos) continue;
        auto t2 = line.find('\t', t1 + 1);
        if (t2 == std::string_view::npos) continue;

        std::string_view add_sv = trim_sv(line.substr(0, t1));
        std::string_view del_sv = trim_sv(line.substr(t1 + 1, t2 - t1 - 1));
        std::string path = std::string(trim_sv(line.substr(t2 + 1)));
        if (path.empty()) continue;

        // Handle rename notation `dir/{old => new}/file` or `old => new` by taking destination path.
        if (auto arrow = path.find(" => "); arrow != std::string::npos) {
            auto lb = path.find('{');
            auto rb = path.find('}');
            if (lb != std::string::npos && rb != std::string::npos && lb < arrow && arrow < rb) {
                std::string prefix = path.substr(0, lb);
                std::string new_part = path.substr(arrow + 4, rb - (arrow + 4));
                std::string suffix = path.substr(rb + 1);
                path = prefix + new_part + suffix;
                // Clean any accidental double slashes
                for (std::size_t ds = path.find("//"); ds != std::string::npos; ds = path.find("//")) {
                    path.erase(ds, 1);
                }
            } else {
                path = trim(path.substr(arrow + 4));
            }
        }

        int64_t added = 0, deleted = 0;
        if (add_sv != "-") {
            try { added = std::stoll(std::string(add_sv)); } catch (...) {}
        }
        if (del_sv != "-") {
            try { deleted = std::stoll(std::string(del_sv)); } catch (...) {}
        }

        auto& st = out.files[path];
        if (st.path.empty()) st.path = path;
        st.commits += 1;
        st.recency_weighted_commits += cur_weight;
        st.lines_added += added;
        st.lines_deleted += deleted;
        cur_commit_files.push_back(path);
    }
    flush_commit();
    return out;
}

std::optional<double> estimate_dag_wall_ms(
    const std::set<std::string>& affected_nodes,
    const std::map<std::string, std::set<std::string>>& forward_graph,
    const std::map<std::string, int64_t>& hist_ms,
    int jobs) {
    if (affected_nodes.empty()) return 0.0;
    const int P = std::max(1, jobs);

    // Check timing coverage — never fabricate 0 if NO affected node has a duration.
    std::size_t covered = 0;
    std::map<std::string, double> dur;
    for (const auto& n : affected_nodes) {
        if (auto it = hist_ms.find(n); it != hist_ms.end()) {
            dur[n] = static_cast<double>(std::max<int64_t>(0, it->second));
            ++covered;
        } else {
            dur[n] = 0.0;
        }
    }
    if (covered == 0) return std::nullopt;

    // Build induced DAG over affected_nodes.
    std::map<std::string, std::vector<std::string>> adj;
    std::map<std::string, int> indeg;
    for (const auto& n : affected_nodes) indeg[n] = 0;
    for (const auto& u : affected_nodes) {
        auto fit = forward_graph.find(u);
        if (fit == forward_graph.end()) continue;
        for (const auto& v : fit->second) {
            if (u == v || !affected_nodes.count(v)) continue;
            adj[u].push_back(v);
            indeg[v] += 1;
        }
    }

    // Topological order via Kahn's algorithm (gracefully breaks cycles if any malformed edge).
    std::deque<std::string> q;
    for (const auto& [n, d] : indeg) {
        if (d == 0) q.push_back(n);
    }
    std::vector<std::string> topo;
    topo.reserve(affected_nodes.size());
    std::map<std::string, int> indeg_copy = indeg;
    while (!q.empty()) {
        std::string u = std::move(q.front());
        q.pop_front();
        topo.push_back(u);
        for (const auto& v : adj[u]) {
            if (--indeg_copy[v] == 0) q.push_back(v);
        }
    }
    if (topo.size() < affected_nodes.size()) {
        std::set<std::string> seen(topo.begin(), topo.end());
        for (const auto& n : affected_nodes) {
            if (!seen.count(n)) topo.push_back(n);
        }
    }

    // Bottom-level (longest path from u to any sink) for critical-path list scheduling priority.
    std::map<std::string, double> blevel;
    for (auto it = topo.rbegin(); it != topo.rend(); ++it) {
        double best_succ = 0.0;
        for (const auto& v : adj[*it]) {
            if (auto bit = blevel.find(v); bit != blevel.end()) {
                best_succ = std::max(best_succ, bit->second);
            }
        }
        blevel[*it] = dur[*it] + best_succ;
    }

    // Event-driven P-worker list scheduling simulation.
    std::map<std::string, int> rem_preds = indeg;
    std::map<std::string, double> ready_at;
    std::vector<std::string> ready;
    for (const auto& [n, d] : rem_preds) {
        if (d == 0) {
            ready_at[n] = 0.0;
            ready.push_back(n);
        }
    }

    // Active running tasks: (finish_time, node)
    std::vector<std::pair<double, std::string>> running;
    std::set<std::string> scheduled;
    double now = 0.0;
    double makespan = 0.0;

    auto sort_ready = [&]() {
        std::sort(ready.begin(), ready.end(), [&](const std::string& a, const std::string& b) {
            if (blevel[a] != blevel[b]) return blevel[a] > blevel[b];
            return a < b;
        });
    };

    while (scheduled.size() < affected_nodes.size()) {
        // Launch ready tasks on free workers.
        sort_ready();
        while (!ready.empty() && static_cast<int>(running.size()) < P) {
            std::string u = std::move(ready.front());
            ready.erase(ready.begin());
            const double start_t = std::max(now, ready_at[u]);
            const double finish_t = start_t + dur[u];
            makespan = std::max(makespan, finish_t);
            scheduled.insert(u);
            running.emplace_back(finish_t, std::move(u));
        }

        if (running.empty()) {
            // Fallback for cycle recovery: push any unscheduled node.
            for (const auto& n : affected_nodes) {
                if (!scheduled.count(n)) {
                    ready_at[n] = now;
                    ready.push_back(n);
                    break;
                }
            }
            continue;
        }

        // Advance clock to earliest completion.
        auto min_it = std::min_element(running.begin(), running.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });
        now = min_it->first;

        // Finish all tasks ending at <= now + 1e-9.
        std::vector<std::string> finished;
        std::vector<std::pair<double, std::string>> still_running;
        for (auto& item : running) {
            if (item.first <= now + 1e-9) {
                finished.push_back(std::move(item.second));
            } else {
                still_running.push_back(std::move(item));
            }
        }
        running = std::move(still_running);

        for (const auto& u : finished) {
            for (const auto& v : adj[u]) {
                ready_at[v] = std::max(ready_at[v], now);
                if (--rem_preds[v] == 0) {
                    ready.push_back(v);
                }
            }
        }
    }

    return round_to(makespan, 1);
}

ChurnReport analyze_git_churn(
    const std::filesystem::path& build_dir_in,
    const ChurnOptions& opts) {
    ChurnReport rep;
    const auto build_dir = canonical_or_norm(build_dir_in);
    rep.build_dir = build_dir.string();
    rep.since = opts.since.value_or("all");

    int jobs = opts.parallelism_j;
    if (jobs <= 0) {
        unsigned hc = std::thread::hardware_concurrency();
        jobs = hc > 0 ? static_cast<int>(hc) : 4;
    }
    rep.parallelism_j = jobs;

    if (!std::filesystem::is_directory(build_dir) ||
        !std::filesystem::is_regular_file(build_dir / "build.ninja")) {
        rep.ok = false;
        rep.error = "build_dir must contain build.ninja: " + build_dir.string();
        return rep;
    }

    // 1. Load Ninja deps (native binary `.ninja_deps` preferred) + `ninja -t graph`.
    std::map<std::string, std::vector<std::filesystem::path>> deps_by_out;
    if (!read_ninja_deps_binary(build_dir, deps_by_out)) {
        auto dp = run_subprocess_guarded({opts.ninja_bin, "-C", build_dir.string(), "-t", "deps"},
                                         std::nullopt, std::nullopt, opts.timeout_s);
        if (dp.timed_out || dp.returncode != 0) {
            rep.ok = false;
            rep.error = "failed to read ninja deps: " + shorten(dp.stderr_text.empty() ? dp.stdout_text : dp.stderr_text, 240);
            return rep;
        }
        deps_by_out = parse_ninja_deps_text(dp.stdout_text, build_dir);
    }

    auto gp = run_subprocess_guarded({opts.ninja_bin, "-C", build_dir.string(), "-t", "graph"},
                                     std::nullopt, std::nullopt, opts.timeout_s);
    if (gp.timed_out || gp.returncode != 0) {
        rep.ok = false;
        rep.error = "ninja -t graph failed: " + shorten(gp.stderr_text.empty() ? gp.stdout_text : gp.stderr_text, 240);
        return rep;
    }
    const auto forward_graph = parse_ninja_graph_dot(gp.stdout_text);

    // 2. Discover Git repository root (explicit --repo, or auto-detect from source/build dir).
    std::filesystem::path repo_root;
    if (opts.repo_dir.has_value()) {
        auto det = detect_git_root(*opts.repo_dir, opts.git_bin, opts.timeout_s);
        if (!det.has_value()) {
            rep.ok = false;
            rep.error = "not a git repository: " + opts.repo_dir->string();
            return rep;
        }
        repo_root = *det;
    } else {
        // Try build_dir, its parent, or first dep path.
        std::vector<std::filesystem::path> probes = {build_dir, build_dir.parent_path()};
        for (const auto& [out_node, dpaths] : deps_by_out) {
            if (!dpaths.empty()) {
                probes.push_back(dpaths.front().parent_path());
                break;
            }
        }
        for (const auto& pr : probes) {
            if (pr.empty() || !std::filesystem::exists(pr)) continue;
            if (auto det = detect_git_root(pr, opts.git_bin, opts.timeout_s); det.has_value()) {
                repo_root = *det;
                break;
            }
        }
        if (repo_root.empty()) {
            rep.ok = false;
            rep.error = "could not auto-detect git repository root (pass --repo <dir>)";
            return rep;
        }
    }
    rep.repo_dir = repo_root.string();
    rep.is_shallow_clone = detect_shallow_clone(repo_root, opts.git_bin, opts.timeout_s);
    if (rep.is_shallow_clone) {
        rep.notes.emplace_back("Git repository is a shallow clone; commit counts reflect only fetched history.");
    }

    // 3. Query git log --numstat (read-only).
    std::vector<std::string> git_cmd = {
        opts.git_bin, "-C", repo_root.string(), "log",
        "--no-merges", "--format=@@@%ct", "--numstat",
        "-n", std::to_string(std::max(1, opts.max_commits)),
    };
    if (opts.since.has_value() && !opts.since->empty()) {
        git_cmd.push_back("--since=" + *opts.since);
    }
    auto gl = run_subprocess_guarded(git_cmd, std::nullopt, std::nullopt, opts.timeout_s);
    if (gl.timed_out || gl.returncode != 0) {
        rep.ok = false;
        rep.error = "git log failed: " + shorten(gl.stderr_text.empty() ? gl.stdout_text : gl.stderr_text, 240);
        return rep;
    }

    const int64_t now_epoch = static_cast<int64_t>(std::time(nullptr));
    const auto git_summary = parse_git_log_numstat(gl.stdout_text, now_epoch, opts.half_life_days);
    rep.git_commits_analyzed = git_summary.commits_analyzed;

    // 4. Load historical durations from `.ninja_log` (if present).
    std::map<std::string, int64_t> hist_ms;
    if (std::filesystem::is_regular_file(build_dir / ".ninja_log")) {
        auto binfo = analyze_ninja_log(build_dir, 100000, std::nullopt, true, std::nullopt);
        if (binfo.ok) {
            for (const auto& t : binfo.events) {
                hist_ms[t.output] = t.dur_ms;
            }
        }
    } else {
        rep.notes.emplace_back("No .ninja_log found in build_dir; latency estimates are null (fanout-only).");
    }

    // 5. Build reverse map: repo-relative source/header file -> directly dependent build outputs.
    std::set<std::string> all_build_targets;
    std::set<std::string> all_compile_tus;
    std::map<std::string, std::set<std::string>> repo_file_to_direct_outputs;

    auto register_target = [&](const std::string& node) {
        if (node.empty() || node == "all" || node == "phony") return;
        const std::string k = classify_ninja_target(node);
        if (k == "compile" || k == "pch" || k == "link") {
            all_build_targets.insert(node);
            if (is_build_target_compile_or_pch(k)) all_compile_tus.insert(node);
        }
    };

    // Map from deps_by_out (header + source dependencies recorded by depfiles)
    for (const auto& [out_node, dpaths] : deps_by_out) {
        register_target(out_node);
        for (const auto& dp : dpaths) {
            std::string rel = to_repo_relative(dp, repo_root);
            if (!rel.empty()) repo_file_to_direct_outputs[rel].insert(out_node);
        }
    }

    // Map from forward_graph (explicit Ninja edges: source.cpp -> obj.o, obj.o -> exe)
    for (const auto& [src_node, dsts] : forward_graph) {
        register_target(src_node);
        for (const auto& d : dsts) register_target(d);

        // Check if src_node resolves to a repo file (relative to build_dir or absolute).
        std::filesystem::path sp(src_node);
        if (!sp.is_absolute()) sp = build_dir / sp;
        std::string rel = to_repo_relative(sp, repo_root);
        if (!rel.empty()) {
            for (const auto& d : dsts) {
                repo_file_to_direct_outputs[rel].insert(d);
            }
        }
    }

    rep.total_tus = static_cast<int64_t>(all_compile_tus.size());
    rep.total_targets = static_cast<int64_t>(all_build_targets.size());
    if (rep.total_targets > 0) {
        int64_t cov = 0;
        for (const auto& t : all_build_targets) {
            if (hist_ms.count(t)) ++cov;
        }
        rep.overall_timing_coverage_pct = round_to(
            (static_cast<double>(cov) / static_cast<double>(rep.total_targets)) * 100.0, 1);
    }

    // 6. Join every churned repo file with transitive Ninja fanout + DAG wall/CPU estimates.
    std::vector<ChurnFileEntry> entries;
    entries.reserve(git_summary.files.size());

    for (const auto& [rel_path, stat] : git_summary.files) {
        auto dit = repo_file_to_direct_outputs.find(rel_path);
        if (dit == repo_file_to_direct_outputs.end()) {
            // File was touched in git but is not part of the Ninja dependency graph (e.g., docs/tests not built).
            // Still record with affected_tus = 0 if it is a header/source, skip unrelated non-build files?
            // Keep headers/sources so users can see zero-impact churn honestly, skip pure non-code noise if unreferenced.
            const std::string fk = classify_source_file_kind(rel_path);
            if (fk != "header" && fk != "source") continue;
            ChurnFileEntry e;
            e.path = rel_path;
            e.kind = fk;
            e.commits = stat.commits;
            e.recency_weighted_commits = round_to(stat.recency_weighted_commits, 2);
            e.lines_added = stat.lines_added;
            e.lines_deleted = stat.lines_deleted;
            e.total_tus = rep.total_tus;
            e.cache_miss_likelihood = 0.0;
            e.evidence_kind = "not_in_build_graph";
            entries.push_back(std::move(e));
            continue;
        }

        // BFS transitive closure through forward_graph
        std::set<std::string> affected;
        std::deque<std::string> q;
        for (const auto& out_node : dit->second) {
            if (affected.insert(out_node).second) q.push_back(out_node);
        }
        while (!q.empty()) {
            std::string cur = std::move(q.front());
            q.pop_front();
            if (auto fit = forward_graph.find(cur); fit != forward_graph.end()) {
                for (const auto& nxt : fit->second) {
                    if (affected.insert(nxt).second) q.push_back(nxt);
                }
            }
        }

        ChurnFileEntry e;
        e.path = rel_path;
        e.kind = classify_source_file_kind(rel_path);
        e.commits = stat.commits;
        e.recency_weighted_commits = round_to(stat.recency_weighted_commits, 2);
        e.lines_added = stat.lines_added;
        e.lines_deleted = stat.lines_deleted;
        e.total_tus = rep.total_tus;

        int64_t covered_targets = 0;
        double sum_cpu_ms = 0.0;
        std::vector<std::string> tu_names;
        for (const auto& node : affected) {
            const std::string k = classify_ninja_target(node);
            if (k == "compile" || k == "pch") {
                ++e.affected_tus;
                tu_names.push_back(parse_ninja_output_display(node).display_name);
            } else if (k == "link") {
                ++e.affected_links;
            }
            if (auto hit = hist_ms.find(node); hit != hist_ms.end()) {
                sum_cpu_ms += static_cast<double>(hit->second);
                ++covered_targets;
            }
        }
        e.affected_total_targets = static_cast<int64_t>(affected.size());
        e.blast_radius_pct = rep.total_tus > 0
            ? round_to((static_cast<double>(e.affected_tus) / static_cast<double>(rep.total_tus)) * 100.0, 1)
            : 0.0;
        e.timing_coverage_pct = e.affected_total_targets > 0
            ? round_to((static_cast<double>(covered_targets) / static_cast<double>(e.affected_total_targets)) * 100.0, 1)
            : 0.0;
        std::sort(tu_names.begin(), tu_names.end());
        if (tu_names.size() > 5) tu_names.resize(5);
        e.sample_affected_tus = std::move(tu_names);

        e.cache_miss_likelihood = estimate_cache_miss_likelihood(
            e.kind, e.affected_tus, rep.total_tus, stat, opts.base_cache_hit_rate);

        if (covered_targets > 0) {
            e.est_inc_cpu_ms = round_to(sum_cpu_ms, 1);
            e.est_inc_wall_ms = estimate_dag_wall_ms(affected, forward_graph, hist_ms, jobs);
            if (e.est_inc_wall_ms.has_value()) {
                e.developer_wait_score_ms = round_to(
                    static_cast<double>(e.commits) * (*e.est_inc_wall_ms) * e.cache_miss_likelihood, 1);
                e.recency_developer_wait_ms = round_to(
                    e.recency_weighted_commits * (*e.est_inc_wall_ms) * e.cache_miss_likelihood, 1);
            }
            e.total_compiler_cpu_ms = round_to(
                static_cast<double>(e.commits) * (*e.est_inc_cpu_ms) * e.cache_miss_likelihood, 1);
            e.evidence_kind = "estimated_from_ninja_log";
        } else {
            // Missing `.ninja_log` timings -> stay null (honest!).
            e.evidence_kind = "fanout_only_missing_timings";
        }
        entries.push_back(std::move(e));
    }

    auto dev_wait_cmp = [](const ChurnFileEntry& a, const ChurnFileEntry& b) {
        const bool ah = a.developer_wait_score_ms.has_value();
        const bool bh = b.developer_wait_score_ms.has_value();
        if (ah != bh) return ah > bh;
        if (ah && bh && *a.developer_wait_score_ms != *b.developer_wait_score_ms) {
            return *a.developer_wait_score_ms > *b.developer_wait_score_ms;
        }
        const int64_t ap = a.commits * a.affected_tus;
        const int64_t bp = b.commits * b.affected_tus;
        if (ap != bp) return ap > bp;
        return a.path < b.path;
    };

    auto cpu_cmp = [](const ChurnFileEntry& a, const ChurnFileEntry& b) {
        const bool ah = a.total_compiler_cpu_ms.has_value();
        const bool bh = b.total_compiler_cpu_ms.has_value();
        if (ah != bh) return ah > bh;
        if (ah && bh && *a.total_compiler_cpu_ms != *b.total_compiler_cpu_ms) {
            return *a.total_compiler_cpu_ms > *b.total_compiler_cpu_ms;
        }
        const int64_t ap = a.commits * a.affected_tus;
        const int64_t bp = b.commits * b.affected_tus;
        if (ap != bp) return ap > bp;
        return a.path < b.path;
    };

    auto raw_cmp = [](const ChurnFileEntry& a, const ChurnFileEntry& b) {
        if (a.commits != b.commits) return a.commits > b.commits;
        if (a.affected_tus != b.affected_tus) return a.affected_tus > b.affected_tus;
        return a.path < b.path;
    };

    // Optional: measure top-N files safely in an isolated rebuild sandbox!
    std::sort(entries.begin(), entries.end(), dev_wait_cmp);
    if (opts.measure_top > 0) {
        int measured = 0;
        for (auto& e : entries) {
            if (measured >= opts.measure_top) break;
            if (e.affected_tus <= 0) continue;
            RebuildOptions ro;
            ro.source_dir = repo_root;
            ro.touch_files = {e.path};
            ro.jobs = jobs;
            ro.ninja_bin = opts.ninja_bin;
            ro.timeout_s = opts.timeout_s;
            auto rr = analyze_incremental_rebuild(build_dir, ro);
            if (rr.ok && rr.actual.has_value() && rr.actual->ok) {
                e.measured_inc_wall_ms = round_to(rr.actual->wall_ms, 1);
                e.measured_recompiles = rr.actual->compile_count + rr.actual->pch_count;
                e.developer_wait_score_ms = round_to(
                    static_cast<double>(e.commits) * (*e.measured_inc_wall_ms) * e.cache_miss_likelihood, 1);
                e.recency_developer_wait_ms = round_to(
                    e.recency_weighted_commits * (*e.measured_inc_wall_ms) * e.cache_miss_likelihood, 1);
                if (rr.actual->total_cpu_ms > 0) {
                    e.total_compiler_cpu_ms = round_to(
                        static_cast<double>(e.commits) * static_cast<double>(rr.actual->total_cpu_ms) *
                            e.cache_miss_likelihood,
                        1);
                }
                e.evidence_kind = "measured_sandbox";
                ++measured;
            }
        }
        if (measured > 0) {
            rep.evidence_kind = "mixed_measured_and_estimated";
        }
    }

    const std::size_t cap = static_cast<std::size_t>(std::max(1, opts.top_n));

    rep.ranked_by_developer_wait = entries;
    std::sort(rep.ranked_by_developer_wait.begin(), rep.ranked_by_developer_wait.end(), dev_wait_cmp);
    if (rep.ranked_by_developer_wait.size() > cap) rep.ranked_by_developer_wait.resize(cap);

    rep.ranked_by_compiler_cpu = entries;
    std::sort(rep.ranked_by_compiler_cpu.begin(), rep.ranked_by_compiler_cpu.end(), cpu_cmp);
    if (rep.ranked_by_compiler_cpu.size() > cap) rep.ranked_by_compiler_cpu.resize(cap);

    rep.ranked_by_raw_commits = entries;
    std::sort(rep.ranked_by_raw_commits.begin(), rep.ranked_by_raw_commits.end(), raw_cmp);
    if (rep.ranked_by_raw_commits.size() > cap) rep.ranked_by_raw_commits.resize(cap);

    return rep;
}

std::string format_churn_report(const ChurnReport& rep, bool markdown, int top_n) {
    std::ostringstream os;
    if (!rep.ok) {
        os << "error: " << rep.error << "\n";
        return os.str();
    }

    auto fmt_opt_s = [](const std::optional<double>& ms) -> std::string {
        if (!ms.has_value()) return "n/a";
        std::ostringstream ss;
        ss << std::fixed << std::setprecision(2) << (*ms / 1000.0) << "s";
        return ss.str();
    };

    const std::size_t lim = static_cast<std::size_t>(std::max(1, top_n));
    if (markdown) {
        os << "## BSSan Git Churn x Incremental Latency\n\n"
           << "- **Build**: `" << rep.build_dir << "` | **Repo**: `" << rep.repo_dir << "`\n"
           << "- **Commits analyzed**: " << rep.git_commits_analyzed
           << " (`--since " << rep.since << "`" << (rep.is_shallow_clone ? ", shallow clone" : "") << ")\n"
           << "- **Build graph**: " << rep.total_tus << " TUs (" << rep.total_targets
           << " targets), timing coverage " << std::fixed << std::setprecision(1)
           << rep.overall_timing_coverage_pct << "%, `-j" << rep.parallelism_j << "`\n\n"
           << "### Ranked by Developer Wait Time (Wall + Relink)\n\n"
           << "| File | Commits | Fanout | Est Wall/edit | Dev Wait | Fleet CPU | Miss | Evidence |\n"
           << "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |\n";
        for (std::size_t i = 0; i < std::min(lim, rep.ranked_by_developer_wait.size()); ++i) {
            const auto& e = rep.ranked_by_developer_wait[i];
            const auto wall = e.measured_inc_wall_ms.has_value() ? e.measured_inc_wall_ms : e.est_inc_wall_ms;
            os << "| `" << e.path << "` | " << e.commits << " | "
               << e.affected_tus << "/" << e.total_tus << " | "
               << fmt_opt_s(wall) << " | **" << fmt_opt_s(e.developer_wait_score_ms) << "** | "
               << fmt_opt_s(e.total_compiler_cpu_ms) << " | "
               << std::fixed << std::setprecision(0) << (e.cache_miss_likelihood * 100.0) << "% | "
               << e.evidence_kind << " |\n";
        }
        return os.str();
    }

    os << "=== BSSan Git Churn x Incremental Latency ===\n"
       << "  Build     : " << rep.build_dir << " (" << rep.total_tus << " TUs, "
       << rep.total_targets << " targets, timing cov=" << std::fixed << std::setprecision(1)
       << rep.overall_timing_coverage_pct << "%, -j" << rep.parallelism_j << ")\n"
       << "  Repo      : " << rep.repo_dir << " (" << rep.git_commits_analyzed << " commits, since="
       << rep.since << (rep.is_shallow_clone ? ", SHALLOW" : "") << ")\n";
    for (const auto& n : rep.notes) os << "  Note      : " << n << "\n";

    os << "\nTop Files by Developer Wait Time (commits x parallel inc wall x miss likelihood):\n"
       << "  " << std::left << std::setw(42) << "File"
       << std::right << std::setw(7) << "Cmts"
       << std::setw(11) << "Fanout"
       << std::setw(10) << "Wall/ed"
       << std::setw(11) << "DevWait"
       << std::setw(11) << "FleetCPU"
       << std::setw(7) << "Miss" << "\n";
    for (std::size_t i = 0; i < std::min(lim, rep.ranked_by_developer_wait.size()); ++i) {
        const auto& e = rep.ranked_by_developer_wait[i];
        const auto wall = e.measured_inc_wall_ms.has_value() ? e.measured_inc_wall_ms : e.est_inc_wall_ms;
        std::string fan = std::to_string(e.affected_tus) + "/" + std::to_string(e.total_tus);
        os << "  " << std::left << std::setw(42) << shorten(e.path, 40)
           << std::right << std::setw(7) << e.commits
           << std::setw(11) << fan
           << std::setw(10) << fmt_opt_s(wall)
           << std::setw(11) << fmt_opt_s(e.developer_wait_score_ms)
           << std::setw(11) << fmt_opt_s(e.total_compiler_cpu_ms)
           << std::setw(6) << static_cast<int>(std::round(e.cache_miss_likelihood * 100.0)) << "%\n";
    }

    if (!rep.ranked_by_compiler_cpu.empty()) {
        os << "\nTop Files by Total Fleet/CI Compiler CPU (commits x sum TU CPU x miss likelihood):\n";
        for (std::size_t i = 0; i < std::min<std::size_t>(5, rep.ranked_by_compiler_cpu.size()); ++i) {
            const auto& e = rep.ranked_by_compiler_cpu[i];
            os << "  " << (i + 1) << ". " << e.path << " — " << e.commits << " commits x "
               << e.affected_tus << "/" << e.total_tus << " TUs -> FleetCPU="
               << fmt_opt_s(e.total_compiler_cpu_ms)
               << " (DevWait=" << fmt_opt_s(e.developer_wait_score_ms) << ")\n";
        }
    }
    return os.str();
}

}  // namespace bssan
