#include "bssan/analysis/simulate.hpp"

#include "bssan/analysis/ninja_build.hpp"
#include "bssan/analysis/rebuild.hpp"
#include "bssan/core/process.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <cmath>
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

double node_dur(const std::map<std::string, double>& dur_ms, const std::string& n) {
    if (auto it = dur_ms.find(n); it != dur_ms.end()) return std::max(0.0, it->second);
    return 0.0;
}

}  // namespace

SimDagOutput simulate_dag_schedule(
    const std::set<std::string>& nodes,
    const std::map<std::string, std::set<std::string>>& forward_graph,
    const std::map<std::string, double>& dur_ms,
    int jobs) {
    SimDagOutput out;
    if (nodes.empty()) return out;
    const int P = std::max(1, jobs);

    std::map<std::string, std::vector<std::string>> adj;
    std::map<std::string, std::vector<std::string>> preds;
    std::map<std::string, int> indeg;
    for (const auto& n : nodes) indeg[n] = 0;

    for (const auto& u : nodes) {
        auto fit = forward_graph.find(u);
        if (fit == forward_graph.end()) continue;
        for (const auto& v : fit->second) {
            if (u == v || !nodes.count(v)) continue;
            adj[u].push_back(v);
            preds[v].push_back(u);
            indeg[v] += 1;
        }
    }

    // Topological sort
    std::deque<std::string> q;
    for (const auto& [n, d] : indeg) {
        if (d == 0) q.push_back(n);
    }
    std::vector<std::string> topo;
    topo.reserve(nodes.size());
    auto indeg_copy = indeg;
    while (!q.empty()) {
        std::string u = std::move(q.front());
        q.pop_front();
        topo.push_back(u);
        for (const auto& v : adj[u]) {
            if (--indeg_copy[v] == 0) q.push_back(v);
        }
    }
    if (topo.size() < nodes.size()) {
        std::set<std::string> seen(topo.begin(), topo.end());
        for (const auto& n : nodes) {
            if (!seen.count(n)) topo.push_back(n);
        }
    }

    // Bottom-level longest path to any sink
    std::map<std::string, double> blevel;
    for (auto it = topo.rbegin(); it != topo.rend(); ++it) {
        double best = 0.0;
        for (const auto& v : adj[*it]) {
            best = std::max(best, blevel[v]);
        }
        blevel[*it] = node_dur(dur_ms, *it) + best;
    }

    // P-worker critical-path list scheduling
    auto rem_preds = indeg;
    std::map<std::string, double> ready_at;
    std::map<std::string, double> start_t;
    std::map<std::string, double> end_t;
    std::vector<std::string> ready;
    for (const auto& [n, d] : rem_preds) {
        if (d == 0) {
            ready_at[n] = 0.0;
            ready.push_back(n);
        }
    }

    std::vector<std::pair<double, std::string>> running;
    std::set<std::string> scheduled;
    double now = 0.0;
    double makespan = 0.0;
    double total_cpu = 0.0;

    while (scheduled.size() < nodes.size()) {
        std::sort(ready.begin(), ready.end(), [&](const std::string& a, const std::string& b) {
            if (blevel[a] != blevel[b]) return blevel[a] > blevel[b];
            return a < b;
        });
        while (!ready.empty() && static_cast<int>(running.size()) < P) {
            std::string u = std::move(ready.front());
            ready.erase(ready.begin());
            const double st = std::max(now, ready_at[u]);
            const double d = node_dur(dur_ms, u);
            const double en = st + d;
            start_t[u] = st;
            end_t[u] = en;
            makespan = std::max(makespan, en);
            total_cpu += d;
            scheduled.insert(u);
            running.emplace_back(en, std::move(u));
        }

        if (running.empty()) {
            for (const auto& n : nodes) {
                if (!scheduled.count(n)) {
                    ready_at[n] = now;
                    ready.push_back(n);
                    break;
                }
            }
            continue;
        }

        auto min_it = std::min_element(running.begin(), running.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });
        now = min_it->first;

        std::vector<std::string> finished;
        std::vector<std::pair<double, std::string>> keep;
        for (auto& item : running) {
            if (item.first <= now + 1e-9) finished.push_back(std::move(item.second));
            else keep.push_back(std::move(item));
        }
        running = std::move(keep);

        for (const auto& u : finished) {
            for (const auto& v : adj[u]) {
                ready_at[v] = std::max(ready_at[v], now);
                if (--rem_preds[v] == 0) ready.push_back(v);
            }
        }
    }

    // Reconstruct true critical path backward from makespan-defining sink.
    std::string cur_sink;
    double best_end = -1.0;
    for (const auto& n : nodes) {
        if (end_t[n] > best_end) {
            best_end = end_t[n];
            cur_sink = n;
        }
    }

    std::set<std::string> cp_set;
    std::vector<std::string> cp_rev;
    std::string cur = cur_sink;
    while (!cur.empty() && cp_set.insert(cur).second) {
        cp_rev.push_back(cur);
        std::string best_pred;
        double best_pe = -1.0;
        for (const auto& pr : preds[cur]) {
            if (end_t[pr] > best_pe) {
                best_pe = end_t[pr];
                best_pred = pr;
            }
        }
        if (best_pred.empty()) break;
        cur = best_pred;
    }
    std::reverse(cp_rev.begin(), cp_rev.end());

    // Compute slack = latest_finish - end_t (in DAG-constrained backward pass)
    std::map<std::string, double> lft;
    for (auto it = topo.rbegin(); it != topo.rend(); ++it) {
        double lim = makespan;
        for (const auto& v : adj[*it]) {
            lim = std::min(lim, lft[v] - node_dur(dur_ms, v));
        }
        lft[*it] = lim;
    }

    out.wall_ms = round_to(makespan, 1);
    out.total_cpu_ms = round_to(total_cpu, 1);
    out.effective_parallelism = makespan > 0.0 ? round_to(total_cpu / makespan, 2) : 0.0;
    out.critical_path = std::move(cp_rev);

    for (const auto& n : nodes) {
        auto di = parse_ninja_output_display(n);
        SimCriticalNode cn;
        cn.output = n;
        cn.display_name = di.display_name;
        cn.kind = classify_ninja_target(n);
        cn.start_ms = round_to(start_t[n], 1);
        cn.end_ms = round_to(end_t[n], 1);
        cn.dur_ms = round_to(node_dur(dur_ms, n), 1);
        cn.slack_ms = round_to(std::max(0.0, lft[n] - end_t[n]), 1);
        cn.on_critical_path = cp_set.count(n) > 0;
        out.nodes.push_back(std::move(cn));
    }
    std::sort(out.nodes.begin(), out.nodes.end(), [](const SimCriticalNode& a, const SimCriticalNode& b) {
        if (a.on_critical_path != b.on_critical_path) return a.on_critical_path > b.on_critical_path;
        if (a.start_ms != b.start_ms) return a.start_ms < b.start_ms;
        return a.dur_ms > b.dur_ms;
    });
    return out;
}

SimScenarioResult simulate_split_tu_whatif(
    const std::set<std::string>& nodes,
    const std::map<std::string, std::set<std::string>>& forward_graph,
    const std::map<std::string, double>& dur_ms,
    int jobs,
    const SimDagOutput& baseline,
    const SplitTuScenarioSpec& spec) {
    // Pick target node (explicit match or longest-pole compile TU)
    std::string chosen;
    double best_d = -1.0;
    for (const auto& n : nodes) {
        if (!spec.target_match.empty()) {
            if (n == spec.target_match || n.find(spec.target_match) != std::string::npos) {
                const double d = node_dur(dur_ms, n);
                if (d > best_d) { best_d = d; chosen = n; }
            }
        } else if (classify_ninja_target(n) == "compile") {
            const double d = node_dur(dur_ms, n);
            if (d > best_d) { best_d = d; chosen = n; }
        }
    }

    SimScenarioResult res;
    res.evidence_kind = "estimated_simulation";
    res.parallelism_j = jobs;
    if (chosen.empty()) {
        res.name = "split_tu:no_matching_target";
        res.wall_ms = baseline.wall_ms;
        res.total_cpu_ms = baseline.total_cpu_ms;
        res.assumptions.emplace_back("No matching compile TU found for split.");
        return res;
    }

    const int k = std::max(2, spec.shards_k);
    const double orig_d = node_dur(dur_ms, chosen);
    const double shard_d = (orig_d / static_cast<double>(k)) + std::max(0.0, spec.parse_overhead_ms);

    auto new_nodes = nodes;
    auto new_fg = forward_graph;
    auto new_dur = dur_ms;

    new_nodes.erase(chosen);
    auto out_edges = new_fg[chosen];
    new_fg.erase(chosen);
    new_dur.erase(chosen);

    // Redirect incoming edges to all k shards and connect all k shards to outgoing edges.
    for (auto& [u, dsts] : new_fg) {
        if (dsts.erase(chosen) > 0) {
            for (int i = 0; i < k; ++i) {
                dsts.insert(chosen + ".split" + std::to_string(i + 1));
            }
        }
    }
    for (int i = 0; i < k; ++i) {
        std::string sh = chosen + ".split" + std::to_string(i + 1);
        new_nodes.insert(sh);
        new_dur[sh] = shard_d;
        new_fg[sh] = out_edges;
    }

    auto sim = simulate_dag_schedule(new_nodes, new_fg, new_dur, jobs);
    res.name = "split_tu:" + parse_ninja_output_display(chosen).display_name + "(k=" + std::to_string(k) + ")";
    res.wall_ms = sim.wall_ms;
    res.total_cpu_ms = sim.total_cpu_ms;
    res.delta_wall_ms = round_to(sim.wall_ms - baseline.wall_ms, 1);
    res.delta_wall_pct = baseline.wall_ms > 0.0
        ? round_to(((sim.wall_ms - baseline.wall_ms) / baseline.wall_ms) * 100.0, 2) : 0.0;
    res.delta_cpu_ms = round_to(sim.total_cpu_ms - baseline.total_cpu_ms, 1);
    res.effective_parallelism = sim.effective_parallelism;
    res.critical_path = std::move(sim.critical_path);
    res.assumptions = {
        "parallelism_j=" + std::to_string(jobs),
        "split_target=" + chosen + " (" + std::to_string(static_cast<int64_t>(orig_d)) + "ms -> " +
            std::to_string(k) + " x " + std::to_string(static_cast<int64_t>(shard_d)) + "ms)",
        "parse_overhead_ms=" + std::to_string(static_cast<int64_t>(spec.parse_overhead_ms)),
    };
    return res;
}

SimScenarioResult simulate_pch_whatif(
    const std::set<std::string>& nodes,
    const std::map<std::string, std::set<std::string>>& forward_graph,
    const std::map<std::string, double>& dur_ms,
    int jobs,
    const SimDagOutput& baseline,
    const PchScenarioSpec& spec) {
    auto new_nodes = nodes;
    auto new_fg = forward_graph;
    auto new_dur = dur_ms;

    const std::string pch_node = "__sim_shared.hpp.pch";
    new_nodes.insert(pch_node);
    new_dur[pch_node] = std::max(0.0, spec.pch_build_ms);

    int64_t consumers = 0;
    for (const auto& n : nodes) {
        if (classify_ninja_target(n) != "compile") continue;
        const double d = node_dur(dur_ms, n);
        if (d < spec.min_tu_dur_ms) continue;
        new_fg[pch_node].insert(n);
        new_dur[n] = std::max(50.0, d - spec.per_tu_savings_ms);
        ++consumers;
    }

    auto sim = simulate_dag_schedule(new_nodes, new_fg, new_dur, jobs);
    SimScenarioResult res;
    res.name = "introduce_pch(" + std::to_string(consumers) + "_consumers)";
    res.evidence_kind = "estimated_simulation";
    res.parallelism_j = jobs;
    res.wall_ms = sim.wall_ms;
    res.total_cpu_ms = sim.total_cpu_ms;
    res.delta_wall_ms = round_to(sim.wall_ms - baseline.wall_ms, 1);
    res.delta_wall_pct = baseline.wall_ms > 0.0
        ? round_to(((sim.wall_ms - baseline.wall_ms) / baseline.wall_ms) * 100.0, 2) : 0.0;
    res.delta_cpu_ms = round_to(sim.total_cpu_ms - baseline.total_cpu_ms, 1);
    res.effective_parallelism = sim.effective_parallelism;
    res.critical_path = std::move(sim.critical_path);
    res.assumptions = {
        "parallelism_j=" + std::to_string(jobs),
        "pch_build_ms=" + std::to_string(static_cast<int64_t>(spec.pch_build_ms)),
        "per_tu_savings_ms=" + std::to_string(static_cast<int64_t>(spec.per_tu_savings_ms)),
        "eligible_consumers=" + std::to_string(consumers),
    };
    return res;
}

SimScenarioResult simulate_header_extract_whatif(
    const std::set<std::string>& nodes,
    const std::map<std::string, std::set<std::string>>& forward_graph,
    const std::map<std::string, double>& dur_ms,
    int jobs,
    const SimDagOutput& baseline,
    const std::string& header_label,
    const std::set<std::string>& affected_nodes,
    double per_tu_savings_ms) {
    auto new_dur = dur_ms;
    int64_t reduced = 0;
    for (const auto& n : affected_nodes) {
        if (!nodes.count(n) || classify_ninja_target(n) != "compile") continue;
        new_dur[n] = std::max(50.0, node_dur(dur_ms, n) - per_tu_savings_ms);
        ++reduced;
    }

    auto sim = simulate_dag_schedule(nodes, forward_graph, new_dur, jobs);
    SimScenarioResult res;
    res.name = "extract_header:" + header_label + "(" + std::to_string(reduced) + "_tus)";
    res.evidence_kind = "estimated_simulation";
    res.parallelism_j = jobs;
    res.wall_ms = sim.wall_ms;
    res.total_cpu_ms = sim.total_cpu_ms;
    res.delta_wall_ms = round_to(sim.wall_ms - baseline.wall_ms, 1);
    res.delta_wall_pct = baseline.wall_ms > 0.0
        ? round_to(((sim.wall_ms - baseline.wall_ms) / baseline.wall_ms) * 100.0, 2) : 0.0;
    res.delta_cpu_ms = round_to(sim.total_cpu_ms - baseline.total_cpu_ms, 1);
    res.effective_parallelism = sim.effective_parallelism;
    res.critical_path = std::move(sim.critical_path);
    res.assumptions = {
        "parallelism_j=" + std::to_string(jobs),
        "header=" + header_label,
        "per_tu_savings_ms=" + std::to_string(static_cast<int64_t>(per_tu_savings_ms)),
        "affected_compile_tus=" + std::to_string(reduced),
    };
    return res;
}

SimulateReport analyze_ninja_simulation(
    const std::filesystem::path& build_dir_in,
    const SimulateOptions& opts) {
    SimulateReport rep;
    const auto build_dir = canonical_or_norm(build_dir_in);
    rep.build_dir = build_dir.string();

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

    auto gp = run_subprocess_guarded({opts.ninja_bin, "-C", build_dir.string(), "-t", "graph"},
                                     std::nullopt, std::nullopt, opts.timeout_s);
    if (gp.timed_out || gp.returncode != 0) {
        rep.ok = false;
        rep.error = "ninja -t graph failed: " + shorten(gp.stderr_text.empty() ? gp.stdout_text : gp.stderr_text, 240);
        return rep;
    }
    const auto forward_graph = parse_ninja_graph_dot(gp.stdout_text);

    std::map<std::string, double> dur_ms;
    if (std::filesystem::is_regular_file(build_dir / ".ninja_log")) {
        auto binfo = analyze_ninja_log(build_dir, 100000, std::nullopt, true, std::nullopt);
        if (binfo.ok) {
            for (const auto& ev : binfo.events) {
                dur_ms[ev.output] = static_cast<double>(ev.dur_ms);
            }
        }
    }

    std::set<std::string> build_nodes;
    for (const auto& [u, dsts] : forward_graph) {
        auto reg = [&](const std::string& n) {
            if (n.empty() || n == "all" || n == "phony") return;
            const std::string k = classify_ninja_target(n);
            if (k == "compile" || k == "pch" || k == "link" || dur_ms.count(n)) {
                build_nodes.insert(n);
            }
        };
        reg(u);
        for (const auto& v : dsts) reg(v);
    }

    rep.total_nodes = static_cast<int64_t>(build_nodes.size());
    int64_t covered = 0;
    for (const auto& n : build_nodes) {
        if (dur_ms.count(n)) ++covered;
    }
    rep.timing_coverage_pct = rep.total_nodes > 0
        ? round_to((static_cast<double>(covered) / static_cast<double>(rep.total_nodes)) * 100.0, 1)
        : 0.0;

    auto base_sim = simulate_dag_schedule(build_nodes, forward_graph, dur_ms, jobs);
    rep.baseline.name = "baseline";
    rep.baseline.evidence_kind = "estimated_simulation";
    rep.baseline.parallelism_j = jobs;
    rep.baseline.wall_ms = base_sim.wall_ms;
    rep.baseline.total_cpu_ms = base_sim.total_cpu_ms;
    rep.baseline.effective_parallelism = base_sim.effective_parallelism;
    rep.baseline.critical_path = base_sim.critical_path;
    rep.baseline.assumptions = {"parallelism_j=" + std::to_string(jobs)};

    rep.assumptions = {
        "All timings are estimated_simulation from DAG list-scheduling (not measured wall builds).",
        "parallelism_j=" + std::to_string(jobs),
        "timing_coverage_pct=" + std::to_string(rep.timing_coverage_pct),
    };

    for (const auto& cn : base_sim.nodes) {
        if (cn.on_critical_path) rep.critical_path_nodes.push_back(cn);
    }

    // Run requested what-if scenarios (or default auto long-pole split if none requested)
    if (opts.split_specs.empty() && !opts.pch_spec.has_value() && !opts.header_extract_spec.has_value()) {
        SplitTuScenarioSpec auto_split;
        auto_split.shards_k = 2;
        auto_split.parse_overhead_ms = 200.0;
        rep.scenarios.push_back(
            simulate_split_tu_whatif(build_nodes, forward_graph, dur_ms, jobs, base_sim, auto_split));
    } else {
        for (const auto& sp : opts.split_specs) {
            rep.scenarios.push_back(
                simulate_split_tu_whatif(build_nodes, forward_graph, dur_ms, jobs, base_sim, sp));
        }
        if (opts.pch_spec.has_value()) {
            rep.scenarios.push_back(
                simulate_pch_whatif(build_nodes, forward_graph, dur_ms, jobs, base_sim, *opts.pch_spec));
        }
        if (opts.header_extract_spec.has_value()) {
            std::map<std::string, std::vector<std::filesystem::path>> deps_by_out;
            read_ninja_deps_binary(build_dir, deps_by_out);
            std::set<std::string> aff;
            for (const auto& [out_n, dpaths] : deps_by_out) {
                for (const auto& dp : dpaths) {
                    if (dp.generic_string().find(opts.header_extract_spec->header_path) != std::string::npos) {
                        aff.insert(out_n);
                        break;
                    }
                }
            }
            rep.scenarios.push_back(simulate_header_extract_whatif(
                build_nodes, forward_graph, dur_ms, jobs, base_sim,
                opts.header_extract_spec->header_path, aff,
                opts.header_extract_spec->per_tu_savings_ms));
        }
    }

    // Optional calibration validation against an actual measured build directory.
    if (opts.validate_against_build_dir.has_value()) {
        auto actual_b = analyze_ninja_log(*opts.validate_against_build_dir, 15, std::nullopt, false, std::nullopt);
        if (actual_b.ok && actual_b.wall_ms > 0) {
            const double pred_w = !rep.scenarios.empty() ? rep.scenarios[0].wall_ms : rep.baseline.wall_ms;
            const double act_w = static_cast<double>(actual_b.wall_ms);
            SimValidationResult vr;
            vr.actual_build_dir = opts.validate_against_build_dir->string();
            vr.predicted_wall_ms = pred_w;
            vr.actual_wall_ms = act_w;
            vr.error_ms = round_to(pred_w - act_w, 1);
            vr.error_pct = act_w > 0.0 ? round_to(((pred_w - act_w) / act_w) * 100.0, 2) : 0.0;
            rep.validation = std::move(vr);
        }
    }

    return rep;
}

std::string format_simulate_report(const SimulateReport& rep, bool markdown) {
    std::ostringstream os;
    if (!rep.ok) {
        os << "error: " << rep.error << "\n";
        return os.str();
    }
    if (markdown) {
        os << "## BSSan Ninja Critical-Path Simulation (`estimated_simulation`)\n\n"
           << "- **Build**: `" << rep.build_dir << "` (`" << rep.total_nodes << "` nodes, `-j"
           << rep.parallelism_j << "`, timing coverage " << rep.timing_coverage_pct << "%)\n"
           << "- **Baseline simulated wall**: " << std::fixed << std::setprecision(1)
           << rep.baseline.wall_ms << " ms (CPU " << rep.baseline.total_cpu_ms << " ms, eff. par "
           << rep.baseline.effective_parallelism << "x)\n\n"
           << "| Scenario | Sim Wall | Delta Wall | Delta CPU | Eff Par | Evidence |\n"
           << "| --- | ---: | ---: | ---: | ---: | --- |\n";
        for (const auto& sc : rep.scenarios) {
            os << "| `" << sc.name << "` | " << sc.wall_ms << " ms | "
               << std::showpos << sc.delta_wall_ms << " ms (" << sc.delta_wall_pct << "%) | "
               << sc.delta_cpu_ms << " ms" << std::noshowpos << " | "
               << sc.effective_parallelism << "x | `" << sc.evidence_kind << "` |\n";
        }
        return os.str();
    }

    os << "=== BSSan Ninja Critical-Path Simulator [ESTIMATED SIMULATION] ===\n"
       << "  Build     : " << rep.build_dir << " (" << rep.total_nodes << " nodes, -j"
       << rep.parallelism_j << ", timing cov=" << std::fixed << std::setprecision(1)
       << rep.timing_coverage_pct << "%)\n"
       << "  Baseline  : wall=" << rep.baseline.wall_ms << " ms | cpu=" << rep.baseline.total_cpu_ms
       << " ms | eff_par=" << rep.baseline.effective_parallelism << "x\n";

    if (!rep.critical_path_nodes.empty()) {
        os << "\nCritical Path (" << rep.critical_path_nodes.size() << " nodes):\n";
        for (std::size_t i = 0; i < std::min<std::size_t>(10, rep.critical_path_nodes.size()); ++i) {
            const auto& n = rep.critical_path_nodes[i];
            os << "  [" << std::setw(7) << n.start_ms << " -> " << std::setw(7) << n.end_ms
               << " ms] (" << std::setw(6) << n.dur_ms << " ms)  " << n.display_name << "\n";
        }
    }

    if (!rep.scenarios.empty()) {
        os << "\nWhat-If Architectural Scenarios (evidence_kind=estimated_simulation):\n";
        for (const auto& sc : rep.scenarios) {
            os << "  " << sc.name << ": wall=" << sc.wall_ms << " ms ("
               << std::showpos << sc.delta_wall_ms << " ms / " << sc.delta_wall_pct << "%), "
               << "cpu_delta=" << sc.delta_cpu_ms << " ms" << std::noshowpos << "\n";
        }
    }
    if (rep.validation.has_value()) {
        os << "\nValidation vs Actual Build (" << rep.validation->actual_build_dir << "):\n"
           << "  predicted=" << rep.validation->predicted_wall_ms << " ms | actual="
           << rep.validation->actual_wall_ms << " ms | error="
           << std::showpos << rep.validation->error_ms << " ms (" << rep.validation->error_pct << "%)\n"
           << std::noshowpos;
    }
    return os.str();
}

}  // namespace bssan
