#include "bssan/analysis/matrix_runner.hpp"

#include "bssan/analysis/elf_diff.hpp"
#include "bssan/analysis/statistics.hpp"
#include "bssan/analysis/trace_analyzer.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/core/process.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <unistd.h>

namespace bssan {

namespace {

std::string utc_now_iso() {
    const std::time_t now = std::time(nullptr);
    std::tm gm{};
    gmtime_r(&now, &gm);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &gm);
    return buf;
}

bool is_clang_compiler(std::string_view bin) {
    const std::string low = to_lower_ascii(std::filesystem::path(bin).filename().string());
    return low.find("clang") != std::string::npos;
}

std::string replace_all(std::string s, std::string_view from, std::string_view to) {
    if (from.empty()) return s;
    std::size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

std::string sanitize_filename(std::string_view s) {
    std::string out;
    out.reserve(std::min<std::size_t>(s.size(), 80));
    for (char c : s) {
        if (out.size() >= 80) break;
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        out.push_back(ok ? c : '_');
    }
    return out.empty() ? "cell" : out;
}

std::vector<std::string> split_ws(std::string_view s) {
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n')) ++i;
        if (i >= s.size()) break;
        std::size_t j = i;
        while (j < s.size() && s[j] != ' ' && s[j] != '\t' && s[j] != '\n') ++j;
        out.emplace_back(s.substr(i, j - i));
        i = j;
    }
    return out;
}

std::vector<std::string> preset_flags(const std::string& preset) {
    if (preset == "debug") return {"-g", "-O0"};
    if (preset == "debug-min") return {"-gline-tables-only", "-O0"};
    if (preset == "asan") return {"-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-gline-tables-only", "-O1"};
    if (preset == "release") return {"-O3", "-DNDEBUG"};
    return {};
}

double median_vec(std::vector<double> v) {
    if (v.empty()) return 0.0;
    std::sort(v.begin(), v.end());
    const std::size_t n = v.size();
    if (n % 2 == 1) return v[n / 2];
    return 0.5 * (v[n / 2 - 1] + v[n / 2]);
}

std::vector<double> row_wall_samples(const MatrixFullRow& r) {
    if (r.wall_samples_s.has_value() && !r.wall_samples_s->empty()) {
        return *r.wall_samples_s;
    }
    if (r.wall_s.has_value()) return {*r.wall_s};
    return {};
}

std::optional<MatrixCompactWallConf> compact_wall_conf(const std::vector<double>& b,
                                                       const std::vector<double>& c) {
    if (b.empty() || c.empty()) return std::nullopt;
    const bool paired = (b.size() == c.size() && b.size() >= 2);
    auto cmp = compare_stochastic_samples(b, c, "wall_s", "s", paired);
    MatrixCompactWallConf out;
    out.classification = cmp.classification;
    out.sub_status = cmp.sub_status;
    out.confidence = cmp.confidence;
    if (cmp.paired_test.has_value() && cmp.paired_test->p_value.has_value()) {
        out.p_value = cmp.paired_test->p_value;
        out.ci_low_pct = cmp.paired_test->ci_low_pct;
        out.ci_high_pct = cmp.paired_test->ci_high_pct;
    } else {
        out.p_value = cmp.welch.p_value;
        out.ci_low_pct = cmp.welch.ci_low_pct;
        out.ci_high_pct = cmp.welch.ci_high_pct;
    }
    return out;
}

std::vector<std::filesystem::path> detect_include_dirs(const std::filesystem::path& root) {
    std::vector<std::filesystem::path> out;
    auto add_if = [&](const std::filesystem::path& p) {
        if (std::filesystem::is_directory(p)) {
            std::error_code ec;
            auto canon = std::filesystem::weakly_canonical(p, ec);
            auto final_p = ec ? p : canon;
            if (std::find(out.begin(), out.end(), final_p) == out.end()) out.push_back(final_p);
        }
    };
    add_if(root / "include");
    add_if(root / "src");
    if (out.empty()) add_if(root);
    return out;
}

struct ResolvedVariant {
    std::string label;
    std::string spec;
    std::string rev;
    std::string backend = "primary";
    std::filesystem::path root_path;
    std::vector<std::filesystem::path> include_dirs;
};

bool resolve_variant_readonly(const MatrixRefSpec& rs,
                              std::size_t idx,
                              const std::optional<std::filesystem::path>& repo_path,
                              const std::filesystem::path& tmp_root,
                              const std::vector<std::string>& extra_includes,
                              double timeout_s,
                              ResolvedVariant& out,
                              std::string& err) {
    out.label = rs.label;
    out.spec = rs.spec;
    out.backend = "primary";

    const std::filesystem::path as_path(rs.spec);
    if (std::filesystem::is_directory(as_path)) {
        std::error_code ec;
        out.root_path = std::filesystem::weakly_canonical(as_path, ec);
        if (ec) out.root_path = as_path;
        // Best-effort git rev-parse HEAD
        auto gp = run_subprocess_guarded(
            {"git", "-C", out.root_path.string(), "rev-parse", "HEAD"},
            std::nullopt, std::nullopt, std::min(timeout_s, 15.0));
        if (gp.returncode == 0 && !trim(gp.stdout_text).empty()) {
            out.rev = trim(gp.stdout_text);
        } else {
            out.rev = out.root_path.string();
        }
    } else {
        const std::filesystem::path git_repo =
            repo_path.has_value() ? *repo_path : std::filesystem::current_path();
        auto rev_p = run_subprocess_guarded(
            {"git", "--git-dir=" + git_repo.string(), "rev-parse", "--verify",
             rs.spec + "^{commit}"},
            std::nullopt, std::nullopt, std::min(timeout_s, 15.0));
        if (rev_p.returncode != 0) {
            rev_p = run_subprocess_guarded(
                {"git", "-C", git_repo.string(), "rev-parse", "--verify",
                 rs.spec + "^{commit}"},
                std::nullopt, std::nullopt, std::min(timeout_s, 15.0));
        }
        if (rev_p.returncode != 0 || trim(rev_p.stdout_text).empty()) {
            err = "Cannot resolve ref or directory '" + rs.spec + "' in " + git_repo.string();
            return false;
        }
        out.rev = trim(rev_p.stdout_text);

        const std::filesystem::path export_dir =
            tmp_root / ("export-" + std::to_string(idx) + "_" + sanitize_filename(rs.label));
        const std::filesystem::path tar_path =
            tmp_root / ("export-" + std::to_string(idx) + ".tar");
        std::filesystem::create_directories(export_dir);

        std::vector<std::string> arch_cmd;
        if (std::filesystem::is_regular_file(git_repo / "HEAD") &&
            !std::filesystem::is_directory(git_repo / ".git")) {
            arch_cmd = {"git", "--git-dir=" + git_repo.string(), "archive",
                        "--format=tar", "-o", tar_path.string(), out.rev};
        } else {
            arch_cmd = {"git", "-C", git_repo.string(), "archive",
                        "--format=tar", "-o", tar_path.string(), out.rev};
        }
        auto ap = run_subprocess_guarded(arch_cmd, std::nullopt, std::nullopt, timeout_s);
        if (ap.returncode != 0) {
            err = "git archive failed for " + rs.spec + ": " + trim(ap.stderr_text);
            return false;
        }
        auto tp = run_subprocess_guarded(
            {"tar", "-xf", tar_path.string(), "-C", export_dir.string()},
            std::nullopt, std::nullopt, timeout_s);
        std::error_code rm_ec;
        std::filesystem::remove(tar_path, rm_ec);
        if (tp.returncode != 0) {
            err = "tar extract failed for " + rs.spec + ": " + trim(tp.stderr_text);
            return false;
        }
        out.root_path = export_dir;
    }

    // Build include dirs: detected ref include dirs + user -I (with {ref} expanded)
    out.include_dirs = detect_include_dirs(out.root_path);
    for (const auto& inc_tmpl : extra_includes) {
        const std::string expanded = replace_all(inc_tmpl, "{ref}", out.root_path.string());
        std::filesystem::path ip(expanded);
        std::error_code ec;
        auto canon = std::filesystem::weakly_canonical(ip, ec);
        if (!ec) ip = canon;
        if (std::find(out.include_dirs.begin(), out.include_dirs.end(), ip) ==
            out.include_dirs.end()) {
            out.include_dirs.push_back(std::move(ip));
        }
    }
    return true;
}

std::optional<int64_t> measure_stripped_size(const std::filesystem::path& obj_path,
                                             const std::string& strip_tool,
                                             double timeout_s,
                                             std::string& err) {
    const std::filesystem::path stripped = obj_path.string() + ".stripped.o";
    auto proc = run_subprocess_guarded(
        {strip_tool, "--strip-unneeded", "-o", stripped.string(), obj_path.string()},
        std::nullopt, std::nullopt, timeout_s);
    if (proc.timed_out || proc.returncode != 0 || !std::filesystem::is_regular_file(stripped)) {
        err = "Failed to strip " + obj_path.filename().string() + " with " + strip_tool + ": " +
              trim(proc.stderr_text);
        std::error_code ec;
        std::filesystem::remove(stripped, ec);
        return std::nullopt;
    }
    std::error_code ec;
    const auto sz = static_cast<int64_t>(std::filesystem::file_size(stripped, ec));
    std::filesystem::remove(stripped, ec);
    if (ec) return std::nullopt;
    return sz;
}

std::string first_error_lines(std::string_view stderr_text) {
    std::vector<std::string> err_lines;
    std::vector<std::string> all_lines;
    std::size_t pos = 0;
    while (pos < stderr_text.size()) {
        std::size_t nl = stderr_text.find('\n', pos);
        if (nl == std::string_view::npos) nl = stderr_text.size();
        std::string ln(stderr_text.substr(pos, nl - pos));
        pos = nl + 1;
        all_lines.push_back(ln);
        if (ln.find("TimeoutError:") != std::string::npos ||
            ln.find("error:") != std::string::npos ||
            ln.find("fatal error:") != std::string::npos) {
            err_lines.push_back(ln);
        }
    }
    const auto& pool = err_lines.empty() ? all_lines : err_lines;
    std::string out;
    for (std::size_t i = 0; i < pool.size() && i < 8; ++i) {
        if (i > 0) out += "\n";
        out += pool[i];
    }
    return out;
}

std::string generate_wide_fields(int n_fields) {
    std::ostringstream oss;
    for (int i = 0; i < n_fields; ++i) {
        char id[16];
        std::snprintf(id, sizeof(id), "f_%03d", i);
        const int kind = i % 5;
        if (kind == 0) oss << "  int " << id << " = " << i << ";\n";
        else if (kind == 1) oss << "  double " << id << " = " << i << ".5;\n";
        else if (kind == 2) oss << "  bool " << id << " = " << ((i % 2 == 0) ? "true" : "false") << ";\n";
        else if (kind == 3) oss << "  std::string " << id << " = \"val_" << id << "\";\n";
        else oss << "  std::optional<int> " << id << " = " << (i * 2) << ";\n";
    }
    return oss.str();
}

const char* kMediumStructs = R"cpp(
enum class Severity { Debug, Info, Warn, Error };
enum class Region { UsEast, UsWest, EuCentral, ApSouth };
struct GeoPoint { double lat = 37.7749; double lon = -122.4194; std::optional<double> alt = std::nullopt; };
struct Address { std::string street = "100 Main St"; std::string city = "San Francisco"; std::string country = "US"; std::optional<std::string> postal = "94105"; GeoPoint coords{}; };
struct Contact { std::string email = "ops@example.com"; std::optional<std::string> phone = std::nullopt; bool verified = true; };
struct UserProfile { int64_t id = 1001; std::string username = "alice"; std::string display_name = "Alice"; Contact contact{}; Address address{}; std::vector<std::string> roles = {"admin", "deployer"}; };
struct RetryPolicy { int max_attempts = 5; int backoff_ms = 125; bool jitter = true; };
struct Endpoint { std::string host = "api.internal"; int port = 8443; bool tls = true; std::optional<std::string> sni = "api.internal"; };
struct ServiceMeta { std::string name = "gateway"; std::string version = "2.4.1"; Region region = Region::UsWest; Severity min_level = Severity::Info; };
struct MetricSample { int64_t ts_ms = 1700000000000LL; double value = 42.5; std::optional<std::string> unit = "ms"; };
struct AlertRule { std::string rule_id = "high_latency"; std::string expr = "p99 > 250"; double threshold = 250.0; Severity severity = Severity::Warn; bool enabled = true; };
struct RateLimit { int rpm = 6000; int burst = 200; std::optional<int> penalty_sec = 30; };
struct RouteConfig { std::string path = "/v1/metrics"; std::string method = "POST"; Endpoint upstream{}; RateLimit limit{}; std::vector<std::string> middlewares = {"auth", "ratelimit"}; };
struct AuditEntry { int64_t seq = 1; std::string actor = "alice"; std::string action = "deploy"; std::map<std::string, std::string> labels = {{"env", "prod"}}; };
struct FeatureFlag { std::string key = "fast_path"; bool enabled = true; double rollout_pct = 100.0; std::vector<std::string> allowlist = {"tenant-a"}; };
struct DeploymentSpec { ServiceMeta meta{}; RetryPolicy retry{}; std::vector<RouteConfig> routes = {RouteConfig{}}; std::vector<FeatureFlag> flags = {FeatureFlag{}}; };
struct TelemetryBatch { ServiceMeta meta{}; std::vector<MetricSample> samples = {MetricSample{}}; std::vector<AlertRule> alerts = {AlertRule{}}; std::map<std::string, std::string> tags = {{"shard", "07"}}; };
struct ClusterSnapshot { std::string cluster_id = "prod-west-1"; UserProfile owner{}; DeploymentSpec deployment{}; TelemetryBatch telemetry{}; std::vector<AuditEntry> audit_log = {AuditEntry{}}; std::optional<std::string> notes = "healthy"; };
)cpp";

}  // namespace

bool parse_ref_specs(const std::vector<std::string>& raw,
                     std::vector<MatrixRefSpec>& out,
                     std::string& err) {
    out.clear();
    std::set<std::string> seen;
    for (const auto& item : raw) {
        std::size_t pos = 0;
        while (pos <= item.size()) {
            std::size_t comma = item.find(',', pos);
            if (comma == std::string::npos) comma = item.size();
            std::string tok = trim(std::string_view(item).substr(pos, comma - pos));
            if (!tok.empty()) {
                std::string label, spec;
                std::size_t eq = tok.find('=');
                if (eq != std::string::npos) {
                    label = trim(std::string_view(tok).substr(0, eq));
                    spec = trim(std::string_view(tok).substr(eq + 1));
                } else {
                    spec = tok;
                    label = std::filesystem::path(tok).filename().string();
                    if (label.empty()) label = tok;
                }
                if (label.empty() || spec.empty()) {
                    err = "Invalid --refs entry: '" + tok + "'";
                    return false;
                }
                if (!seen.insert(label).second) {
                    err = "Duplicate variant label in --refs: '" + label + "'";
                    return false;
                }
                out.push_back({std::move(label), std::move(spec)});
            }
            if (comma == item.size()) break;
            pos = comma + 1;
        }
    }
    return true;
}

bool parse_compiler_specs(std::string_view raw,
                          std::vector<MatrixCompilerSpec>& out,
                          std::string& err) {
    out.clear();
    std::size_t pos = 0;
    while (pos <= raw.size()) {
        std::size_t comma = raw.find(',', pos);
        if (comma == std::string_view::npos) comma = raw.size();
        std::string tok = trim(raw.substr(pos, comma - pos));
        if (!tok.empty()) {
            MatrixCompilerSpec cs;
            cs.label = tok;
            std::size_t colon = tok.find(':');
            if (colon != std::string::npos) {
                cs.bin = trim(std::string_view(tok).substr(0, colon));
                cs.flags = split_ws(std::string_view(tok).substr(colon + 1));
            } else {
                cs.bin = tok;
            }
            if (cs.bin.empty()) {
                err = "Invalid compiler spec: '" + tok + "'";
                return false;
            }
            out.push_back(std::move(cs));
        }
        if (comma == raw.size()) break;
        pos = comma + 1;
    }
    if (out.empty()) {
        err = "At least one compiler must be specified via --compilers";
        return false;
    }
    return true;
}

bool parse_suite_selection(std::string_view raw,
                           std::vector<std::string>& out,
                           std::string& err) {
    out.clear();
    const std::string low = to_lower_ascii(trim(raw));
    if (low.empty() || low == "none") return true;
    if (low == "all") {
        out = {"minimal", "medium", "wide64", "wide128"};
        return true;
    }
    std::size_t pos = 0;
    while (pos <= low.size()) {
        std::size_t comma = low.find(',', pos);
        if (comma == std::string::npos) comma = low.size();
        std::string tok = trim(std::string_view(low).substr(pos, comma - pos));
        if (!tok.empty()) {
            if (tok != "minimal" && tok != "medium" && tok != "wide64" && tok != "wide128") {
                err = "Unknown suite '" + tok + "'; expected minimal, medium, wide64, wide128, all, or none";
                return false;
            }
            if (std::find(out.begin(), out.end(), tok) == out.end()) out.push_back(tok);
        }
        if (comma == low.size()) break;
        pos = comma + 1;
    }
    return true;
}

bool parse_tu_specs(const std::vector<std::string>& raw,
                    std::vector<MatrixTuSpec>& out,
                    std::string& err) {
    out.clear();
    for (const auto& item : raw) {
        std::string tok = trim(item);
        if (tok.empty()) continue;
        std::string label, p;
        std::size_t eq = tok.find('=');
        if (eq != std::string::npos) {
            label = trim(std::string_view(tok).substr(0, eq));
            p = trim(std::string_view(tok).substr(eq + 1));
        } else {
            p = tok;
            label = std::filesystem::path(tok).stem().string();
        }
        if (label.empty() || p.empty()) {
            err = "Invalid --tu spec: '" + tok + "'";
            return false;
        }
        out.push_back({std::move(label), std::move(p)});
    }
    return true;
}

std::string generate_suite_tu(const std::string& suite_name,
                              const std::string& backend,
                              const std::optional<std::string>& suite_header) {
    const std::string name = to_lower_ascii(trim(suite_name));
    const std::string be = to_lower_ascii(trim(backend));
    std::ostringstream oss;
    if (be == "rfl") {
        if (name == "minimal") {
            return "#include <rfl/json.hpp>\nint bssan_matrix_minimal() { return 0; }\n";
        }
        if (name == "medium") {
            oss << "#include <cstdint>\n#include <map>\n#include <optional>\n#include <rfl/json.hpp>\n"
                   "#include <string>\n#include <vector>\nnamespace bssan_suite {\n"
                << kMediumStructs
                << "template <class T> std::size_t roundtrip(const T& val) {\n"
                   "  const auto enc = rfl::json::write(val);\n"
                   "  const auto dec = rfl::json::read<T>(enc);\n"
                   "  return dec ? rfl::json::write(*dec).size() : 0;\n}\n"
                   "std::size_t run_medium() {\n"
                   "  return roundtrip(UserProfile{}) + roundtrip(DeploymentSpec{}) +\n"
                   "         roundtrip(TelemetryBatch{}) + roundtrip(ClusterSnapshot{});\n}\n"
                   "} // namespace bssan_suite\n";
            return oss.str();
        }
        const int nf = (name == "wide64") ? 64 : 128;
        oss << "#include <optional>\n#include <rfl/json.hpp>\n#include <string>\n"
               "namespace bssan_suite {\nstruct WideStruct" << nf << " {\n"
            << generate_wide_fields(nf)
            << "};\nstd::size_t run_wide" << nf << "() {\n"
               "  WideStruct" << nf << " a{};\n"
               "  const auto s = rfl::json::write(a);\n"
               "  const auto d = rfl::json::read<WideStruct" << nf << ">(s);\n"
               "  return d ? s.size() : 0;\n}\n} // namespace bssan_suite\n";
        return oss.str();
    }

    const std::string extra_inc =
        (suite_header.has_value() && !suite_header->empty()) ? ("#include <" + *suite_header + ">\n") : "";
    if (name == "minimal") {
        return (extra_inc.empty() ? "#include <cstddef>\n" : extra_inc) +
               "int bssan_matrix_minimal() { return 0; }\n";
    }
    if (name == "medium") {
        oss << extra_inc
            << "#include <cstddef>\n#include <cstdint>\n#include <map>\n#include <optional>\n"
               "#include <string>\n#include <vector>\nnamespace bssan_suite {\n"
            << kMediumStructs
            << "template <class T> std::size_t touch_value(const T& v) { T copy = v; return sizeof(copy); }\n"
               "std::size_t run_medium() { return touch_value(UserProfile{}) + touch_value(DeploymentSpec{}) + "
               "touch_value(TelemetryBatch{}) + touch_value(ClusterSnapshot{}); }\n} // namespace bssan_suite\n";
        return oss.str();
    }
    const int nf = (name == "wide64") ? 64 : 128;
    oss << extra_inc
        << "#include <cstddef>\n#include <optional>\n#include <string>\nnamespace bssan_suite {\n"
           "struct WideStruct" << nf << " {\n" << generate_wide_fields(nf)
        << "};\nstd::size_t run_wide" << nf << "() { WideStruct" << nf << " a{}; auto b = a; return sizeof(b) + static_cast<std::size_t>(b.f_000); }\n"
           "} // namespace bssan_suite\n";
    return oss.str();
}

void recompute_matrix_deltas(MatrixFullReport& report) {
    std::map<std::string, int> var_order;
    for (std::size_t i = 0; i < report.variants.size(); ++i) {
        var_order[report.variants[i].label] = static_cast<int>(i);
    }

    using GroupKey = std::pair<std::string, std::string>;  // (compiler, tu)
    std::vector<GroupKey> group_order;
    std::map<GroupKey, std::vector<MatrixFullRow>> grouped;
    for (const auto& r : report.rows) {
        GroupKey gk{r.compiler, r.tu};
        if (!grouped.count(gk)) group_order.push_back(gk);
        grouped[gk].push_back(r);
    }

    std::vector<MatrixFullRow> ordered_rows;
    for (const auto& gk : group_order) {
        auto& cells = grouped[gk];
        std::stable_sort(cells.begin(), cells.end(), [&](const MatrixFullRow& a, const MatrixFullRow& b) {
            const int ia = var_order.count(a.variant) ? var_order[a.variant] : 9999;
            const int ib = var_order.count(b.variant) ? var_order[b.variant] : 9999;
            return ia < ib;
        });
        const MatrixFullRow* base_cell = nullptr;
        for (const auto& c : cells) {
            if (c.ok) {
                base_cell = &c;
                break;
            }
        }
        if (!base_cell && !cells.empty()) base_cell = &cells[0];

        for (auto& r : cells) {
            if (!base_cell || &r == base_cell) {
                if (r.ok) {
                    r.delta_wall_pct = 0.0;
                    r.delta_rss_pct = 0.0;
                    r.delta_obj_pct = 0.0;
                    if (r.strip_tool.has_value()) r.delta_stripped_obj_pct = 0.0;
                }
            } else if (r.ok && base_cell->ok) {
                r.delta_wall_pct = pct_delta(base_cell->wall_s, r.wall_s, 1);
                r.delta_rss_pct = pct_delta(base_cell->rss_mb, r.rss_mb, 1);
                r.delta_obj_pct = pct_delta(
                    base_cell->obj_bytes ? std::optional<double>(static_cast<double>(*base_cell->obj_bytes)) : std::nullopt,
                    r.obj_bytes ? std::optional<double>(static_cast<double>(*r.obj_bytes)) : std::nullopt, 1);
                if (base_cell->wall_spread_pct.has_value() && r.wall_spread_pct.has_value() &&
                    r.delta_wall_pct.has_value()) {
                    const double nf = round_to(std::max(*base_cell->wall_spread_pct, *r.wall_spread_pct), 1);
                    r.noise_floor_pct = nf;
                    r.noisy_wall = std::fabs(*r.delta_wall_pct) <= nf;
                }
                r.wall_confidence = compact_wall_conf(row_wall_samples(*base_cell), row_wall_samples(r));
                if (r.strip_tool.has_value() && base_cell->strip_tool.has_value() &&
                    *r.strip_tool == *base_cell->strip_tool &&
                    r.stripped_obj_bytes.has_value() && base_cell->stripped_obj_bytes.has_value()) {
                    r.delta_stripped_obj_pct = pct_delta(
                        static_cast<double>(*base_cell->stripped_obj_bytes),
                        static_cast<double>(*r.stripped_obj_bytes), 1);
                } else {
                    r.delta_stripped_obj_pct = std::nullopt;
                }
            } else {
                r.delta_wall_pct = std::nullopt;
                r.delta_rss_pct = std::nullopt;
                r.delta_obj_pct = std::nullopt;
                r.delta_stripped_obj_pct = std::nullopt;
            }
        }
        // Move only AFTER all comparisons against `base_cell` have completed.
        for (auto& r : cells) {
            ordered_rows.push_back(std::move(r));
        }
    }
    report.rows = std::move(ordered_rows);

    // Suite Totals across >1 TU
    std::vector<std::string> tus = report.tus;
    if (tus.empty()) {
        for (const auto& r : report.rows) {
            if (!r.tu.empty() && std::find(tus.begin(), tus.end(), r.tu) == tus.end()) {
                tus.push_back(r.tu);
            }
        }
    }
    if (tus.size() <= 1 || report.rows.empty()) {
        report.totals = std::nullopt;
        return;
    }

    std::vector<std::string> comp_order;
    for (const auto& r : report.rows) {
        if (std::find(comp_order.begin(), comp_order.end(), r.compiler) == comp_order.end()) {
            comp_order.push_back(r.compiler);
        }
    }

    std::vector<MatrixTotalRow> totals;
    for (const auto& comp : comp_order) {
        std::vector<std::string> var_labels;
        for (const auto& r : report.rows) {
            if (r.compiler == comp &&
                std::find(var_labels.begin(), var_labels.end(), r.variant) == var_labels.end()) {
                var_labels.push_back(r.variant);
            }
        }
        std::stable_sort(var_labels.begin(), var_labels.end(), [&](const std::string& a, const std::string& b) {
            const int ia = var_order.count(a) ? var_order[a] : 9999;
            const int ib = var_order.count(b) ? var_order[b] : 9999;
            return ia < ib;
        });

        std::optional<std::size_t> base_tot_idx;
        std::set<std::string> base_ok_tus;
        for (const auto& lbl : var_labels) {
            std::vector<const MatrixFullRow*> ok_rows;
            bool has_bad = false;
            for (const auto& r : report.rows) {
                if (r.compiler != comp || r.variant != lbl) continue;
                if (r.ok) ok_rows.push_back(&r);
                else if (r.status != "N/A" && r.status != "ABSENT") has_bad = true;
            }
            MatrixTotalRow t;
            t.compiler = comp;
            t.variant = lbl;
            t.tu_count = static_cast<int>(ok_rows.size());
            t.ok = (!ok_rows.empty() && !has_bad);

            std::set<std::string> cur_ok_tus;
            if (t.ok) {
                double wall_sum = 0.0;
                double max_rss = 0.0;
                int64_t obj_sum = 0, text_sum = 0, strtab_sum = 0, strip_sum = 0;
                std::set<std::string> strip_tools;
                bool all_stripped = true;
                std::vector<std::vector<double>> wall_vecs;
                bool all_have_samples = true;

                for (const auto* r : ok_rows) {
                    cur_ok_tus.insert(r->tu);
                    if (r->wall_s) wall_sum += *r->wall_s;
                    if (r->rss_mb && *r->rss_mb > max_rss) max_rss = *r->rss_mb;
                    if (r->obj_bytes) obj_sum += *r->obj_bytes;
                    if (r->text_bytes) text_sum += *r->text_bytes;
                    if (r->strtab_bytes) strtab_sum += *r->strtab_bytes;
                    if (r->strip_tool.has_value() && r->stripped_obj_bytes.has_value()) {
                        strip_tools.insert(*r->strip_tool);
                        strip_sum += *r->stripped_obj_bytes;
                    } else {
                        all_stripped = false;
                    }
                    auto wv = row_wall_samples(*r);
                    if (wv.empty()) all_have_samples = false;
                    else wall_vecs.push_back(std::move(wv));
                }
                t.wall_s = round_to(wall_sum, 4);
                t.max_rss_mb = round_to(max_rss, 2);
                t.obj_bytes = obj_sum;
                t.text_bytes = text_sum;
                t.strtab_bytes = strtab_sum;
                if (all_stripped && strip_tools.size() == 1) {
                    t.strip_tool = *strip_tools.begin();
                    t.stripped_obj_bytes = strip_sum;
                }
                if (all_have_samples && !wall_vecs.empty()) {
                    std::size_t min_r = wall_vecs[0].size();
                    for (const auto& v : wall_vecs) min_r = std::min(min_r, v.size());
                    std::vector<double> rwt;
                    rwt.reserve(min_r);
                    for (std::size_t i = 0; i < min_r; ++i) {
                        double s = 0.0;
                        for (const auto& v : wall_vecs) s += v[i];
                        rwt.push_back(round_to(s, 4));
                    }
                    t.round_wall_totals_s = std::move(rwt);
                }
            }

            if (!base_tot_idx.has_value()) {
                if (t.ok) {
                    t.delta_wall_pct = 0.0;
                    t.delta_rss_pct = 0.0;
                    t.delta_obj_pct = 0.0;
                    t.delta_text_pct = 0.0;
                    t.delta_strtab_pct = 0.0;
                    if (t.strip_tool.has_value()) t.delta_stripped_obj_pct = 0.0;
                }
                base_ok_tus = cur_ok_tus;
                base_tot_idx = totals.size();
                totals.push_back(std::move(t));
            } else {
                const MatrixTotalRow& base_tot = totals[*base_tot_idx];
                if (t.ok && base_tot.ok) {
                    t.delta_wall_pct = pct_delta(base_tot.wall_s, t.wall_s, 1);
                    t.delta_rss_pct = pct_delta(base_tot.max_rss_mb, t.max_rss_mb, 1);
                    auto opt_d = [](const std::optional<int64_t>& x) -> std::optional<double> {
                        return x ? std::optional<double>(static_cast<double>(*x)) : std::nullopt;
                    };
                    t.delta_obj_pct = pct_delta(opt_d(base_tot.obj_bytes), opt_d(t.obj_bytes), 1);
                    t.delta_text_pct = pct_delta(opt_d(base_tot.text_bytes), opt_d(t.text_bytes), 1);
                    t.delta_strtab_pct = pct_delta(opt_d(base_tot.strtab_bytes), opt_d(t.strtab_bytes), 1);
                    if (t.strip_tool.has_value() && base_tot.strip_tool.has_value() &&
                        *t.strip_tool == *base_tot.strip_tool) {
                        t.delta_stripped_obj_pct =
                            pct_delta(opt_d(base_tot.stripped_obj_bytes), opt_d(t.stripped_obj_bytes), 1);
                    }
                    std::vector<std::string> added, removed;
                    for (const auto& u : cur_ok_tus) if (!base_ok_tus.count(u)) added.push_back(u);
                    for (const auto& u : base_ok_tus) if (!cur_ok_tus.count(u)) removed.push_back(u);
                    if (!added.empty() || !removed.empty()) {
                        t.added_tus = std::move(added);
                        t.removed_tus = std::move(removed);
                    }
                    if (base_tot.round_wall_totals_s && t.round_wall_totals_s) {
                        t.wall_confidence =
                            compact_wall_conf(*base_tot.round_wall_totals_s, *t.round_wall_totals_s);
                    }
                }
                totals.push_back(std::move(t));
            }
        }
    }
    report.totals = std::move(totals);
}

MatrixFullReport merge_matrix_reports(const MatrixFullReport& existing,
                                      const MatrixFullReport& incoming) {
    MatrixFullReport merged = existing;
    merged.schema_version = 1;
    merged.tool = "bssan";
    merged.subcommand = "matrix";
    if (!incoming.suite_kind.empty()) merged.suite_kind = incoming.suite_kind;
    merged.stats_enabled = existing.stats_enabled || incoming.stats_enabled;

    std::map<std::string, std::size_t> v_idx;
    for (std::size_t i = 0; i < merged.variants.size(); ++i) v_idx[merged.variants[i].label] = i;
    for (const auto& iv : incoming.variants) {
        if (auto it = v_idx.find(iv.label); it != v_idx.end()) {
            merged.variants[it->second] = iv;
        } else {
            v_idx[iv.label] = merged.variants.size();
            merged.variants.push_back(iv);
        }
    }
    for (const auto& c : incoming.compilers) {
        if (std::find(merged.compilers.begin(), merged.compilers.end(), c) == merged.compilers.end()) {
            merged.compilers.push_back(c);
        }
    }
    for (const auto& t : incoming.tus) {
        if (std::find(merged.tus.begin(), merged.tus.end(), t) == merged.tus.end()) {
            merged.tus.push_back(t);
        }
    }

    using RKey = std::tuple<std::string, std::string, std::string>;
    std::vector<RKey> keys;
    std::map<RKey, MatrixFullRow> rmap;
    for (const auto& r : merged.rows) {
        RKey k{r.compiler, r.tu, r.variant};
        if (!rmap.count(k)) keys.push_back(k);
        rmap[k] = r;
    }
    for (const auto& r : incoming.rows) {
        RKey k{r.compiler, r.tu, r.variant};
        if (!rmap.count(k)) keys.push_back(k);
        rmap[k] = r;
    }
    merged.rows.clear();
    for (const auto& k : keys) merged.rows.push_back(std::move(rmap[k]));
    if (!incoming.preflight.empty()) merged.preflight = incoming.preflight;

    recompute_matrix_deltas(merged);
    return merged;
}

MatrixFullReport run_matrix_benchmark(
    const MatrixRunOptions& opts,
    const InspectObjectFn& inspect_obj,
    const ParseTraceFileFn& parse_trace,
    const CheckpointFn& on_checkpoint,
    std::string& err) {
    MatrixFullReport report;
    report.generated_at_utc = utc_now_iso();
    report.suite_kind = opts.suite_kind;
    report.stats_enabled = opts.collect_stats;
    report.rounds = std::max(1, opts.rounds);

    if (opts.ref_specs.empty()) {
        err = "specify --refs label=ref,...";
        return report;
    }

    const std::filesystem::path tmp_root =
        std::filesystem::temp_directory_path() /
        ("bssan-matrix-native-" + std::to_string(::getpid()) + "-" + std::to_string(std::time(nullptr)));
    const std::filesystem::path build_tmp = tmp_root / "build";
    const std::filesystem::path suite_tmp = tmp_root / "suites";
    std::filesystem::create_directories(build_tmp);
    std::filesystem::create_directories(suite_tmp);

    struct CleanupGuard {
        std::filesystem::path dir;
        bool keep;
        ~CleanupGuard() {
            if (!keep && !dir.empty()) {
                std::error_code ec;
                std::filesystem::remove_all(dir, ec);
            }
        }
    } guard{tmp_root, opts.keep_tmp};

    // 1. Resolve variants read-only
    std::vector<ResolvedVariant> variants;
    for (std::size_t i = 0; i < opts.ref_specs.size(); ++i) {
        if (!opts.only_variants.empty() && !opts.only_variants.count(opts.ref_specs[i].label)) {
            continue;
        }
        ResolvedVariant rv;
        if (!resolve_variant_readonly(opts.ref_specs[i], i, opts.repo_path, tmp_root,
                                      opts.extra_includes, opts.timeout_s, rv, err)) {
            return report;
        }
        report.variants.push_back({rv.label, rv.spec, rv.rev, rv.backend});
        variants.push_back(std::move(rv));
    }

    if (variants.empty()) {
        err = "No variants selected after applying --only filter";
        return report;
    }

    // 2. Build TU list (generated suites + custom --tu entries)
    struct TuEntry {
        std::string label;
        std::optional<std::filesystem::path> fixed_path;
        std::optional<std::string> ref_template;
    };
    std::vector<TuEntry> tu_entries;
    for (const auto& sname : opts.suites) {
        const std::string src = generate_suite_tu(sname, opts.suite_kind, opts.suite_header);
        const std::filesystem::path p = suite_tmp / ("suite_" + sname + ".cpp");
        std::string werr;
        if (!write_string_to_file(p, src, werr)) {
            err = werr;
            return report;
        }
        tu_entries.push_back({sname, p, std::nullopt});
        report.tus.push_back(sname);
    }
    for (const auto& ct : opts.custom_tus) {
        if (ct.path_template.find("{ref}") != std::string::npos) {
            tu_entries.push_back({ct.label, std::nullopt, ct.path_template});
        } else {
            tu_entries.push_back({ct.label, std::filesystem::path(ct.path_template), std::nullopt});
        }
        report.tus.push_back(ct.label);
    }
    if (tu_entries.empty()) {
        err = "No TUs selected (pass --suite or --tu)";
        return report;
    }

    for (const auto& cs : opts.compiler_specs) report.compilers.push_back(cs.label);

    std::vector<std::string> combined_extra = preset_flags(opts.preset);
    combined_extra.insert(combined_extra.end(), opts.extra_flags.begin(), opts.extra_flags.end());
    combined_extra.insert(combined_extra.end(), opts.tu_flags.begin(), opts.tu_flags.end());

    auto resolve_tu_path = [](const TuEntry& te, const ResolvedVariant& v,
                              std::filesystem::path& out_p) -> std::string {
        if (te.ref_template.has_value()) {
            std::filesystem::path p(replace_all(*te.ref_template, "{ref}", v.root_path.string()));
            if (!std::filesystem::is_regular_file(p)) return "ABSENT";
            std::error_code ec;
            auto canon = std::filesystem::weakly_canonical(p, ec);
            out_p = ec ? p : canon;
            return "OK";
        }
        if (te.fixed_path.has_value()) {
            out_p = *te.fixed_path;
            return "OK";
        }
        return "N/A";
    };

    auto build_inc_def = [&](const std::filesystem::path& tu_p, const ResolvedVariant& v) {
        std::vector<std::string> flags;
        std::error_code ec;
        const auto tu_dir = std::filesystem::weakly_canonical(tu_p.parent_path(), ec);
        flags.push_back("-I" + (ec ? tu_p.parent_path().string() : tu_dir.string()));
        for (const auto& inc : v.include_dirs) {
            if (inc != tu_dir) flags.push_back("-I" + inc.string());
        }
        for (const auto& d : opts.defines) flags.push_back("-D" + d);
        return flags;
    };

    // 3. Fail-fast `-fsyntax-only` preflight
    if (opts.preflight) {
        std::string preflight_comp = opts.compiler_specs[0].bin;
        for (const auto& cs : opts.compiler_specs) {
            if (find_executable(cs.bin).has_value()) {
                preflight_comp = cs.bin;
                if (is_clang_compiler(cs.bin)) break;
            }
        }
        for (const auto& v : variants) {
            std::filesystem::path tp;
            if (resolve_tu_path(tu_entries[0], v, tp) != "OK") continue;
            std::vector<std::string> cmd = {preflight_comp, "-fsyntax-only", "-std=" + opts.std_ver};
            auto idf = build_inc_def(tp, v);
            cmd.insert(cmd.end(), idf.begin(), idf.end());
            cmd.insert(cmd.end(), combined_extra.begin(), combined_extra.end());
            cmd.push_back(tp.string());
            auto proc = run_subprocess_guarded(cmd, std::nullopt, std::nullopt, opts.timeout_s);
            const bool ok = !proc.timed_out && proc.returncode == 0;
            report.preflight.push_back({
                v.label, tu_entries[0].label, preflight_comp, ok, proc.timed_out,
                ok ? "" : first_error_lines(proc.stderr_text),
            });
            if (!ok) report.preflight_failed = true;
        }
        if (report.preflight_failed) {
            return report;
        }
    }

    // 4. Sequential (-j1) interleaved ABBA execution
    const int n_rounds = std::max(1, opts.rounds);
    for (const auto& cs : opts.compiler_specs) {
        for (const auto& te : tu_entries) {
            std::vector<MatrixFullRow> cells(variants.size());
            std::vector<bool> active(variants.size(), false);
            std::vector<std::filesystem::path> tu_paths(variants.size());
            std::vector<std::vector<double>> wall_samples(variants.size());
            std::vector<std::vector<double>> rss_samples(variants.size());

            for (std::size_t vi = 0; vi < variants.size(); ++vi) {
                cells[vi].tu = te.label;
                cells[vi].variant = variants[vi].label;
                cells[vi].compiler = cs.label;
                cells[vi].rounds = n_rounds;
                const std::string st = resolve_tu_path(te, variants[vi], tu_paths[vi]);
                if (st != "OK") {
                    cells[vi].ok = false;
                    cells[vi].status = st;
                    active[vi] = false;
                } else {
                    active[vi] = true;
                }
            }

            for (int r = 0; r < n_rounds; ++r) {
                std::vector<std::size_t> order;
                order.reserve(variants.size());
                if (r % 2 == 0) {
                    for (std::size_t vi = 0; vi < variants.size(); ++vi) order.push_back(vi);
                } else {
                    for (std::size_t vi = variants.size(); vi-- > 0;) order.push_back(vi);
                }

                for (std::size_t vi : order) {
                    if (!active[vi]) continue;
                    const auto& v = variants[vi];
                    const std::string safe = sanitize_filename(te.label + "_" + v.label + "_" + cs.label);
                    const std::filesystem::path obj_p = build_tmp / (safe + ".o");

                    std::vector<std::string> cmd = {cs.bin};
                    cmd.insert(cmd.end(), cs.flags.begin(), cs.flags.end());
                    cmd.push_back("-std=" + opts.std_ver);
                    auto idf = build_inc_def(tu_paths[vi], v);
                    cmd.insert(cmd.end(), idf.begin(), idf.end());
                    cmd.insert(cmd.end(), combined_extra.begin(), combined_extra.end());
                    cmd.push_back("-c");
                    cmd.push_back(tu_paths[vi].string());
                    cmd.push_back("-o");
                    cmd.push_back(obj_p.string());

                    if (opts.progress) {
                        if (n_rounds > 1) {
                            std::cerr << "[bssan matrix] round " << (r + 1) << "/" << n_rounds
                                      << " (ABBA) | " << cs.label << " | " << te.label << " | "
                                      << v.label << "\n";
                        } else {
                            std::cerr << "[bssan matrix] " << cs.label << " | " << te.label << " | "
                                      << v.label << "\n";
                        }
                    }

                    auto res = run_timed_subprocess(cmd, std::nullopt, std::nullopt, opts.timeout_s);
                    if (res.outcome.timed_out || res.outcome.returncode != 0) {
                        cells[vi].ok = false;
                        cells[vi].timed_out = res.outcome.timed_out;
                        cells[vi].status = res.outcome.timed_out ? "TIMEOUT" : "FAIL";
                        cells[vi].error = first_error_lines(res.outcome.stderr_text);
                        cells[vi].wall_s = res.timing.wall_s;
                        cells[vi].user_s = res.timing.user_s;
                        cells[vi].sys_s = res.timing.sys_s;
                        cells[vi].rss_mb = res.timing.rss_mb;
                        active[vi] = false;
                        continue;
                    }

                    cells[vi].ok = true;
                    cells[vi].status = "OK";
                    if (res.timing.wall_s) wall_samples[vi].push_back(*res.timing.wall_s);
                    if (res.timing.rss_mb) rss_samples[vi].push_back(*res.timing.rss_mb);
                    if (r == 0) {
                        cells[vi].user_s = res.timing.user_s;
                        cells[vi].sys_s = res.timing.sys_s;

                        // Deterministic object inspection on round 0 via in-process LLVM
                        if (inspect_obj) {
                            auto raw_obj = inspect_obj(obj_p);
                            if (raw_obj.ok) {
                                auto summ = summarize_object_inspection(raw_obj, 5, false);
                                cells[vi].obj_bytes = summ.obj_bytes;
                                cells[vi].sections = summ.sections;
                                if (auto it = summ.sections.find(".text"); it != summ.sections.end()) {
                                    cells[vi].text_bytes = it->second;
                                }
                                if (auto it = summ.sections.find(".strtab"); it != summ.sections.end()) {
                                    cells[vi].strtab_bytes = it->second;
                                }
                                if (auto it = summ.sections.find(".debug*"); it != summ.sections.end()) {
                                    cells[vi].debug_bytes = it->second;
                                }
                            }
                        }
                        if (opts.strip_tool.has_value() && !opts.strip_tool->empty()) {
                            std::string serr;
                            auto ssz = measure_stripped_size(obj_p, *opts.strip_tool, opts.timeout_s, serr);
                            if (ssz.has_value()) {
                                cells[vi].strip_tool = *opts.strip_tool;
                                cells[vi].stripped_obj_bytes = *ssz;
                            }
                        }

                        // Optional Clang -print-stats + -ftime-trace pass
                        if (opts.collect_stats && is_clang_compiler(cs.bin)) {
                            const std::filesystem::path sobj = build_tmp / (safe + "_stats.o");
                            const std::filesystem::path tr_p = build_tmp / (safe + "_trace.json");
                            std::vector<std::string> scmd = {cs.bin};
                            scmd.insert(scmd.end(), cs.flags.begin(), cs.flags.end());
                            scmd.push_back("-std=" + opts.std_ver);
                            scmd.insert(scmd.end(), idf.begin(), idf.end());
                            scmd.insert(scmd.end(), combined_extra.begin(), combined_extra.end());
                            scmd.push_back("-Xclang");
                            scmd.push_back("-print-stats");
                            scmd.push_back("-ftime-trace=" + tr_p.string());
                            scmd.push_back("-ftime-trace-granularity=" + std::to_string(opts.granularity_us));
                            scmd.push_back("-c");
                            scmd.push_back(tu_paths[vi].string());
                            scmd.push_back("-o");
                            scmd.push_back(sobj.string());
                            auto sp = run_subprocess_guarded(scmd, std::nullopt, std::nullopt, opts.timeout_s);
                            if (!sp.timed_out && sp.returncode == 0) {
                                auto ast = parse_clang_print_stats(sp.stderr_text);
                                cells[vi].ast_alloc_bytes = ast.ast_alloc_bytes;
                                cells[vi].class_tpl_specs = ast.class_tpl_specs;
                                cells[vi].template_spec_types = ast.template_spec_types;
                                cells[vi].subst_tpl_parm_types = ast.subst_tpl_parm_types;
                                cells[vi].max_cfg_blocks = ast.max_cfg_blocks;
                                if (parse_trace && std::filesystem::is_regular_file(tr_p)) {
                                    auto raw_tr = parse_trace(tr_p);
                                    if (raw_tr.ok) {
                                        TraceAnalyzeOptions topts;
                                        topts.top_n = 8;
                                        topts.display_roots = v.include_dirs;
                                        auto tr = analyze_raw_trace(raw_tr, topts);
                                        cells[vi].max_instantiation_depth = tr.max_instantiation_depth;
                                        if (auto it = tr.totals_ms.find("Frontend"); it != tr.totals_ms.end()) {
                                            cells[vi].fe_ms = it->second;
                                        }
                                        if (auto it = tr.totals_ms.find("Backend"); it != tr.totals_ms.end()) {
                                            cells[vi].be_ms = it->second;
                                        }
                                        if (auto it = tr.totals_ms.find("ExecuteCompiler"); it != tr.totals_ms.end()) {
                                            cells[vi].exec_ms = it->second;
                                        }
                                    }
                                }
                            }
                            std::error_code rm_ec;
                            std::filesystem::remove(sobj, rm_ec);
                            std::filesystem::remove(tr_p, rm_ec);
                        }
                    }

                    std::error_code rm_ec;
                    std::filesystem::remove(obj_p, rm_ec);
                }
            }

            // Finalize medians & samples for this (compiler, tu)
            for (std::size_t vi = 0; vi < variants.size(); ++vi) {
                if (cells[vi].ok && !wall_samples[vi].empty()) {
                    const double med_w = round_to(median_vec(wall_samples[vi]), 4);
                    cells[vi].wall_s = med_w;
                    cells[vi].wall_samples_s = wall_samples[vi];
                    if (wall_samples[vi].size() >= 2 && med_w > 0.0) {
                        const auto [mn, mx] = std::minmax_element(
                            wall_samples[vi].begin(), wall_samples[vi].end());
                        cells[vi].wall_spread_pct = round_to(((*mx - *mn) / med_w) * 100.0, 1);
                    }
                    if (!rss_samples[vi].empty()) {
                        cells[vi].rss_mb = round_to(median_vec(rss_samples[vi]), 2);
                        cells[vi].rss_samples_mb = rss_samples[vi];
                    }
                }
                report.rows.push_back(std::move(cells[vi]));
            }

            recompute_matrix_deltas(report);
            if (on_checkpoint) {
                if (opts.existing_report.has_value()) {
                    on_checkpoint(merge_matrix_reports(*opts.existing_report, report));
                } else {
                    on_checkpoint(report);
                }
            }
        }
    }

    if (opts.existing_report.has_value()) {
        return merge_matrix_reports(*opts.existing_report, report);
    }
    recompute_matrix_deltas(report);
    return report;
}

std::string format_matrix_report(const MatrixFullReport& report, bool markdown) {
    std::ostringstream out;
    if (report.preflight_failed) {
        out << "=== BSSan Matrix: PREFLIGHT FAILED ===\n";
        for (const auto& pf : report.preflight) {
            if (!pf.ok) out << "  ! " << pf.variant << " (" << pf.tu << "): " << pf.error << "\n";
        }
        return out.str();
    }

    const std::string base_label = report.variants.empty() ? "" : report.variants[0].label;
    bool has_stripped = false;
    for (const auto& r : report.rows) {
        if (r.stripped_obj_bytes.has_value()) has_stripped = true;
    }

    if (markdown) {
        out << "## BSSan Compile-Time Matrix (rounds=" << report.rounds << ")\n\n"
            << "| Compiler | TU | Variant | Wall | ΔWall | RSS | .o |"
            << (has_stripped ? " Stripped | ΔStrip |" : "") << "\n"
            << "| --- | --- | --- | ---: | ---: | ---: | ---: |"
            << (has_stripped ? " ---: | ---: |" : "") << "\n";
        for (const auto& r : report.rows) {
            if (!r.ok) {
                out << "| `" << r.compiler << "` | `" << r.tu << "` | `" << r.variant << "` | "
                    << r.status << " | - | - | - |" << (has_stripped ? " - | - |" : "") << "\n";
                continue;
            }
            char wb[32], dwb[32], rb[32];
            std::snprintf(wb, sizeof(wb), "%.2fs", r.wall_s.value_or(0.0));
            if (r.variant == base_label) std::snprintf(dwb, sizeof(dwb), "base");
            else if (r.delta_wall_pct) std::snprintf(dwb, sizeof(dwb), "%+.1f%%", *r.delta_wall_pct);
            else std::snprintf(dwb, sizeof(dwb), "-");
            std::snprintf(rb, sizeof(rb), "%.0f MB", r.rss_mb.value_or(0.0));
            out << "| `" << r.compiler << "` | `" << r.tu << "` | `" << r.variant << "` | "
                << wb << " | " << dwb << " | " << rb << " | " << fmt_kb(r.obj_bytes.value_or(0)) << " |";
            if (has_stripped) {
                char dsb[32];
                if (r.variant == base_label) std::snprintf(dsb, sizeof(dsb), "base");
                else if (r.delta_stripped_obj_pct) std::snprintf(dsb, sizeof(dsb), "%+.1f%%", *r.delta_stripped_obj_pct);
                else std::snprintf(dsb, sizeof(dsb), "-");
                out << " " << fmt_kb(r.stripped_obj_bytes.value_or(0)) << " | " << dsb << " |";
            }
            out << "\n";
        }
        out << "\n";
        return out.str();
    }

    out << "=== BSSan Compile-Time Matrix (rounds=" << report.rounds << ") ===\n";
    for (const auto& r : report.rows) {
        if (!r.ok) {
            char line[256];
            std::snprintf(line, sizeof(line), "  %-14s %-14s %-14s [%s]\n",
                          shorten(r.compiler, 14).c_str(), shorten(r.tu, 14).c_str(),
                          shorten(r.variant, 14).c_str(), r.status.c_str());
            out << line;
            continue;
        }
        char dw[16];
        if (r.variant == base_label) std::snprintf(dw, sizeof(dw), "base");
        else if (r.delta_wall_pct) std::snprintf(dw, sizeof(dw), "%+.1f%%", *r.delta_wall_pct);
        else std::snprintf(dw, sizeof(dw), "-");
        char line[256];
        std::snprintf(line, sizeof(line), "  %-14s %-14s %-14s %7.2fs %8s %5.0f MB %9s",
                      shorten(r.compiler, 14).c_str(), shorten(r.tu, 14).c_str(),
                      shorten(r.variant, 14).c_str(), r.wall_s.value_or(0.0), dw,
                      r.rss_mb.value_or(0.0), fmt_kb(r.obj_bytes.value_or(0)).c_str());
        out << line;
        if (has_stripped && r.stripped_obj_bytes.has_value()) {
            char ds[32];
            if (r.variant == base_label) std::snprintf(ds, sizeof(ds), "base");
            else if (r.delta_stripped_obj_pct) std::snprintf(ds, sizeof(ds), "%+.1f%%", *r.delta_stripped_obj_pct);
            else std::snprintf(ds, sizeof(ds), "-");
            out << "  strip=" << fmt_kb(*r.stripped_obj_bytes) << " (" << ds << ")";
        }
        if (r.text_bytes.has_value()) {
            out << "  .text=" << fmt_kb(*r.text_bytes);
        }
        if (r.strtab_bytes.has_value()) {
            out << "  .strtab=" << fmt_kb(*r.strtab_bytes);
        }
        out << "\n";
    }
    if (report.totals.has_value() && !report.totals->empty()) {
        out << "\n[Suite Totals]\n";
        for (const auto& t : *report.totals) {
            if (!t.ok) continue;
            char dw[16];
            if (t.variant == base_label) std::snprintf(dw, sizeof(dw), "base");
            else if (t.delta_wall_pct) std::snprintf(dw, sizeof(dw), "%+.1f%%", *t.delta_wall_pct);
            else std::snprintf(dw, sizeof(dw), "-");
            char line[256];
            std::snprintf(line, sizeof(line), "  %-14s %-14s %3d TUs %7.2fs %8s %5.0f MB %9s",
                          shorten(t.compiler, 14).c_str(), shorten(t.variant, 14).c_str(),
                          t.tu_count, t.wall_s.value_or(0.0), dw,
                          t.max_rss_mb.value_or(0.0), fmt_kb(t.obj_bytes.value_or(0)).c_str());
            out << line;
            if (has_stripped && t.stripped_obj_bytes.has_value()) {
                out << "  strip=" << fmt_kb(*t.stripped_obj_bytes);
                if (t.delta_stripped_obj_pct && t.variant != base_label) {
                    char ds[32];
                    std::snprintf(ds, sizeof(ds), " (%+.1f%%)", *t.delta_stripped_obj_pct);
                    out << ds;
                }
            }
            if (t.text_bytes.has_value()) {
                out << "  .text=" << fmt_kb(*t.text_bytes);
            }
            if (t.strtab_bytes.has_value()) {
                out << "  .strtab=" << fmt_kb(*t.strtab_bytes);
            }
            out << "\n";
        }
    }
    out << "\n";
    return out.str();
}

}  // namespace bssan
