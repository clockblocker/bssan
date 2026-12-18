#include "bssan/io/cdb_json.hpp"

#include "bssan/core/file_io.hpp"
#include "bssan/core/string_utils.hpp"

#include <rfl/DefaultIfMissing.hpp>
#include <rfl/json.hpp>

#include <algorithm>
#include <set>

namespace bssan {

namespace detail_cdb_io {

struct CdbEntry {
    std::string directory;
    std::string file;
    std::optional<std::string> command;
    std::optional<std::vector<std::string>> arguments;
};

std::vector<std::string> split_shell_tokens(std::string_view cmd) {
    std::vector<std::string> out;
    std::string cur;
    bool in_sq = false, in_dq = false, has_tok = false;
    for (std::size_t i = 0; i < cmd.size(); ++i) {
        char c = cmd[i];
        if (in_sq) {
            if (c == '\'') in_sq = false;
            else cur.push_back(c);
        } else if (in_dq) {
            if (c == '"') in_dq = false;
            else if (c == '\\' && i + 1 < cmd.size()) cur.push_back(cmd[++i]);
            else cur.push_back(c);
        } else {
            if (c == '\'') { in_sq = true; has_tok = true; }
            else if (c == '"') { in_dq = true; has_tok = true; }
            else if (c == '\\' && i + 1 < cmd.size()) { cur.push_back(cmd[++i]); has_tok = true; }
            else if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                if (has_tok) {
                    out.push_back(std::move(cur));
                    cur.clear();
                    has_tok = false;
                }
            } else {
                cur.push_back(c);
                has_tok = true;
            }
        }
    }
    if (has_tok) out.push_back(std::move(cur));
    return out;
}

std::string resolve_rel(const std::filesystem::path& dir, const std::string& p) {
    std::filesystem::path fp(p);
    if (!fp.is_absolute()) fp = dir / fp;
    std::error_code ec;
    auto c = std::filesystem::weakly_canonical(fp, ec);
    return ec ? fp.lexically_normal().string() : c.string();
}

void extract_flags_from_tokens(const std::vector<std::string>& toks,
                               const std::filesystem::path& dir,
                               CdbFlags& out,
                               std::set<std::string>& seen_inc,
                               std::set<std::string>& seen_isys,
                               std::set<std::string>& seen_def) {
    for (std::size_t i = 1; i < toks.size(); ++i) {
        const auto& t = toks[i];
        if (t == "-I" && i + 1 < toks.size()) {
            std::string p = resolve_rel(dir, toks[++i]);
            if (seen_inc.insert(p).second) out.includes.push_back(std::move(p));
        } else if (t.starts_with("-I") && t.size() > 2) {
            std::string p = resolve_rel(dir, t.substr(2));
            if (seen_inc.insert(p).second) out.includes.push_back(std::move(p));
        } else if (t == "-isystem" && i + 1 < toks.size()) {
            std::string p = resolve_rel(dir, toks[++i]);
            if (seen_isys.insert(p).second) out.isystems.push_back(std::move(p));
        } else if (t == "-D" && i + 1 < toks.size()) {
            std::string d = toks[++i];
            if (seen_def.insert(d).second) out.defines.push_back(std::move(d));
        } else if (t.starts_with("-D") && t.size() > 2) {
            std::string d = t.substr(2);
            if (seen_def.insert(d).second) out.defines.push_back(std::move(d));
        } else if (t.starts_with("-std=") && !out.std_ver.has_value()) {
            out.std_ver = t.substr(5);
        } else if (t == "-o" || t == "-MF" || t == "-MT" || t == "-MQ" ||
                   t == "-include-pch" || t == "-Xclang") {
            if (i + 1 < toks.size()) ++i;  // skip output/pch/driver-specific pair
        }
    }
}

}  // namespace detail_cdb_io

bool load_cdb_flags(const std::filesystem::path& cdb_or_build_dir,
                    const std::optional<std::filesystem::path>& target_file,
                    CdbFlags& out,
                    std::string& err) {
    out = CdbFlags{};
    std::filesystem::path cdb_path = cdb_or_build_dir;
    if (std::filesystem::is_directory(cdb_path)) {
        cdb_path /= "compile_commands.json";
    }
    if (!std::filesystem::is_regular_file(cdb_path)) {
        err = "compile_commands.json not found at " + cdb_path.string();
        return false;
    }

    std::string raw;
    if (!read_file_to_string(cdb_path, raw, err)) return false;

    auto parsed = rfl::json::read<std::vector<detail_cdb_io::CdbEntry>, rfl::DefaultIfMissing>(raw);
    if (!parsed) {
        err = "failed to parse " + cdb_path.string() + ": " + parsed.error().what();
        return false;
    }

    std::string target_canon;
    if (target_file.has_value()) {
        std::error_code ec;
        auto c = std::filesystem::weakly_canonical(*target_file, ec);
        target_canon = ec ? target_file->lexically_normal().string() : c.string();
    }

    std::set<std::string> seen_inc, seen_isys, seen_def;
    bool matched_exact = false;

    if (!target_canon.empty()) {
        for (const auto& e : *parsed) {
            std::filesystem::path dir(e.directory);
            std::string ef = detail_cdb_io::resolve_rel(dir, e.file);
            if (ef == target_canon) {
                auto toks = e.arguments.has_value()
                                ? *e.arguments
                                : detail_cdb_io::split_shell_tokens(e.command.value_or(""));
                detail_cdb_io::extract_flags_from_tokens(toks, dir, out, seen_inc, seen_isys, seen_def);
                matched_exact = true;
                break;
            }
        }
    }

    if (!matched_exact) {
        for (const auto& e : *parsed) {
            std::filesystem::path dir(e.directory);
            auto toks = e.arguments.has_value()
                            ? *e.arguments
                            : detail_cdb_io::split_shell_tokens(e.command.value_or(""));
            detail_cdb_io::extract_flags_from_tokens(toks, dir, out, seen_inc, seen_isys, seen_def);
        }
    }
    return true;
}

}  // namespace bssan
