#include "bssan/analysis/identity.hpp"

#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <cctype>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace bssan {

namespace {

bool is_word_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

bool is_digit(char c) {
    return c >= '0' && c <= '9';
}

bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

bool is_placeholder(std::string_view s) {
    return s.empty() || s == "<...>" || s == "(...)";
}

bool starts_with_special_prefix(std::string_view s) {
    static constexpr std::string_view kPrefixes[] = {
        "vtable for ",
        "VTT for ",
        "typeinfo for ",
        "typeinfo name for ",
        "guard variable for ",
        "construction vtable for ",
        "non-virtual thunk to ",
        "virtual thunk to ",
        "covariant return thunk to ",
        "reference temporary for ",
        "transaction clone for ",
        "TLS init function for ",
        "TLS wrapper function for ",
        "global constructors keyed to ",
        "global destructors keyed to ",
        "local static guard for ",
    };
    for (std::string_view p : kPrefixes) {
        if (s.starts_with(p)) return true;
    }
    return false;
}

struct ClosureMatch {
    std::size_t pos = std::string_view::npos;
    bool is_frontend_closure = false;
};

// Hand-written equivalent of identity.py `_CLOSURE_MARKER_RE`:
//   ::(?:'lambda\d*'|\{lambda[^}]*\}|<lambda_\d+>|\((?:\.\.\.|lambda[^)]*|unnamed[^)]*)\)::operator\()
ClosureMatch find_closure_marker(std::string_view s) {
    std::size_t pos = 0;
    while (pos + 2 < s.size()) {
        std::size_t col = s.find("::", pos);
        if (col == std::string_view::npos) break;
        const std::size_t p = col + 2;
        if (p >= s.size()) break;

        // 1. 'lambda\d*'
        if (s.substr(p).starts_with("'lambda")) {
            std::size_t i = p + 7;
            while (i < s.size() && is_digit(s[i])) ++i;
            if (i < s.size() && s[i] == '\'') {
                return {col, false};
            }
        }
        // 2. {lambda[^}]*}
        if (s.substr(p).starts_with("{lambda")) {
            std::size_t close = s.find('}', p + 7);
            if (close != std::string_view::npos) {
                return {col, false};
            }
        }
        // 3. <lambda_\d+>
        if (s.substr(p).starts_with("<lambda_")) {
            std::size_t i = p + 8;
            std::size_t dstart = i;
            while (i < s.size() && is_digit(s[i])) ++i;
            if (i > dstart && i < s.size() && s[i] == '>') {
                return {col, false};
            }
        }
        // 4. \((?:\.\.\.|lambda[^)]*|unnamed[^)]*)\)::operator\(
        if (s[p] == '(') {
            std::size_t close = s.find(')', p + 1);
            if (close != std::string_view::npos) {
                std::string_view inner = s.substr(p + 1, close - (p + 1));
                const bool inner_ok =
                    (inner == "...") || inner.starts_with("lambda") || inner.starts_with("unnamed");
                if (inner_ok && s.substr(close + 1).starts_with("::operator(")) {
                    return {col, true};
                }
            }
        }
        pos = col + 2;
    }
    return {};
}

// Replace \bstd::(?:__cxx11|__1):: with std::
std::string strip_inline_std_ns(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    std::size_t i = 0;
    while (i < s.size()) {
        const bool boundary = (i == 0) || !is_word_char(s[i - 1]);
        if (boundary && s.substr(i).starts_with("std::__cxx11::")) {
            out.append("std::");
            i += 14;
            continue;
        }
        if (boundary && s.substr(i).starts_with("std::__1::")) {
            out.append("std::");
            i += 10;
            continue;
        }
        out.push_back(s[i++]);
    }
    return out;
}

// Replace ((?:^|::)operator)\s*\(\) with \1(...)
std::string normalize_operator_call_empty(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 6);
    std::size_t i = 0;
    while (i < s.size()) {
        if (s.substr(i).starts_with("operator")) {
            const bool at_start = (i == 0);
            const bool after_scope = (i >= 2 && s[i - 2] == ':' && s[i - 1] == ':');
            if (at_start || after_scope) {
                std::size_t j = i + 8;
                while (j < s.size() && is_space(s[j])) ++j;
                if (j + 1 < s.size() && s[j] == '(' && s[j + 1] == ')') {
                    out.append("operator(...)");
                    i = j + 2;
                    continue;
                }
            }
        }
        out.push_back(s[i++]);
    }
    return out;
}

bool ends_with_operator(std::string_view s) {
    if (s == "operator") return true;
    return s.ends_with("::operator");
}

// Strip trailing `\s+noexcept(?:\([^)]*\))?$`
std::string strip_trailing_noexcept(std::string_view s) {
    std::string_view cur = s;
    // Check optional `(...)` at end
    std::size_t kw_end = cur.size();
    if (!cur.empty() && cur.back() == ')') {
        std::size_t open = cur.rfind('(');
        if (open != std::string_view::npos) {
            // Ensure no ')' inside `(...)` (matching [^)]*)
            if (cur.find(')', open + 1) == cur.size() - 1) {
                kw_end = open;
            }
        }
    }
    std::string_view before_paren = cur.substr(0, kw_end);
    if (before_paren.ends_with("noexcept")) {
        std::size_t kw_start = kw_end - 8;
        if (kw_start > 0 && is_space(cur[kw_start - 1])) {
            while (kw_start > 0 && is_space(cur[kw_start - 1])) --kw_start;
            return std::string(cur.substr(0, kw_start));
        }
    }
    return std::string(s);
}

// Strip trailing `(?:\s+(?:const|volatile|restrict|__restrict|override|final))+$`
std::string strip_trailing_cv(std::string_view s) {
    static constexpr std::string_view kQuals[] = {
        "const", "volatile", "restrict", "__restrict", "override", "final"
    };
    std::string_view cur = s;
    for (;;) {
        bool stripped = false;
        for (std::string_view q : kQuals) {
            if (cur.size() > q.size() && cur.ends_with(q)) {
                std::size_t pre = cur.size() - q.size();
                if (is_space(cur[pre - 1])) {
                    while (pre > 0 && is_space(cur[pre - 1])) --pre;
                    cur = cur.substr(0, pre);
                    stripped = true;
                    break;
                }
            }
        }
        if (!stripped) break;
    }
    return std::string(cur);
}

// Strip trailing `\s*&&?$` unless ending with operator& or operator&&
std::string strip_trailing_ref(std::string_view s) {
    if (s.ends_with("operator&") || s.ends_with("operator&&")) {
        return std::string(s);
    }
    std::size_t end = s.size();
    if (end >= 2 && s[end - 1] == '&' && s[end - 2] == '&') {
        end -= 2;
    } else if (end >= 1 && s[end - 1] == '&') {
        end -= 1;
    } else {
        return std::string(s);
    }
    while (end > 0 && is_space(s[end - 1])) --end;
    return std::string(s.substr(0, end));
}

std::string strip_trailing_qualifiers(std::string_view text) {
    std::string s = trim(text);
    for (;;) {
        std::string prev = s;
        s = trim(strip_trailing_noexcept(s));
        s = trim(strip_trailing_cv(s));
        s = trim(strip_trailing_ref(s));
        if (s == prev) break;
    }
    return s;
}

std::pair<std::string, bool> strip_one_trailing_paren_group(std::string_view text) {
    std::string s = trim(text);
    if (s.empty() || s.back() != ')') return {s, false};

    int depth = 0;
    std::size_t open_idx = std::string::npos;
    for (std::size_t idx = s.size(); idx-- > 0;) {
        if (s[idx] == ')') {
            ++depth;
        } else if (s[idx] == '(') {
            --depth;
            if (depth == 0) {
                open_idx = idx;
                break;
            }
        }
    }
    if (open_idx == std::string::npos || open_idx == 0) return {s, false};
    std::string prefix = rtrim(std::string_view(s).substr(0, open_idx));
    if (ends_with_operator(prefix)) return {s, false};
    return {prefix, true};
}

std::vector<std::string> split_top_level_tokens(std::string_view text) {
    std::vector<std::string> tokens;
    std::string cur;
    int angle = 0, paren = 0, bracket = 0, brace = 0;
    for (char ch : text) {
        if (ch == '(') ++paren;
        else if (ch == ')' && paren > 0) --paren;
        else if (ch == '[') ++bracket;
        else if (ch == ']' && bracket > 0) --bracket;
        else if (ch == '{') ++brace;
        else if (ch == '}' && brace > 0) --brace;
        else if (paren == 0 && bracket == 0 && brace == 0) {
            if (ch == '<') ++angle;
            else if (ch == '>' && angle > 0) --angle;
        }
        if (is_space(ch) && angle == 0 && paren == 0 && bracket == 0 && brace == 0) {
            if (!cur.empty()) {
                tokens.push_back(std::move(cur));
                cur.clear();
            }
        } else {
            cur.push_back(ch);
        }
    }
    if (!cur.empty()) tokens.push_back(std::move(cur));
    return tokens;
}

// Equivalent of re.sub(r"\bconst (\w+)(?=[&*,)])", r"\1 const", spelling)
std::string normalize_west_const(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    std::size_t i = 0;
    while (i < s.size()) {
        const bool boundary = (i == 0) || !is_word_char(s[i - 1]);
        if (boundary && s.substr(i).starts_with("const ")) {
            std::size_t wstart = i + 6;
            std::size_t wend = wstart;
            while (wend < s.size() && is_word_char(s[wend])) ++wend;
            if (wend > wstart && wend < s.size()) {
                const char next = s[wend];
                if (next == '&' || next == '*' || next == ',' || next == ')') {
                    out.append(s.substr(wstart, wend - wstart));
                    out.append(" const");
                    i = wend;
                    continue;
                }
            }
        }
        out.push_back(s[i++]);
    }
    return out;
}

bool is_normalizable(std::string_view name) {
    std::string_view s = trim_sv(name);
    return !s.empty() && !is_placeholder(s);
}

std::string match_key(std::string_view name) {
    if (is_closure_family(name)) return std::string(name);
    return normalize_family_name(name);
}

bool compatible_signatures(std::string_view key, const std::vector<std::string>& names) {
    std::set<std::string> signatures;
    for (const auto& name : names) {
        std::string spelling = normalize_operator_call_empty(name);
        spelling = strip_inline_std_ns(spelling);
        if (spelling == key) continue;
        if (spelling.starts_with("auto ")) {
            std::size_t arrow = spelling.find(" -> ");
            if (arrow != std::string::npos) {
                std::string fn = spelling.substr(5, arrow - 5);
                std::string ret = spelling.substr(arrow + 4);
                spelling = ret + " " + fn;
            }
        }
        spelling = strip_trailing_noexcept(spelling);
        spelling = normalize_west_const(spelling);
        signatures.insert(std::move(spelling));
    }
    if (signatures.size() < 2) return true;
    if (signatures.size() == 2) {
        auto it = signatures.begin();
        std::string a = *it++;
        std::string b = *it;
        if (a.size() > b.size()) std::swap(a, b);
        std::string prefix = std::string(key) + "(";
        std::string suffix = " " + a;
        return a.starts_with(prefix) && b.ends_with(suffix);
    }
    return false;
}

std::optional<std::string> resolve_closure_parent(
    std::string_view name,
    const std::map<std::string, std::vector<FrontendIdentity>>& fe_by_norm) {
    const ClosureMatch m = find_closure_marker(name);
    if (m.pos == std::string_view::npos) return std::nullopt;
    std::string prefix = trim(name.substr(0, m.pos));
    if (prefix.empty()) return std::nullopt;

    const bool had_paren_prefix = !prefix.empty() && prefix.back() == ')';
    const std::string norm_prefix = normalize_family_name(prefix, !m.is_frontend_closure);
    if (!is_normalizable(norm_prefix)) return std::nullopt;

    std::vector<FrontendIdentity> direct;
    if (auto it = fe_by_norm.find(norm_prefix); it != fe_by_norm.end()) {
        direct = it->second;
    }

    std::vector<FrontendIdentity> templated;
    if (had_paren_prefix && !norm_prefix.ends_with("<...>")) {
        if (auto it = fe_by_norm.find(norm_prefix + "<...>"); it != fe_by_norm.end()) {
            templated = it->second;
        }
    }

    std::vector<FrontendIdentity> candidates;
    if (m.is_frontend_closure) {
        candidates = direct;
        for (const auto& t : templated) {
            if (std::find(candidates.begin(), candidates.end(), t) == candidates.end()) {
                candidates.push_back(t);
            }
        }
    } else {
        candidates = !direct.empty() ? direct : templated;
    }

    if (candidates.size() != 1) return std::nullopt;
    const std::string& parent_name = candidates[0].second;
    if (parent_name == name) return std::nullopt;
    return parent_name;
}

}  // namespace

bool is_closure_family(std::string_view name) {
    return find_closure_marker(name).pos != std::string_view::npos;
}

std::string normalize_family_name(std::string_view name,
                                  std::optional<bool> allow_return_type) {
    std::string s = trim(name);
    if (s.empty() || is_placeholder(s) || s.starts_with(".") || s.starts_with("DW.")) {
        return s;
    }
    if (starts_with_special_prefix(s)) {
        return s;
    }

    if (auto arrow = s.find(" -> "); arrow != std::string::npos) {
        s = s.substr(0, arrow);
    }
    s = strip_trailing_qualifiers(s);
    auto [stripped, had_params] = strip_one_trailing_paren_group(s);
    s = normalize_operator_call_empty(stripped);

    const bool strip_ret = allow_return_type.has_value() ? *allow_return_type : had_params;
    if (strip_ret) {
        auto tokens = split_top_level_tokens(s);
        if (!tokens.empty()) {
            std::optional<std::size_t> op_idx;
            for (std::size_t idx = 0; idx < tokens.size(); ++idx) {
                const auto& tok = tokens[idx];
                if (tok == "operator" || tok.ends_with("::operator") ||
                    tok == "operator\"\"" || tok.ends_with("::operator\"\"")) {
                    op_idx = idx;
                    break;
                }
            }
            if (op_idx.has_value()) {
                std::string core;
                for (std::size_t i = *op_idx; i < tokens.size(); ++i) {
                    if (i > *op_idx) core.push_back(' ');
                    core.append(tokens[i]);
                }
                s = normalize_operator_call_empty(core);
            } else {
                std::string_view last = tokens.back();
                while (!last.empty() && (last.front() == '*' || last.front() == '&')) {
                    last.remove_prefix(1);
                }
                s = std::string(last);
            }
        }
    }

    return strip_inline_std_ns(s);
}

std::vector<FamilyMatchGroup> match_families(
    const std::set<FrontendIdentity>& frontend,
    const std::set<std::string>& optimizer,
    const std::set<std::string>& elf) {
    std::map<std::string, std::vector<FrontendIdentity>> front;
    std::map<std::string, std::vector<std::string>> opt;
    std::map<std::string, std::vector<std::string>> symbols;

    std::set<std::string> all_keys;
    for (const auto& id : frontend) {
        std::string k = match_key(id.second);
        all_keys.insert(k);
        front[std::move(k)].push_back(id);
    }
    for (const auto& nm : optimizer) {
        std::string k = match_key(nm);
        all_keys.insert(k);
        opt[std::move(k)].push_back(nm);
    }
    for (const auto& nm : elf) {
        std::string k = match_key(nm);
        all_keys.insert(k);
        symbols[std::move(k)].push_back(nm);
    }

    std::vector<FamilyMatchGroup> groups;

    auto add = [&](std::optional<FrontendIdentity> fe,
                   std::optional<std::string> opt_name,
                   std::optional<std::string> sym_name,
                   bool ambiguous = false) {
        std::vector<std::string> names;
        if (fe.has_value() && !fe->second.empty()) names.push_back(fe->second);
        if (opt_name.has_value() && !opt_name->empty()) names.push_back(*opt_name);
        if (sym_name.has_value() && !sym_name->empty()) names.push_back(*sym_name);

        std::string match_str;
        if (ambiguous) {
            match_str = "ambiguous";
        } else if (names.size() <= 1) {
            match_str = "unmatched";
        } else {
            std::set<std::string> uniq(names.begin(), names.end());
            match_str = (uniq.size() == 1) ? "exact" : "normalized";
        }

        FamilyMatchGroup grp;
        grp.frontend = std::move(fe);
        grp.optimizer = std::move(opt_name);
        grp.elf = std::move(sym_name);
        grp.match = std::move(match_str);
        if (!names.empty()) {
            grp.related_to = resolve_closure_parent(names[0], front);
        }
        groups.push_back(std::move(grp));
    };

    const std::vector<FrontendIdentity> empty_fe;
    const std::vector<std::string> empty_vec;

    for (const auto& key : all_keys) {
        const auto& fe = front.count(key) ? front.at(key) : empty_fe;
        const auto& opts = opt.count(key) ? opt.at(key) : empty_vec;
        const auto& syms = symbols.count(key) ? symbols.at(key) : empty_vec;

        if (opts.empty() && syms.empty()) {
            for (const auto& id : fe) add(id, std::nullopt, std::nullopt);
            continue;
        }

        std::vector<std::pair<std::optional<std::string>, std::optional<std::string>>> backend;
        std::vector<std::string> backend_names;
        backend_names.insert(backend_names.end(), opts.begin(), opts.end());
        backend_names.insert(backend_names.end(), syms.begin(), syms.end());

        if (opts.size() <= 1 && syms.size() <= 1 && compatible_signatures(key, backend_names)) {
            backend.emplace_back(
                opts.empty() ? std::nullopt : std::optional<std::string>(opts[0]),
                syms.empty() ? std::nullopt : std::optional<std::string>(syms[0]));
        } else {
            std::set<std::string> union_names(opts.begin(), opts.end());
            union_names.insert(syms.begin(), syms.end());
            for (const auto& nm : union_names) {
                backend.emplace_back(
                    optimizer.count(nm) ? std::optional<std::string>(nm) : std::nullopt,
                    elf.count(nm) ? std::optional<std::string>(nm) : std::nullopt);
            }
        }

        std::vector<std::string> all_names;
        if (!fe.empty()) all_names.push_back(fe[0].second);
        all_names.insert(all_names.end(), opts.begin(), opts.end());
        all_names.insert(all_names.end(), syms.begin(), syms.end());

        if (fe.size() == 1 && backend.size() == 1 && compatible_signatures(key, all_names)) {
            add(fe[0], backend[0].first, backend[0].second, false);
            continue;
        }

        for (const auto& id : fe) {
            add(id, std::nullopt, std::nullopt, !backend.empty());
        }
        for (const auto& [opt_name, sym_name] : backend) {
            const bool amb = !fe.empty() ||
                             (!opts.empty() && !syms.empty() && !(opt_name.has_value() && sym_name.has_value()));
            add(std::nullopt, opt_name, sym_name, amb);
        }
    }

    return groups;
}

}  // namespace bssan
