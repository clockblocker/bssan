#include "bssan/analysis/trace_analyzer.hpp"

#include "bssan/core/string_utils.hpp"

#include <charconv>

namespace bssan {

namespace {

bool parse_leading_int64(std::string_view s, int64_t& out, std::size_t* consumed = nullptr) {
    if (s.empty()) return false;
    int64_t val = 0;
    const char* begin = s.data();
    const char* end = s.data() + s.size();
    auto [ptr, ec] = std::from_chars(begin, end, val);
    if (ec != std::errc{} || ptr == begin) return false;
    out = val;
    if (consumed) *consumed = static_cast<std::size_t>(ptr - begin);
    return true;
}

}  // namespace

AstStats parse_clang_print_stats(std::string_view stderr_text) {
    AstStats stats;
    std::string section;

    std::size_t pos = 0;
    while (pos < stderr_text.size()) {
        std::size_t nl = stderr_text.find('\n', pos);
        if (nl == std::string_view::npos) nl = stderr_text.size();
        std::string_view line = trim_sv(stderr_text.substr(pos, nl - pos));
        pos = nl + 1;
        if (line.empty()) continue;

        if (line.starts_with("*** ") && line.ends_with(":")) {
            section = std::string(line.substr(4, line.size() - 5));
            continue;
        }

        if (section == "AST Context Stats") {
            int64_t n = 0;
            std::size_t c = 0;
            if (line.starts_with("Total bytes = ")) {
                if (parse_leading_int64(line.substr(14), n)) {
                    stats.ast_used_bytes = n;
                    stats.populated = true;
                }
            } else if (parse_leading_int64(line, n, &c)) {
                std::string_view rest = trim_sv(line.substr(c));
                if (rest.starts_with("TemplateSpecialization types,")) {
                    stats.template_spec_types = n;
                    stats.populated = true;
                } else if (rest.starts_with("SubstTemplateTypeParm types,")) {
                    stats.subst_tpl_parm_types = n;
                    stats.populated = true;
                }
            }
        } else if (section == "PCH/Modules Loaded") {
            if (line.starts_with("Bytes allocated:")) {
                int64_t n = 0;
                if (parse_leading_int64(trim_sv(line.substr(16)), n)) {
                    stats.ast_alloc_bytes = n;
                    stats.populated = true;
                }
            }
        } else if (section == "Decl Stats") {
            int64_t n = 0;
            std::size_t c = 0;
            if (parse_leading_int64(line, n, &c)) {
                std::string_view rest = trim_sv(line.substr(c));
                if (rest == "decls total.") {
                    stats.decls_total = n;
                    stats.populated = true;
                } else if (rest.starts_with("ClassTemplateSpecialization decls,")) {
                    stats.class_tpl_specs = n;
                    stats.populated = true;
                }
            }
        } else if (section == "Stmt/Expr Stats") {
            int64_t n = 0;
            std::size_t c = 0;
            if (parse_leading_int64(line, n, &c)) {
                std::string_view rest = trim_sv(line.substr(c));
                if (rest == "stmts/exprs total.") {
                    stats.stmts_total = n;
                    stats.populated = true;
                }
            }
        } else if (section == "Analysis Based Warnings Stats") {
            int64_t n = 0;
            std::size_t c = 0;
            if (parse_leading_int64(line, n, &c)) {
                std::string_view rest = trim_sv(line.substr(c));
                if (rest.starts_with("max CFG blocks per function")) {
                    stats.max_cfg_blocks = n;
                    stats.populated = true;
                }
            }
        } else if (section == "Preprocessor Stats") {
            if (line.find("obj/fn/builtin macros expanded") != std::string_view::npos) {
                int64_t a = 0, b = 0, c_val = 0;
                std::size_t n1 = 0, n2 = 0;
                if (parse_leading_int64(line, a, &n1) && n1 < line.size() && line[n1] == '/') {
                    auto r1 = line.substr(n1 + 1);
                    if (parse_leading_int64(r1, b, &n2) && n2 < r1.size() && r1[n2] == '/') {
                        auto r2 = r1.substr(n2 + 1);
                        if (parse_leading_int64(r2, c_val)) {
                            stats.pp_macros_expanded = a + b + c_val;
                            stats.populated = true;
                        }
                    }
                }
            }
        } else if (section == "HeaderSearch Stats") {
            int64_t n = 0;
            std::size_t c = 0;
            if (parse_leading_int64(line, n, &c)) {
                std::string_view rest = trim_sv(line.substr(c));
                if (rest == "files tracked.") {
                    stats.headers_tracked = n;
                    stats.populated = true;
                }
            }
        } else if (section == "Identifier Table Stats") {
            if (line.starts_with("# Identifiers:")) {
                int64_t n = 0;
                if (parse_leading_int64(trim_sv(line.substr(14)), n)) {
                    stats.unique_identifiers = n;
                    stats.populated = true;
                }
            }
        }
    }
    return stats;
}

}  // namespace bssan
