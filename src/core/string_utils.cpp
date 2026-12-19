#include "bssan/core/string_utils.hpp"

#include <cctype>
#include <cmath>
#include <cstdio>

namespace bssan {

namespace {

bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

}  // namespace

std::string_view trim_sv(std::string_view s) {
    std::size_t start = 0;
    while (start < s.size() && is_space(s[start])) ++start;
    std::size_t end = s.size();
    while (end > start && is_space(s[end - 1])) --end;
    return s.substr(start, end - start);
}

std::string trim(std::string_view s) { return std::string(trim_sv(s)); }

std::string ltrim(std::string_view s) {
    std::size_t start = 0;
    while (start < s.size() && is_space(s[start])) ++start;
    return std::string(s.substr(start));
}

std::string rtrim(std::string_view s) {
    std::size_t end = s.size();
    while (end > 0 && is_space(s[end - 1])) --end;
    return std::string(s.substr(0, end));
}

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

std::string strip_template_args(std::string_view demangled) {
    std::string out;
    out.reserve(demangled.size());
    int angle = 0;
    int paren = 0;
    for (char ch : demangled) {
        if (ch == '<') {
            if (angle == 0 && paren == 0) out.append("<...>");
            ++angle;
        } else if (ch == '>') {
            if (angle > 0) --angle;
        } else if (ch == '(') {
            if (angle == 0 && paren == 0) out.append("(...)");
            ++paren;
        } else if (ch == ')') {
            if (paren > 0) --paren;
        } else if (angle == 0 && paren == 0) {
            out.push_back(ch);
        }
    }
    return trim(out);
}

std::string shorten(std::string_view s, std::size_t max_len) {
    if (s.size() <= max_len) return std::string(s);
    if (max_len <= 3) return std::string(s.substr(0, max_len));
    std::string out;
    out.reserve(max_len);
    out.append(s.substr(0, max_len - 3));
    out.append("...");
    return out;
}

double round_to(double value, int decimals) {
    if (!std::isfinite(value)) return value;
    static constexpr double kPow10[] = {
        1.0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9
    };
    const double scale =
        (decimals >= 0 && decimals < 10) ? kPow10[decimals] : std::pow(10.0, decimals);
    double r = std::nearbyint(value * scale) / scale;
    if (r == 0.0) r = 0.0;  // canonicalize -0.0 -> +0.0
    return r;
}

double us_to_ms(double us) {
    const double ms = us / 1000.0;
    const double rounded = round_to(ms, 2);
    if (rounded == 0.0 && ms > 0.0) {
        const double r6 = round_to(ms, 6);
        return r6 > 0.0 ? r6 : ms;
    }
    return rounded;
}

std::optional<double> pct_delta(std::optional<double> before,
                                std::optional<double> after,
                                int decimals) {
    if (!before.has_value() || !after.has_value() || *before == 0.0) {
        return std::nullopt;
    }
    return round_to(((*after - *before) / *before) * 100.0, decimals);
}

std::string fmt_int(int64_t n) {
    const bool neg = n < 0;
    uint64_t u = neg ? static_cast<uint64_t>(-(n + 1)) + 1ULL : static_cast<uint64_t>(n);
    std::string digits = std::to_string(u);
    std::string out;
    out.reserve(digits.size() + digits.size() / 3 + 1);
    if (neg) out.push_back('-');
    const std::size_t len = digits.size();
    for (std::size_t i = 0; i < len; ++i) {
        if (i > 0 && (len - i) % 3 == 0) out.push_back(',');
        out.push_back(digits[i]);
    }
    return out;
}

std::string fmt_kb(int64_t bytes) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.1f KB", static_cast<double>(bytes) / 1024.0);
    return buf;
}

std::string fmt_mb(int64_t bytes) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.1f MB", static_cast<double>(bytes) / (1024.0 * 1024.0));
    return buf;
}

std::string fmt_ms(double ms) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.1f ms", ms);
    return buf;
}

std::string fmt_signed_bytes(int64_t delta) {
    const char* sign = delta > 0 ? "+" : (delta < 0 ? "-" : "");
    const uint64_t abs_v =
        delta < 0 ? static_cast<uint64_t>(-(delta + 1)) + 1ULL : static_cast<uint64_t>(delta);
    char buf[64];
    if (abs_v >= 1024) {
        std::snprintf(buf, sizeof(buf), "%s%.1f KB", sign, static_cast<double>(abs_v) / 1024.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%s%llu B", sign, static_cast<unsigned long long>(abs_v));
    }
    return buf;
}

std::string bucket_elf_section_name(std::string_view name) {
    auto has_prefix = [&](std::string_view p) {
        return name == p || (name.size() > p.size() && name.starts_with(p) && name[p.size()] == '.');
    };
    if (has_prefix(".text")) return ".text";
    if (has_prefix(".rodata")) return ".rodata";
    if (has_prefix(".data.rel.ro")) return ".data.rel.ro";
    if (has_prefix(".data")) return ".data";
    if (has_prefix(".bss")) return ".bss";
    if (has_prefix(".tdata")) return ".tdata";
    if (has_prefix(".tbss")) return ".tbss";
    if (name.starts_with(".debug") || name.starts_with(".zdebug")) return ".debug";
    if (has_prefix(".gcc_except_table")) return ".gcc_except_table";
    if (has_prefix(".plt")) return ".plt";
    if (name == ".strtab" || name == ".symtab" || name == ".eh_frame" ||
        name == ".eh_frame_hdr" || name == ".rela.dyn" || name == ".rel.dyn" ||
        name == ".rela.plt" || name == ".rel.plt" || name == ".dynstr" ||
        name == ".dynsym" || name == ".got" || name == ".got.plt" ||
        name == ".init" || name == ".fini" || name == ".init_array" ||
        name == ".fini_array") {
        return std::string(name);
    }
    return {};
}

}  // namespace bssan
