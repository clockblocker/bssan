#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace bssan {

std::string_view trim_sv(std::string_view s);
std::string trim(std::string_view s);
std::string ltrim(std::string_view s);
std::string rtrim(std::string_view s);

std::string to_lower_ascii(std::string_view s);

// Collapse nested <...> and (...) to group template symbol families.
// Exact port of Python bssan.trace.strip_template_args.
std::string strip_template_args(std::string_view demangled);

std::string shorten(std::string_view s, std::size_t max_len = 88);

// IEEE round-half-to-even matching Python's built-in round(x, decimals), avoiding -0.0.
double round_to(double value, int decimals);

// Matches Python trace.py `_us_to_ms`.
double us_to_ms(double us);

// Matches Python trace.py `_pct_delta`.
std::optional<double> pct_delta(std::optional<double> before, std::optional<double> after, int decimals = 1);

// Formatting helpers for terminal / Markdown reports.
std::string fmt_int(int64_t n);
std::string fmt_kb(int64_t bytes);
std::string fmt_mb(int64_t bytes);
std::string fmt_ms(double ms);
std::string fmt_signed_bytes(int64_t delta);

// Normalize ELF section names into tracked summary buckets (e.g. ".text.foo" -> ".text",
// ".data.rel.ro.local" -> ".data.rel.ro", ".rela.dyn" -> ".rela.dyn"). Returns empty string
// for untracked sections.
std::string bucket_elf_section_name(std::string_view name);

}  // namespace bssan
