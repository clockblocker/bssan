#include "bssan/io/object_json.hpp"

#include <rfl/json.hpp>

namespace bssan {

namespace detail_obj_io {

struct WireObjectInspectionSummary {
    int64_t obj_bytes = 0;
    std::map<std::string, int64_t> sections;
    int64_t defined_symbols = 0;
    int64_t total_mangled_name_bytes = 0;
    int64_t max_mangled_name_len = 0;
    std::string longest_mangled_symbol;
    std::vector<ObjectTopSymbol> top_symbols;
    std::vector<QuadraticSymbolFamily> top_quadratic_symbol_families;
    std::vector<CodeSymbolFamily> top_code_symbol_families;
};

}  // namespace detail_obj_io

using namespace detail_obj_io;

std::string write_object_summary_json(const ObjectSummary& summary, bool pretty) {
    WireObjectInspectionSummary w{
        summary.obj_bytes,
        summary.sections,
        summary.defined_symbols,
        summary.total_mangled_name_bytes,
        summary.max_mangled_name_len,
        summary.longest_mangled_symbol,
        summary.top_symbols,
        summary.top_quadratic_symbol_families,
        summary.top_code_symbol_families,
    };
    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write<rfl::NoOptionals>(w, flags);
}

std::string write_elf_diff_report_json(const ElfDiffReport& report, bool pretty) {
    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write<rfl::NoOptionals>(report, flags);
}

}  // namespace bssan
