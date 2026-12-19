#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

// Raw symbol record returned by in-process LLVM object inspection.
struct RawObjectSymbol {
    std::string mangled;
    std::string demangled;
    int64_t size = 0;
    char nm_type = '?';
    std::string elf_type;      // FUNC, OBJECT, IFUNC, NOTYPE, ...
    std::string binding;       // GLOBAL, WEAK, LOCAL, UNIQUE
    std::string visibility;    // DEFAULT, HIDDEN, PROTECTED, INTERNAL
    std::optional<int64_t> section_index;
    std::string section_name;
    std::optional<bool> in_comdat;
    std::optional<std::string> comdat_signature;
    bool is_defined = true;
    uint64_t address = 0;      // st_value (section-relative offset in ET_REL, vaddr in ET_EXEC/ET_DYN)
    std::optional<bool> section_is_exec;
    std::optional<bool> section_is_alloc;
    std::optional<bool> section_is_write;
    std::optional<bool> section_is_nobits;
};

// Raw inspection output from LLVMObject (no text-parsing of nm/readelf).
struct RawObjectInspection {
    bool ok = false;
    std::string error;
    std::string path;
    int64_t obj_bytes = 0;
    std::map<std::string, int64_t> sections;
    std::vector<RawObjectSymbol> defined_symbols;
    bool has_symtab = false;
    bool is_archive_member = false;
    int64_t exec_section_bytes = 0;
};

struct ObjectTopSymbol {
    int64_t bytes = 0;
    int64_t mangled_len = 0;
    std::string type;
    std::string name;
};

struct QuadraticSymbolFamily {
    std::string family;
    int64_t count = 0;
    int64_t total_mangled_bytes = 0;
    int64_t avg_mangled_len = 0;
    int64_t total_code_bytes = 0;
};

struct CodeSymbolFamily {
    std::string family;
    std::string full_family;
    int64_t count = 0;
    int64_t total_code_bytes = 0;
    int64_t avg_code_bytes = 0;
    int64_t total_mangled_bytes = 0;
};

struct DataSymbolFamily {
    std::string family;
    std::string full_family;
    int64_t count = 0;
    int64_t total_data_bytes = 0;
    int64_t avg_data_bytes = 0;
    int64_t total_mangled_bytes = 0;
};

// Matches Python `inspect_object_symbols` output schema with additive code/data separation.
struct ObjectSummary {
    bool populated = false;
    int64_t obj_bytes = 0;
    std::map<std::string, int64_t> sections;
    int64_t defined_symbols = 0;
    int64_t code_symbols = 0;
    int64_t data_symbols = 0;
    int64_t other_symbols = 0;
    int64_t total_code_bytes = 0;
    int64_t unique_code_bytes = 0;
    int64_t code_alias_overlap_bytes = 0;
    int64_t total_data_bytes = 0;
    int64_t unique_data_bytes = 0;
    int64_t data_alias_overlap_bytes = 0;
    int64_t total_other_bytes = 0;
    int64_t total_named_symbol_bytes = 0;
    int64_t text_padding_or_unnamed_bytes = 0;
    int64_t total_mangled_name_bytes = 0;
    int64_t max_mangled_name_len = 0;
    std::string longest_mangled_symbol;
    std::vector<ObjectTopSymbol> top_symbols;
    std::vector<QuadraticSymbolFamily> top_quadratic_symbol_families;
    std::vector<CodeSymbolFamily> top_code_symbol_families;
    std::vector<DataSymbolFamily> top_data_symbol_families;
};

struct ElfDiffSide {
    std::string path;
    int64_t obj_bytes = 0;
    int64_t defined_symbols = 0;
    int64_t code_symbols = 0;
    int64_t data_symbols = 0;
    int64_t other_symbols = 0;
    // Executable symbol bytes (raw sum across defined code symbols; excludes data/object symbols).
    int64_t total_code_bytes = 0;
    int64_t unique_code_bytes = 0;
    int64_t code_alias_overlap_bytes = 0;
    int64_t code_alias_symbol_count = 0;
    // Data symbol bytes (OBJECT/TLS/COMMON/sized alloc non-exec symbols).
    int64_t total_data_bytes = 0;
    int64_t unique_data_bytes = 0;
    int64_t data_alias_overlap_bytes = 0;
    int64_t data_alias_symbol_count = 0;
    // Other defined symbol bytes (non-code, non-data).
    int64_t total_other_bytes = 0;
    // Sum of all defined symbol sizes (code + data + other).
    int64_t total_named_symbol_bytes = 0;
    int64_t unique_named_symbol_bytes = 0;
    int64_t total_alias_overlap_bytes = 0;
    // Section vs symbol reconciliation (distinguishing padding/unnamed bytes from symbol totals).
    int64_t text_section_bytes = 0;
    int64_t exec_section_bytes = 0;
    int64_t text_unique_code_bytes = 0;
    int64_t text_padding_or_unnamed_bytes = 0;
    int64_t data_section_bytes = 0;
    int64_t data_padding_or_unnamed_bytes = 0;
    int64_t total_mangled_name_bytes = 0;
    std::map<std::string, int64_t> sections;
};

struct ElfDiffDelta {
    int64_t obj_bytes = 0;
    std::optional<double> obj_pct;
    int64_t defined_symbols = 0;
    int64_t code_symbols = 0;
    int64_t data_symbols = 0;
    int64_t other_symbols = 0;
    int64_t total_code_bytes = 0;
    int64_t unique_code_bytes = 0;
    int64_t code_alias_overlap_bytes = 0;
    int64_t code_alias_symbol_count = 0;
    int64_t total_data_bytes = 0;
    int64_t unique_data_bytes = 0;
    int64_t data_alias_overlap_bytes = 0;
    int64_t data_alias_symbol_count = 0;
    int64_t total_other_bytes = 0;
    int64_t total_named_symbol_bytes = 0;
    int64_t unique_named_symbol_bytes = 0;
    int64_t total_alias_overlap_bytes = 0;
    int64_t text_section_bytes = 0;
    int64_t exec_section_bytes = 0;
    int64_t text_unique_code_bytes = 0;
    int64_t text_padding_or_unnamed_bytes = 0;
    int64_t data_section_bytes = 0;
    int64_t data_padding_or_unnamed_bytes = 0;
    int64_t total_mangled_name_bytes = 0;
};

struct ElfSectionDiff {
    std::string section;
    int64_t before_bytes = 0;
    int64_t after_bytes = 0;
    int64_t delta_bytes = 0;
    std::optional<double> delta_pct;
    // Populated for symbol-bearing alloc sections (.text, .rodata, .data.rel.ro, .data, .bss, .tdata, .tbss).
    std::optional<int64_t> before_unique_symbol_bytes;
    std::optional<int64_t> after_unique_symbol_bytes;
    std::optional<int64_t> delta_unique_symbol_bytes;
    std::optional<int64_t> before_alias_overlap_bytes;
    std::optional<int64_t> after_alias_overlap_bytes;
    std::optional<int64_t> delta_alias_overlap_bytes;
    std::optional<int64_t> before_padding_or_unnamed_bytes;
    std::optional<int64_t> after_padding_or_unnamed_bytes;
    std::optional<int64_t> delta_padding_or_unnamed_bytes;
};

struct ElfFamilyDiff {
    std::string family;
    std::string short_family;
    int64_t before_count = 0;
    int64_t after_count = 0;
    int64_t delta_count = 0;
    int64_t before_code_bytes = 0;
    int64_t after_code_bytes = 0;
    int64_t delta_code_bytes = 0;
    int64_t before_mangled_bytes = 0;
    int64_t after_mangled_bytes = 0;
    int64_t delta_mangled_bytes = 0;
};

struct ElfDataFamilyDiff {
    std::string family;
    std::string short_family;
    int64_t before_count = 0;
    int64_t after_count = 0;
    int64_t delta_count = 0;
    int64_t before_bytes = 0;
    int64_t after_bytes = 0;
    int64_t delta_bytes = 0;
    int64_t before_mangled_bytes = 0;
    int64_t after_mangled_bytes = 0;
    int64_t delta_mangled_bytes = 0;
};

struct ElfSymbolDiff {
    std::string name;
    std::string short_name;
    std::string type;
    std::string kind;     // "code", "data", "other"
    std::string section;  // normalized bucket or raw section name
    std::string status;   // "new", "removed", "changed"
    int64_t before_bytes = 0;
    int64_t after_bytes = 0;
    int64_t delta_bytes = 0;
    int64_t before_count = 0;
    int64_t after_count = 0;
};

// Matches Python `compute_elf_diff` output schema with additive code/data/padding/aliasing breakdown.
struct ElfDiffReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "elf-diff";
    ElfDiffSide before;
    ElfDiffSide after;
    ElfDiffDelta delta;
    std::vector<ElfSectionDiff> sections;
    // Executable (code) symbol families (kept under legacy names for reader compatibility).
    std::vector<ElfFamilyDiff> grown_families;
    std::vector<ElfFamilyDiff> shrunk_families;
    // Separated data symbol families.
    std::vector<ElfDataFamilyDiff> grown_data_families;
    std::vector<ElfDataFamilyDiff> shrunk_data_families;
    // Legacy all-named symbol diffs (now annotated with `kind` and `section`).
    std::vector<ElfSymbolDiff> grown_symbols;
    std::vector<ElfSymbolDiff> shrunk_symbols;
    // Separated executable code vs data symbol diffs.
    std::vector<ElfSymbolDiff> grown_code_symbols;
    std::vector<ElfSymbolDiff> shrunk_code_symbols;
    std::vector<ElfSymbolDiff> grown_data_symbols;
    std::vector<ElfSymbolDiff> shrunk_data_symbols;
};

}  // namespace bssan
