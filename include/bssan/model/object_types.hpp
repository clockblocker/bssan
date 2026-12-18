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

// Matches Python `inspect_object_symbols` output schema.
struct ObjectSummary {
    bool populated = false;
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

struct ElfDiffSide {
    std::string path;
    int64_t obj_bytes = 0;
    int64_t defined_symbols = 0;
    int64_t total_code_bytes = 0;
    int64_t total_mangled_name_bytes = 0;
    std::map<std::string, int64_t> sections;
};

struct ElfDiffDelta {
    int64_t obj_bytes = 0;
    std::optional<double> obj_pct;
    int64_t defined_symbols = 0;
    int64_t total_code_bytes = 0;
    int64_t total_mangled_name_bytes = 0;
};

struct ElfSectionDiff {
    std::string section;
    int64_t before_bytes = 0;
    int64_t after_bytes = 0;
    int64_t delta_bytes = 0;
    std::optional<double> delta_pct;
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

struct ElfSymbolDiff {
    std::string name;
    std::string short_name;
    std::string type;
    std::string status;  // "new", "removed", "changed"
    int64_t before_bytes = 0;
    int64_t after_bytes = 0;
    int64_t delta_bytes = 0;
    int64_t before_count = 0;
    int64_t after_count = 0;
};

// Matches Python `compute_elf_diff` output schema.
struct ElfDiffReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "elf-diff";
    ElfDiffSide before;
    ElfDiffSide after;
    ElfDiffDelta delta;
    std::vector<ElfSectionDiff> sections;
    std::vector<ElfFamilyDiff> grown_families;
    std::vector<ElfFamilyDiff> shrunk_families;
    std::vector<ElfSymbolDiff> grown_symbols;
    std::vector<ElfSymbolDiff> shrunk_symbols;
};

}  // namespace bssan
