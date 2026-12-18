#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace bssan {

struct DupLinkedBinaryInfo {
    bool inspected = false;
    std::optional<std::string> path;
    std::optional<std::string> error;
    std::optional<int64_t> total_defined_symbol_bytes;
};

struct DupToolInfo {
    std::vector<std::string> inspectors;
    bool comdat_info_available = false;
    std::optional<std::string> demangler;
    bool demangler_available = true;
    DupLinkedBinaryInfo linked_binary;
};

struct DupObjectScanned {
    std::string object;
    std::string path;
    int64_t obj_bytes = 0;
    int64_t defined_symbols = 0;
    int64_t total_symbol_bytes = 0;
    int64_t comdat_or_weak_bytes = 0;
    int64_t local_symbol_bytes = 0;
};

struct DupUnavailableObject {
    std::string path;
    std::string object;
    std::string reason;
    std::string detail;
};

struct DupRepeatedCompileWork {
    int64_t exact_duplicate_symbol_count = 0;
    int64_t exact_duplicate_extra_instances = 0;
    int64_t exact_duplicate_redundant_bytes = 0;
    int64_t comdat_weak_redundant_bytes = 0;
    int64_t non_comdat_global_redundant_bytes = 0;
    int64_t local_duplicate_bytes = 0;
    int64_t total_redundant_compile_bytes = 0;
    double redundant_share_pct = 0.0;
};

struct DupFinalBinaryImpact {
    bool linked_binary_inspected = false;
    std::optional<int64_t> linked_binary_matched_bytes;
    int64_t comdat_dedup_expected_binary_savings_bytes = 0;
    int64_t local_duplicate_potential_binary_savings_bytes = 0;
    int64_t multi_specialization_family_unique_bytes = 0;
};

struct DupSummary {
    int64_t object_count = 0;
    int64_t unavailable_count = 0;
    int64_t total_emitted_symbol_bytes = 0;
    int64_t unique_post_comdat_bytes = 0;
    DupRepeatedCompileWork repeated_compile_work;
    DupFinalBinaryImpact final_binary_impact;
};

struct DupSpecAffectedObject {
    std::string object;
    int64_t bytes = 0;
    std::string binding;
    std::optional<bool> in_comdat;
};

struct DupRepeatedSpecialization {
    std::string mangled_name;
    std::string demangled_name;
    std::string short_name;
    std::string family;
    std::string symbol_type;
    std::vector<std::string> bindings;
    std::string comdat_status;
    std::optional<bool> linker_dedup_expected;
    int64_t tu_count = 0;
    int64_t total_emitted_bytes = 0;
    int64_t representative_bytes = 0;
    int64_t min_bytes = 0;
    int64_t max_bytes = 0;
    bool size_mismatch = false;
    int64_t redundant_compile_bytes = 0;
    std::optional<int64_t> linked_binary_bytes;
    std::vector<DupSpecAffectedObject> affected_objects;
};

struct DupFamilyTopSpec {
    std::string mangled_name;
    std::string short_name;
    int64_t tu_count = 0;
    int64_t total_bytes = 0;
    int64_t redundant_bytes = 0;
};

struct DupFamilyAffectedObject {
    std::string object;
    int64_t instances = 0;
    int64_t distinct_specializations = 0;
    int64_t bytes = 0;
};

struct DupRepeatedFamily {
    std::string family;
    std::string short_family;
    int64_t tu_count = 0;
    int64_t distinct_specializations = 0;
    int64_t total_instances = 0;
    int64_t duplicate_instances = 0;
    int64_t total_emitted_bytes = 0;
    int64_t redundant_compile_bytes = 0;
    int64_t unique_specialization_bytes = 0;
    int64_t comdat_weak_instances = 0;
    int64_t local_instances = 0;
    int64_t global_instances = 0;
    std::vector<DupFamilyTopSpec> top_specializations;
    std::vector<DupFamilyAffectedObject> affected_objects;
};

struct DupLocalAffectedObject {
    std::string object;
    int64_t bytes = 0;
    std::string mangled_name;
};

struct DupLocalCollision {
    std::string demangled_name;
    std::string short_name;
    std::string family;
    std::string binding = "LOCAL";
    std::string comdat_status = "local";
    bool linker_dedup_expected = false;
    bool ambiguous_identity = false;
    int64_t tu_count = 0;
    int64_t total_emitted_bytes = 0;
    int64_t redundant_compile_bytes = 0;
    int64_t potential_linked_binary_bytes = 0;
    std::vector<DupLocalAffectedObject> affected_objects;
    std::string note;
};

struct DupSizeMismatch {
    std::string mangled_name;
    std::string short_name;
    int64_t min_bytes = 0;
    int64_t max_bytes = 0;
    int64_t tu_count = 0;
    std::string note;
};

struct DupAmbiguousMatches {
    std::vector<DupLocalCollision> local_name_collisions;
    int64_t total_local_name_collisions = 0;
    std::vector<DupSizeMismatch> size_mismatched_symbols;
    int64_t total_size_mismatched_symbols = 0;
    int64_t unmangled_cpp_symbol_count = 0;
};

// Matches Python `bssan dup --json` schema 1-to-1.
struct DupReport {
    int schema_version = 1;
    std::string tool = "bssan";
    std::string subcommand = "dup";
    std::vector<std::string> inputs;
    std::string rank_by = "redundant";
    DupToolInfo tool_info;
    std::vector<DupObjectScanned> objects_scanned;
    std::vector<DupUnavailableObject> unavailable_objects;
    DupSummary summary;
    std::vector<DupRepeatedSpecialization> repeated_specializations;
    int64_t total_repeated_specializations = 0;
    std::vector<DupRepeatedFamily> repeated_families;
    int64_t total_repeated_families = 0;
    DupAmbiguousMatches ambiguous_matches;
    std::vector<std::string> limitations;
};

}  // namespace bssan
