#pragma once

#include <filesystem>
#include <vector>

#include "bssan/model/object_types.hpp"

namespace bssan {

// In-process object file (ELF / COFF / Mach-O) section, symbol, and COMDAT group inspection
// via prebuilt LLVMObject + LLVMDemangle. Single memory-mapped pass, zero subprocesses.
RawObjectInspection inspect_object_file_llvm(const std::filesystem::path& obj_path);

// Inspect an object file (`.o`/binary) OR static archive (`.a`) in-process via
// llvm::object::Archive + ObjectFile. For archives, emits one RawObjectInspection per
// object member named `<archive>(<member>)` with `is_archive_member = true`.
std::vector<RawObjectInspection> inspect_object_or_archive_llvm(const std::filesystem::path& path);

}  // namespace bssan
