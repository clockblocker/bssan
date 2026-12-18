#pragma once

#include <filesystem>

#include "bssan/model/object_types.hpp"

namespace bssan {

// In-process object file (ELF / COFF / Mach-O) section, symbol, and COMDAT group inspection
// via prebuilt LLVMObject + LLVMDemangle. Single memory-mapped pass, zero subprocesses.
RawObjectInspection inspect_object_file_llvm(const std::filesystem::path& obj_path);

}  // namespace bssan
