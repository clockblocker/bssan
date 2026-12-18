#pragma once

#include <string>
#include <string_view>

namespace bssan {

// In-process C++ symbol demangling via prebuilt LLVM Demangle (zero subprocess overhead).
std::string demangle_symbol(std::string_view mangled);

}  // namespace bssan
