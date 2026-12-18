#include "bssan/llvm/demangler.hpp"

#include <llvm/Demangle/Demangle.h>

namespace bssan {

std::string demangle_symbol(std::string_view mangled) {
    if (mangled.empty()) return {};
    return llvm::demangle(mangled);
}

}  // namespace bssan
