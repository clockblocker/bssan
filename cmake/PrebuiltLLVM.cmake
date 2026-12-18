# Locate prebuilt LLVM development libraries matching the active Clang toolchain.

if (NOT DEFINED LLVM_DIR OR "${LLVM_DIR}" STREQUAL "")
    # Prefer LLVM CMake package alongside CMAKE_CXX_COMPILER (e.g. /opt/llvm-23.1.6/bin/clang++ -> /opt/llvm-23.1.6/lib/cmake/llvm).
    get_filename_component(_cxx_real "${CMAKE_CXX_COMPILER}" REALPATH)
    get_filename_component(_cxx_bin "${_cxx_real}" DIRECTORY)
    get_filename_component(_cxx_prefix "${_cxx_bin}" DIRECTORY)
    set(_llvm_candidates
        "${_cxx_prefix}/lib/cmake/llvm"
        "/opt/llvm-23.1.6/lib/cmake/llvm"
    )
    foreach (_cand IN LISTS _llvm_candidates)
        if (EXISTS "${_cand}/LLVMConfig.cmake")
            set(LLVM_DIR "${_cand}" CACHE PATH "Prebuilt LLVM CMake package directory" FORCE)
            break()
        endif ()
    endforeach ()
endif ()

find_package(LLVM REQUIRED CONFIG)
message(STATUS "LLVM: found prebuilt ${LLVM_PACKAGE_VERSION} (${LLVM_DIR}, RTTI=${LLVM_ENABLE_RTTI}, EH=${LLVM_ENABLE_EH})")

set(BSSAN_LLVM_VERSION "${LLVM_PACKAGE_VERSION}")
set(BSSAN_LLVM_INCLUDE_DIRS "${LLVM_INCLUDE_DIRS}")
set(BSSAN_LLVM_DEFINITIONS "${LLVM_DEFINITIONS}")
set(BSSAN_LLVM_ENABLE_RTTI "${LLVM_ENABLE_RTTI}")

# Prefer minimal component targets (Object + Demangle + Support) rather than linking all of LLVM.
if (TARGET LLVMObject AND TARGET LLVMDemangle AND TARGET LLVMSupport)
    set(BSSAN_LLVM_OBJECT_LIBS LLVMObject LLVMDemangle LLVMSupport)
    set(BSSAN_LLVM_DEMANGLE_LIBS LLVMDemangle)
elseif (TARGET LLVM)
    set(BSSAN_LLVM_OBJECT_LIBS LLVM)
    set(BSSAN_LLVM_DEMANGLE_LIBS LLVM)
else ()
    llvm_map_components_to_libnames(BSSAN_LLVM_OBJECT_LIBS object demangle support)
    llvm_map_components_to_libnames(BSSAN_LLVM_DEMANGLE_LIBS demangle)
endif ()
