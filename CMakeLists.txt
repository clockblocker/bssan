cmake_minimum_required(VERSION 3.20)
project(bssan VERSION 0.2.0 LANGUAGES C CXX)

if (NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE "Debug" CACHE STRING "Build type (Debug, Release, RelWithDebInfo)" FORCE)
endif ()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(BSSAN_FAST_DEV_DEBUG "Use -O0 -gline-tables-only in Debug builds for fast edit-compile-link" ON)
option(BSSAN_DEV_SHARED_LLVM "Build bssan_llvm as a shared library in Debug builds to avoid relinking static LLVM archives" ON)
option(BSSAN_USE_PCH "Use a private precompiled header for <rfl/json.hpp> inside bssan_io" ON)
option(BSSAN_BUILD_TESTS "Build incremental native unit tests" ON)
option(BSSAN_ENABLE_CCACHE "Use ccache compiler launcher if available" OFF)
set(BSSAN_LINKER "auto" CACHE STRING "Linker selection: auto, lld, mold, default")

# Never enable LTO in dev builds.
set(CMAKE_INTERPROCEDURAL_OPTIMIZATION OFF)

# Optional ccache (OFF by default so build-time measurements reflect actual compiler work unless explicitly enabled).
if (BSSAN_ENABLE_CCACHE)
    find_program(CCACHE_PROGRAM ccache)
    if (CCACHE_PROGRAM)
        set(CMAKE_CXX_COMPILER_LAUNCHER "${CCACHE_PROGRAM}")
        set(CMAKE_C_COMPILER_LAUNCHER "${CCACHE_PROGRAM}")
        message(STATUS "Compiler launcher: ${CCACHE_PROGRAM}")
    endif ()
endif ()

# Select fast linker (prefer matching lld for Clang, or mold).
set(BSSAN_SELECTED_LINKER "default")
if (NOT BSSAN_LINKER STREQUAL "default")
    if (BSSAN_LINKER STREQUAL "lld" OR BSSAN_LINKER STREQUAL "auto")
        find_program(_LLD_BIN ld.lld)
        if (_LLD_BIN)
            add_link_options(-fuse-ld=lld)
            set(BSSAN_SELECTED_LINKER "lld")
        endif ()
    endif ()
    if (BSSAN_SELECTED_LINKER STREQUAL "default" AND (BSSAN_LINKER STREQUAL "mold" OR BSSAN_LINKER STREQUAL "auto"))
        find_program(_MOLD_BIN mold)
        if (_MOLD_BIN)
            add_link_options(-fuse-ld=mold)
            set(BSSAN_SELECTED_LINKER "mold")
        endif ()
    elseif (BSSAN_LINKER STREQUAL "mold")
        find_program(_MOLD_BIN mold)
        if (_MOLD_BIN)
            add_link_options(-fuse-ld=mold)
            set(BSSAN_SELECTED_LINKER "mold")
        else ()
            message(FATAL_ERROR "BSSAN_LINKER=mold requested, but mold was not found on PATH")
        endif ()
    endif ()
endif ()
message(STATUS "Linker: ${BSSAN_SELECTED_LINKER}")

# Fast debug flags: replace full -g with -gline-tables-only when requested.
if (BSSAN_FAST_DEV_DEBUG AND CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    string(REPLACE "-g " "-gline-tables-only " CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS_DEBUG}")
    if (CMAKE_CXX_FLAGS_DEBUG MATCHES "(^| )-g$")
        string(REGEX REPLACE "(^| )-g$" "\\1-gline-tables-only" CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS_DEBUG}")
    elseif (NOT CMAKE_CXX_FLAGS_DEBUG MATCHES "-gline-tables-only")
        set(CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS_DEBUG} -O0 -gline-tables-only")
    endif ()
endif ()

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(ReflectCpp)
include(PrebuiltLLVM)

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/build_info.hpp.in"
    "${CMAKE_CURRENT_BINARY_DIR}/generated/bssan/build_info.hpp"
    @ONLY
)

# Common strict warnings target for our own C++ sources (not third-party headers).
add_library(bssan_warnings INTERFACE)
if (CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(bssan_warnings INTERFACE
        -Wall -Wextra -Wpedantic
        -Wno-missing-field-initializers
    )
endif ()

# ---------------------------------------------------------------------------
# Layer 0: Plain C++20 Domain Models (ZERO LLVM, ZERO reflect-cpp)
# ---------------------------------------------------------------------------
add_library(bssan_model INTERFACE)
target_include_directories(bssan_model INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${CMAKE_CURRENT_BINARY_DIR}/generated"
)

# ---------------------------------------------------------------------------
# Layer 1: Core utilities & Process Watchdog (ZERO LLVM, ZERO reflect-cpp)
# ---------------------------------------------------------------------------
add_library(bssan_core STATIC
    src/core/string_utils.cpp
    src/core/file_io.cpp
    src/core/sha256.cpp
    src/core/process.cpp
)
target_link_libraries(bssan_core PUBLIC bssan_model PRIVATE bssan_warnings)
set_target_properties(bssan_core PROPERTIES POSITION_INDEPENDENT_CODE ON)

# ---------------------------------------------------------------------------
# Layer 2: Isolated LLVM Integration (ONLY 2 narrow TUs include <llvm/...>)
# ---------------------------------------------------------------------------
set(_llvm_lib_type STATIC)
if (BSSAN_DEV_SHARED_LLVM AND CMAKE_BUILD_TYPE STREQUAL "Debug")
    set(_llvm_lib_type SHARED)
endif ()

add_library(bssan_llvm ${_llvm_lib_type}
    src/llvm/demangler.cpp
    src/llvm/object_inspector.cpp
)
target_link_libraries(bssan_llvm PUBLIC bssan_model bssan_core PRIVATE bssan_warnings ${BSSAN_LLVM_OBJECT_LIBS})
target_include_directories(bssan_llvm SYSTEM PRIVATE ${BSSAN_LLVM_INCLUDE_DIRS})
separate_arguments(_llvm_defs NATIVE_COMMAND "${BSSAN_LLVM_DEFINITIONS}")
target_compile_definitions(bssan_llvm PRIVATE ${_llvm_defs})
if (NOT BSSAN_LLVM_ENABLE_RTTI AND CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(bssan_llvm PRIVATE -fno-rtti)
endif ()
set_target_properties(bssan_llvm PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET default
)
if (_llvm_lib_type STREQUAL "SHARED" AND NOT APPLE)
    # Keep LLVM archive symbols internal to libbssan_llvm.so so downstream links stay tiny.
    target_link_options(bssan_llvm PRIVATE "-Wl,--exclude-libs,ALL")
endif ()

# ---------------------------------------------------------------------------
# Layer 3: Pure C++20 Analysis Engines (ZERO LLVM headers, ZERO reflect-cpp)
# ---------------------------------------------------------------------------
add_library(bssan_analysis STATIC
    src/analysis/identity.cpp
    src/analysis/attribution.cpp
    src/analysis/clang_stats.cpp
    src/analysis/trace_analyzer.cpp
    src/analysis/opt_remarks.cpp
    src/analysis/statistics.cpp
    src/analysis/elf_diff.cpp
    src/analysis/ninja_build.cpp
    src/analysis/duplication.cpp
    src/analysis/link_audit.cpp
    src/analysis/rebuild.cpp
    src/analysis/churn.cpp
    src/analysis/runtime_profile.cpp
    src/analysis/recommend.cpp
    src/analysis/regression.cpp
    src/analysis/diff_engine.cpp
    src/analysis/matrix_runner.cpp
    src/analysis/scan_engine.cpp
    src/analysis/host_telemetry.cpp
    src/analysis/simulate.cpp
    src/analysis/cache_audit.cpp
    src/analysis/compiler_sampler.cpp
)
target_link_libraries(bssan_analysis PUBLIC bssan_model bssan_core PRIVATE bssan_warnings)
set_target_properties(bssan_analysis PROPERTIES POSITION_INDEPENDENT_CODE ON)

# ---------------------------------------------------------------------------
# Layer 4: Isolated reflect-cpp JSON I/O (narrow per-domain TUs)
# ---------------------------------------------------------------------------
add_library(bssan_io STATIC
    src/io/trace_reader_json.cpp
    src/io/trace_writer_json.cpp
    src/io/object_json.cpp
    src/io/stats_json.cpp
    src/io/build_json.cpp
    src/io/dup_json.cpp
    src/io/link_json.cpp
    src/io/rebuild_json.cpp
    src/io/churn_json.cpp
    src/io/runtime_json.cpp
    src/io/artifact_loader.cpp
    src/io/report_json.cpp
    src/io/diff_json.cpp
    src/io/matrix_json.cpp
    src/io/cdb_json.cpp
    src/io/scan_json.cpp
    src/io/telemetry_json.cpp
    src/io/simulate_json.cpp
    src/io/cache_json.cpp
    src/io/compiler_sample_json.cpp
)
target_link_libraries(bssan_io PUBLIC bssan_model PRIVATE bssan_core bssan_warnings reflectcpp::reflectcpp)
set_target_properties(bssan_io PROPERTIES POSITION_INDEPENDENT_CODE ON)
if (BSSAN_USE_PCH)
    target_precompile_headers(bssan_io PRIVATE <rfl/json.hpp>)
endif ()

# ---------------------------------------------------------------------------
# Layer 5: CLI Executable (ZERO LLVM headers, ZERO reflect-cpp headers)
# ---------------------------------------------------------------------------
add_executable(bssan
    src/cli/main.cpp
    src/cli/format_text.cpp
    src/cli/cmd_build.cpp
    src/cli/cmd_trace.cpp
    src/cli/cmd_elf_diff.cpp
    src/cli/cmd_dup.cpp
    src/cli/cmd_link_audit.cpp
    src/cli/cmd_rebuild.cpp
    src/cli/cmd_churn.cpp
    src/cli/cmd_stats.cpp
    src/cli/cmd_advise.cpp
    src/cli/cmd_report.cpp
    src/cli/cmd_diff.cpp
    src/cli/cmd_matrix.cpp
    src/cli/cmd_scan.cpp
    src/cli/cmd_whatif.cpp
    src/cli/cmd_explore.cpp
    src/cli/cmd_host_telemetry.cpp
    src/cli/cmd_simulate.cpp
    src/cli/cmd_cache_audit.cpp
    src/cli/cmd_sample_compiler.cpp
)
target_link_libraries(bssan PRIVATE
    bssan_model
    bssan_core
    bssan_analysis
    bssan_llvm
    bssan_io
    bssan_warnings
)
if (UNIX AND NOT APPLE)
    set_target_properties(bssan PROPERTIES
        BUILD_RPATH "$ORIGIN"
        INSTALL_RPATH "$ORIGIN/../lib"
    )
endif ()

# ---------------------------------------------------------------------------
# Install rules (`cmake --install build/release --prefix /usr/local`)
# ---------------------------------------------------------------------------
include(GNUInstallDirs)
install(TARGETS bssan RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
if (_llvm_lib_type STREQUAL "SHARED")
    install(TARGETS bssan_llvm LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}")
endif ()
if (EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/ui/explore.mjs")
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/ui/explore.mjs"
            DESTINATION "${CMAKE_INSTALL_DATADIR}/bssan")
endif ()

# ---------------------------------------------------------------------------
# Layer 6: Independent Incremental Test Targets
# ---------------------------------------------------------------------------
if (BSSAN_BUILD_TESTS)
    enable_testing()

    function(bssan_add_test target_name src_file)
        add_executable(${target_name} ${src_file})
        target_include_directories(${target_name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests")
        target_link_libraries(${target_name} PRIVATE ${ARGN} bssan_warnings)
        if (UNIX AND NOT APPLE)
            set_target_properties(${target_name} PROPERTIES BUILD_RPATH "$ORIGIN")
        endif ()
        add_test(NAME ${target_name} COMMAND ${target_name})
    endfunction()

    # Pure algorithm tests (ZERO LLVM, ZERO reflect-cpp link deps!)
    bssan_add_test(test_identity tests/test_identity.cpp bssan_core bssan_analysis)
    bssan_add_test(test_statistics tests/test_statistics.cpp bssan_core bssan_analysis)
    bssan_add_test(test_process tests/test_process.cpp bssan_core)

    # Full vertical-slice & reliability tests (LLVM + reflect-cpp JSON)
    bssan_add_test(test_trace tests/test_trace.cpp bssan_core bssan_analysis bssan_llvm bssan_io)
    bssan_add_test(test_opt_remarks tests/test_opt_remarks.cpp bssan_core bssan_analysis bssan_llvm bssan_io)
    bssan_add_test(test_llvm_object tests/test_llvm_object.cpp bssan_core bssan_analysis bssan_llvm bssan_io)
    bssan_add_test(test_ninja_build tests/test_ninja_build.cpp bssan_core bssan_analysis bssan_io)
    bssan_add_test(test_duplication tests/test_duplication.cpp bssan_core bssan_analysis bssan_llvm bssan_io)
    bssan_add_test(test_link_audit tests/test_link_audit.cpp bssan_core bssan_analysis bssan_llvm bssan_io)
    bssan_add_test(test_rebuild tests/test_rebuild.cpp bssan_core bssan_analysis bssan_io)
    bssan_add_test(test_churn tests/test_churn.cpp bssan_core bssan_analysis bssan_io)
    bssan_add_test(test_report_and_advise tests/test_report_and_advise.cpp bssan_core bssan_analysis bssan_io)
    bssan_add_test(test_runtime_gate tests/test_runtime_gate.cpp bssan_core bssan_analysis bssan_io)
    bssan_add_test(test_diff tests/test_diff.cpp bssan_core bssan_analysis bssan_io)
    bssan_add_test(test_matrix tests/test_matrix.cpp bssan_core bssan_analysis bssan_llvm bssan_io)
    bssan_add_test(test_scan_and_whatif tests/test_scan_and_whatif.cpp bssan_core bssan_analysis bssan_llvm bssan_io)
    bssan_add_test(test_host_telemetry tests/test_host_telemetry.cpp bssan_core bssan_analysis bssan_io)
    bssan_add_test(test_simulate tests/test_simulate.cpp bssan_core bssan_analysis bssan_io)
    bssan_add_test(test_cache_audit tests/test_cache_audit.cpp bssan_core bssan_analysis bssan_io)
    bssan_add_test(test_compiler_sampler tests/test_compiler_sampler.cpp bssan_core bssan_analysis bssan_io)
endif ()
