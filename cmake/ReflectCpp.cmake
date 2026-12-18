# Resolve and strictly verify clockblocker/reflect-cpp @ pinned ssotmaxx (PR #375) tip.
# Policy:
#   - Default resolution uses the pinned commit SHA from reflect-cpp.pin
#     (branch ssotmaxx on https://github.com/clockblocker/reflect-cpp.git).
#   - Local override via -DBSSAN_REFLECTCPP_SOURCE_DIR=<path> is verified via git
#     to match BSSAN_REFLECTCPP_PINNED_SHA exactly (and be clean unless
#     BSSAN_REFLECTCPP_ALLOW_DIRTY=ON).
#   - Offline/fast resolution may export the exact pinned commit via read-only
#     `git archive` from a verified local mirror (e.g. workbench mirror.git),
#     never touching or mutating any worktree.
#   - NEVER falls back to main, a release tag, a stale checkout, or find_package().

include(FetchContent)

function(_bssan_read_pin_file pin_path)
    if (NOT EXISTS "${pin_path}")
        message(FATAL_ERROR "Missing reflect-cpp pin file: ${pin_path}")
    endif ()
    file(STRINGS "${pin_path}" _lines)
    foreach (_line IN LISTS _lines)
        string(STRIP "${_line}" _trimmed)
        if (_trimmed STREQUAL "" OR _trimmed MATCHES "^#")
            continue()
        endif ()
        if (_trimmed MATCHES "^([A-Za-z0-9_]+)=(.+)$")
            set(_k "${CMAKE_MATCH_1}")
            set(_v "${CMAKE_MATCH_2}")
            set("_PIN_${_k}" "${_v}" PARENT_SCOPE)
        endif ()
    endforeach ()
endfunction()

_bssan_read_pin_file("${CMAKE_CURRENT_LIST_DIR}/../reflect-cpp.pin")

set(BSSAN_REFLECTCPP_GIT_URL "${_PIN_BSSAN_REFLECTCPP_GIT_URL}" CACHE STRING
    "Git URL for clockblocker/reflect-cpp (ssotmaxx)")
set(BSSAN_REFLECTCPP_BRANCH "${_PIN_BSSAN_REFLECTCPP_BRANCH}" CACHE STRING
    "Required reflect-cpp branch (must be ssotmaxx)")
set(BSSAN_REFLECTCPP_PINNED_SHA "${_PIN_BSSAN_REFLECTCPP_PINNED_SHA}" CACHE STRING
    "Exact 40-char commit SHA on clockblocker/reflect-cpp ssotmaxx")
set(BSSAN_REFLECTCPP_SOURCE_DIR "" CACHE PATH
    "Optional local reflect-cpp checkout override (verified to match BSSAN_REFLECTCPP_PINNED_SHA)")
set(BSSAN_REFLECTCPP_GIT_MIRROR "" CACHE PATH
    "Optional local git mirror/repo used for read-only git archive of BSSAN_REFLECTCPP_PINNED_SHA")
option(BSSAN_REFLECTCPP_ALLOW_DIRTY
    "Allow dirty working tree when using BSSAN_REFLECTCPP_SOURCE_DIR (default OFF)" OFF)

if (NOT BSSAN_REFLECTCPP_BRANCH STREQUAL "ssotmaxx")
    message(FATAL_ERROR
        "BSSAN_REFLECTCPP_BRANCH must be 'ssotmaxx' (got '${BSSAN_REFLECTCPP_BRANCH}'). "
        "Fallback to main or releases is forbidden.")
endif ()

string(LENGTH "${BSSAN_REFLECTCPP_PINNED_SHA}" _sha_len)
if (NOT _sha_len EQUAL 40 OR NOT BSSAN_REFLECTCPP_PINNED_SHA MATCHES "^[0-9a-fA-F]+$")
    message(FATAL_ERROR
        "BSSAN_REFLECTCPP_PINNED_SHA must be a full 40-hex commit SHA (got '${BSSAN_REFLECTCPP_PINNED_SHA}').")
endif ()

find_package(Git REQUIRED)

# Configure reflect-cpp for zero-external-dep JSON only, fast build, no tests/vcpkg.
set(REFLECTCPP_USE_VCPKG OFF CACHE BOOL "" FORCE)
set(REFLECTCPP_USE_BUNDLED_DEPENDENCIES ON CACHE BOOL "" FORCE)
set(REFLECTCPP_JSON ON CACHE BOOL "" FORCE)
set(REFLECTCPP_ALL_FORMATS OFF CACHE BOOL "" FORCE)
set(REFLECTCPP_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(REFLECTCPP_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
set(REFLECTCPP_CHECK_HEADERS OFF CACHE BOOL "" FORCE)
set(REFLECTCPP_INSTALL OFF CACHE BOOL "" FORCE)
set(REFLECTCPP_STRICT_WARNINGS OFF CACHE BOOL "" FORCE)

set(BSSAN_REFLECTCPP_RESOLVED_SRC "")
set(BSSAN_REFLECTCPP_SOURCE_KIND "")

if (NOT "${BSSAN_REFLECTCPP_SOURCE_DIR}" STREQUAL "")
    # Strict local override verification.
    if (NOT EXISTS "${BSSAN_REFLECTCPP_SOURCE_DIR}/CMakeLists.txt"
        OR NOT EXISTS "${BSSAN_REFLECTCPP_SOURCE_DIR}/include/rfl/json.hpp")
        message(FATAL_ERROR
            "BSSAN_REFLECTCPP_SOURCE_DIR ('${BSSAN_REFLECTCPP_SOURCE_DIR}') is not a valid reflect-cpp tree.")
    endif ()
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" -C "${BSSAN_REFLECTCPP_SOURCE_DIR}" rev-parse HEAD
        RESULT_VARIABLE _git_rc
        OUTPUT_VARIABLE _local_sha
        ERROR_VARIABLE _git_err
        OUTPUT_STRIP_TRAILING_WHITESPACE
    )
    if (NOT _git_rc EQUAL 0)
        message(FATAL_ERROR
            "Could not verify git HEAD of BSSAN_REFLECTCPP_SOURCE_DIR ('${BSSAN_REFLECTCPP_SOURCE_DIR}'): ${_git_err}")
    endif ()
    if (NOT "${_local_sha}" STREQUAL "${BSSAN_REFLECTCPP_PINNED_SHA}")
        message(FATAL_ERROR
            "BSSAN_REFLECTCPP_SOURCE_DIR HEAD (${_local_sha}) does NOT match pinned ssotmaxx SHA "
            "(${BSSAN_REFLECTCPP_PINNED_SHA}). Update reflect-cpp.pin or pass a checkout at the intended tip.")
    endif ()
    if (NOT BSSAN_REFLECTCPP_ALLOW_DIRTY)
        execute_process(
            COMMAND "${GIT_EXECUTABLE}" -C "${BSSAN_REFLECTCPP_SOURCE_DIR}" status --porcelain
            RESULT_VARIABLE _st_rc
            OUTPUT_VARIABLE _st_out
            OUTPUT_STRIP_TRAILING_WHITESPACE
        )
        if (NOT _st_rc EQUAL 0 OR NOT "${_st_out}" STREQUAL "")
            message(FATAL_ERROR
                "BSSAN_REFLECTCPP_SOURCE_DIR ('${BSSAN_REFLECTCPP_SOURCE_DIR}') has uncommitted changes. "
                "Refusing dirty checkout (pass -DBSSAN_REFLECTCPP_ALLOW_DIRTY=ON only if intentional).")
        endif ()
    endif ()
    set(BSSAN_REFLECTCPP_RESOLVED_SRC "${BSSAN_REFLECTCPP_SOURCE_DIR}")
    set(BSSAN_REFLECTCPP_SOURCE_KIND "local_override")
    message(STATUS "reflect-cpp: verified local override @ ${BSSAN_REFLECTCPP_PINNED_SHA} (${BSSAN_REFLECTCPP_RESOLVED_SRC})")
else ()
    # Check local read-only git mirror first (explicit or workbench mirror.git) for fast,
    # immutable, offline-safe `git archive` export of the exact pinned ssotmaxx commit.
    set(_mirror_candidates "")
    if (NOT "${BSSAN_REFLECTCPP_GIT_MIRROR}" STREQUAL "")
        list(APPEND _mirror_candidates "${BSSAN_REFLECTCPP_GIT_MIRROR}")
    endif ()
    if (DEFINED ENV{BSSAN_REFLECTCPP_GIT_MIRROR} AND NOT "$ENV{BSSAN_REFLECTCPP_GIT_MIRROR}" STREQUAL "")
        list(APPEND _mirror_candidates "$ENV{BSSAN_REFLECTCPP_GIT_MIRROR}")
    endif ()
    get_filename_component(_wb_mirror1 "${CMAKE_CURRENT_LIST_DIR}/../../refl-cpp-workbench/.work/reflect-cpp/mirror.git" ABSOLUTE)
    if (EXISTS "${_wb_mirror1}/HEAD")
        list(APPEND _mirror_candidates "${_wb_mirror1}")
    endif ()
    get_filename_component(_wb_mirror2 "${CMAKE_CURRENT_LIST_DIR}/../../../.work/reflect-cpp/mirror.git" ABSOLUTE)
    if (EXISTS "${_wb_mirror2}/HEAD")
        list(APPEND _mirror_candidates "${_wb_mirror2}")
    endif ()

    set(_verified_mirror "")
    foreach (_cand IN LISTS _mirror_candidates)
        if (EXISTS "${_cand}/HEAD")
            execute_process(
                COMMAND "${GIT_EXECUTABLE}" "--git-dir=${_cand}" rev-parse --verify "${BSSAN_REFLECTCPP_PINNED_SHA}^{commit}"
                RESULT_VARIABLE _m_rc
                OUTPUT_VARIABLE _m_sha
                ERROR_QUIET
                OUTPUT_STRIP_TRAILING_WHITESPACE
            )
            if (_m_rc EQUAL 0 AND "${_m_sha}" STREQUAL "${BSSAN_REFLECTCPP_PINNED_SHA}")
                set(_verified_mirror "${_cand}")
                break()
            endif ()
        endif ()
    endforeach ()

    if (NOT "${_verified_mirror}" STREQUAL "")
        string(SUBSTRING "${BSSAN_REFLECTCPP_PINNED_SHA}" 0 12 _short_sha)
        set(_export_dir "${CMAKE_BINARY_DIR}/_deps/reflectcpp-${_short_sha}")
        set(_stamp_file "${_export_dir}/.bssan_resolved_sha")
        set(_need_export ON)
        if (EXISTS "${_stamp_file}" AND EXISTS "${_export_dir}/CMakeLists.txt")
            file(READ "${_stamp_file}" _existing_sha)
            string(STRIP "${_existing_sha}" _existing_sha)
            if ("${_existing_sha}" STREQUAL "${BSSAN_REFLECTCPP_PINNED_SHA}")
                set(_need_export OFF)
            endif ()
        endif ()
        if (_need_export)
            file(REMOVE_RECURSE "${_export_dir}")
            file(MAKE_DIRECTORY "${_export_dir}")
            set(_tar_file "${CMAKE_BINARY_DIR}/_deps/reflectcpp-${_short_sha}.tar")
            execute_process(
                COMMAND "${GIT_EXECUTABLE}" "--git-dir=${_verified_mirror}" archive
                        --format=tar -o "${_tar_file}" "${BSSAN_REFLECTCPP_PINNED_SHA}"
                RESULT_VARIABLE _arc_rc
                ERROR_VARIABLE _arc_err
            )
            if (NOT _arc_rc EQUAL 0)
                message(FATAL_ERROR "git archive failed for ${BSSAN_REFLECTCPP_PINNED_SHA}: ${_arc_err}")
            endif ()
            execute_process(
                COMMAND "${CMAKE_COMMAND}" -E tar xf "${_tar_file}"
                WORKING_DIRECTORY "${_export_dir}"
                RESULT_VARIABLE _tar_rc
                ERROR_VARIABLE _tar_err
            )
            file(REMOVE "${_tar_file}")
            if (NOT _tar_rc EQUAL 0)
                message(FATAL_ERROR "tar extract failed for reflect-cpp archive: ${_tar_err}")
            endif ()
            file(WRITE "${_stamp_file}" "${BSSAN_REFLECTCPP_PINNED_SHA}\n")
        endif ()
        set(BSSAN_REFLECTCPP_RESOLVED_SRC "${_export_dir}")
        set(BSSAN_REFLECTCPP_SOURCE_KIND "local_mirror_archive")
        message(STATUS "reflect-cpp: clean git-archive @ ${BSSAN_REFLECTCPP_PINNED_SHA} (from ${_verified_mirror})")
    else ()
        # Portable network fetch of exact pinned commit on ssotmaxx (zero CMP0169 warnings).
        FetchContent_Declare(
            reflectcpp
            GIT_REPOSITORY "${BSSAN_REFLECTCPP_GIT_URL}"
            GIT_TAG "${BSSAN_REFLECTCPP_PINNED_SHA}"
            GIT_SHALLOW OFF
        )
        FetchContent_MakeAvailable(reflectcpp)
        execute_process(
            COMMAND "${GIT_EXECUTABLE}" -C "${reflectcpp_SOURCE_DIR}" rev-parse HEAD
            RESULT_VARIABLE _fc_rc
            OUTPUT_VARIABLE _fc_sha
            OUTPUT_STRIP_TRAILING_WHITESPACE
        )
        if (NOT _fc_rc EQUAL 0 OR NOT "${_fc_sha}" STREQUAL "${BSSAN_REFLECTCPP_PINNED_SHA}")
            message(FATAL_ERROR
                "Fetched reflect-cpp HEAD (${_fc_sha}) does not match pinned ssotmaxx SHA (${BSSAN_REFLECTCPP_PINNED_SHA}).")
        endif ()
        set(BSSAN_REFLECTCPP_RESOLVED_SRC "${reflectcpp_SOURCE_DIR}")
        set(BSSAN_REFLECTCPP_SOURCE_KIND "git_fetch")
        set(_reflectcpp_already_added ON)
        message(STATUS "reflect-cpp: verified git fetch @ ${BSSAN_REFLECTCPP_PINNED_SHA}")
    endif ()
endif ()

# Verify ssotmaxx-specific native JSON headers are actually present (guards against accidental main/release).
if (NOT EXISTS "${BSSAN_REFLECTCPP_RESOLVED_SRC}/include/rfl/json/Flags.hpp"
    OR NOT EXISTS "${BSSAN_REFLECTCPP_RESOLVED_SRC}/include/rfl/introspect.hpp")
    message(FATAL_ERROR
        "Resolved reflect-cpp (${BSSAN_REFLECTCPP_RESOLVED_SRC}) lacks ssotmaxx headers "
        "(include/rfl/json/Flags.hpp, include/rfl/introspect.hpp). Refusing non-ssotmaxx tree.")
endif ()

if (NOT _reflectcpp_already_added)
    add_subdirectory("${BSSAN_REFLECTCPP_RESOLVED_SRC}" "${CMAKE_BINARY_DIR}/_deps/reflectcpp-build" EXCLUDE_FROM_ALL)
endif ()
