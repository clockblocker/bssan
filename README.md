# `bssan` — C++20 Build, Header-Hygiene, Duplication & Compile-Time Sanitizer

Standalone C++20 implementation of **`bssan`**, built directly on prebuilt **LLVM 23** (`LLVMObject`, `LLVMDemangle`, `LLVMSupport`) and **`clockblocker/reflect-cpp`** (branch `ssotmaxx`, PR `#375`), engineered for sub-2s day-to-day edit-build-link iteration speed and zero-dependency single-binary Release installation.

Interactive HTML inspection stays in Node/JS (`ui/explore.mjs`, invoked via `bssan explore`).

---

## Architecture & Compile-Time Isolation

To keep ordinary edit-compile-relink cycles fast (~1.0–1.9s on 8 vCPUs) while using both LLVM and compile-time reflection (`reflect-cpp`), the codebase is strictly layered into 6 targets:

| Layer | Target | Includes | Notes |
| --- | --- | --- | --- |
| 0 | `bssan_model` (INTERFACE) | Pure STL DTO headers | **Zero LLVM, zero `reflect-cpp`, zero `<regex>`, zero `<filesystem>`** |
| 1 | `bssan_core` (STATIC) | `string_utils`, `file_io`, `sha256`, `process` | POSIX `fork`/`setpgid`/`killpg` timeout watchdog + kernel `wait4()` Peak RSS; zero-dependency RFC 6234 SHA-256 |
| 2 | `bssan_llvm` (SHARED in Debug, STATIC in Release) | `demangler.cpp`, `object_inspector.cpp` | **Only 2 `.cpp` files include `<llvm/...>`**; `-fno-rtti` privately; `-Wl,--exclude-libs,ALL` in Debug so downstream relinks take ~80–160 ms |
| 3 | `bssan_analysis` (STATIC) | Pure C++20 analysis engines | **Zero LLVM headers, zero `reflect-cpp` headers, zero `<regex>`** |
| 4 | `bssan_io` (STATIC + private `<rfl/json.hpp>` PCH) | Narrow per-domain JSON TUs | **Only layer that includes `<rfl/...>`**; private PCH saves ~30% compile time per TU |
| 5 | `bssan` (EXE) | `main`, `format_text`, `cmd_*` | Forward-declared DTOs in `cli_commands.hpp`; zero LLVM or `reflect-cpp` headers |
| 6 | Incremental CTest targets | `tests/test_*.cpp` | Pure algorithm tests do not even link LLVM or `reflect-cpp` |

---

## `reflect-cpp` Dependency Policy (`ssotmaxx`)

`bssan` tracks **`clockblocker/reflect-cpp` branch `ssotmaxx` (PR `#375`)** with **no fallback** to `main`, releases, stale checkouts, or system packages:

- Pinned SHA file: [`reflect-cpp.pin`](reflect-cpp.pin)
- Refresh / verify script:
  ```bash
  bash scripts/pin_reflectcpp_ssotmaxx.sh --check   # verify pin matches origin/ssotmaxx
  bash scripts/pin_reflectcpp_ssotmaxx.sh --update  # advance pin to latest origin/ssotmaxx
  ```
- CMake resolution ([`cmake/ReflectCpp.cmake`](cmake/ReflectCpp.cmake)):
  1. Optional local override `-DBSSAN_REFLECTCPP_SOURCE_DIR=/path` — strictly verifies `git rev-parse HEAD` matches `BSSAN_REFLECTCPP_PINNED_SHA` and working tree is clean (unless `-DBSSAN_REFLECTCPP_ALLOW_DIRTY=ON`).
  2. Read-only `git archive` from a verified local mirror (`-DBSSAN_REFLECTCPP_GIT_MIRROR` or sibling workbench mirror) when it contains the exact pinned SHA.
  3. Otherwise `FetchContent` from `https://github.com/clockblocker/reflect-cpp.git` at the pinned SHA, verified post-fetch.
  4. Build provenance (`bssan version` and `report` JSON reproducibility metadata) embeds the exact resolved branch, SHA, source kind, LLVM version, compiler, and linker.

---

## Build, Test & Install

```bash
# Fast Debug preset (-O0 -gline-tables-only, shared libbssan_llvm.so, private PCH, lld, no LTO)
cmake --preset dev
cmake --build --preset dev -j6
ctest --preset dev

# Release preset (-O2 -DNDEBUG, static LLVM, lld) & install to /usr/local/bin/bssan
cmake --preset release
cmake --build --preset release -j6
ctest --preset release
cmake --install build/release --prefix /usr/local
```

---

## Subcommands

| Command | Summary |
| --- | --- |
| `scan [dir]` | 3-pass header audit: Pass 1 include weight + bitset cut-edge dominators + `--flag-matrix`, Pass 2 self-containment + guard/collision + HeaderBS + SHA-256 cache, Pass 3 AST/trace/ELF/smells + budget gates. |
| `what-if-drop <dir> <hdr>` | In-memory `#include` drop simulator + `--transitive` sparse overlay shadowing (zero disk edits). |
| `build <build_dir\|.ninja_log>` | `.ninja_log` v5/v6 multi-run epoch segmentation, greedy worker-lane Gantt intervals, parallelism/idle-tail, p50/p90/p99, `--vs` comparison. |
| `trace <trace.json\|tu.cpp\|->` | Real Clang `-ftime-trace`, live `.cpp` TU, stdin `-`, `-p`/`--cdb`, `--vs` cross-stage `family_attribution` & `family_diffs`, `--ladder`, Clang 23 `-print-stats`, Pass 3 smells, plus `--opt-remarks <file.opt.yaml\|auto>` LLVM optimization remarks join. |
| `elf-diff`, `inspect-obj` | Direct `LLVMObject` (`ELFObjectFile`) + `llvm::demangle` — zero `nm`/`readelf`/`c++filt` subprocesses. |
| `dup <obj_or_dir...>` | Direct `LLVMObject` `SHT_GROUP` COMDAT & `Archive` (`.a`) extraction + `llvm::demangle`; separates COMDAT/weak compile redundancy from `STB_LOCAL` duplicates and multi-spec family unique footprint; `--binary` linked cross-check. |
| `link-audit <obj\|.a...>` | In-process LLVM `Archive` (`.a`) inspection + LLD `--time-trace`, `-Map`, `--why-extract`, `--print-gc-sections`, `--print-icf-sections`, `--cref`; separates emitted bytes from COMDAT/GC/ICF folding and final linked bytes. |
| `rebuild <build_dir>` | Native binary `.ninja_deps` v3/v4 reader + generic DOT `ninja -t graph` parser ignoring `style=dotted` order-only edges; safe isolated sandbox rebuilds by default; `--forbid-rebuild`/`--expect-rebuild`/`--max-recompiles` chains. |
| `churn <build_dir>` | Joins Git commit churn with Ninja reverse-dependency fanout, P-worker incremental wall latency (developer wait time), total compiler CPU seconds, and cache-miss likelihood (`--measure-top N` for sandbox verification). |
| `simulate <build_dir>` | Ninja DAG critical-path simulator & what-if architectural modeler (`--split-tu`, `--pch`, `--extract-header`, `--validate-against`), honestly labeled `estimated_simulation`. |
| `cache-audit` | Read-only `ccache`/`sccache` analytics, `warm_cache`/`cold_cache`/`uncached` state classification (`cache_state_mismatch` in `report`), and `CCACHE_DEBUG` input diffing for miss causes. |
| `host-telemetry` | Optional host noise telemetry capability probe (WSL detection, `perf stat` HW/SW counters, Linux PSI `/proc/pressure/{cpu,io,memory}`) with strict `null` honesty for unavailable counters. |
| `sample-compiler` | Out-of-band Clang/GCC internal sampling (`diagnostic_only: true`) classifying overload resolution, name mangling, AST allocation, debug info, and codegen/regalloc buckets correlated with `-ftime-trace`. |
| `stats <matrix.json...>` | Exact Student-t CDF/CI, Welch t-test, paired ABBA t-test & exact sign-flip permutation, exact Mann-Whitney U (`n1+n2<=16`), Hodges-Lehmann, Cliff's delta, Hedges' g, `min_samples=5` certainty cap, cross-run comparability (`cache_state_mismatch`, `telemetry_mode_mismatch`) & `vanished_on_rerun`, moved-TU `tu_accounting`. |
| `advise <report.json...>` | Multi-artifact (`matrix`, `dup`, `rebuild`, `churn`, `trace`, `scan`, `build`) deterministic priority ranking + `--runtime-profile` cold-code extraction & hot-path inline protection. |
| `report [matrix.json...]` | Schema `1.0` (`schema_version: 1`, `report_schema_version: "1.0"`), deterministic exit codes `0`/`1`/`2`/`3`, `--objective balanced\|wall\|size`, `--runtime-ab` statistical runtime regression gate, RFC 6234 SHA-256 input digests. |
| `diff <a.json> <b.json...>` | 2..N snapshot Pass 1/2/3 diff, canonicalized banned culprit routing, Pass 3 `>2x` MaxCFG cliff alert, `--fail-on-regressions`. |
| `matrix --refs a=ref,b=ref` | Sequential `-j1` interleaved ABBA rounds (`--rounds N`), `--strip-tool`, `{ref}` expansion in `-I`/`--tu`, `ABSENT` TU status, read-only `git archive` ref export, `-fsyntax-only` preflight, atomic per-row JSON checkpointing, `--merge`/`--only`. |
| `explore <report.html> [dir]` | Delegates interactive HTML grid/graph inspection to `ui/explore.mjs` (Node.js 18+). |
| `guide`, `version` | Command map and exact build/dependency provenance. |

---

## Performance Highlights (Clang 23.1.6, LLVM 23.1.6, `lld`, `reflect-cpp@ssotmaxx` `2e5c1fee`, 8-vCPU WSL)

- **Incremental `dev` edit-through-relink (N=5 medians)**: docs-only `14.4 ms`, CLI `1.09s`, algorithm `1.15–1.22s`, LLVM impl `1.33s`, trace engine `1.66s`, `stats_json` w/ PCH `2.03s` (vs `2.85s` w/o PCH), cold `dev` `16.03s`.
- **Release `-O2` runtime vs legacy Python**: `5.8×`–`15.1×` faster (`trace` 9.8 MB JSON `87.9 ms` vs `511.8 ms`; `dup` 9.8 MB ELF `26.4 ms` vs `281.1 ms`; `report` L1 cross-run + SHA-256 `7.0 ms` vs `105.6 ms`) with `35%`–`63%` lower Peak RSS.
- **Self-profile**: `bssan scan include` passes 41/41 headers (0 findings).

---

## Roadmap

See [`BACKLOG.md`](BACKLOG.md) for the prioritized post-port roadmap (8 items: Git churn × incremental latency, LLD & archive intelligence, LLVM optimization remarks, runtime profile correlation & gates, optional `perf stat`/PSI host telemetry, Ninja critical-path simulator, `ccache`/`sccache` analytics, and out-of-band compiler self-sampling).
