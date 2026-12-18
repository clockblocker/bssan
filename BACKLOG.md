# `bssan` C++ Backlog (Post-Full-Port Follow-Ups)

- **Owner / Primary Implementation**: C++20 `bssan` under `/root/bssan/`.
- **Python Status**: Frozen for all new features and bug fixes (kept read-only as historical reference and JS/HTML visualizer bridge).
- **Dependency Policy**: `clockblocker/reflect-cpp` branch **`ssotmaxx`** (PR `#375`) pinned by full 40-hex SHA in [`reflect-cpp.pin`](reflect-cpp.pin) (no fallback to `main`, releases, stale checkouts, or system packages). Prebuilt LLVM 23 isolated behind `bssan_llvm`.
- **Architectural Guardrail**: Every new item must preserve `<llvm/...>` isolation in `bssan_llvm`, `<rfl/...>` isolation in `bssan_io`, zero `<regex>` in analysis code, and fast incremental dev edit-through-relink (~1–2s).

---

## Priority 1 — Git Churn × Incremental Rebuild Latency & Cache-Miss Developer Wait Model `[IMPLEMENTED: bssan churn, test_churn]`

### Existing Coverage (Deduplicated)
- `bssan rebuild` (`src/analysis/rebuild.cpp`) already provides:
  - Native binary `.ninja_deps` (v3/v4) reader and `ninja -t graph` DOT parser (ignoring `style=dotted` order-only edges).
  - Reverse dependency reachability, static fanout counts, historical `.ninja_log` CPU duration estimates, and isolated sandbox incremental rebuild measurement (`compile_count`, `link_count`, `wall_ms`, `compile_cpu_ms`).
- `bssan build` (`src/analysis/ninja_build.cpp`) already extracts per-TU historical durations and parallelism from `.ninja_log`.

### Remaining Gaps
- No Git history ingestion (`git log --numstat` / touch frequency / recency-weighted churn per file).
- No join between file churn frequency, transitive Ninja fanout, measured incremental wall latency (developer wait time, incl. relink), and total compiler CPU-seconds.
- No cache-miss likelihood weighting (e.g., headers touched alongside generated/config files vs leaf `.cpp` files, or `ccache`/`sccache` miss correlation from Priority 7).
- No separation in ranking output between **developer wall waiting time** (`churn × incremental_wall_ms`, critical-path + relink) and **fleet/CI total compiler seconds** (`churn × sum(recompiled_tu_cpu_ms)`).

### Concrete Evidence
- **OBS trial evidence**:
  - `Obs.h` was touched **8 times** with **39 of 44** files affected (high fanout × medium churn = dominant developer wait & CI CPU tax).
  - `SceneItems.cpp` was touched **11 times** with **1** file affected (higher touch count, tiny blast radius = single-TU compile + relink only).
- Ranking by raw touch count alone misprioritizes `SceneItems.cpp` over `Obs.h`; ranking by `churn × measured incremental wall_ms` vs `churn × total_cpu_ms` exposes both developer wait bottlenecks and CI CPU hotspots distinctly.

### Acceptance & Test Criteria
- **CLI / JSON**: New `bssan churn <build_dir> [--repo DIR] [--since SPEC]` (and integration into `advise`) emitting strict versioned JSON with separate `developer_wait_score_ms` (wall + relink) and `total_compiler_cpu_ms`, plus per-file `{path, commits, affected_tus, total_tus, est_inc_wall_ms, est_inc_cpu_ms, cache_miss_likelihood, evidence_kind}`.
- **Portable test fixture**: Synthetic Git repo + Ninja build with a shared umbrella header touched 8× affecting 10/12 TUs and a leaf `.cpp` touched 12× affecting 1/12 TUs; assert umbrella header ranks #1 on both developer wait and total compiler CPU, leaf `.cpp` ranks below it despite higher commit count, and working tree is never mutated.
- **Missing-data honesty**: When `.ninja_log` lacks timings for some TUs or Git shallow clone limits history, emit `coverage_pct` and `null` estimates instead of fabricating zeros; never claim `measured` for statically estimated wall times.

---

## Priority 2 — Linker Intelligence (LLD Time-Traces, Maps, Cross-References, Archive Extraction, GC & ICF) `[IMPLEMENTED: bssan link-audit + dup .a, test_link_audit]`

### Existing Coverage (Deduplicated)
- `bssan dup` (`src/analysis/duplication.cpp`) + `bssan_llvm` (`src/llvm/object_inspector.cpp`) already inspect individual ELF `.o` files and linked binaries in-process via `LLVMObject` (`SHT_GROUP` COMDAT + `STB_LOCAL` + `llvm::demangle`), separating COMDAT-folded redundant compile work from post-COMDAT unique footprint and cross-checking surviving symbol sizes against `--binary`.
- `bssan elf-diff` / `inspect-obj` already inspect section & symbol sizes in-process via LLVM.

### Remaining Gaps
- No `llvm::object::Archive` (`.a`) member inspection inside `bssan_llvm` — cannot currently see symbol repetition across static archive members before link.
- No LLD `--time-trace` JSON analyzer (link phase breakdown: input file reading, ICF, GC, symbol resolution, relocation scan, output write).
- No parsers for LLD diagnostic outputs: `-Map=<file>`, `--cref`, `--why-extract=<file>`, `--print-gc-sections`, and `--print-icf-sections`.
- No unified "emitted in `.o`/`.a` -> extracted by linker -> GC'd / ICF'd / COMDAT-folded -> surviving final linked bytes" attribution table.

### Concrete Evidence
- **OBS trial evidence**: `Error::format_missing_fields_into` appeared as **15 × 2,142 B** (`32,130 B` total emitted) across static archive members, yet survived **once at 2,142 B** after linking (`30,000 B` of compile + archive + linker-input work with `0 B` further linked-binary reduction from deduplicating exact COMDAT copies).
- Similarly, in our own `ssotmaxx` real-object parity check (`inputs.o` + `probe.o` + `example.o`), `bssan dup` measured `615,568 B` of COMDAT/weak redundant codegen that folds at link time.

### Acceptance & Test Criteria
- **LLVM Archive support**: Extend `bssan_llvm` (`object_inspector.cpp`) with `llvm::object::Archive` iteration so `dup` and `link-audit` inspect `.a` archive members directly in-process (zero `ar`/`readelf` spawns).
- **LLD artifact ingestion**: Add pure-C++ parsers in `bssan_analysis` for LLD `--time-trace` JSON (via `bssan_io`), `-Map`, `--why-extract`, `--print-gc-sections`, and `--print-icf-sections`.
- **Portable test fixture**: Build a 3-TU static library `.a` + executable with `ld.lld` emitting `--time-trace`, `-Map`, `--why-extract`, `--gc-sections --print-gc-sections`, and `--icf=all --print-icf-sections` containing: (a) a repeated COMDAT function emitted across 3 archive members folding to 1 linked copy, (b) an unused function removed by `--gc-sections`, and (c) two identical `static` functions merged by `--icf=all`. Assert exact separation of `emitted_archive_bytes`, `comdat_folded_bytes`, `gc_discarded_bytes`, `icf_folded_bytes`, and `linked_surviving_bytes`.

---

## Priority 3 — LLVM Optimization Remarks Join (`-fsave-optimization-record`) `[IMPLEMENTED: bssan trace --opt-remarks, test_opt_remarks]`

### Existing Coverage (Deduplicated)
- `bssan trace` (`src/analysis/trace_analyzer.cpp`, `src/analysis/attribution.cpp`) already parses `-ftime-trace` (`Instantiate*`, `OptFunction`, `RunPass`, `CodeGen Function`) and joins frontend/optimizer/ELF stages via `identity.cpp` (`normalize_family_name`, `strip_template_args`).
- `bssan_llvm` already provides in-process `llvm::demangle` and `LLVMObject` symbol sizes.

### Remaining Gaps
- No ingestion of LLVM optimization remarks emitted by `-fsave-optimization-record` (YAML `.opt.yaml` or bitstream `.opt.bitstream` via prebuilt `LLVMRemarks` if available in `/opt/llvm-23.1.6`).
- No grouping of `Passed` / `Missed` / `Analysis` remarks for `inline`, `loop-vectorize`, `slp-vectorizer`, and `loop-unroll` by demangled function/family and source `file:line`.
- No join correlating inlining/unrolling/vectorization remark counts with `-ftime-trace` `OptFunction` time and ELF `.text` symbol growth.

### Concrete Evidence
- Backend-dominated TUs (`Backend > 45%` of `ExecuteCompiler`, flagged by `trace` smells and `advise`) often grow due to aggressive inlining or loop unrolling inflating IR before `OptFunction` / instruction selection, which `-ftime-trace` alone attributes to the caller without explaining *which* inline/unroll decision expanded the IR.

### Acceptance & Test Criteria
- **Parser & isolation**: Keep any LLVM `remarks::RemarkParser` usage isolated inside `bssan_llvm` (or a pure-C++ YAML subset parser in `bssan_analysis`), emitting plain Layer 0 DTOs.
- **Join semantics**: Join remarks to `OptFunction` and ELF symbols by mangled function name first, then normalized demangled family; preserve `null` when a side lacks a match (never synthesize 0).
- **Portable test fixture**: Compile a small C++20 TU with `-O2 -ftime-trace -fsave-optimization-record` containing (a) a force-inlined helper (`Passed` inline), (b) a `__attribute__((noinline))` call (`Missed` inline), and (c) a vectorizable loop (`Passed` vectorize). Verify `bssan trace --opt-remarks <file.opt.yaml>` reports exact passed/missed counts joined onto caller `OptFunction` ms and ELF byte sizes.

---

## Priority 4 — Runtime Profile Correlation, Cold-Code Extraction & Runtime Regression Gates `[IMPLEMENTED: advise --runtime-profile, report --runtime-ab, test_runtime_gate]`

### Existing Coverage (Deduplicated)
- `bssan advise` (`src/analysis/recommend.cpp`) already attaches textual guardrails warning against trading runtime performance for compile-time wins and emits falsifiable `next_ab_test` commands.
- `bssan report` (`src/analysis/regression.cpp`) already implements schema `1.0` automated exit gates (`0/1/2/3`) with statistical confidence (`statistics.cpp`) over compile-time `wall_s`, `rss_mb`, and deterministic `.o` size metrics.
- `bssan dup` and `trace` already quantify per-symbol / per-family compile time and ELF code bytes.

### Remaining Gaps
- No ingestion of runtime profiling data (`perf script` / `perf report` / folded stacks / Linux `perf.data` text exports) or structured ABBA runtime benchmark JSONs (e.g., `obs-ws-protocol-bench` / `pilot-dispatch-abba.json`).
- No automated cold-vs-hot classification joining per-symbol runtime sample share against compile cost (`OptFunction` ms, `Instantiate*` ms, ELF bytes) to prioritize **cold-code outlining / explicit instantiation** (high compile cost, ~0% runtime samples) while tagging hot symbols as **do-not-outline / keep-inline**.
- No **runtime regression gate** inside `bssan report --runtime-ab <abba.json>` that blocks candidate acceptance (`exit 1` / `regress`) if a compile-time optimization causes a statistically confirmed runtime slowdown beyond threshold (or `exit 3` / `inconclusive` if runtime variance is too high).

### Concrete Evidence
- During the `ssotmaxx` campaign (`pilot-dispatch-abba.json` and `rfl::Flatten` `+13 ns` diagnostic), outlining hot template paths or losing `RFL_ALWAYS_INLINE` caused measurable runtime regressions (`+8%`), whereas factoring cold error-formatting/schema paths saved both compile time and `.o` size with zero runtime penalty.

### Acceptance & Test Criteria
- **Cold-code prioritizer**: Join runtime profile (symbol -> sample %) with `trace`/`dup` artifacts; classify symbols into `hot` (`>= hot_threshold_pct`), `warm`, and `cold` (`== 0` or `< cold_threshold_pct`); rank `cold` high-compile-cost symbols highest for extraction/outlining and flag `hot` symbols with explicit inline-protection warnings.
- **Runtime gate in `report`**: Add `--runtime-ab <path>` to `bssan report` reusing `statistics.cpp` (paired ABBA / Welch / Mann-Whitney / `min_samples` guard); reject (`exit 1`) on confirmed runtime latency regression even if compile wall/size improved.
- **Portable test fixture**: Synthetic folded runtime profile (95% samples in `hot_loop`, 0% in `cold_error_formatter`) + compile artifacts -> assert `advise` recommends extracting `cold_error_formatter` and warns against outlining `hot_loop`; synthetic ABBA runtime JSON with confirmed `+6%` latency regression + `-10%` compile-time win -> assert `report` returns `exit 1` (`verdict="regress"`, reason code `runtime_regression`).

---

## Priority 5 — Optional Host Noise Telemetry (`perf stat` & Linux PSI) with Honest Capability Detection `[IMPLEMENTED: bssan host-telemetry, test_host_telemetry]`

### Existing Coverage (Deduplicated)
- `bssan` `process.cpp` already captures kernel `wait4()` `rusage` (Peak RSS MB, user/sys CPU seconds) and `statistics.cpp` detects timing noise statistically (CV%, spread, monotonic warmup drift, cross-run baseline drift, `vanished_on_rerun`).

### Remaining Gaps
- No optional hardware/OS noise telemetry during timed benchmark cells (`matrix`, `trace`, `rebuild`):
  - `perf stat` counters (`cycles`, `instructions`, `cache-misses`, `page-faults`, `context-switches`, `cpu-migrations`).
  - Linux Pressure Stall Information (PSI) deltas from `/proc/pressure/{cpu,io,memory}` (`some avg10`, `full avg10`, `total` microsecond deltas across each cell).
- No pre-run capability probe (`perf_event_paranoid`, WSL virtualized PMU unavailability, missing `/proc/pressure/*`).

### Concrete Evidence
- On this WSL2 host (and many cloud CI runners), hardware PMU counters (`cycles`, `instructions`, `cache-misses`) are frequently unsupported or restricted, while software counters (`context-switches`, `page-faults`, `cpu-migrations`) or `/proc/pressure/*` may or may not be present depending on kernel config.
- Un-replicated L1 wall-time noise (`-5.1%` -> `-0.3%` in `lib-l1-ab.json` vs `lib-l1-l2-ab.json`) motivates capturing host contention signals alongside wall time so `report` can distinguish host contention from compiler work.

### Acceptance & Test Criteria
- **Strict honesty / unknown semantics**: Capability probe runs once before measurement and records `telemetry_capabilities: {perf_hw, perf_sw, psi_cpu, psi_io, psi_memory}`. Any unavailable or unsupported counter MUST serialize as `null` with explicit status `"unavailable"` / `"unsupported_in_environment"` — **NEVER `0`**, and never fail the benchmark when unavailable (opt-in `--host-telemetry auto|off|require`, default `auto` or `off` for zero overhead on fast runs).
- **Zero perturbation rule**: PSI reads use lightweight `/proc/pressure/*` open/read before and after child execution; `perf stat` wrapper is opt-in and explicitly recorded in `reproducibility` metadata so comparability checks flag telemetry-on vs telemetry-off runs.
- **Portable test fixture**: Unit tests with mocked `/proc/pressure/*` snapshots (computing exact `total` µs deltas) and mocked `perf stat -x,` outputs including `<not supported>` / `<not counted>` tokens (asserting those deserialize to `std::nullopt` -> JSON `null`, never `0`). Live probe test on WSL verifying graceful degradation without errors.

---

## Priority 6 — Ninja Critical-Path Simulator & What-If Build-Architecture Modeler `[IMPLEMENTED: bssan simulate, test_simulate]`

### Existing Coverage (Deduplicated)
- `bssan build` (`src/analysis/ninja_build.cpp`) already parses `.ninja_log` v5/v6, computes actual worker lanes, parallelism, and idle tail.
- `bssan rebuild` (`src/analysis/rebuild.cpp`) already reads binary `.ninja_deps` (v3/v4) and parses `ninja -t graph` DOT edges cleanly.

### Remaining Gaps
- No DAG-based list-scheduling simulator replaying `(ninja graph + measured TU durations)` at arbitrary `-j P` parallelism to compute true dependency-constrained critical path and slack per target.
- No what-if architectural modeling on top of the DAG simulator:
  - **PCH introduction** (adding a shared PCH compilation node + edge to consuming TUs, subtracting estimated shared header parse time from each consumer).
  - **Header extraction / split** (removing edges from `.ninja_deps` fanout).
  - **Long-pole TU split** (splitting one long-pole node of duration $D$ into $k$ parallel nodes of duration $D/k + \text{parse\_overhead}$).
- No automated validation mode comparing simulated predictions against an actual measured `bssan build after/ --vs before/` A/B build.

### Concrete Evidence
- `bssan advise` (`rec:long-pole-tu-split`) currently notes the trade-off qualitatively ("splitting a TU increases total CPU slightly due to duplicate header parsing; verify parallel wall time vs `-j1` Suite Totals"), but cannot yet simulate whether splitting a specific long-pole TU or adding a PCH actually reduces wall time at `-j8` given link barriers and worker saturation.

### Acceptance & Test Criteria
- **Honest labeling**: Every simulated output field and report header MUST carry `"evidence_kind": "estimated_simulation"` (never `"measured"`), explicitly listing model assumptions (`parallelism_j`, `parse_overhead_ms`, `pch_build_ms`).
- **Validation calibration**: Support `--validate-against <after_build_dir>` computing exact `predicted_wall_ms` vs `actual_wall_ms` error (ms and %).
- **Portable test fixture**: Synthetic 6-node Ninja DAG with a 4s long-pole TU + 1s link step at `-j4`: assert simulator reproduces exact baseline critical path (`5000 ms`), predicts wall reduction when splitting the 4s TU into 2×2.2s TUs (`3200 ms` wall, `+400 ms` CPU), and matches a real Ninja build replay within deterministic tolerance on synthetic sleep/compile edges.

---

## Priority 7 — Compiler Cache (`ccache` / `sccache`) Analytics & Miss-Cause Diagnostics `[IMPLEMENTED: bssan cache-audit, test_cache_audit]`

### Existing Coverage (Deduplicated)
- `bssan scan` (`src/analysis/scan_engine.cpp`) has its own internal Pass 2 SHA-256 cache (`--no-cache`), and `CMakeLists.txt` intentionally keeps `BSSAN_ENABLE_CCACHE=OFF` by default so build measurements stay clean.

### Remaining Gaps
- No parsing of `ccache --show-stats` / `--print-stats` / `CCACHE_DEBUG` / `CCACHE_LOGFILE` or `sccache --show-stats --stats-format json`.
- No build-state classification separating **clean uncached builds**, **cold-cache fills**, and **warm-cache hits** in `bssan build` / `bssan report`.
- No miss-cause attribution explaining *why* cache misses occurred (e.g., absolute build/temp directory paths without `-fdebug-prefix-map` / `base_dir`, changing `-D` macros or `__DATE__`/`__TIME__`, compiler flag drift, PCH mismatch, or touched umbrella headers).

### Concrete Evidence
- In multi-worktree / sandbox workflows (such as `.work/` ref exports or CI containers with differing checkout paths), accidental path leaks into flags or debug info silently tank cache hit rates from >90% to 0%, masking real compile-time improvements or making warm builds look like clean builds.

### Acceptance & Test Criteria
- **Zero-side-effect inspection**: Read-only snapshot deltas (`before` vs `after` stats) for both `ccache` and `sccache`, plus log/debug-dir diffing of two cache-miss inputs to pinpoint the exact differing hash input (path, flag, preprocessor define, or header content hash).
- **Explicit cache state in reports**: Tag builds with `cache_state`: `"uncached"`, `"cold_cache"`, `"warm_cache"`, `"mixed"`, or `"unknown"`; `report` comparability flags comparing a `warm_cache` run against an `uncached` run as `cache_state_mismatch` (`exit 2`).
- **Portable test fixture**: Run two builds in a temp directory with `ccache` (available on this host: `ccache 4.5.1`) using isolated `CCACHE_DIR`: (1) cold cache -> verify `cache_state="cold_cache"`, 0% hit rate; (2) warm rebuild -> verify `cache_state="warm_cache"`, 100% hit rate; (3) rebuild with changed `-DFOO=1` or unmapped path -> verify miss-cause classifier attributes the miss accurately to `flag_or_define_change` / `path_mismatch`.

---

## Priority 8 — Out-of-Band Compiler Self-Sampling (Clang / GCC Diagnostic Profiler) `[IMPLEMENTED: bssan sample-compiler, test_compiler_sampler]`

### Existing Coverage (Deduplicated)
- `bssan trace` already profiles Clang `-ftime-trace` (`Source`, `Instantiate*`, `OptFunction`, `RunPass`, `CodeGen Function`) and `-Xclang -print-stats`, and `process.cpp` enforces safe process-group timeouts.

### Remaining Gaps
- No out-of-band sampling profiler (`perf record` + `perf script` / symbol resolution) targeting the compiler binaries themselves (`clang++` / `cc1plus`) in a **separate diagnostic run strictly outside timed benchmark loops**.
- No bucketed attribution of opaque compiler CPU time that `-ftime-trace` either omits (below granularity threshold) or collapses into coarse buckets — specifically:
  - Overload resolution (`clang::Sema::PerformOverloadResolution` / `DeduceTemplateArguments` / GCC `resolve_nondeduced_context`)
  - Name mangling (`ItaniumMangleContextImpl` / `mangle_decl`)
  - AST allocation / allocator overhead (`BumpPtrAllocator` / `ASTContext`)
  - Debug info generation (`CGDebugInfo` / `DwarfDebug`)
  - Backend instruction selection / register allocation (`SelectionDAG` / `RAGreedy`)
- No correlation view joining compiler stack-sample buckets with `-ftime-trace` phase totals (and offering GCC visibility where `-ftime-trace` does not exist).

### Concrete Evidence
- Large C++20 reflection TUs (`reflect-cpp`, OBS handlers) frequently exhibit significant gaps between `ExecuteCompiler` and the sum of traced fine-grained events (thousands of sub-granularity overload resolutions, concept checks, and mangling calls), and GCC builds (`g++ -O2`) have no `-ftime-trace` equivalent at all.

### Acceptance & Test Criteria
- **Strict separation from timed runs**: Compiler sampling MUST run ONLY as an explicit separate diagnostic mode (e.g., `bssan trace <tu> --sample-compiler`), NEVER inside timed `matrix` or `wall_s` measurement loops; JSON marks sampled data with `"diagnostic_only": true`.
- **Capability detection & symbol honesty**: Probe `perf record` permission and compiler debug/export symbol availability (similar to Priority 5); on WSL or stripped compilers without symbols, report `"status": "unavailable"` with exact reason instead of silent empty buckets.
- **Portable test fixture**: Pure-C++ unit tests against synthetic `perf script` folded compiler stacks covering Clang (`clang::Sema::AddOverloadCandidate`, `clang::ItaniumMangleContextImpl::mangleName`, `clang::CodeGen::CGDebugInfo`, `llvm::SelectionDAGISel`) and GCC (`add_template_candidate`, `write_mangled_name`, `dwarf2out_finish`) asserting exact bucket classification, percentages, and correlation against a `-ftime-trace` JSON; live capability check test confirming safe exit when `perf` sampling is unavailable.
