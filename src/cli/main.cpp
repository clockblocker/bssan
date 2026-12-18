#include "cli_commands.hpp"

#include "bssan/build_info.hpp"

#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace {

void print_help() {
    std::cout <<
        "BSSan (C++20 + LLVM " << bssan::build_info::kLlvmVersion
        << " + reflect-cpp@" << bssan::build_info::kReflectCppBranch << ")\n\n"
        "Usage: bssan <subcommand> [options]\n\n"
        "Subcommands:\n"
        "  scan [dir]                   3-pass scan: Pass 1 include weight/cut-edges, Pass 2 hygiene, Pass 3 stats/ELF\n"
        "  what-if-drop <dir> <hdr>     In-memory #include drop simulator (PP LOC & banned header delta)\n"
        "  build <build_dir|.ninja_log> Analyze Ninja build wall/CPU/parallelism, slowest TUs, --vs\n"
        "  trace <trace.json|tu.cpp>    Clang -ftime-trace & TU profiler (self/incl families, attribution, smells)\n"
        "  elf-diff <a.o> <b.o>         In-process LLVM ELF section, symbol, and template-family diff\n"
        "  inspect-obj <file.o>         In-process LLVM ELF section, symbol, and family inspector\n"
        "  dup <obj_or_dir...>          In-process LLVM cross-TU COMDAT/local template duplication analyzer\n"
        "  link-audit <obj|.a...>       LLVM archive & LLD (--time-trace/-Map/--why-extract/GC/ICF) audit\n"
        "  rebuild <build_dir>          Safe isolated incremental rebuild analyzer (native .ninja_deps + sandbox)\n"
        "  churn <build_dir>            Git churn x incremental rebuild latency & developer wait model\n"
        "  stats <matrix.json...>       Statistical confidence, noise detection & cross-run replication\n"
        "  advise <report.json...>      Ranked evidence-backed optimization recommendations\n"
        "  report [matrix.json...]      Versioned machine-readable regression gate (schema 1.0, exit 0/1/2/3)\n"
        "  matrix --refs a=ref,b=ref    Single-threaded (-j1) A/B matrix (--rounds, --strip-tool, --merge)\n"
        "  diff <a.json> <b.json...>    Multi-snapshot Pass 1/2/3 diff + --fail-on-regressions gate\n"
        "  simulate <build_dir>         Ninja critical-path & what-if simulator (TU split, PCH, header extract)\n"
        "  cache-audit [options]        ccache/sccache stats, warm/cold/uncached state & miss-cause diffing\n"
        "  host-telemetry               Probe perf stat HW/SW & Linux PSI host noise telemetry capabilities\n"
        "  sample-compiler [options]    Out-of-band Clang/GCC internal sampling & -ftime-trace correlation\n"
        "  explore <report.html> [dir]  Interactive grid/graph inspection via JS explore.mjs bridge\n"
        "  guide                        Print concise command map & verification rules\n"
        "  version                      Print build provenance (reflect-cpp ssotmaxx SHA, LLVM, compiler, linker)\n\n"
        "Run `bssan <subcommand> --help` for subcommand options.\n";
}

void print_version() {
    std::cout << "bssan " << bssan::build_info::kVersion << "\n"
              << "  reflect-cpp branch : " << bssan::build_info::kReflectCppBranch << "\n"
              << "  reflect-cpp sha    : " << bssan::build_info::kReflectCppSha << "\n"
              << "  reflect-cpp source : " << bssan::build_info::kReflectCppSourceKind << "\n"
              << "  llvm version       : " << bssan::build_info::kLlvmVersion << "\n"
              << "  compiler           : " << bssan::build_info::kCompilerId << " "
              << bssan::build_info::kCompilerVersion << "\n"
              << "  build type / linker: " << bssan::build_info::kBuildType << " / "
              << bssan::build_info::kLinker << "\n";
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_help();
        return 0;
    }

    const std::string head(argv[1]);
    std::vector<std::string> rest;
    rest.reserve(static_cast<std::size_t>(argc > 2 ? argc - 2 : 0));
    for (int i = 2; i < argc; ++i) rest.emplace_back(argv[i]);

    if (head == "-h" || head == "--help" || head == "help") {
        print_help();
        return 0;
    }
    if (head == "-V" || head == "--version" || head == "version") {
        print_version();
        return 0;
    }
    if (head == "scan") return bssan::cli::run_scan_cmd(rest);
    if (head == "what-if-drop") return bssan::cli::run_whatif_cmd(rest);
    if (head == "build") return bssan::cli::run_build_cmd(rest);
    if (head == "trace") return bssan::cli::run_trace_cmd(rest);
    if (head == "elf-diff") return bssan::cli::run_elf_diff_cmd(rest);
    if (head == "inspect-obj") return bssan::cli::run_inspect_obj_cmd(rest);
    if (head == "dup") return bssan::cli::run_dup_cmd(rest);
    if (head == "link-audit") return bssan::cli::run_link_audit_cmd(rest);
    if (head == "rebuild") return bssan::cli::run_rebuild_cmd(rest);
    if (head == "churn") return bssan::cli::run_churn_cmd(rest);
    if (head == "stats") return bssan::cli::run_stats_cmd(rest);
    if (head == "advise") return bssan::cli::run_advise_cmd(rest);
    if (head == "report") return bssan::cli::run_report_cmd(rest);
    if (head == "diff") return bssan::cli::run_diff_cmd(rest);
    if (head == "matrix") return bssan::cli::run_matrix_cmd(rest);
    if (head == "simulate") return bssan::cli::run_simulate_cmd(rest);
    if (head == "cache-audit") return bssan::cli::run_cache_audit_cmd(rest);
    if (head == "host-telemetry") return bssan::cli::run_host_telemetry_cmd(rest);
    if (head == "sample-compiler") return bssan::cli::run_sample_compiler_cmd(rest);
    if (head == "explore") return bssan::cli::run_explore_cmd(rest);
    if (head == "guide") {
        print_help();
        return 0;
    }

    // Default mode (like Python `bssan <dir>`): treat path/options as `scan`.
    std::vector<std::string> all_args;
    all_args.reserve(static_cast<std::size_t>(argc - 1));
    for (int i = 1; i < argc; ++i) all_args.emplace_back(argv[i]);
    if (head.starts_with("-") || std::filesystem::exists(head)) {
        return bssan::cli::run_scan_cmd(all_args);
    }

    std::cerr << "error: unknown subcommand '" << head << "' (run `bssan --help`)\n";
    return 2;
}
