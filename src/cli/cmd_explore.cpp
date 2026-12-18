#include "cli_commands.hpp"

#include "bssan/core/process.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

#if defined(__linux__)
#include <unistd.h>
#endif

namespace bssan::cli {

namespace {

std::filesystem::path self_exe_dir() {
#if defined(__linux__)
    std::error_code ec;
    auto exe = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (!ec && !exe.empty()) return exe.parent_path();
#endif
    return {};
}

}  // namespace

int run_explore_cmd(const std::vector<std::string>& args) {
    for (const auto& a : args) {
        if (a == "-h" || a == "--help") {
            std::cout <<
                "Usage: bssan explore <report.html> [output_dir] [options]\n\n"
                "Delegates interactive HTML grid/graph inspection directly to the JS/TS\n"
                "explore.mjs engine (requires Node.js 18+ and Chromium / BSSAN_CHROME).\n";
            return 0;
        }
    }
    if (args.empty()) {
        std::cerr << "error: explore requires <report.html> [output_dir]\n";
        return 2;
    }

    auto node = find_executable("node");
    if (!node.has_value()) {
        std::cerr << "error: install Node.js 18+ to use `explore`\n";
        return 2;
    }

    std::vector<std::filesystem::path> candidates;
    if (const char* env_script = std::getenv("BSSAN_EXPLORE_SCRIPT"); env_script && *env_script) {
        candidates.emplace_back(env_script);
    }
    const auto exe_dir = self_exe_dir();
    if (!exe_dir.empty()) {
        candidates.push_back(exe_dir / ".." / "share" / "bssan" / "explore.mjs");
        candidates.push_back(exe_dir / ".." / "ui" / "explore.mjs");
        candidates.push_back(exe_dir / ".." / ".." / "ui" / "explore.mjs");
    }
    candidates.push_back(std::filesystem::path("/usr/local/share/bssan/explore.mjs"));
    candidates.push_back(std::filesystem::current_path() / "ui" / "explore.mjs");
    candidates.push_back(std::filesystem::current_path() / ".." / "ui" / "explore.mjs");

    std::filesystem::path script_path;
    for (const auto& c : candidates) {
        std::error_code ec;
        if (std::filesystem::is_regular_file(c, ec)) {
            script_path = std::filesystem::weakly_canonical(c, ec);
            break;
        }
    }
    if (script_path.empty()) {
        std::cerr << "error: could not locate explore.mjs (checked installed share/bssan/ and ui/)\n";
        return 2;
    }

    std::vector<std::string> cmd = {*node, script_path.string()};
    cmd.insert(cmd.end(), args.begin(), args.end());
    auto proc = run_subprocess_guarded(cmd, std::nullopt, std::nullopt, std::nullopt);
    if (!proc.stdout_text.empty()) std::cout << proc.stdout_text;
    if (!proc.stderr_text.empty()) std::cerr << proc.stderr_text;
    return proc.returncode;
}

}  // namespace bssan::cli
