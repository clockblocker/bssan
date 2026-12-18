#include "cli_commands.hpp"

#include "bssan/analysis/host_telemetry.hpp"
#include "bssan/core/file_io.hpp"
#include "bssan/io/telemetry_json.hpp"

#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace bssan::cli {

int run_host_telemetry_cmd(const std::vector<std::string>& args) {
    std::optional<std::string> json_out;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto& a = args[i];
        if (a == "-h" || a == "--help") {
            std::cout <<
                "Usage: bssan host-telemetry [--json PATH|-]\n\n"
                "Probe host noise telemetry capabilities (WSL detection, perf stat HW/SW\n"
                "counters, Linux PSI /proc/pressure/{cpu,io,memory}). Unavailable counters\n"
                "always serialize as JSON null (never 0).\n";
            return 0;
        } else if (a == "--json") {
            if (i + 1 >= args.size()) {
                std::cerr << "error: missing argument for --json\n";
                return 2;
            }
            json_out = args[++i];
        } else if (a == "--no-color") {
            // accepted
        } else {
            std::cerr << "error: unknown option: " << a << "\n";
            return 2;
        }
    }

    auto rep = run_host_telemetry_probe();
    if (json_out.has_value()) {
        const std::string js = write_host_telemetry_probe_json(rep, true);
        if (*json_out == "-") {
            std::cout << js;
        } else {
            std::string err;
            if (!write_string_to_file(*json_out, js, err)) {
                std::cerr << "error: " << err << "\n";
                return 2;
            }
            std::cout << format_host_telemetry_probe(rep);
        }
    } else {
        std::cout << format_host_telemetry_probe(rep);
    }
    return 0;
}

}  // namespace bssan::cli
