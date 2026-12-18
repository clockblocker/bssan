#include "bssan/io/simulate_json.hpp"

#include <rfl/NoOptionals.hpp>
#include <rfl/json.hpp>

namespace bssan {

std::string write_simulate_report_json(const SimulateReport& rep, bool pretty) {
    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write<rfl::NoOptionals>(rep, flags);
}

}  // namespace bssan
