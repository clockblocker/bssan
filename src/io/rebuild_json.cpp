#include "bssan/io/rebuild_json.hpp"

#include <rfl/NoOptionals.hpp>
#include <rfl/json.hpp>

namespace bssan {

std::string write_rebuild_report_json(const RebuildReport& report, bool pretty) {
    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write<rfl::NoOptionals>(report, flags);
}

}  // namespace bssan
