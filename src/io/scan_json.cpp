#include "bssan/io/scan_json.hpp"

#include <rfl/Omittable.hpp>
#include <rfl/Rename.hpp>
#include <rfl/json.hpp>

namespace bssan {

namespace detail_scan_io {

struct WireScanReport {
    int schema_version = 1;
    std::string tool;
    std::string subcommand;
    rfl::Rename<"std", std::string> std_ver;
    std::vector<std::string> passes;
    rfl::Omittable<ScanPass1Report> pass1;
    rfl::Omittable<std::vector<ScanFlagMatrixEntry>> pass1_flag_matrix;
    rfl::Omittable<ScanPass2Report> pass2;
    rfl::Omittable<ScanPass3Report> pass3;
    std::vector<std::string> violations;
};

}  // namespace detail_scan_io

std::string write_scan_report_json(const ScanReport& rep, bool pretty) {
    detail_scan_io::WireScanReport w;
    w.schema_version = rep.schema_version;
    w.tool = rep.tool;
    w.subcommand = rep.subcommand;
    w.std_ver = rep.std_ver;
    w.passes = rep.passes;
    if (rep.pass1.has_value()) w.pass1 = *rep.pass1;
    if (rep.pass1_flag_matrix.has_value()) w.pass1_flag_matrix = *rep.pass1_flag_matrix;
    if (rep.pass2.has_value()) w.pass2 = *rep.pass2;
    if (rep.pass3.has_value()) w.pass3 = *rep.pass3;
    w.violations = rep.violations;

    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write(w, flags);
}

std::string write_what_if_drop_json(const WhatIfDropReport& rep, bool pretty) {
    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write(rep, flags);
}

}  // namespace bssan
