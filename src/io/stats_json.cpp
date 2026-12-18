#include "bssan/io/stats_json.hpp"

#include "bssan/core/file_io.hpp"

#include <rfl/DefaultIfMissing.hpp>
#include <rfl/json.hpp>

namespace bssan {

bool read_matrix_report_json_str(std::string_view json_text, MatrixReport& out, std::string& err) {
    auto res = rfl::json::read<MatrixReport, rfl::DefaultIfMissing>(json_text);
    if (!res) {
        err = res.error().what();
        return false;
    }
    out = std::move(*res);
    return true;
}

bool read_matrix_report_json_file(const std::filesystem::path& path, MatrixReport& out, std::string& err) {
    std::string contents;
    if (!read_file_to_string(path, contents, err)) return false;
    return read_matrix_report_json_str(contents, out, err);
}

std::string write_matrix_confidence_json(const MatrixConfidenceReport& report, bool pretty) {
    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write<rfl::NoOptionals>(report, flags);
}

std::string write_stochastic_comparison_json(const StochasticComparison& comp, bool pretty) {
    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write<rfl::NoOptionals>(comp, flags);
}

}  // namespace bssan
