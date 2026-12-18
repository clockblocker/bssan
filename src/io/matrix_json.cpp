#include "bssan/io/matrix_json.hpp"

#include "bssan/core/file_io.hpp"

#include <rfl/DefaultIfMissing.hpp>
#include <rfl/json.hpp>

#include <filesystem>
#include <system_error>

namespace bssan {

bool read_matrix_full_report_file(const std::filesystem::path& path,
                                  MatrixFullReport& out,
                                  std::string& err) {
    std::string content;
    if (!read_file_to_string(path, content, err)) return false;
    auto res = rfl::json::read<MatrixFullReport, rfl::DefaultIfMissing>(content);
    if (!res) {
        err = res.error().what();
        return false;
    }
    out = std::move(*res);
    return true;
}

std::string write_matrix_full_report_json(const MatrixFullReport& report, bool pretty) {
    const rfl::json::WriteFlag flags = pretty
        ? (rfl::json::pretty_two_spaces | rfl::json::newline_at_end)
        : rfl::json::newline_at_end;
    return rfl::json::write(report, flags);
}

bool write_matrix_checkpoint_atomic(const std::filesystem::path& path,
                                    const MatrixFullReport& report,
                                    std::string& err) {
    const std::string raw = write_matrix_full_report_json(report, true);
    const std::filesystem::path tmp = path.string() + ".tmp";
    if (!write_string_to_file(tmp, raw, err)) return false;
    std::error_code ec;
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        err = "atomic rename failed: " + ec.message();
        return false;
    }
    return true;
}

}  // namespace bssan
