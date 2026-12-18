#include "bssan/core/file_io.hpp"

#include <fstream>
#include <system_error>

namespace bssan {

std::string rel_display(const std::filesystem::path& p,
                        const std::vector<std::filesystem::path>& roots) {
    std::error_code ec;
    std::filesystem::path rp = std::filesystem::weakly_canonical(p, ec);
    if (ec) rp = p.lexically_normal();

    for (const auto& root : roots) {
        std::error_code rec;
        std::filesystem::path rr = std::filesystem::weakly_canonical(root, rec);
        if (rec) rr = root.lexically_normal();
        auto rel = rp.lexically_relative(rr);
        if (!rel.empty()) {
            const std::string rs = rel.generic_string();
            if (rs != ".." && !rs.starts_with("../")) {
                return rs;
            }
        }
    }

    std::error_code cwd_ec;
    auto cwd = std::filesystem::current_path(cwd_ec);
    if (!cwd_ec) {
        auto rel = rp.lexically_relative(cwd);
        if (!rel.empty()) {
            const std::string rs = rel.generic_string();
            if (rs != ".." && !rs.starts_with("../")) {
                return rs;
            }
        }
    }
    return rp.generic_string();
}

bool read_file_to_string(const std::filesystem::path& path, std::string& out, std::string& err) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        err = "cannot open file: " + path.string();
        return false;
    }
    const auto sz = ifs.tellg();
    if (sz < 0) {
        err = "cannot determine file size: " + path.string();
        return false;
    }
    out.resize(static_cast<std::size_t>(sz));
    ifs.seekg(0, std::ios::beg);
    if (sz > 0 && !ifs.read(out.data(), sz)) {
        err = "failed reading file: " + path.string();
        return false;
    }
    return true;
}

bool write_string_to_file(const std::filesystem::path& path, std::string_view content, std::string& err) {
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec) {
            err = "cannot create directory for " + path.string() + ": " + ec.message();
            return false;
        }
    }
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        err = "cannot open file for write: " + path.string();
        return false;
    }
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!ofs.good()) {
        err = "failed writing file: " + path.string();
        return false;
    }
    return true;
}

}  // namespace bssan
