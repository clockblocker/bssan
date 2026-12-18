#include "bssan/analysis/elf_diff.hpp"

#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace bssan {

namespace {

std::optional<double> elf_pct_delta(int64_t before_val, int64_t after_val) {
    if (before_val <= 0) return std::nullopt;
    return round_to((static_cast<double>(after_val - before_val) / static_cast<double>(before_val)) * 100.0, 1);
}

struct SymTableAgg {
    std::string path;
    int64_t obj_bytes = 0;
    std::map<std::string, int64_t> sections;
    int64_t defined_symbols = 0;
    int64_t total_code_bytes = 0;
    int64_t total_mangled_name_bytes = 0;

    struct SymRec {
        std::string type;
        int64_t bytes = 0;
        int64_t count = 0;
        int64_t mangled_bytes = 0;
    };
    struct FamRec {
        int64_t count = 0;
        int64_t code_bytes = 0;
        int64_t mangled_bytes = 0;
    };

    std::unordered_map<std::string, SymRec> symbols;
    std::unordered_map<std::string, FamRec> families;
};

SymTableAgg aggregate_raw_symbols(const RawObjectInspection& raw) {
    SymTableAgg agg;
    agg.path = raw.path;
    agg.obj_bytes = raw.obj_bytes;
    agg.sections = raw.sections;
    agg.symbols.reserve(raw.defined_symbols.size());
    agg.families.reserve(raw.defined_symbols.size() / 2 + 16);

    for (const auto& s : raw.defined_symbols) {
        const int64_t mlen = static_cast<int64_t>(s.mangled.size());
        const int64_t sz = s.size;
        ++agg.defined_symbols;
        agg.total_mangled_name_bytes += mlen;
        agg.total_code_bytes += sz;

        const std::string& dname = s.demangled.empty() ? s.mangled : s.demangled;
        auto& sent = agg.symbols[dname];
        if (sent.count == 0) {
            sent.type = std::string(1, s.nm_type);
        }
        sent.bytes += sz;
        sent.count += 1;
        sent.mangled_bytes += mlen;

        std::string fam = strip_template_args(dname);
        if (fam.empty()) fam = dname;
        auto& fent = agg.families[fam];
        fent.count += 1;
        fent.code_bytes += sz;
        fent.mangled_bytes += mlen;
    }

    return agg;
}

}  // namespace

ObjectSummary summarize_object_inspection(
    const RawObjectInspection& raw,
    std::size_t top_n,
    bool all_families) {
    ObjectSummary out;
    if (!raw.ok) return out;

    out.populated = true;
    out.obj_bytes = raw.obj_bytes;
    out.sections = raw.sections;
    out.defined_symbols = static_cast<int64_t>(raw.defined_symbols.size());

    struct SymRow {
        int64_t size;
        char type;
        std::string name;
        int64_t mlen;
    };
    std::vector<SymRow> syms;
    syms.reserve(raw.defined_symbols.size());

    struct FamAgg {
        int64_t count = 0;
        int64_t mangled_bytes = 0;
        int64_t code_bytes = 0;
    };
    std::unordered_map<std::string, FamAgg> families;
    families.reserve(raw.defined_symbols.size() / 2 + 16);

    int64_t max_mlen = 0;
    std::string max_m_dem;

    for (const auto& s : raw.defined_symbols) {
        const int64_t mlen = static_cast<int64_t>(s.mangled.size());
        const std::string& dname = s.demangled.empty() ? s.mangled : s.demangled;
        out.total_mangled_name_bytes += mlen;
        if (mlen > max_mlen) {
            max_mlen = mlen;
            max_m_dem = dname;
        }
        syms.push_back({s.size, s.nm_type, dname, mlen});

        std::string fam = strip_template_args(dname);
        if (!fam.empty()) {
            auto& ent = families[fam];
            ent.count += 1;
            ent.mangled_bytes += mlen;
            ent.code_bytes += s.size;
        }
    }

    out.max_mangled_name_len = max_mlen;
    out.longest_mangled_symbol = shorten(max_m_dem, 120);

    std::stable_sort(syms.begin(), syms.end(), [](const SymRow& a, const SymRow& b) {
        return a.size > b.size;
    });
    const std::size_t sym_lim = std::min(top_n, syms.size());
    for (std::size_t i = 0; i < sym_lim; ++i) {
        if (syms[i].size <= 0) break;
        out.top_symbols.push_back({
            syms[i].size,
            syms[i].mlen,
            std::string(1, syms[i].type),
            shorten(syms[i].name, 110),
        });
    }

    using FamEntry = std::pair<std::string, FamAgg>;
    std::vector<FamEntry> quad_fams;
    std::vector<FamEntry> code_fams;
    quad_fams.reserve(families.size());
    code_fams.reserve(families.size());
    for (const auto& [fam, agg] : families) {
        if (agg.count >= 2 || agg.mangled_bytes >= 1024) quad_fams.emplace_back(fam, agg);
        if (agg.code_bytes > 0) code_fams.emplace_back(fam, agg);
    }

    std::sort(quad_fams.begin(), quad_fams.end(), [](const FamEntry& a, const FamEntry& b) {
        if (a.second.mangled_bytes != b.second.mangled_bytes) {
            return a.second.mangled_bytes > b.second.mangled_bytes;
        }
        return a.first < b.first;
    });
    const std::size_t q_lim = std::min(top_n, quad_fams.size());
    for (std::size_t i = 0; i < q_lim; ++i) {
        const auto& [fam, v] = quad_fams[i];
        out.top_quadratic_symbol_families.push_back({
            shorten(fam, 100),
            v.count,
            v.mangled_bytes,
            v.mangled_bytes / std::max<int64_t>(v.count, 1),
            v.code_bytes,
        });
    }

    std::sort(code_fams.begin(), code_fams.end(), [](const FamEntry& a, const FamEntry& b) {
        if (a.second.code_bytes != b.second.code_bytes) return a.second.code_bytes > b.second.code_bytes;
        if (a.second.count != b.second.count) return a.second.count > b.second.count;
        return a.first < b.first;
    });
    const std::size_t c_lim = all_families ? code_fams.size() : std::min(std::max<std::size_t>(top_n, 25), code_fams.size());
    out.top_code_symbol_families.reserve(c_lim);
    for (std::size_t i = 0; i < c_lim; ++i) {
        const auto& [fam, v] = code_fams[i];
        out.top_code_symbol_families.push_back({
            shorten(fam, 100),
            fam,
            v.count,
            v.code_bytes,
            v.code_bytes / std::max<int64_t>(v.count, 1),
            v.mangled_bytes,
        });
    }

    return out;
}

ElfDiffReport compute_elf_diff(
    const RawObjectInspection& before,
    const RawObjectInspection& after,
    std::size_t top_n) {
    const auto b_info = aggregate_raw_symbols(before);
    const auto a_info = aggregate_raw_symbols(after);

    ElfDiffReport rep;
    rep.before = {
        b_info.path,
        b_info.obj_bytes,
        b_info.defined_symbols,
        b_info.total_code_bytes,
        b_info.total_mangled_name_bytes,
        b_info.sections,
    };
    rep.after = {
        a_info.path,
        a_info.obj_bytes,
        a_info.defined_symbols,
        a_info.total_code_bytes,
        a_info.total_mangled_name_bytes,
        a_info.sections,
    };
    rep.delta = {
        a_info.obj_bytes - b_info.obj_bytes,
        elf_pct_delta(b_info.obj_bytes, a_info.obj_bytes),
        a_info.defined_symbols - b_info.defined_symbols,
        a_info.total_code_bytes - b_info.total_code_bytes,
        a_info.total_mangled_name_bytes - b_info.total_mangled_name_bytes,
    };

    std::set<std::string> all_secs;
    for (const auto& [k, _] : b_info.sections) all_secs.insert(k);
    for (const auto& [k, _] : a_info.sections) all_secs.insert(k);
    for (const auto& sec : all_secs) {
        const int64_t bv = b_info.sections.count(sec) ? b_info.sections.at(sec) : 0;
        const int64_t av = a_info.sections.count(sec) ? a_info.sections.at(sec) : 0;
        rep.sections.push_back({sec, bv, av, av - bv, elf_pct_delta(bv, av)});
    }

    std::set<std::string> all_syms;
    for (const auto& [k, _] : b_info.symbols) all_syms.insert(k);
    for (const auto& [k, _] : a_info.symbols) all_syms.insert(k);
    std::vector<ElfSymbolDiff> grown_s, shrunk_s;
    for (const auto& nm : all_syms) {
        auto bit = b_info.symbols.find(nm);
        auto ait = a_info.symbols.find(nm);
        const int64_t bb = bit != b_info.symbols.end() ? bit->second.bytes : 0;
        const int64_t ab = ait != a_info.symbols.end() ? ait->second.bytes : 0;
        const int64_t db = ab - bb;
        if (db == 0) continue;
        ElfSymbolDiff d;
        d.name = nm;
        d.short_name = shorten(nm, 110);
        d.type = ait != a_info.symbols.end() ? ait->second.type : bit->second.type;
        d.status = (bit == b_info.symbols.end()) ? "new"
                 : (ait == a_info.symbols.end() ? "removed" : "changed");
        d.before_bytes = bb;
        d.after_bytes = ab;
        d.delta_bytes = db;
        d.before_count = bit != b_info.symbols.end() ? bit->second.count : 0;
        d.after_count = ait != a_info.symbols.end() ? ait->second.count : 0;
        if (db > 0) grown_s.push_back(std::move(d));
        else shrunk_s.push_back(std::move(d));
    }

    std::sort(grown_s.begin(), grown_s.end(), [](const ElfSymbolDiff& a, const ElfSymbolDiff& b) {
        if (a.delta_bytes != b.delta_bytes) return a.delta_bytes > b.delta_bytes;
        return a.name < b.name;
    });
    std::sort(shrunk_s.begin(), shrunk_s.end(), [](const ElfSymbolDiff& a, const ElfSymbolDiff& b) {
        if (a.delta_bytes != b.delta_bytes) return a.delta_bytes < b.delta_bytes;
        return a.name < b.name;
    });
    if (grown_s.size() > top_n) grown_s.resize(top_n);
    if (shrunk_s.size() > top_n) shrunk_s.resize(top_n);
    rep.grown_symbols = std::move(grown_s);
    rep.shrunk_symbols = std::move(shrunk_s);

    std::set<std::string> all_fams;
    for (const auto& [k, _] : b_info.families) all_fams.insert(k);
    for (const auto& [k, _] : a_info.families) all_fams.insert(k);
    std::vector<ElfFamilyDiff> grown_f, shrunk_f;
    for (const auto& fam : all_fams) {
        auto bit = b_info.families.find(fam);
        auto ait = a_info.families.find(fam);
        const int64_t bc = bit != b_info.families.end() ? bit->second.count : 0;
        const int64_t ac = ait != a_info.families.end() ? ait->second.count : 0;
        const int64_t bb = bit != b_info.families.end() ? bit->second.code_bytes : 0;
        const int64_t ab = ait != a_info.families.end() ? ait->second.code_bytes : 0;
        const int64_t bm = bit != b_info.families.end() ? bit->second.mangled_bytes : 0;
        const int64_t am = ait != a_info.families.end() ? ait->second.mangled_bytes : 0;
        const int64_t db = ab - bb;
        const int64_t dm = am - bm;
        if (db == 0 && dm == 0 && ac == bc) continue;
        ElfFamilyDiff d{
            fam,
            shorten(fam, 100),
            bc, ac, ac - bc,
            bb, ab, db,
            bm, am, dm,
        };
        if (db > 0) grown_f.push_back(std::move(d));
        else if (db < 0) shrunk_f.push_back(std::move(d));
    }

    std::sort(grown_f.begin(), grown_f.end(), [](const ElfFamilyDiff& a, const ElfFamilyDiff& b) {
        if (a.delta_code_bytes != b.delta_code_bytes) return a.delta_code_bytes > b.delta_code_bytes;
        if (a.delta_count != b.delta_count) return a.delta_count > b.delta_count;
        return a.family < b.family;
    });
    std::sort(shrunk_f.begin(), shrunk_f.end(), [](const ElfFamilyDiff& a, const ElfFamilyDiff& b) {
        if (a.delta_code_bytes != b.delta_code_bytes) return a.delta_code_bytes < b.delta_code_bytes;
        if (a.delta_count != b.delta_count) return a.delta_count < b.delta_count;
        return a.family < b.family;
    });
    if (grown_f.size() > top_n) grown_f.resize(top_n);
    if (shrunk_f.size() > top_n) shrunk_f.resize(top_n);
    rep.grown_families = std::move(grown_f);
    rep.shrunk_families = std::move(shrunk_f);

    return rep;
}

}  // namespace bssan
