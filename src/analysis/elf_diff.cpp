#include "bssan/analysis/elf_diff.hpp"

#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace bssan {

namespace {

enum class SymbolKind { Code, Data, Other };

const char* symbol_kind_str(SymbolKind kind) {
    switch (kind) {
        case SymbolKind::Code: return "code";
        case SymbolKind::Data: return "data";
        case SymbolKind::Other: return "other";
    }
    return "other";
}

SymbolKind classify_symbol(const RawObjectSymbol& s) {
    if (s.elf_type == "FUNC" || s.elf_type == "IFUNC") return SymbolKind::Code;
    if (s.elf_type == "OBJECT" || s.elf_type == "TLS" || s.elf_type == "COMMON") return SymbolKind::Data;
    if (s.elf_type == "NOTYPE") {
        if (s.size > 0) {
            if (s.section_is_exec.value_or(false)) return SymbolKind::Code;
            if (s.section_is_alloc.value_or(false)) return SymbolKind::Data;
        }
        return SymbolKind::Other;
    }
    if (!s.elf_type.empty()) return SymbolKind::Other;

    // Fallback when elf_type is unavailable (non-ELF or synthetic test records).
    if (s.section_is_exec.has_value()) {
        if (*s.section_is_exec) return SymbolKind::Code;
        if (s.section_is_alloc.value_or(false)) return SymbolKind::Data;
    }
    const std::string bucket = bucket_elf_section_name(s.section_name);
    if (bucket == ".text" || bucket == ".init" || bucket == ".fini" || bucket == ".plt") {
        return SymbolKind::Code;
    }
    if (bucket == ".rodata" || bucket == ".data.rel.ro" || bucket == ".data" ||
        bucket == ".bss" || bucket == ".tdata" || bucket == ".tbss") {
        return SymbolKind::Data;
    }
    switch (s.nm_type) {
        case 'T':
        case 't':
        case 'i':
        case 'W':
        case 'w':
            return SymbolKind::Code;
        case 'R':
        case 'r':
        case 'D':
        case 'd':
        case 'B':
        case 'b':
        case 'V':
        case 'v':
        case 'C':
        case 'G':
        case 'g':
        case 'S':
        case 's':
        case 'u':
            return SymbolKind::Data;
        default:
            return SymbolKind::Other;
    }
}

bool is_data_section_bucket(std::string_view sec) {
    return sec == ".rodata" || sec == ".data.rel.ro" || sec == ".data" ||
           sec == ".bss" || sec == ".tdata" || sec == ".tbss";
}

bool is_symbol_bearing_bucket(std::string_view sec) {
    return sec == ".text" || is_data_section_bucket(sec);
}

std::optional<double> elf_pct_delta(int64_t before_val, int64_t after_val) {
    if (before_val <= 0) return std::nullopt;
    return round_to((static_cast<double>(after_val - before_val) / static_cast<double>(before_val)) * 100.0, 1);
}

struct IntervalCoverage {
    int64_t raw_bytes = 0;
    int64_t unique_bytes = 0;
    int64_t alias_overlap_bytes = 0;
    int64_t alias_symbol_count = 0;
};

IntervalCoverage compute_interval_coverage(const std::vector<const RawObjectSymbol*>& syms) {
    IntervalCoverage cov;
    std::unordered_map<int64_t, std::vector<std::pair<uint64_t, uint64_t>>> by_section;

    for (const RawObjectSymbol* s : syms) {
        if (!s || s->size <= 0) continue;
        if (s->section_index.has_value()) {
            const uint64_t start = s->address;
            const uint64_t end = start + static_cast<uint64_t>(s->size);
            by_section[*s->section_index].emplace_back(start, end);
        } else {
            // Symbols without a concrete section index (e.g., SHN_COMMON or synthetic records)
            // cannot be overlapped by address.
            cov.raw_bytes += s->size;
            cov.unique_bytes += s->size;
        }
    }

    for (auto& [_, ivs] : by_section) {
        std::sort(ivs.begin(), ivs.end(), [](const auto& a, const auto& b) {
            if (a.first != b.first) return a.first < b.first;
            return a.second > b.second;
        });
        bool have = false;
        uint64_t cur_s = 0;
        uint64_t cur_e = 0;
        for (const auto& [s, e] : ivs) {
            cov.raw_bytes += static_cast<int64_t>(e - s);
            if (!have) {
                cur_s = s;
                cur_e = e;
                have = true;
            } else if (s < cur_e) {
                ++cov.alias_symbol_count;
                if (e > cur_e) cur_e = e;
            } else if (s == cur_e) {
                cur_e = e;
            } else {
                cov.unique_bytes += static_cast<int64_t>(cur_e - cur_s);
                cur_s = s;
                cur_e = e;
            }
        }
        if (have) {
            cov.unique_bytes += static_cast<int64_t>(cur_e - cur_s);
        }
    }

    cov.alias_overlap_bytes = cov.raw_bytes - cov.unique_bytes;
    return cov;
}

struct SymTableAgg {
    std::string path;
    int64_t obj_bytes = 0;
    std::map<std::string, int64_t> sections;
    int64_t defined_symbols = 0;
    int64_t code_symbols = 0;
    int64_t data_symbols = 0;
    int64_t other_symbols = 0;
    int64_t total_code_bytes = 0;
    int64_t unique_code_bytes = 0;
    int64_t code_alias_overlap_bytes = 0;
    int64_t code_alias_symbol_count = 0;
    int64_t total_data_bytes = 0;
    int64_t unique_data_bytes = 0;
    int64_t data_alias_overlap_bytes = 0;
    int64_t data_alias_symbol_count = 0;
    int64_t total_other_bytes = 0;
    int64_t total_named_symbol_bytes = 0;
    int64_t unique_named_symbol_bytes = 0;
    int64_t total_alias_overlap_bytes = 0;
    int64_t text_section_bytes = 0;
    int64_t exec_section_bytes = 0;
    int64_t text_unique_code_bytes = 0;
    int64_t text_padding_or_unnamed_bytes = 0;
    int64_t data_section_bytes = 0;
    int64_t data_padding_or_unnamed_bytes = 0;
    int64_t total_mangled_name_bytes = 0;

    std::unordered_map<std::string, IntervalCoverage> bucket_coverage;

    struct SymRec {
        std::string type;
        std::string kind;
        std::string section;
        int64_t bytes = 0;
        int64_t count = 0;
        int64_t mangled_bytes = 0;
    };
    struct FamRec {
        int64_t count = 0;
        int64_t bytes = 0;
        int64_t mangled_bytes = 0;
    };

    std::unordered_map<std::string, SymRec> all_symbols;
    std::unordered_map<std::string, SymRec> code_symbol_map;
    std::unordered_map<std::string, SymRec> data_symbol_map;
    std::unordered_map<std::string, FamRec> code_families;
    std::unordered_map<std::string, FamRec> data_families;
};

SymTableAgg aggregate_raw_symbols(const RawObjectInspection& raw) {
    SymTableAgg agg;
    agg.path = raw.path;
    agg.obj_bytes = raw.obj_bytes;
    agg.sections = raw.sections;
    agg.all_symbols.reserve(raw.defined_symbols.size());
    agg.code_symbol_map.reserve(raw.defined_symbols.size() / 2 + 16);
    agg.data_symbol_map.reserve(raw.defined_symbols.size() / 4 + 16);
    agg.code_families.reserve(raw.defined_symbols.size() / 4 + 16);
    agg.data_families.reserve(raw.defined_symbols.size() / 4 + 16);

    std::vector<const RawObjectSymbol*> all_ptrs;
    std::vector<const RawObjectSymbol*> code_ptrs;
    std::vector<const RawObjectSymbol*> data_ptrs;
    all_ptrs.reserve(raw.defined_symbols.size());
    code_ptrs.reserve(raw.defined_symbols.size());
    data_ptrs.reserve(raw.defined_symbols.size() / 2 + 16);

    std::unordered_map<std::string, std::vector<const RawObjectSymbol*>> by_bucket_ptrs;

    auto add_sym = [](std::unordered_map<std::string, SymTableAgg::SymRec>& target,
                      const std::string& dname,
                      char nm_type,
                      SymbolKind kind,
                      const std::string& sec_disp,
                      int64_t sz,
                      int64_t mlen) {
        auto& sent = target[dname];
        if (sent.count == 0) {
            sent.type = std::string(1, nm_type);
            sent.kind = symbol_kind_str(kind);
            sent.section = sec_disp;
        }
        sent.bytes += sz;
        sent.count += 1;
        sent.mangled_bytes += mlen;
    };

    for (const auto& s : raw.defined_symbols) {
        const int64_t mlen = static_cast<int64_t>(s.mangled.size());
        const int64_t sz = s.size;
        const SymbolKind kind = classify_symbol(s);

        ++agg.defined_symbols;
        agg.total_mangled_name_bytes += mlen;
        agg.total_named_symbol_bytes += sz;
        all_ptrs.push_back(&s);

        std::string bucket = bucket_elf_section_name(s.section_name);
        if (bucket.empty() && s.section_name.empty() && kind == SymbolKind::Code &&
            raw.sections.count(".text") > 0) {
            bucket = ".text";
        }
        const std::string sec_disp = !bucket.empty() ? bucket : s.section_name;
        if (!bucket.empty() && sz > 0) {
            by_bucket_ptrs[bucket].push_back(&s);
        }

        const std::string& dname = s.demangled.empty() ? s.mangled : s.demangled;
        add_sym(agg.all_symbols, dname, s.nm_type, kind, sec_disp, sz, mlen);

        std::string fam = strip_template_args(dname);
        if (fam.empty()) fam = dname;

        if (kind == SymbolKind::Code) {
            ++agg.code_symbols;
            agg.total_code_bytes += sz;
            code_ptrs.push_back(&s);
            add_sym(agg.code_symbol_map, dname, s.nm_type, kind, sec_disp, sz, mlen);
            auto& fent = agg.code_families[fam];
            fent.count += 1;
            fent.bytes += sz;
            fent.mangled_bytes += mlen;
        } else if (kind == SymbolKind::Data) {
            ++agg.data_symbols;
            agg.total_data_bytes += sz;
            data_ptrs.push_back(&s);
            add_sym(agg.data_symbol_map, dname, s.nm_type, kind, sec_disp, sz, mlen);
            auto& fent = agg.data_families[fam];
            fent.count += 1;
            fent.bytes += sz;
            fent.mangled_bytes += mlen;
        } else {
            ++agg.other_symbols;
            agg.total_other_bytes += sz;
        }
    }

    const auto all_cov = compute_interval_coverage(all_ptrs);
    const auto code_cov = compute_interval_coverage(code_ptrs);
    const auto data_cov = compute_interval_coverage(data_ptrs);

    agg.unique_named_symbol_bytes = all_cov.unique_bytes;
    agg.total_alias_overlap_bytes = all_cov.alias_overlap_bytes;

    agg.unique_code_bytes = code_cov.unique_bytes;
    agg.code_alias_overlap_bytes = code_cov.alias_overlap_bytes;
    agg.code_alias_symbol_count = code_cov.alias_symbol_count;

    agg.unique_data_bytes = data_cov.unique_bytes;
    agg.data_alias_overlap_bytes = data_cov.alias_overlap_bytes;
    agg.data_alias_symbol_count = data_cov.alias_symbol_count;

    for (const auto& [bname, ptrs] : by_bucket_ptrs) {
        agg.bucket_coverage[bname] = compute_interval_coverage(ptrs);
    }

    auto sec_sz = [&](const std::string& k) -> int64_t {
        auto it = agg.sections.find(k);
        return it != agg.sections.end() ? it->second : 0;
    };

    agg.text_section_bytes = sec_sz(".text");
    agg.exec_section_bytes = raw.exec_section_bytes > 0
        ? raw.exec_section_bytes
        : (agg.text_section_bytes + sec_sz(".plt") + sec_sz(".init") + sec_sz(".fini"));
    if (auto it = agg.bucket_coverage.find(".text"); it != agg.bucket_coverage.end()) {
        agg.text_unique_code_bytes = it->second.unique_bytes;
    }
    agg.text_padding_or_unnamed_bytes =
        agg.text_section_bytes > agg.text_unique_code_bytes
            ? (agg.text_section_bytes - agg.text_unique_code_bytes)
            : 0;

    static const char* kDataBuckets[] = {
        ".rodata", ".data.rel.ro", ".data", ".bss", ".tdata", ".tbss"
    };
    for (const char* b : kDataBuckets) {
        const int64_t sb = sec_sz(b);
        if (sb <= 0) continue;
        agg.data_section_bytes += sb;
        int64_t ub = 0;
        if (auto it = agg.bucket_coverage.find(b); it != agg.bucket_coverage.end()) {
            ub = it->second.unique_bytes;
        }
        if (sb > ub) {
            agg.data_padding_or_unnamed_bytes += (sb - ub);
        }
    }

    return agg;
}

void build_symbol_diffs(
    const std::unordered_map<std::string, SymTableAgg::SymRec>& before_map,
    const std::unordered_map<std::string, SymTableAgg::SymRec>& after_map,
    std::size_t top_n,
    std::vector<ElfSymbolDiff>& grown_out,
    std::vector<ElfSymbolDiff>& shrunk_out) {
    std::set<std::string> all_syms;
    for (const auto& [k, _] : before_map) all_syms.insert(k);
    for (const auto& [k, _] : after_map) all_syms.insert(k);

    std::vector<ElfSymbolDiff> grown_s, shrunk_s;
    for (const auto& nm : all_syms) {
        auto bit = before_map.find(nm);
        auto ait = after_map.find(nm);
        const int64_t bb = bit != before_map.end() ? bit->second.bytes : 0;
        const int64_t ab = ait != after_map.end() ? ait->second.bytes : 0;
        const int64_t db = ab - bb;
        if (db == 0) continue;
        const auto& meta = (ait != after_map.end()) ? ait->second : bit->second;
        ElfSymbolDiff d;
        d.name = nm;
        d.short_name = shorten(nm, 110);
        d.type = meta.type;
        d.kind = meta.kind;
        d.section = meta.section;
        d.status = (bit == before_map.end()) ? "new"
                 : (ait == after_map.end() ? "removed" : "changed");
        d.before_bytes = bb;
        d.after_bytes = ab;
        d.delta_bytes = db;
        d.before_count = bit != before_map.end() ? bit->second.count : 0;
        d.after_count = ait != after_map.end() ? ait->second.count : 0;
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
    grown_out = std::move(grown_s);
    shrunk_out = std::move(shrunk_s);
}

}  // namespace

ObjectSummary summarize_object_inspection(
    const RawObjectInspection& raw,
    std::size_t top_n,
    bool all_families) {
    ObjectSummary out;
    if (!raw.ok) return out;

    const auto agg = aggregate_raw_symbols(raw);
    out.populated = true;
    out.obj_bytes = agg.obj_bytes;
    out.sections = agg.sections;
    out.defined_symbols = agg.defined_symbols;
    out.code_symbols = agg.code_symbols;
    out.data_symbols = agg.data_symbols;
    out.other_symbols = agg.other_symbols;
    out.total_code_bytes = agg.total_code_bytes;
    out.unique_code_bytes = agg.unique_code_bytes;
    out.code_alias_overlap_bytes = agg.code_alias_overlap_bytes;
    out.total_data_bytes = agg.total_data_bytes;
    out.unique_data_bytes = agg.unique_data_bytes;
    out.data_alias_overlap_bytes = agg.data_alias_overlap_bytes;
    out.total_other_bytes = agg.total_other_bytes;
    out.total_named_symbol_bytes = agg.total_named_symbol_bytes;
    out.text_padding_or_unnamed_bytes = agg.text_padding_or_unnamed_bytes;
    out.total_mangled_name_bytes = agg.total_mangled_name_bytes;

    struct SymRow {
        int64_t size;
        char type;
        std::string name;
        int64_t mlen;
    };
    std::vector<SymRow> syms;
    syms.reserve(raw.defined_symbols.size());

    struct QuadAgg {
        int64_t count = 0;
        int64_t mangled_bytes = 0;
        int64_t code_bytes = 0;
    };
    std::unordered_map<std::string, QuadAgg> quad_map;
    quad_map.reserve(raw.defined_symbols.size() / 2 + 16);

    int64_t max_mlen = 0;
    std::string max_m_dem;

    for (const auto& s : raw.defined_symbols) {
        const int64_t mlen = static_cast<int64_t>(s.mangled.size());
        const std::string& dname = s.demangled.empty() ? s.mangled : s.demangled;
        if (mlen > max_mlen) {
            max_mlen = mlen;
            max_m_dem = dname;
        }
        syms.push_back({s.size, s.nm_type, dname, mlen});

        std::string fam = strip_template_args(dname);
        if (!fam.empty()) {
            auto& ent = quad_map[fam];
            ent.count += 1;
            ent.mangled_bytes += mlen;
            if (classify_symbol(s) == SymbolKind::Code) {
                ent.code_bytes += s.size;
            }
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

    using QuadEntry = std::pair<std::string, QuadAgg>;
    std::vector<QuadEntry> quad_fams;
    quad_fams.reserve(quad_map.size());
    for (const auto& [fam, qv] : quad_map) {
        if (qv.count >= 2 || qv.mangled_bytes >= 1024) quad_fams.emplace_back(fam, qv);
    }
    std::sort(quad_fams.begin(), quad_fams.end(), [](const QuadEntry& a, const QuadEntry& b) {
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

    using FamEntry = std::pair<std::string, SymTableAgg::FamRec>;
    std::vector<FamEntry> code_fams;
    code_fams.reserve(agg.code_families.size());
    for (const auto& [fam, fv] : agg.code_families) {
        if (fv.bytes > 0) code_fams.emplace_back(fam, fv);
    }
    std::sort(code_fams.begin(), code_fams.end(), [](const FamEntry& a, const FamEntry& b) {
        if (a.second.bytes != b.second.bytes) return a.second.bytes > b.second.bytes;
        if (a.second.count != b.second.count) return a.second.count > b.second.count;
        return a.first < b.first;
    });
    const std::size_t c_lim = all_families
        ? code_fams.size()
        : std::min(std::max<std::size_t>(top_n, 25), code_fams.size());
    out.top_code_symbol_families.reserve(c_lim);
    for (std::size_t i = 0; i < c_lim; ++i) {
        const auto& [fam, v] = code_fams[i];
        out.top_code_symbol_families.push_back({
            shorten(fam, 100),
            fam,
            v.count,
            v.bytes,
            v.bytes / std::max<int64_t>(v.count, 1),
            v.mangled_bytes,
        });
    }

    std::vector<FamEntry> data_fams;
    data_fams.reserve(agg.data_families.size());
    for (const auto& [fam, fv] : agg.data_families) {
        if (fv.bytes > 0) data_fams.emplace_back(fam, fv);
    }
    std::sort(data_fams.begin(), data_fams.end(), [](const FamEntry& a, const FamEntry& b) {
        if (a.second.bytes != b.second.bytes) return a.second.bytes > b.second.bytes;
        if (a.second.count != b.second.count) return a.second.count > b.second.count;
        return a.first < b.first;
    });
    const std::size_t d_lim = all_families
        ? data_fams.size()
        : std::min(std::max<std::size_t>(top_n, 25), data_fams.size());
    out.top_data_symbol_families.reserve(d_lim);
    for (std::size_t i = 0; i < d_lim; ++i) {
        const auto& [fam, v] = data_fams[i];
        out.top_data_symbol_families.push_back({
            shorten(fam, 100),
            fam,
            v.count,
            v.bytes,
            v.bytes / std::max<int64_t>(v.count, 1),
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

    auto make_side = [](const SymTableAgg& info) -> ElfDiffSide {
        ElfDiffSide s;
        s.path = info.path;
        s.obj_bytes = info.obj_bytes;
        s.defined_symbols = info.defined_symbols;
        s.code_symbols = info.code_symbols;
        s.data_symbols = info.data_symbols;
        s.other_symbols = info.other_symbols;
        s.total_code_bytes = info.total_code_bytes;
        s.unique_code_bytes = info.unique_code_bytes;
        s.code_alias_overlap_bytes = info.code_alias_overlap_bytes;
        s.code_alias_symbol_count = info.code_alias_symbol_count;
        s.total_data_bytes = info.total_data_bytes;
        s.unique_data_bytes = info.unique_data_bytes;
        s.data_alias_overlap_bytes = info.data_alias_overlap_bytes;
        s.data_alias_symbol_count = info.data_alias_symbol_count;
        s.total_other_bytes = info.total_other_bytes;
        s.total_named_symbol_bytes = info.total_named_symbol_bytes;
        s.unique_named_symbol_bytes = info.unique_named_symbol_bytes;
        s.total_alias_overlap_bytes = info.total_alias_overlap_bytes;
        s.text_section_bytes = info.text_section_bytes;
        s.exec_section_bytes = info.exec_section_bytes;
        s.text_unique_code_bytes = info.text_unique_code_bytes;
        s.text_padding_or_unnamed_bytes = info.text_padding_or_unnamed_bytes;
        s.data_section_bytes = info.data_section_bytes;
        s.data_padding_or_unnamed_bytes = info.data_padding_or_unnamed_bytes;
        s.total_mangled_name_bytes = info.total_mangled_name_bytes;
        s.sections = info.sections;
        return s;
    };

    ElfDiffReport rep;
    rep.before = make_side(b_info);
    rep.after = make_side(a_info);

    rep.delta.obj_bytes = a_info.obj_bytes - b_info.obj_bytes;
    rep.delta.obj_pct = elf_pct_delta(b_info.obj_bytes, a_info.obj_bytes);
    rep.delta.defined_symbols = a_info.defined_symbols - b_info.defined_symbols;
    rep.delta.code_symbols = a_info.code_symbols - b_info.code_symbols;
    rep.delta.data_symbols = a_info.data_symbols - b_info.data_symbols;
    rep.delta.other_symbols = a_info.other_symbols - b_info.other_symbols;
    rep.delta.total_code_bytes = a_info.total_code_bytes - b_info.total_code_bytes;
    rep.delta.unique_code_bytes = a_info.unique_code_bytes - b_info.unique_code_bytes;
    rep.delta.code_alias_overlap_bytes = a_info.code_alias_overlap_bytes - b_info.code_alias_overlap_bytes;
    rep.delta.code_alias_symbol_count = a_info.code_alias_symbol_count - b_info.code_alias_symbol_count;
    rep.delta.total_data_bytes = a_info.total_data_bytes - b_info.total_data_bytes;
    rep.delta.unique_data_bytes = a_info.unique_data_bytes - b_info.unique_data_bytes;
    rep.delta.data_alias_overlap_bytes = a_info.data_alias_overlap_bytes - b_info.data_alias_overlap_bytes;
    rep.delta.data_alias_symbol_count = a_info.data_alias_symbol_count - b_info.data_alias_symbol_count;
    rep.delta.total_other_bytes = a_info.total_other_bytes - b_info.total_other_bytes;
    rep.delta.total_named_symbol_bytes = a_info.total_named_symbol_bytes - b_info.total_named_symbol_bytes;
    rep.delta.unique_named_symbol_bytes = a_info.unique_named_symbol_bytes - b_info.unique_named_symbol_bytes;
    rep.delta.total_alias_overlap_bytes = a_info.total_alias_overlap_bytes - b_info.total_alias_overlap_bytes;
    rep.delta.text_section_bytes = a_info.text_section_bytes - b_info.text_section_bytes;
    rep.delta.exec_section_bytes = a_info.exec_section_bytes - b_info.exec_section_bytes;
    rep.delta.text_unique_code_bytes = a_info.text_unique_code_bytes - b_info.text_unique_code_bytes;
    rep.delta.text_padding_or_unnamed_bytes =
        a_info.text_padding_or_unnamed_bytes - b_info.text_padding_or_unnamed_bytes;
    rep.delta.data_section_bytes = a_info.data_section_bytes - b_info.data_section_bytes;
    rep.delta.data_padding_or_unnamed_bytes =
        a_info.data_padding_or_unnamed_bytes - b_info.data_padding_or_unnamed_bytes;
    rep.delta.total_mangled_name_bytes = a_info.total_mangled_name_bytes - b_info.total_mangled_name_bytes;

    std::set<std::string> all_secs;
    for (const auto& [k, _] : b_info.sections) all_secs.insert(k);
    for (const auto& [k, _] : a_info.sections) all_secs.insert(k);
    for (const auto& sec : all_secs) {
        const int64_t bv = b_info.sections.count(sec) ? b_info.sections.at(sec) : 0;
        const int64_t av = a_info.sections.count(sec) ? a_info.sections.at(sec) : 0;
        ElfSectionDiff sd;
        sd.section = sec;
        sd.before_bytes = bv;
        sd.after_bytes = av;
        sd.delta_bytes = av - bv;
        sd.delta_pct = elf_pct_delta(bv, av);

        auto bit = b_info.bucket_coverage.find(sec);
        auto ait = a_info.bucket_coverage.find(sec);
        const bool has_syms = (bit != b_info.bucket_coverage.end() && bit->second.raw_bytes > 0) ||
                              (ait != a_info.bucket_coverage.end() && ait->second.raw_bytes > 0);
        if (is_symbol_bearing_bucket(sec) || has_syms) {
            const int64_t b_uniq = bit != b_info.bucket_coverage.end() ? bit->second.unique_bytes : 0;
            const int64_t a_uniq = ait != a_info.bucket_coverage.end() ? ait->second.unique_bytes : 0;
            const int64_t b_alias = bit != b_info.bucket_coverage.end() ? bit->second.alias_overlap_bytes : 0;
            const int64_t a_alias = ait != a_info.bucket_coverage.end() ? ait->second.alias_overlap_bytes : 0;
            const int64_t b_pad = bv > b_uniq ? (bv - b_uniq) : 0;
            const int64_t a_pad = av > a_uniq ? (av - a_uniq) : 0;
            sd.before_unique_symbol_bytes = b_uniq;
            sd.after_unique_symbol_bytes = a_uniq;
            sd.delta_unique_symbol_bytes = a_uniq - b_uniq;
            sd.before_alias_overlap_bytes = b_alias;
            sd.after_alias_overlap_bytes = a_alias;
            sd.delta_alias_overlap_bytes = a_alias - b_alias;
            sd.before_padding_or_unnamed_bytes = b_pad;
            sd.after_padding_or_unnamed_bytes = a_pad;
            sd.delta_padding_or_unnamed_bytes = a_pad - b_pad;
        }
        rep.sections.push_back(std::move(sd));
    }

    // Legacy all-named symbol diffs (now annotated with `kind` and `section`)
    build_symbol_diffs(b_info.all_symbols, a_info.all_symbols, top_n,
                       rep.grown_symbols, rep.shrunk_symbols);
    // Separated executable code vs data symbol diffs
    build_symbol_diffs(b_info.code_symbol_map, a_info.code_symbol_map, top_n,
                       rep.grown_code_symbols, rep.shrunk_code_symbols);
    build_symbol_diffs(b_info.data_symbol_map, a_info.data_symbol_map, top_n,
                       rep.grown_data_symbols, rep.shrunk_data_symbols);

    // Code (executable) symbol families (kept under legacy `grown_families` / `shrunk_families`)
    {
        std::set<std::string> all_fams;
        for (const auto& [k, _] : b_info.code_families) all_fams.insert(k);
        for (const auto& [k, _] : a_info.code_families) all_fams.insert(k);
        std::vector<ElfFamilyDiff> grown_f, shrunk_f;
        for (const auto& fam : all_fams) {
            auto bit = b_info.code_families.find(fam);
            auto ait = a_info.code_families.find(fam);
            const int64_t bc = bit != b_info.code_families.end() ? bit->second.count : 0;
            const int64_t ac = ait != a_info.code_families.end() ? ait->second.count : 0;
            const int64_t bb = bit != b_info.code_families.end() ? bit->second.bytes : 0;
            const int64_t ab = ait != a_info.code_families.end() ? ait->second.bytes : 0;
            const int64_t bm = bit != b_info.code_families.end() ? bit->second.mangled_bytes : 0;
            const int64_t am = ait != a_info.code_families.end() ? ait->second.mangled_bytes : 0;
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
    }

    // Data symbol families (separated from code families)
    {
        std::set<std::string> all_fams;
        for (const auto& [k, _] : b_info.data_families) all_fams.insert(k);
        for (const auto& [k, _] : a_info.data_families) all_fams.insert(k);
        std::vector<ElfDataFamilyDiff> grown_df, shrunk_df;
        for (const auto& fam : all_fams) {
            auto bit = b_info.data_families.find(fam);
            auto ait = a_info.data_families.find(fam);
            const int64_t bc = bit != b_info.data_families.end() ? bit->second.count : 0;
            const int64_t ac = ait != a_info.data_families.end() ? ait->second.count : 0;
            const int64_t bb = bit != b_info.data_families.end() ? bit->second.bytes : 0;
            const int64_t ab = ait != a_info.data_families.end() ? ait->second.bytes : 0;
            const int64_t bm = bit != b_info.data_families.end() ? bit->second.mangled_bytes : 0;
            const int64_t am = ait != a_info.data_families.end() ? ait->second.mangled_bytes : 0;
            const int64_t db = ab - bb;
            const int64_t dm = am - bm;
            if (db == 0 && dm == 0 && ac == bc) continue;
            ElfDataFamilyDiff d{
                fam,
                shorten(fam, 100),
                bc, ac, ac - bc,
                bb, ab, db,
                bm, am, dm,
            };
            if (db > 0) grown_df.push_back(std::move(d));
            else if (db < 0) shrunk_df.push_back(std::move(d));
        }

        std::sort(grown_df.begin(), grown_df.end(), [](const ElfDataFamilyDiff& a, const ElfDataFamilyDiff& b) {
            if (a.delta_bytes != b.delta_bytes) return a.delta_bytes > b.delta_bytes;
            if (a.delta_count != b.delta_count) return a.delta_count > b.delta_count;
            return a.family < b.family;
        });
        std::sort(shrunk_df.begin(), shrunk_df.end(), [](const ElfDataFamilyDiff& a, const ElfDataFamilyDiff& b) {
            if (a.delta_bytes != b.delta_bytes) return a.delta_bytes < b.delta_bytes;
            if (a.delta_count != b.delta_count) return a.delta_count < b.delta_count;
            return a.family < b.family;
        });
        if (grown_df.size() > top_n) grown_df.resize(top_n);
        if (shrunk_df.size() > top_n) shrunk_df.resize(top_n);
        rep.grown_data_families = std::move(grown_df);
        rep.shrunk_data_families = std::move(shrunk_df);
    }

    return rep;
}

}  // namespace bssan
