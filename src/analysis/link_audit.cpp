#include "bssan/analysis/link_audit.hpp"

#include "bssan/analysis/identity.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <filesystem>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>

namespace bssan {

namespace {

// Parse `<obj>:(<sec>)` from LLD --print-gc-sections / --print-icf-sections.
bool split_lld_obj_sec(std::string_view spec, std::string& obj, std::string& sec) {
    spec = trim_sv(spec);
    if (spec.empty() || spec.back() != ')') return false;
    auto pos = spec.rfind(":(");
    if (pos == std::string_view::npos) return false;
    obj = std::string(trim_sv(spec.substr(0, pos)));
    sec = std::string(trim_sv(spec.substr(pos + 2, spec.size() - pos - 3)));
    return !obj.empty() && !sec.empty();
}

// Canonical short key for matching LLD paths like `/tmp/x/libfoo.a(a.o)` or `a.o`
// against inspected paths like `/tmp/x/libfoo.a(a.o)` or `build/a.o`.
std::string short_obj_key(std::string_view raw) {
    std::string s = std::string(trim_sv(raw));
    if (auto lp = s.rfind('('); lp != std::string::npos && !s.empty() && s.back() == ')') {
        std::string arc = std::filesystem::path(s.substr(0, lp)).filename().string();
        std::string mem = std::filesystem::path(s.substr(lp + 1, s.size() - lp - 2)).filename().string();
        return arc + "(" + mem + ")";
    }
    return std::filesystem::path(s).filename().string();
}

std::string maybe_demangle(std::string_view sym, const DemangleFn& demangle) {
    if (!demangle || sym.empty()) return std::string(sym);
    auto d = demangle(sym);
    return d.empty() ? std::string(sym) : d;
}

bool parse_hex_u64(std::string_view sv, uint64_t& out) {
    sv = trim_sv(sv);
    if (sv.empty()) return false;
    uint64_t v = 0;
    for (char c : sv) {
        int d = -1;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = 10 + (c - 'a');
        else if (c >= 'A' && c <= 'F') d = 10 + (c - 'A');
        else return false;
        v = (v << 4) | static_cast<uint64_t>(d);
    }
    out = v;
    return true;
}

}  // namespace

std::vector<WhyExtractEntry> parse_lld_why_extract(std::string_view text, const DemangleFn& demangle) {
    std::vector<WhyExtractEntry> out;
    std::size_t pos = 0;
    bool first = true;
    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view line = text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        pos = nl + 1;
        if (trim_sv(line).empty()) continue;

        auto t1 = line.find('\t');
        if (t1 == std::string_view::npos) continue;
        auto t2 = line.find('\t', t1 + 1);
        if (t2 == std::string_view::npos) continue;

        std::string_view ref = trim_sv(line.substr(0, t1));
        std::string_view ext = trim_sv(line.substr(t1 + 1, t2 - t1 - 1));
        std::string_view sym = trim_sv(line.substr(t2 + 1));

        if (first && ref == "reference" && ext == "extracted") {
            first = false;
            continue;
        }
        first = false;
        WhyExtractEntry e;
        e.reference = std::string(ref);
        e.extracted = std::string(ext);
        e.symbol = std::string(sym);
        e.demangled_symbol = maybe_demangle(sym, demangle);
        out.push_back(std::move(e));
    }
    return out;
}

std::vector<GcSectionEntry> parse_lld_gc_sections(std::string_view text) {
    std::vector<GcSectionEntry> out;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view line = trim_sv(text.substr(pos, nl - pos));
        pos = nl + 1;

        constexpr std::string_view kLldPrefix = "removing unused section ";
        auto p = line.find(kLldPrefix);
        if (p == std::string_view::npos) continue;
        std::string_view rest = trim_sv(line.substr(p + kLldPrefix.size()));

        std::string obj, sec;
        if (split_lld_obj_sec(rest, obj, sec)) {
            out.push_back({std::move(obj), std::move(sec)});
            continue;
        }
        // GNU ld format: removing unused section '.text.foo' in file 'bar.o'
        if (!rest.empty() && rest.front() == '\'') {
            auto q2 = rest.find('\'', 1);
            auto in_f = rest.find("in file '", q2 == std::string_view::npos ? 0 : q2);
            if (q2 != std::string_view::npos && in_f != std::string_view::npos) {
                auto fstart = in_f + 9;
                auto fend = rest.find('\'', fstart);
                if (fend != std::string_view::npos) {
                    out.push_back({std::string(rest.substr(fstart, fend - fstart)),
                                   std::string(rest.substr(1, q2 - 1))});
                }
            }
        }
    }
    return out;
}

std::vector<IcfGroupEntry> parse_lld_icf_sections(std::string_view text) {
    std::vector<IcfGroupEntry> out;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view line = trim_sv(text.substr(pos, nl - pos));
        pos = nl + 1;

        constexpr std::string_view kSel = "selected section ";
        constexpr std::string_view kRem = "removing identical section ";
        if (auto p = line.find(kSel); p != std::string_view::npos) {
            std::string obj, sec;
            if (split_lld_obj_sec(line.substr(p + kSel.size()), obj, sec)) {
                IcfGroupEntry g;
                g.kept_object = std::move(obj);
                g.kept_section = std::move(sec);
                out.push_back(std::move(g));
            }
        } else if (auto p2 = line.find(kRem); p2 != std::string_view::npos) {
            if (!out.empty()) {
                std::string obj, sec;
                if (split_lld_obj_sec(line.substr(p2 + kRem.size()), obj, sec)) {
                    out.back().folded.push_back({std::move(obj), std::move(sec)});
                }
            }
        }
    }
    return out;
}

std::vector<LinkMapEntry> parse_lld_map(std::string_view text) {
    std::vector<LinkMapEntry> out;
    std::string cur_out_sec;
    std::string cur_in_file;
    std::string cur_in_sec;

    std::size_t pos = 0;
    std::size_t out_col = std::string_view::npos;
    std::size_t in_col = std::string_view::npos;
    std::size_t sym_col = std::string_view::npos;

    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view line = text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        pos = nl + 1;

        if (trim_sv(line).empty()) continue;
        if (line.find("VMA") != std::string_view::npos &&
            line.find("LMA") != std::string_view::npos &&
            line.find("Size") != std::string_view::npos &&
            line.find("Out") != std::string_view::npos) {
            out_col = line.find("Out");
            in_col = line.find("In", out_col);
            sym_col = line.find("Symbol", in_col == std::string_view::npos ? out_col : in_col);
            continue;
        }

        // Tokenize first 4 fields (VMA LMA Size Align)
        std::size_t idx = 0;
        std::string_view toks[4];
        bool ok = true;
        for (int t = 0; t < 4; ++t) {
            while (idx < line.size() && (line[idx] == ' ' || line[idx] == '\t')) ++idx;
            std::size_t start = idx;
            while (idx < line.size() && line[idx] != ' ' && line[idx] != '\t') ++idx;
            if (start == idx) { ok = false; break; }
            toks[t] = line.substr(start, idx - start);
        }
        if (!ok) continue;

        uint64_t vma = 0, size = 0;
        if (!parse_hex_u64(toks[0], vma) || !parse_hex_u64(toks[2], size)) continue;

        // Locate payload start after Align column
        std::size_t payload_col = idx;
        while (payload_col < line.size() && (line[payload_col] == ' ' || line[payload_col] == '\t')) {
            ++payload_col;
        }
        if (payload_col >= line.size()) continue;
        std::string_view payload = trim_sv(line.substr(payload_col));
        if (payload.empty()) continue;

        if (sym_col != std::string_view::npos && payload_col >= sym_col) {
            LinkMapEntry e;
            e.vma = vma;
            e.size = size;
            e.out_section = cur_out_sec;
            e.input_file = cur_in_file;
            e.input_section = cur_in_sec;
            e.symbol = std::string(payload);
            out.push_back(std::move(e));
        } else if (in_col != std::string_view::npos && payload_col >= in_col) {
            std::string obj, sec;
            if (split_lld_obj_sec(payload, obj, sec)) {
                cur_in_file = std::move(obj);
                cur_in_sec = std::move(sec);
            } else {
                cur_in_file = std::string(payload);
                cur_in_sec.clear();
            }
            LinkMapEntry e;
            e.vma = vma;
            e.size = size;
            e.out_section = cur_out_sec;
            e.input_file = cur_in_file;
            e.input_section = cur_in_sec;
            out.push_back(std::move(e));
        } else {
            cur_out_sec = std::string(payload);
            cur_in_file.clear();
            cur_in_sec.clear();
        }
    }
    return out;
}

std::vector<CrefEntry> parse_lld_cref(std::string_view text, const DemangleFn& demangle) {
    std::vector<CrefEntry> out;
    bool in_table = false;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view line = text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        pos = nl + 1;

        std::string_view trimmed = trim_sv(line);
        if (trimmed.empty()) continue;
        if (trimmed == "Cross Reference Table") {
            in_table = true;
            continue;
        }
        if (trimmed.starts_with("Symbol") && trimmed.find("File") != std::string_view::npos) {
            in_table = true;
            continue;
        }
        if (!in_table) continue;

        if (!line.empty() && (line[0] == ' ' || line[0] == '\t')) {
            if (!out.empty()) out.back().referencing_files.emplace_back(trimmed);
            continue;
        }

        // Non-indented line: <symbol>   <defining_file>
        auto sp = line.find_first_of(" \t");
        if (sp == std::string_view::npos) continue;
        std::string_view sym = line.substr(0, sp);
        std::string_view file = trim_sv(line.substr(sp));
        if (sym.empty() || file.empty()) continue;

        CrefEntry e;
        e.symbol = std::string(sym);
        e.demangled_symbol = maybe_demangle(sym, demangle);
        e.defining_file = std::string(file);
        out.push_back(std::move(e));
    }
    return out;
}

LinkTimeSummary analyze_lld_time_trace(const RawTraceDocument& doc, std::string_view trace_path, int top_n) {
    LinkTimeSummary out;
    out.trace_path = std::string(trace_path);

    double total_exec_us = 0.0;
    double max_end_us = 0.0;
    struct Agg {
        int64_t count = 0;
        double sum_us = 0.0;
        double max_us = 0.0;
    };
    std::map<std::string, Agg> phase_map;
    std::map<std::string, Agg> file_map;

    for (const auto& ev : doc.events) {
        if (ev.ph != "X" || ev.dur_us <= 0.0) continue;
        max_end_us = std::max(max_end_us, ev.ts_us + ev.dur_us);
        if (ev.name == "ExecuteLinker") {
            total_exec_us = std::max(total_exec_us, ev.dur_us);
            continue;
        }
        if (ev.name.starts_with("Total ")) continue;
        auto& pa = phase_map[ev.name];
        pa.count += 1;
        pa.sum_us += ev.dur_us;
        pa.max_us = std::max(pa.max_us, ev.dur_us);

        if (!ev.detail.empty() &&
            (ev.name.find("Input") != std::string::npos ||
             ev.name.find("Parse") != std::string::npos ||
             ev.name.find("Read") != std::string::npos ||
             ev.detail.find(".o") != std::string::npos ||
             ev.detail.find(".a") != std::string::npos)) {
            auto& fa = file_map[ev.detail];
            fa.count += 1;
            fa.sum_us += ev.dur_us;
            fa.max_us = std::max(fa.max_us, ev.dur_us);
        }
    }

    const double base_us = (total_exec_us > 0.0) ? total_exec_us : max_end_us;
    out.total_link_ms = round_to(base_us / 1000.0, 2);

    for (const auto& [name, a] : phase_map) {
        LinkTimePhase p;
        p.name = name;
        p.count = a.count;
        p.total_ms = round_to(a.sum_us / 1000.0, 2);
        p.pct_of_link = (base_us > 0.0) ? round_to((a.sum_us / base_us) * 100.0, 1) : 0.0;
        p.max_ms = round_to(a.max_us / 1000.0, 2);
        out.phases.push_back(std::move(p));
    }
    std::sort(out.phases.begin(), out.phases.end(), [](const LinkTimePhase& a, const LinkTimePhase& b) {
        if (a.total_ms != b.total_ms) return a.total_ms > b.total_ms;
        return a.name < b.name;
    });
    const std::size_t cap = static_cast<std::size_t>(std::max(1, top_n));
    if (out.phases.size() > cap) out.phases.resize(cap);

    for (const auto& [f, a] : file_map) {
        out.top_input_files.push_back({f, round_to(a.sum_us / 1000.0, 2), a.count});
    }
    std::sort(out.top_input_files.begin(), out.top_input_files.end(),
              [](const LinkTimeInputFile& a, const LinkTimeInputFile& b) {
                  if (a.total_ms != b.total_ms) return a.total_ms > b.total_ms;
                  return a.file < b.file;
              });
    if (out.top_input_files.size() > cap) out.top_input_files.resize(cap);

    return out;
}

LinkAuditReport analyze_link_audit(const LinkAuditInputs& in) {
    LinkAuditReport rep;
    rep.link_time = in.link_time;
    rep.why_extract = in.why_extract;
    rep.gc_sections = in.gc_sections;
    rep.icf_groups = in.icf_groups;
    rep.cref = in.cref;

    rep.summary.gc_section_count = static_cast<int64_t>(in.gc_sections.size());
    rep.summary.icf_group_count = static_cast<int64_t>(in.icf_groups.size());
    for (const auto& g : in.icf_groups) {
        rep.summary.icf_folded_section_count += static_cast<int64_t>(g.folded.size());
    }
    rep.summary.why_extract_count = static_cast<int64_t>(in.why_extract.size());
    rep.summary.cref_symbol_count = static_cast<int64_t>(in.cref.size());
    if (in.link_time.has_value()) rep.summary.total_link_ms = in.link_time->total_link_ms;

    // Index GC-discarded sections and ICF-folded sections by (short_obj_key, section_name) AND section_name.
    std::set<std::pair<std::string, std::string>> gc_by_obj_sec;
    std::set<std::string> gc_by_sec_unique;
    for (const auto& g : in.gc_sections) {
        gc_by_obj_sec.insert({short_obj_key(g.object), g.section});
        gc_by_sec_unique.insert(g.section);
    }

    std::set<std::pair<std::string, std::string>> icf_folded_by_obj_sec;
    std::set<std::pair<std::string, std::string>> icf_kept_by_obj_sec;
    for (const auto& g : in.icf_groups) {
        icf_kept_by_obj_sec.insert({short_obj_key(g.kept_object), g.kept_section});
        for (const auto& f : g.folded) {
            icf_folded_by_obj_sec.insert({short_obj_key(f.object), f.section});
        }
    }

    // Index surviving symbols from final linked binary (if provided).
    std::unordered_map<std::string, std::pair<int64_t, int64_t>> linked_sym_bytes_cnt;
    bool has_linked_oracle = false;
    if (in.linked_binary.has_value() && in.linked_binary->ok) {
        has_linked_oracle = true;
        rep.binary_path = in.linked_binary->path;
        for (const auto& s : in.linked_binary->defined_symbols) {
            if (s.size <= 0) continue;
            auto& p = linked_sym_bytes_cnt[s.mangled];
            p.first += s.size;
            p.second += 1;
        }
    }

    // Group emitted input symbols by mangled name (or mangled@obj for LOCAL symbols if needed,
    // keeping mangled key so COMDAT/weak/global cross-TU instances aggregate cleanly).
    struct SymInstance {
        std::string obj_path;
        std::string short_obj;
        bool is_archive = false;
        int64_t size = 0;
        std::string binding;
        bool in_comdat = false;
        std::string section_name;
    };
    struct SymBucket {
        std::string mangled;
        std::string demangled;
        std::vector<SymInstance> instances;
    };
    std::map<std::string, SymBucket> by_sym;

    for (const auto& insp : in.input_objects) {
        if (!insp.ok) {
            rep.notes.push_back("skipped unavailable input " + insp.path + ": " + insp.error);
            continue;
        }
        rep.summary.input_objects_inspected += 1;
        if (insp.is_archive_member) rep.summary.archive_members_inspected += 1;

        const std::string sk = short_obj_key(insp.path);
        for (const auto& s : insp.defined_symbols) {
            if (s.size < in.min_bytes) continue;
            if (s.elf_type != "FUNC" && s.elf_type != "OBJECT" && s.elf_type != "IFUNC" &&
                s.nm_type != 'T' && s.nm_type != 't' && s.nm_type != 'W' && s.nm_type != 'V') {
                continue;
            }
            const std::string key = (s.binding == "LOCAL")
                ? (s.mangled + "@" + sk)
                : s.mangled;
            auto& b = by_sym[key];
            if (b.mangled.empty()) {
                b.mangled = s.mangled;
                b.demangled = s.demangled.empty() ? s.mangled : s.demangled;
            }
            b.instances.push_back({
                insp.path, sk, insp.is_archive_member, s.size, s.binding,
                s.in_comdat.value_or(false), s.section_name,
            });
        }
    }

    // Compute exact per-symbol emitted -> COMDAT-folded -> GC-discarded -> ICF-folded -> surviving bytes.
    std::vector<SymbolLinkLifecycle> lifecycle;
    lifecycle.reserve(by_sym.size());

    for (const auto& [key, b] : by_sym) {
        SymbolLinkLifecycle lc;
        lc.mangled_name = b.mangled;
        lc.demangled_name = b.demangled;
        lc.family = normalize_family_name(strip_template_args(b.demangled));
        lc.input_instance_count = static_cast<int64_t>(b.instances.size());

        int64_t max_inst_sz = 0;
        bool any_comdat_or_weak = false;
        int64_t gc_inst_bytes = 0;
        int64_t icf_inst_bytes = 0;
        int64_t surviving_inst_est = 0;
        int64_t surviving_cnt_est = 0;

        std::set<std::string> objs_seen;
        for (const auto& inst : b.instances) {
            lc.emitted_bytes += inst.size;
            if (inst.is_archive) lc.archive_member_count += 1;
            if (inst.size > max_inst_sz) max_inst_sz = inst.size;
            if (inst.in_comdat || inst.binding == "WEAK" || inst.binding == "UNIQUE") {
                any_comdat_or_weak = true;
            }
            if (objs_seen.insert(inst.obj_path).second) {
                lc.input_objects.push_back(inst.obj_path);
            }
        }

        // First: COMDAT / weak folding reduces N identical instances to 1 representative before GC/ICF.
        int64_t post_comdat_bytes = lc.emitted_bytes;
        if (b.instances.size() > 1 && any_comdat_or_weak) {
            lc.comdat_folded_bytes = lc.emitted_bytes - max_inst_sz;
            post_comdat_bytes = max_inst_sz;
        }

        // Check GC and ICF disposition against LLD reports.
        bool any_gc = false;
        bool any_icf_folded = false;
        for (const auto& inst : b.instances) {
            const bool is_gc = !inst.section_name.empty() &&
                               (gc_by_obj_sec.count({inst.short_obj, inst.section_name}) > 0 ||
                                (b.instances.size() == 1 && gc_by_sec_unique.count(inst.section_name) > 0));
            const bool is_icf = !inst.section_name.empty() &&
                                icf_folded_by_obj_sec.count({inst.short_obj, inst.section_name}) > 0;
            if (is_gc) {
                any_gc = true;
                gc_inst_bytes += inst.size;
            } else if (is_icf) {
                any_icf_folded = true;
                icf_inst_bytes += inst.size;
            } else {
                surviving_inst_est += inst.size;
                surviving_cnt_est += 1;
            }
        }

        if (b.instances.size() > 1 && any_comdat_or_weak) {
            // Only the 1 post-COMDAT representative can be GC'd or ICF'd.
            if (any_gc) {
                lc.gc_discarded_bytes = post_comdat_bytes;
                lc.linked_surviving_bytes = 0;
                lc.linked_instance_count = 0;
                lc.disposition = "gc_discarded";
            } else if (any_icf_folded) {
                lc.icf_folded_bytes = post_comdat_bytes;
                lc.linked_surviving_bytes = 0;
                lc.linked_instance_count = 0;
                lc.disposition = "icf_folded";
            } else {
                lc.linked_surviving_bytes = post_comdat_bytes;
                lc.linked_instance_count = 1;
                lc.disposition = "comdat_folded";
            }
        } else {
            lc.gc_discarded_bytes = gc_inst_bytes;
            lc.icf_folded_bytes = icf_inst_bytes;
            lc.linked_surviving_bytes = std::max<int64_t>(0, surviving_inst_est);
            lc.linked_instance_count = surviving_cnt_est;
            if (lc.gc_discarded_bytes > 0 && lc.linked_surviving_bytes == 0) {
                lc.disposition = "gc_discarded";
            } else if (lc.icf_folded_bytes > 0 && lc.linked_surviving_bytes == 0) {
                lc.disposition = "icf_folded";
            } else {
                lc.disposition = "surviving";
            }
        }

        // Cross-check against final linked binary if provided (exact linked oracle!).
        if (has_linked_oracle && lc.icf_folded_bytes == 0 && lc.gc_discarded_bytes == 0) {
            auto lit = linked_sym_bytes_cnt.find(lc.mangled_name);
            if (lit != linked_sym_bytes_cnt.end()) {
                lc.linked_surviving_bytes = lit->second.first;
                lc.linked_instance_count = lit->second.second;
                if (lc.comdat_folded_bytes > 0) lc.disposition = "comdat_folded";
                else lc.disposition = "surviving";
            } else {
                lc.linked_surviving_bytes = 0;
                lc.linked_instance_count = 0;
                lc.disposition = "unextracted_or_stripped";
            }
        }

        rep.summary.total_emitted_bytes += lc.emitted_bytes;
        rep.summary.total_comdat_folded_bytes += lc.comdat_folded_bytes;
        rep.summary.total_gc_discarded_bytes += lc.gc_discarded_bytes;
        rep.summary.total_icf_folded_bytes += lc.icf_folded_bytes;
        rep.summary.total_linked_surviving_bytes += lc.linked_surviving_bytes;

        lifecycle.push_back(std::move(lc));
    }

    // Sort by (total folded/discarded bytes, emitted_bytes, mangled_name) descending.
    std::sort(lifecycle.begin(), lifecycle.end(), [](const SymbolLinkLifecycle& a, const SymbolLinkLifecycle& b) {
        const int64_t a_waste = a.comdat_folded_bytes + a.gc_discarded_bytes + a.icf_folded_bytes;
        const int64_t b_waste = b.comdat_folded_bytes + b.gc_discarded_bytes + b.icf_folded_bytes;
        if (a_waste != b_waste) return a_waste > b_waste;
        if (a.emitted_bytes != b.emitted_bytes) return a.emitted_bytes > b.emitted_bytes;
        return a.mangled_name < b.mangled_name;
    });
    const std::size_t cap = static_cast<std::size_t>(std::max(1, in.top_n));
    if (lifecycle.size() > cap) lifecycle.resize(cap);
    rep.symbol_lifecycle = std::move(lifecycle);

    return rep;
}

std::string format_link_audit_report(const LinkAuditReport& rep, bool markdown, int top_n) {
    std::ostringstream os;
    if (!rep.ok) {
        os << "error: " << rep.error << "\n";
        return os.str();
    }
    const auto& s = rep.summary;
    const std::size_t lim = static_cast<std::size_t>(std::max(1, top_n));

    if (markdown) {
        os << "## BSSan Linker Intelligence Audit (LLVM + LLD)\n\n"
           << "- **Inputs inspected**: " << s.input_objects_inspected << " objects ("
           << s.archive_members_inspected << " archive members)\n"
           << "- **Emitted**: " << fmt_kb(s.total_emitted_bytes)
           << " | **COMDAT folded**: " << fmt_kb(s.total_comdat_folded_bytes)
           << " | **GC discarded**: " << fmt_kb(s.total_gc_discarded_bytes)
           << " | **ICF folded**: " << fmt_kb(s.total_icf_folded_bytes)
           << " | **Linked surviving**: " << fmt_kb(s.total_linked_surviving_bytes) << "\n";
        if (s.total_link_ms.has_value()) {
            os << "- **LLD total link time**: " << std::fixed << std::setprecision(1)
               << *s.total_link_ms << " ms\n";
        }
        os << "\n| Symbol | Cnt | Emitted | COMDAT | GC | ICF | Linked | Disposition |\n"
           << "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |\n";
        for (std::size_t i = 0; i < std::min(lim, rep.symbol_lifecycle.size()); ++i) {
            const auto& lc = rep.symbol_lifecycle[i];
            os << "| `" << shorten(lc.demangled_name, 56) << "` | " << lc.input_instance_count
               << " | " << lc.emitted_bytes << " B | " << lc.comdat_folded_bytes
               << " B | " << lc.gc_discarded_bytes << " B | " << lc.icf_folded_bytes
               << " B | " << lc.linked_surviving_bytes << " B | `" << lc.disposition << "` |\n";
        }
        return os.str();
    }

    os << "=== BSSan Linker Intelligence Audit (LLVM + LLD) ===\n"
       << "  Inputs      : " << s.input_objects_inspected << " objects ("
       << s.archive_members_inspected << " archive members)\n"
       << "  Attribution : emitted=" << fmt_kb(s.total_emitted_bytes)
       << " | COMDAT_folded=" << fmt_kb(s.total_comdat_folded_bytes)
       << " | GC_discarded=" << fmt_kb(s.total_gc_discarded_bytes)
       << " | ICF_folded=" << fmt_kb(s.total_icf_folded_bytes)
       << " | linked=" << fmt_kb(s.total_linked_surviving_bytes) << "\n"
       << "  Diagnostics : gc_sections=" << s.gc_section_count
       << " | icf_groups=" << s.icf_group_count << " (" << s.icf_folded_section_count << " folded)"
       << " | why_extract=" << s.why_extract_count
       << " | cref=" << s.cref_symbol_count << "\n";

    if (rep.link_time.has_value()) {
        os << "\nLLD Link Time Breakdown (total=" << std::fixed << std::setprecision(1)
           << rep.link_time->total_link_ms << " ms):\n";
        for (std::size_t i = 0; i < std::min<std::size_t>(10, rep.link_time->phases.size()); ++i) {
            const auto& p = rep.link_time->phases[i];
            os << "  " << std::right << std::setw(8) << std::fixed << std::setprecision(1) << p.total_ms << " ms"
               << " (" << std::setw(5) << p.pct_of_link << "%)  "
               << std::setw(5) << p.count << "x  " << p.name << "\n";
        }
    }

    if (!rep.symbol_lifecycle.empty()) {
        os << "\nEmitted -> Folded/GC/ICF -> Surviving Linked Attribution:\n";
        for (std::size_t i = 0; i < std::min(lim, rep.symbol_lifecycle.size()); ++i) {
            const auto& lc = rep.symbol_lifecycle[i];
            os << "  " << std::right << std::setw(3) << lc.input_instance_count << "x  "
               << "emit=" << std::setw(7) << lc.emitted_bytes << "B  "
               << "comdat=" << std::setw(6) << lc.comdat_folded_bytes << "B  "
               << "gc=" << std::setw(6) << lc.gc_discarded_bytes << "B  "
               << "icf=" << std::setw(6) << lc.icf_folded_bytes << "B  "
               << "link=" << std::setw(6) << lc.linked_surviving_bytes << "B  "
               << "[" << std::left << std::setw(14) << lc.disposition << "]  "
               << shorten(lc.demangled_name, 56) << "\n";
        }
    }
    return os.str();
}

}  // namespace bssan
