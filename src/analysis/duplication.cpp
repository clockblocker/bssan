#include "bssan/analysis/duplication.hpp"

#include "bssan/analysis/identity.hpp"
#include "bssan/core/string_utils.hpp"

#include <algorithm>
#include <cmath>
#include <fnmatch.h>
#include <map>
#include <set>
#include <unordered_map>
#include <utility>

namespace bssan {

namespace {

bool matches_any_glob(const std::filesystem::path& p, const std::vector<std::string>& globs) {
    const std::string full = p.generic_string();
    const std::string name = p.filename().string();
    for (const auto& g : globs) {
        if (::fnmatch(g.c_str(), full.c_str(), 0) == 0 ||
            ::fnmatch(g.c_str(), name.c_str(), 0) == 0) {
            return true;
        }
    }
    return false;
}

std::string derive_family_name(std::string_view demangled, std::string_view mangled) {
    if (demangled == mangled) {
        std::string s = strip_template_args(mangled);
        return s.empty() ? std::string(mangled) : s;
    }
    std::string stripped = strip_template_args(demangled);
    if (stripped.empty()) stripped = std::string(demangled);
    if (is_closure_family(stripped)) return stripped;
    std::string norm = normalize_family_name(stripped);
    return norm.empty() ? stripped : norm;
}

// Detect Clang local anonymous/closure pattern `::$_0::`, `::$_12::` without <regex>.
bool has_clang_anon_closure_tag(std::string_view dem) {
    std::size_t pos = 0;
    while ((pos = dem.find("::$_", pos)) != std::string_view::npos) {
        std::size_t i = pos + 4;
        std::size_t d0 = i;
        while (i < dem.size() && dem[i] >= '0' && dem[i] <= '9') ++i;
        if (i > d0 && dem.substr(i).starts_with("::")) return true;
        pos += 4;
    }
    return false;
}

bool is_dup_eligible_symbol(const RawObjectSymbol& s, bool include_compiler_labels) {
    if (s.mangled.empty() || s.size <= 0) return false;
    if (s.elf_type != "FUNC" && s.elf_type != "OBJECT" &&
        s.elf_type != "IFUNC" && s.elf_type != "GNU_IFUNC") {
        return false;
    }
    if (!include_compiler_labels &&
        (s.mangled.starts_with(".L") || s.mangled.starts_with("__clang_call_terminate"))) {
        return false;
    }
    return true;
}

std::string normalize_binding(const std::string& raw_binding) {
    return raw_binding == "UNIQUE" ? "WEAK" : raw_binding;
}

struct OccRec {
    std::string object;
    std::string mangled;
    std::string demangled;
    std::string family;
    int64_t size = 0;
    int64_t count_in_object = 0;
    std::string type;
    std::string binding;
    std::optional<bool> in_comdat;
    std::optional<std::string> comdat_group;
};

std::pair<std::string, std::optional<bool>> classify_comdat_status(
    const std::vector<OccRec>& entries, bool comdat_info_available) {
    std::set<std::string> bindings;
    std::set<std::optional<bool>> in_comdats;
    for (const auto& e : entries) {
        bindings.insert(e.binding);
        in_comdats.insert(e.in_comdat);
    }
    if (bindings.size() == 1 && *bindings.begin() == "LOCAL") {
        return {"local", false};
    }
    if (in_comdats.size() == 1 && *in_comdats.begin() == std::optional<bool>(true)) {
        return {"comdat", true};
    }
    if (bindings.size() == 1 && *bindings.begin() == "WEAK") {
        if (comdat_info_available && in_comdats.size() == 1 && *in_comdats.begin() == std::optional<bool>(false)) {
            return {"weak_non_comdat", true};
        }
        return {comdat_info_available ? "weak_mixed_comdat" : "comdat_or_weak", true};
    }
    if (bindings.size() == 1 && *bindings.begin() == "GLOBAL") {
        const bool any_true = in_comdats.count(std::optional<bool>(true)) > 0;
        const bool all_true = (in_comdats.size() == 1 && any_true);
        return {any_true ? "comdat_global" : "global", all_true};
    }
    return {"mixed", std::nullopt};
}

std::filesystem::path compute_common_parent(const std::vector<RawObjectInspection>& objs) {
    std::vector<std::vector<std::string>> parts_list;
    for (const auto& o : objs) {
        if (o.path.empty()) continue;
        std::error_code ec;
        std::filesystem::path p = std::filesystem::weakly_canonical(o.path, ec);
        if (ec) p = std::filesystem::path(o.path);
        std::vector<std::string> segs;
        for (const auto& s : p.parent_path()) segs.push_back(s.string());
        if (!segs.empty()) parts_list.push_back(std::move(segs));
    }
    if (parts_list.empty()) return {};
    std::size_t common = parts_list[0].size();
    for (std::size_t i = 1; i < parts_list.size(); ++i) {
        common = std::min(common, parts_list[i].size());
        for (std::size_t j = 0; j < common; ++j) {
            if (parts_list[i][j] != parts_list[0][j]) {
                common = j;
                break;
            }
        }
    }
    std::filesystem::path res;
    for (std::size_t j = 0; j < common; ++j) res /= parts_list[0][j];
    return res;
}

std::string display_object_label(const std::string& raw_path, const std::filesystem::path& common_root) {
    std::error_code ec;
    std::filesystem::path p = std::filesystem::weakly_canonical(raw_path, ec);
    if (ec) p = std::filesystem::path(raw_path);
    if (!common_root.empty()) {
        auto rel = p.lexically_relative(common_root);
        const std::string rs = rel.generic_string();
        if (!rs.empty() && rs != ".." && !rs.starts_with("../")) return rs;
    }
    return p.filename().string();
}

int64_t median_int64(std::vector<int64_t> vals) {
    if (vals.empty()) return 0;
    std::sort(vals.begin(), vals.end());
    const std::size_t n = vals.size();
    if (n % 2 == 1) return vals[n / 2];
    return static_cast<int64_t>(std::nearbyint(0.5 * static_cast<double>(vals[n / 2 - 1] + vals[n / 2])));
}

}  // namespace

std::vector<std::filesystem::path> discover_object_files(
    const std::vector<std::filesystem::path>& inputs,
    const std::vector<std::string>& exclude_globs) {
    std::vector<std::string> excl = {
        "*/CMakeFiles/*CompilerId*",
        "*/CMakeFiles/CMakeScratch/*",
    };
    excl.insert(excl.end(), exclude_globs.begin(), exclude_globs.end());

    std::vector<std::filesystem::path> found;
    std::set<std::filesystem::path> seen;

    for (const auto& raw : inputs) {
        std::error_code ec;
        std::filesystem::path p = std::filesystem::weakly_canonical(raw, ec);
        if (ec) p = raw;
        if (std::filesystem::is_directory(p, ec)) {
            std::vector<std::filesystem::path> dir_objs;
            for (const auto& ent : std::filesystem::recursive_directory_iterator(
                     p, std::filesystem::directory_options::skip_permission_denied, ec)) {
                if (ent.is_regular_file(ec) && ent.path().extension() == ".o") {
                    if (!matches_any_glob(ent.path(), excl)) {
                        dir_objs.push_back(ent.path());
                    }
                }
            }
            std::sort(dir_objs.begin(), dir_objs.end());
            for (auto& cand : dir_objs) {
                auto rc = std::filesystem::weakly_canonical(cand, ec);
                if (ec) rc = cand;
                if (seen.insert(rc).second) found.push_back(std::move(rc));
            }
        } else {
            if (seen.insert(p).second) found.push_back(std::move(p));
        }
    }
    return found;
}

DupReport analyze_cross_tu_duplication(
    const std::vector<std::string>& input_labels,
    const std::vector<RawObjectInspection>& object_inspections,
    const std::optional<RawObjectInspection>& linked_binary,
    const DupOptions& opts) {
    DupReport rep;
    rep.inputs = input_labels;
    rep.rank_by = opts.rank_by;
    rep.tool_info.inspectors = {"llvm::object::ELFObjectFile"};
    rep.tool_info.demangler = "llvm::demangle";
    rep.tool_info.demangler_available = true;

    const std::filesystem::path common_root = compute_common_parent(object_inspections);

    struct ValidObj {
        std::string label;
        const RawObjectInspection* raw;
        std::vector<const RawObjectSymbol*> syms;
    };
    std::vector<ValidObj> valid_objs;

    for (const auto& obj : object_inspections) {
        const std::string lbl = display_object_label(obj.path, common_root);
        if (!obj.ok) {
            std::string reason = "unreadable";
            if (obj.error.find("not found") != std::string::npos) reason = "file_not_found";
            else if (obj.error.find("not recognized") != std::string::npos ||
                     obj.error.find("Invalid") != std::string::npos) reason = "not_elf";
            rep.unavailable_objects.push_back({obj.path, lbl, reason, obj.error});
            continue;
        }
        if (!obj.has_symtab) {
            rep.unavailable_objects.push_back({
                obj.path, lbl, "stripped_or_no_symtab",
                "ELF object has no .symtab symbol table (likely stripped)",
            });
            continue;
        }

        std::vector<const RawObjectSymbol*> eligible;
        int64_t tot_sym_b = 0, comdat_b = 0, local_b = 0;
        for (const auto& s : obj.defined_symbols) {
            if (!is_dup_eligible_symbol(s, opts.include_compiler_labels)) continue;
            eligible.push_back(&s);
            tot_sym_b += s.size;
            const std::string nb = normalize_binding(s.binding);
            if (s.in_comdat.value_or(false) || nb == "WEAK") comdat_b += s.size;
            if (nb == "LOCAL") local_b += s.size;
        }
        rep.objects_scanned.push_back({
            lbl, obj.path, obj.obj_bytes, static_cast<int64_t>(eligible.size()),
            tot_sym_b, comdat_b, local_b,
        });
        valid_objs.push_back({lbl, &obj, std::move(eligible)});
    }

    rep.tool_info.comdat_info_available = !valid_objs.empty();

    // Optional linked binary cross-check
    std::unordered_map<std::string, int64_t> linked_sym_sizes;
    if (linked_binary.has_value()) {
        rep.tool_info.linked_binary.path = linked_binary->path;
        if (linked_binary->ok && linked_binary->has_symtab) {
            rep.tool_info.linked_binary.inspected = true;
            int64_t tot_lb = 0;
            for (const auto& s : linked_binary->defined_symbols) {
                if (!is_dup_eligible_symbol(s, opts.include_compiler_labels)) continue;
                tot_lb += s.size;
                linked_sym_sizes[s.mangled] += s.size;
            }
            rep.tool_info.linked_binary.total_defined_symbol_bytes = tot_lb;
        } else {
            rep.tool_info.linked_binary.error = linked_binary->ok
                ? "stripped_or_no_symtab: ELF binary has no symbol table"
                : linked_binary->error;
        }
    }

    // Group occurrences across TUs
    std::unordered_map<std::string, std::vector<OccRec>> by_mangled_nonlocal;
    std::unordered_map<std::string, std::vector<OccRec>> by_local_demangled;
    std::unordered_map<std::string, std::vector<OccRec>> family_instances;
    std::set<std::string> unique_mangled_seen;
    int64_t unmangled_cpp_count = 0;
    int64_t total_emitted_bytes = 0;

    for (const auto& vo : valid_objs) {
        std::map<std::pair<std::string, std::string>, OccRec> per_obj;
        for (const auto* s : vo.syms) {
            const std::string& mangled = s->mangled;
            const std::string& dem = s->demangled.empty() ? s->mangled : s->demangled;
            if (unique_mangled_seen.insert(mangled).second) {
                if (mangled.starts_with("_Z") && dem == mangled) ++unmangled_cpp_count;
            }
            if (opts.only_templates && dem.find('<') == std::string::npos) continue;
            total_emitted_bytes += s->size;

            const std::string nb = normalize_binding(s->binding);
            auto key = std::make_pair(mangled, nb);
            auto it = per_obj.find(key);
            if (it == per_obj.end()) {
                OccRec rec;
                rec.object = vo.label;
                rec.mangled = mangled;
                rec.demangled = dem;
                rec.size = s->size;
                rec.count_in_object = 1;
                rec.type = s->elf_type;
                rec.binding = nb;
                rec.in_comdat = s->in_comdat;
                rec.comdat_group = s->comdat_signature;
                per_obj.emplace(std::move(key), std::move(rec));
            } else {
                it->second.size += s->size;
                it->second.count_in_object += 1;
            }
        }
        for (auto& [_, rec] : per_obj) {
            rec.family = derive_family_name(rec.demangled, rec.mangled);
            family_instances[rec.family].push_back(rec);
            if (rec.binding == "LOCAL") {
                by_local_demangled[rec.demangled].push_back(std::move(rec));
            } else {
                by_mangled_nonlocal[rec.mangled].push_back(std::move(rec));
            }
        }
    }

    // 1. Exact repeated specializations (non-local)
    std::vector<DupRepeatedSpecialization> repeated_specs;
    std::vector<DupSizeMismatch> size_mismatches;
    int64_t exact_dup_redundant_bytes = 0;
    int64_t comdat_weak_redundant_bytes = 0;
    int64_t non_comdat_global_redundant_bytes = 0;
    int64_t exact_dup_extra_instances = 0;
    int64_t unique_nonlocal_bytes = 0;

    for (const auto& [mangled, occs] : by_mangled_nonlocal) {
        std::vector<int64_t> sizes;
        sizes.reserve(occs.size());
        int64_t tot_sz = 0, min_sz = occs[0].size, max_sz = occs[0].size;
        std::set<std::string> tu_set, bind_set;
        for (const auto& o : occs) {
            sizes.push_back(o.size);
            tot_sz += o.size;
            min_sz = std::min(min_sz, o.size);
            max_sz = std::max(max_sz, o.size);
            tu_set.insert(o.object);
            bind_set.insert(o.binding);
        }
        unique_nonlocal_bytes += max_sz;
        const int64_t tu_cnt = static_cast<int64_t>(tu_set.size());
        if (tu_cnt < opts.min_tu_count || tot_sz < opts.min_bytes) continue;

        auto [comdat_status, dedup_expected] = classify_comdat_status(occs, rep.tool_info.comdat_info_available);
        const int64_t redundant_b = tot_sz - max_sz;
        exact_dup_redundant_bytes += redundant_b;
        exact_dup_extra_instances += tu_cnt - 1;
        if (dedup_expected.has_value()) {
            if (*dedup_expected) comdat_weak_redundant_bytes += redundant_b;
            else non_comdat_global_redundant_bytes += redundant_b;
        }

        const bool size_mismatch = (min_sz != max_sz);
        DupRepeatedSpecialization row;
        row.mangled_name = mangled;
        row.demangled_name = occs[0].demangled;
        row.short_name = shorten(occs[0].demangled, 110);
        row.family = occs[0].family;
        row.symbol_type = occs[0].type;
        row.bindings.assign(bind_set.begin(), bind_set.end());
        row.comdat_status = std::move(comdat_status);
        row.linker_dedup_expected = dedup_expected;
        row.tu_count = tu_cnt;
        row.total_emitted_bytes = tot_sz;
        row.representative_bytes = median_int64(sizes);
        row.min_bytes = min_sz;
        row.max_bytes = max_sz;
        row.size_mismatch = size_mismatch;
        row.redundant_compile_bytes = redundant_b;
        if (rep.tool_info.linked_binary.inspected) {
            if (auto it = linked_sym_sizes.find(mangled); it != linked_sym_sizes.end()) {
                row.linked_binary_bytes = it->second;
            }
        }
        for (const auto& o : occs) {
            row.affected_objects.push_back({o.object, o.size, o.binding, o.in_comdat});
        }
        std::sort(row.affected_objects.begin(), row.affected_objects.end(),
                  [](const DupSpecAffectedObject& a, const DupSpecAffectedObject& b) {
                      if (a.bytes != b.bytes) return a.bytes > b.bytes;
                      return a.object < b.object;
                  });
        repeated_specs.push_back(std::move(row));

        if (size_mismatch) {
            size_mismatches.push_back({
                mangled, shorten(occs[0].demangled, 100), min_sz, max_sz, tu_cnt,
                "Identical mangled symbol has different sizes across TUs (different flags, inlining, or ODR hazard).",
            });
        }
    }

    // 2. Local (STB_LOCAL) cross-TU duplicates
    int64_t local_total_bytes = 0;
    int64_t local_duplicate_bytes = 0;
    std::vector<DupLocalCollision> local_cols;

    for (const auto& [dem, occs] : by_local_demangled) {
        int64_t tot_sz = 0, max_sz = 0;
        std::set<std::string> objs, mangleds;
        for (const auto& o : occs) {
            tot_sz += o.size;
            max_sz = std::max(max_sz, o.size);
            objs.insert(o.object);
            mangleds.insert(o.mangled);
        }
        local_total_bytes += tot_sz;
        if (static_cast<int64_t>(objs.size()) < opts.min_tu_count || tot_sz < opts.min_bytes) continue;

        const int64_t dup_b = tot_sz - max_sz;
        local_duplicate_bytes += dup_b;
        const bool is_ambig = is_closure_family(dem) ||
                              has_clang_anon_closure_tag(dem) ||
                              dem.find("(anonymous namespace)") != std::string::npos ||
                              mangleds.size() > 1;
        DupLocalCollision lc;
        lc.demangled_name = dem;
        lc.short_name = shorten(dem, 110);
        lc.family = occs[0].family;
        lc.ambiguous_identity = is_ambig;
        lc.tu_count = static_cast<int64_t>(objs.size());
        lc.total_emitted_bytes = tot_sz;
        lc.redundant_compile_bytes = dup_b;
        lc.potential_linked_binary_bytes = dup_b;
        for (const auto& o : occs) lc.affected_objects.push_back({o.object, o.size, o.mangled});
        std::sort(lc.affected_objects.begin(), lc.affected_objects.end(),
                  [](const DupLocalAffectedObject& a, const DupLocalAffectedObject& b) {
                      if (a.bytes != b.bytes) return a.bytes > b.bytes;
                      return a.object < b.object;
                  });
        lc.note = "STB_LOCAL symbol emitted in multiple TUs. Linker COMDAT folding does NOT merge "
                  "local symbols (only --icf may merge identical bodies), so this costs both compile "
                  "work and linked binary size.";
        local_cols.push_back(std::move(lc));
    }

    std::sort(local_cols.begin(), local_cols.end(), [](const DupLocalCollision& a, const DupLocalCollision& b) {
        if (a.redundant_compile_bytes != b.redundant_compile_bytes) return a.redundant_compile_bytes > b.redundant_compile_bytes;
        if (a.tu_count != b.tu_count) return a.tu_count > b.tu_count;
        return a.demangled_name < b.demangled_name;
    });

    // 3. Template family cross-TU aggregation
    std::vector<DupRepeatedFamily> repeated_fams;
    int64_t multi_spec_family_unique_bytes = 0;

    for (const auto& [fam, occs] : family_instances) {
        std::set<std::string> tu_set;
        int64_t tot_b = 0;
        std::map<std::string, std::vector<const OccRec*>> nonlocal_by_m;
        std::vector<const OccRec*> local_occs;
        int64_t cw_inst = 0, glob_inst = 0;

        for (const auto& o : occs) {
            tu_set.insert(o.object);
            tot_b += o.size;
            if (o.in_comdat.value_or(false) || o.binding == "WEAK") ++cw_inst;
            if (o.binding == "GLOBAL") ++glob_inst;
            if (o.binding == "LOCAL") local_occs.push_back(&o);
            else nonlocal_by_m[o.mangled].push_back(&o);
        }
        if (tot_b < opts.min_bytes) continue;

        std::set<std::pair<std::string, std::string>> uniq_local;
        for (const auto* lo : local_occs) uniq_local.emplace(lo->object, lo->mangled);

        const int64_t distinct_specs = static_cast<int64_t>(nonlocal_by_m.size() + uniq_local.size());
        const int64_t total_inst = static_cast<int64_t>(occs.size());
        const int64_t dup_inst = total_inst - distinct_specs;
        if (static_cast<int64_t>(tu_set.size()) < opts.min_tu_count && distinct_specs < 2) continue;

        int64_t fam_red_b = 0, fam_uniq_b = 0;
        std::vector<DupFamilyTopSpec> spec_sums;
        for (const auto& [mname, moccs] : nonlocal_by_m) {
            int64_t mtot = 0, mmax = 0;
            std::set<std::string> m_tus;
            for (const auto* x : moccs) {
                mtot += x->size;
                mmax = std::max(mmax, x->size);
                m_tus.insert(x->object);
            }
            const int64_t mred = mtot - mmax;
            fam_red_b += mred;
            fam_uniq_b += mmax;
            spec_sums.push_back({mname, shorten(moccs[0]->demangled, 100),
                                 static_cast<int64_t>(m_tus.size()), mtot, mred});
        }
        for (const auto* lo : local_occs) {
            fam_uniq_b += lo->size;
            spec_sums.push_back({lo->mangled, shorten(lo->demangled, 100), 1, lo->size, 0});
        }
        if (distinct_specs >= 2) multi_spec_family_unique_bytes += fam_uniq_b;

        std::sort(spec_sums.begin(), spec_sums.end(), [](const DupFamilyTopSpec& a, const DupFamilyTopSpec& b) {
            if (a.redundant_bytes != b.redundant_bytes) return a.redundant_bytes > b.redundant_bytes;
            if (a.total_bytes != b.total_bytes) return a.total_bytes > b.total_bytes;
            return a.mangled_name < b.mangled_name;
        });
        if (spec_sums.size() > 5) spec_sums.resize(5);

        std::map<std::string, std::vector<const OccRec*>> by_obj;
        for (const auto& o : occs) by_obj[o.object].push_back(&o);
        std::vector<DupFamilyAffectedObject> aff_objs;
        for (const auto& [olbl, olist] : by_obj) {
            int64_t ob = 0;
            std::set<std::string> dm;
            for (const auto* x : olist) { ob += x->size; dm.insert(x->mangled); }
            aff_objs.push_back({olbl, static_cast<int64_t>(olist.size()), static_cast<int64_t>(dm.size()), ob});
        }
        std::sort(aff_objs.begin(), aff_objs.end(), [](const DupFamilyAffectedObject& a, const DupFamilyAffectedObject& b) {
            if (a.bytes != b.bytes) return a.bytes > b.bytes;
            return a.object < b.object;
        });

        repeated_fams.push_back({
            fam, shorten(fam, 100), static_cast<int64_t>(tu_set.size()), distinct_specs,
            total_inst, dup_inst, tot_b, fam_red_b, fam_uniq_b,
            cw_inst, static_cast<int64_t>(local_occs.size()), glob_inst,
            std::move(spec_sums), std::move(aff_objs),
        });
    }

    std::sort(repeated_specs.begin(), repeated_specs.end(),
              [](const DupRepeatedSpecialization& a, const DupRepeatedSpecialization& b) {
                  if (a.redundant_compile_bytes != b.redundant_compile_bytes) return a.redundant_compile_bytes > b.redundant_compile_bytes;
                  if (a.tu_count != b.tu_count) return a.tu_count > b.tu_count;
                  if (a.total_emitted_bytes != b.total_emitted_bytes) return a.total_emitted_bytes > b.total_emitted_bytes;
                  return a.mangled_name < b.mangled_name;
              });

    if (opts.rank_by == "total") {
        std::sort(repeated_fams.begin(), repeated_fams.end(), [](const DupRepeatedFamily& a, const DupRepeatedFamily& b) {
            if (a.total_emitted_bytes != b.total_emitted_bytes) return a.total_emitted_bytes > b.total_emitted_bytes;
            if (a.redundant_compile_bytes != b.redundant_compile_bytes) return a.redundant_compile_bytes > b.redundant_compile_bytes;
            return a.family < b.family;
        });
    } else if (opts.rank_by == "unique") {
        std::sort(repeated_fams.begin(), repeated_fams.end(), [](const DupRepeatedFamily& a, const DupRepeatedFamily& b) {
            if (a.unique_specialization_bytes != b.unique_specialization_bytes) return a.unique_specialization_bytes > b.unique_specialization_bytes;
            if (a.distinct_specializations != b.distinct_specializations) return a.distinct_specializations > b.distinct_specializations;
            return a.family < b.family;
        });
    } else {
        std::sort(repeated_fams.begin(), repeated_fams.end(), [](const DupRepeatedFamily& a, const DupRepeatedFamily& b) {
            if (a.redundant_compile_bytes != b.redundant_compile_bytes) return a.redundant_compile_bytes > b.redundant_compile_bytes;
            if (a.total_emitted_bytes != b.total_emitted_bytes) return a.total_emitted_bytes > b.total_emitted_bytes;
            return a.family < b.family;
        });
    }

    std::optional<int64_t> linked_matched;
    if (rep.tool_info.linked_binary.inspected) {
        int64_t mb = 0;
        for (const auto& [m, _] : by_mangled_nonlocal) {
            if (auto it = linked_sym_sizes.find(m); it != linked_sym_sizes.end()) mb += it->second;
        }
        linked_matched = mb;
    }

    const int64_t tot_red = exact_dup_redundant_bytes + local_duplicate_bytes;
    rep.summary.object_count = static_cast<int64_t>(rep.objects_scanned.size());
    rep.summary.unavailable_count = static_cast<int64_t>(rep.unavailable_objects.size());
    rep.summary.total_emitted_symbol_bytes = total_emitted_bytes;
    rep.summary.unique_post_comdat_bytes = unique_nonlocal_bytes + local_total_bytes;
    rep.summary.repeated_compile_work = {
        static_cast<int64_t>(repeated_specs.size()),
        exact_dup_extra_instances,
        exact_dup_redundant_bytes,
        comdat_weak_redundant_bytes,
        non_comdat_global_redundant_bytes,
        local_duplicate_bytes,
        tot_red,
        total_emitted_bytes > 0
            ? round_to((static_cast<double>(tot_red) / static_cast<double>(total_emitted_bytes)) * 100.0, 2)
            : 0.0,
    };
    rep.summary.final_binary_impact = {
        rep.tool_info.linked_binary.inspected,
        linked_matched,
        0,
        local_duplicate_bytes,
        multi_spec_family_unique_bytes,
    };

    rep.total_repeated_specializations = static_cast<int64_t>(repeated_specs.size());
    rep.total_repeated_families = static_cast<int64_t>(repeated_fams.size());
    rep.ambiguous_matches.total_local_name_collisions = static_cast<int64_t>(local_cols.size());
    rep.ambiguous_matches.total_size_mismatched_symbols = static_cast<int64_t>(size_mismatches.size());
    rep.ambiguous_matches.unmangled_cpp_symbol_count = unmangled_cpp_count;

    if (opts.top_n > 0) {
        if (repeated_specs.size() > opts.top_n) repeated_specs.resize(opts.top_n);
        if (repeated_fams.size() > opts.top_n) repeated_fams.resize(opts.top_n);
        if (local_cols.size() > opts.top_n) local_cols.resize(opts.top_n);
        if (size_mismatches.size() > opts.top_n) size_mismatches.resize(opts.top_n);
    }
    rep.repeated_specializations = std::move(repeated_specs);
    rep.repeated_families = std::move(repeated_fams);
    rep.ambiguous_matches.local_name_collisions = std::move(local_cols);
    rep.ambiguous_matches.size_mismatched_symbols = std::move(size_mismatches);

    rep.limitations.push_back(
        "COMDAT/weak cross-TU duplicates reflect repeated compilation and linker-input work; the linker "
        "already folds identical COMDAT groups down to one copy in the final linked binary.");
    rep.limitations.push_back(
        "Final binary size also depends on linker --gc-sections, --icf, LTO, and inlining; functions "
        "fully inlined by the compiler do not appear as standalone ELF symbols.");
    if (!rep.unavailable_objects.empty()) {
        rep.limitations.push_back(
            std::to_string(rep.unavailable_objects.size()) +
            " object(s) could not be inspected (stripped, non-ELF, or unreadable); totals cover inspected objects only.");
    }

    return rep;
}

}  // namespace bssan
