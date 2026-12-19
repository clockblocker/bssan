#include "bssan/llvm/object_inspector.hpp"

#include "bssan/core/string_utils.hpp"
#include "bssan/llvm/demangler.hpp"

#include <llvm/BinaryFormat/ELF.h>
#include <llvm/Object/Archive.h>
#include <llvm/Object/Binary.h>
#include <llvm/Object/ELFObjectFile.h>
#include <llvm/Object/ObjectFile.h>
#include <llvm/Support/Error.h>
#include <llvm/Support/MemoryBuffer.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>

namespace bssan {

namespace {

std::string elf_type_to_string(uint8_t elf_type) {
    switch (elf_type) {
        case llvm::ELF::STT_NOTYPE: return "NOTYPE";
        case llvm::ELF::STT_OBJECT: return "OBJECT";
        case llvm::ELF::STT_FUNC: return "FUNC";
        case llvm::ELF::STT_SECTION: return "SECTION";
        case llvm::ELF::STT_FILE: return "FILE";
        case llvm::ELF::STT_COMMON: return "COMMON";
        case llvm::ELF::STT_TLS: return "TLS";
        case llvm::ELF::STT_GNU_IFUNC: return "IFUNC";
        default: return "OTHER";
    }
}

std::string elf_binding_to_string(uint8_t binding) {
    switch (binding) {
        case llvm::ELF::STB_LOCAL: return "LOCAL";
        case llvm::ELF::STB_GLOBAL: return "GLOBAL";
        case llvm::ELF::STB_WEAK: return "WEAK";
        case llvm::ELF::STB_GNU_UNIQUE: return "UNIQUE";
        default: return "OTHER";
    }
}

std::string elf_visibility_to_string(uint8_t other) {
    switch (other & 0x3U) {
        case llvm::ELF::STV_DEFAULT: return "DEFAULT";
        case llvm::ELF::STV_INTERNAL: return "INTERNAL";
        case llvm::ELF::STV_HIDDEN: return "HIDDEN";
        case llvm::ELF::STV_PROTECTED: return "PROTECTED";
        default: return "DEFAULT";
    }
}

char compute_elf_nm_type(const llvm::object::ELFSymbolRef& sym,
                         uint32_t sym_flags,
                         const llvm::object::ELFObjectFileBase& elf) {
    const uint8_t binding = sym.getBinding();
    const uint8_t elf_type = sym.getELFType();

    if (binding == llvm::ELF::STB_GNU_UNIQUE) return 'u';
    if (binding == llvm::ELF::STB_WEAK) {
        if (elf_type == llvm::ELF::STT_OBJECT) return 'V';
        return 'W';
    }
    if (sym_flags & llvm::object::SymbolRef::SF_Common) return 'C';

    auto sec_or_err = sym.getSection();
    if (!sec_or_err) {
        llvm::consumeError(sec_or_err.takeError());
        return '?';
    }
    auto sec_it = *sec_or_err;
    if (sec_it == elf.section_end()) {
        if (sym_flags & llvm::object::SymbolRef::SF_Absolute) {
            return (binding == llvm::ELF::STB_LOCAL) ? 'a' : 'A';
        }
        return '?';
    }

    const llvm::object::ELFSectionRef elf_sec(*sec_it);
    const uint32_t sh_type = elf_sec.getType();
    const uint64_t sh_flags = elf_sec.getFlags();

    char c = '?';
    if (elf_type == llvm::ELF::STT_GNU_IFUNC) {
        c = 'i';
    } else if (sh_type == llvm::ELF::SHT_NOBITS) {
        c = 'b';
    } else if (sh_flags & llvm::ELF::SHF_EXECINSTR) {
        c = 't';
    } else if (sh_flags & llvm::ELF::SHF_WRITE) {
        c = 'd';
    } else if (sh_flags & llvm::ELF::SHF_ALLOC) {
        c = 'r';
    } else {
        c = 'n';
    }

    if (binding != llvm::ELF::STB_LOCAL && c >= 'a' && c <= 'z' && c != 'i') {
        c = static_cast<char>(c - 'a' + 'A');
    }
    return c;
}

template <class ELFT>
void extract_comdat_map(const llvm::object::ELFObjectFile<ELFT>& elf_obj,
                        std::unordered_map<uint64_t, std::string>& sec_to_sig) {
    const auto& ef = elf_obj.getELFFile();
    auto sections_or_err = ef.sections();
    if (!sections_or_err) {
        llvm::consumeError(sections_or_err.takeError());
        return;
    }
    const auto sections = *sections_or_err;

    for (const auto& shdr : sections) {
        if (shdr.sh_type != llvm::ELF::SHT_GROUP) continue;
        auto entries_or_err = ef.template getSectionContentsAsArray<typename ELFT::Word>(shdr);
        if (!entries_or_err) {
            llvm::consumeError(entries_or_err.takeError());
            continue;
        }
        const auto entries = *entries_or_err;
        if (entries.empty()) continue;
        if ((entries[0] & llvm::ELF::GRP_COMDAT) == 0) continue;

        std::string sig;
        if (shdr.sh_link < sections.size()) {
            const auto& symtab_shdr = sections[shdr.sh_link];
            auto strtab_or_err = ef.getStringTableForSymtab(symtab_shdr);
            auto syms_or_err = ef.symbols(&symtab_shdr);
            if (strtab_or_err && syms_or_err) {
                const auto syms = *syms_or_err;
                if (shdr.sh_info < syms.size()) {
                    auto name_or_err = syms[shdr.sh_info].getName(*strtab_or_err);
                    if (name_or_err) {
                        sig = name_or_err->str();
                    } else {
                        llvm::consumeError(name_or_err.takeError());
                    }
                }
            } else {
                if (!strtab_or_err) llvm::consumeError(strtab_or_err.takeError());
                if (!syms_or_err) llvm::consumeError(syms_or_err.takeError());
            }
        }

        for (std::size_t i = 1; i < entries.size(); ++i) {
            sec_to_sig[static_cast<uint64_t>(entries[i])] = sig;
        }
    }
}

void bucket_section(std::string_view name, uint64_t size, std::map<std::string, int64_t>& buckets) {
    if (size == 0) return;
    const std::string b = bucket_elf_section_name(name);
    if (!b.empty()) {
        buckets[b] += static_cast<int64_t>(size);
    }
}

void populate_object_inspection(const llvm::object::ObjectFile* obj, RawObjectInspection& out) {
    const auto* elf = llvm::dyn_cast<llvm::object::ELFObjectFileBase>(obj);

    // 1. Sections
    for (const auto& sec : obj->sections()) {
        auto name_or_err = sec.getName();
        if (!name_or_err) {
            llvm::consumeError(name_or_err.takeError());
            continue;
        }
        const std::string_view sname(name_or_err->data(), name_or_err->size());
        if (sname == ".symtab" || sname == ".dynsym") {
            out.has_symtab = true;
        }
        const uint64_t sec_size = sec.getSize();
        bucket_section(sname, sec_size, out.sections);
        if (elf != nullptr) {
            const llvm::object::ELFSectionRef elf_sec(sec);
            if (elf_sec.getFlags() & llvm::ELF::SHF_EXECINSTR) {
                out.exec_section_bytes += static_cast<int64_t>(sec_size);
            }
        }
    }

    // 2. ELF-specific path: exact COMDAT groups + ELF symbol sizes/types/bindings/section flags/addresses.
    if (elf != nullptr) {
        std::unordered_map<uint64_t, std::string> comdat_map;
        if (const auto* e64le = llvm::dyn_cast<llvm::object::ELF64LEObjectFile>(elf)) {
            extract_comdat_map(*e64le, comdat_map);
        } else if (const auto* e32le = llvm::dyn_cast<llvm::object::ELF32LEObjectFile>(elf)) {
            extract_comdat_map(*e32le, comdat_map);
        } else if (const auto* e64be = llvm::dyn_cast<llvm::object::ELF64BEObjectFile>(elf)) {
            extract_comdat_map(*e64be, comdat_map);
        } else if (const auto* e32be = llvm::dyn_cast<llvm::object::ELF32BEObjectFile>(elf)) {
            extract_comdat_map(*e32be, comdat_map);
        }

        for (const llvm::object::ELFSymbolRef sym : elf->symbols()) {
            auto flags_or_err = sym.getFlags();
            if (!flags_or_err) {
                llvm::consumeError(flags_or_err.takeError());
                continue;
            }
            const uint32_t flags = *flags_or_err;
            if (flags & llvm::object::SymbolRef::SF_Undefined) continue;
            if (flags & llvm::object::SymbolRef::SF_FormatSpecific) continue;

            auto name_or_err = sym.getName();
            if (!name_or_err) {
                llvm::consumeError(name_or_err.takeError());
                continue;
            }
            if (name_or_err->empty()) continue;

            RawObjectSymbol rec;
            rec.mangled.assign(name_or_err->data(), name_or_err->size());
            rec.demangled = demangle_symbol(rec.mangled);
            rec.size = static_cast<int64_t>(sym.getSize());
            rec.nm_type = compute_elf_nm_type(sym, flags, *elf);
            rec.elf_type = elf_type_to_string(sym.getELFType());
            rec.binding = elf_binding_to_string(sym.getBinding());
            rec.visibility = elf_visibility_to_string(sym.getOther());
            rec.is_defined = true;
            if (auto val_or_err = sym.getValue()) {
                rec.address = *val_or_err;
            } else {
                llvm::consumeError(val_or_err.takeError());
            }

            auto sec_or_err = sym.getSection();
            if (sec_or_err) {
                auto sec_it = *sec_or_err;
                if (sec_it != elf->section_end()) {
                    const uint64_t sec_idx = sec_it->getIndex();
                    rec.section_index = static_cast<int64_t>(sec_idx);
                    const llvm::object::ELFSectionRef elf_sec(*sec_it);
                    const uint64_t sh_flags = elf_sec.getFlags();
                    rec.section_is_exec = (sh_flags & llvm::ELF::SHF_EXECINSTR) != 0;
                    rec.section_is_alloc = (sh_flags & llvm::ELF::SHF_ALLOC) != 0;
                    rec.section_is_write = (sh_flags & llvm::ELF::SHF_WRITE) != 0;
                    rec.section_is_nobits = (elf_sec.getType() == llvm::ELF::SHT_NOBITS);
                    auto sname_or_err = sec_it->getName();
                    if (sname_or_err) {
                        rec.section_name.assign(sname_or_err->data(), sname_or_err->size());
                    } else {
                        llvm::consumeError(sname_or_err.takeError());
                    }
                    auto cm_it = comdat_map.find(sec_idx);
                    if (cm_it != comdat_map.end()) {
                        rec.in_comdat = true;
                        rec.comdat_signature = cm_it->second;
                    } else {
                        rec.in_comdat = false;
                    }
                }
            } else {
                llvm::consumeError(sec_or_err.takeError());
            }

            out.defined_symbols.push_back(std::move(rec));
        }

        out.ok = true;
        return;
    }

    // 3. Generic fallback for non-ELF ObjectFiles (Mach-O, COFF).
    for (const auto& sym : obj->symbols()) {
        auto flags_or_err = sym.getFlags();
        if (!flags_or_err) {
            llvm::consumeError(flags_or_err.takeError());
            continue;
        }
        const uint32_t flags = *flags_or_err;
        if (flags & llvm::object::SymbolRef::SF_Undefined) continue;
        if (flags & llvm::object::SymbolRef::SF_FormatSpecific) continue;

        auto name_or_err = sym.getName();
        if (!name_or_err) {
            llvm::consumeError(name_or_err.takeError());
            continue;
        }
        if (name_or_err->empty()) continue;

        RawObjectSymbol rec;
        rec.mangled.assign(name_or_err->data(), name_or_err->size());
        rec.demangled = demangle_symbol(rec.mangled);
        rec.size = 0;
        rec.nm_type = '?';
        rec.is_defined = true;
        out.defined_symbols.push_back(std::move(rec));
    }

    out.ok = true;
}

}  // namespace

RawObjectInspection inspect_object_file_llvm(const std::filesystem::path& obj_path) {
    RawObjectInspection out;
    out.path = obj_path.string();

    std::error_code ec;
    if (!std::filesystem::is_regular_file(obj_path, ec)) {
        out.error = "object file not found: " + obj_path.string();
        return out;
    }
    const auto file_sz = std::filesystem::file_size(obj_path, ec);
    if (ec) {
        out.error = "failed to stat object file: " + ec.message();
        return out;
    }
    out.obj_bytes = static_cast<int64_t>(file_sz);

    auto obj_or_err = llvm::object::ObjectFile::createObjectFile(obj_path.string());
    if (!obj_or_err) {
        out.error = llvm::toString(obj_or_err.takeError());
        return out;
    }

    const llvm::object::ObjectFile* obj = obj_or_err->getBinary();
    if (!obj) {
        out.error = "null object binary";
        return out;
    }
    populate_object_inspection(obj, out);
    return out;
}

std::vector<RawObjectInspection> inspect_object_or_archive_llvm(const std::filesystem::path& path) {
    std::vector<RawObjectInspection> results;
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) {
        RawObjectInspection err_rec;
        err_rec.path = path.string();
        err_rec.error = "file not found: " + path.string();
        results.push_back(std::move(err_rec));
        return results;
    }

    auto bin_or_err = llvm::object::createBinary(path.string());
    if (!bin_or_err) {
        RawObjectInspection err_rec;
        err_rec.path = path.string();
        err_rec.error = llvm::toString(bin_or_err.takeError());
        results.push_back(std::move(err_rec));
        return results;
    }

    llvm::object::Binary* bin = bin_or_err->getBinary();
    if (const auto* obj = llvm::dyn_cast<llvm::object::ObjectFile>(bin)) {
        RawObjectInspection out;
        out.path = path.string();
        const auto file_sz = std::filesystem::file_size(path, ec);
        if (!ec) out.obj_bytes = static_cast<int64_t>(file_sz);
        populate_object_inspection(obj, out);
        results.push_back(std::move(out));
        return results;
    }

    if (const auto* arc = llvm::dyn_cast<llvm::object::Archive>(bin)) {
        llvm::Error iter_err = llvm::Error::success();
        for (const auto& child : arc->children(iter_err)) {
            std::string member_name = "<member>";
            if (auto n = child.getName()) {
                member_name = n->str();
            } else {
                llvm::consumeError(n.takeError());
            }

            RawObjectInspection rec;
            rec.path = path.string() + "(" + member_name + ")";
            rec.is_archive_member = true;
            if (auto sz = child.getSize()) {
                rec.obj_bytes = static_cast<int64_t>(*sz);
            } else {
                llvm::consumeError(sz.takeError());
            }

            auto child_bin = child.getAsBinary();
            if (!child_bin) {
                rec.error = llvm::toString(child_bin.takeError());
                results.push_back(std::move(rec));
                continue;
            }
            if (const auto* mobj = llvm::dyn_cast<llvm::object::ObjectFile>(child_bin->get())) {
                populate_object_inspection(mobj, rec);
            } else {
                rec.error = "archive member is not an object file";
            }
            results.push_back(std::move(rec));
        }
        if (iter_err) {
            RawObjectInspection err_rec;
            err_rec.path = path.string();
            err_rec.error = llvm::toString(std::move(iter_err));
            results.push_back(std::move(err_rec));
        }
        return results;
    }

    RawObjectInspection err_rec;
    err_rec.path = path.string();
    err_rec.error = "unsupported binary format (expected ELF/COFF/Mach-O object or archive)";
    results.push_back(std::move(err_rec));
    return results;
}

}  // namespace bssan
