#include "test_harness.hpp"

#include "bssan/analysis/identity.hpp"

#include <algorithm>
#include <set>
#include <string>
#include <vector>

using namespace bssan;

int main() {
    // 1. Exact and normalized cross-stage pairs (mirroring tests/test_identity.py)
    struct Case {
        std::string name;
        std::string opt;
        std::string elf;
    };
    std::vector<Case> cases = {
        {"ns::exact", "ns::exact", "ns::exact"},
        {"ns::fn<...>", "void ns::fn<...>(...)", "ns::fn<...>(...)"},
        {"ns::lookup", "auto ns::lookup(const int&) noexcept -> int", "int ns::lookup(int const&)"},
        {"std::less<...>::operator(...)", "bool std::less<...>::operator(...)(...) const",
         "bool std::less<...>::operator()(...) const"},
        {"ns::Result<...>::operator bool", "ns::Result<...>::operator bool(...) const", ""},
        {"ns::Result<...>::operator&&", "ns::Result<...>::operator&&(...)", ""},
        {"ns::read", "char const* ns::read(...)", ""},
        {"std::optional<...>::emplace<...>",
         "std::enable_if<...>::type std::optional<...>::emplace<...>(...)", ""},
        {"std::basic_string<...>::_M_mutate", "std::__cxx11::basic_string<...>::_M_mutate(...)", ""},
        {"(...)::anon_helper<...>", "void (...)::anon_helper<...>(...)", ""},
    };
    for (const auto& c : cases) {
        std::set<std::string> elf_s;
        if (!c.elf.empty()) elf_s.insert(c.elf);
        auto groups = match_families({{"InstantiateFunction", c.name}}, {c.opt}, elf_s);
        BSSAN_CHECK_EQ(groups.size(), 1u);
        if (groups.size() == 1u) {
            const std::string expected = (c.name == c.opt) ? "exact" : "normalized";
            BSSAN_CHECK_EQ(groups[0].match, expected);
        }
    }

    // 2. Namespace, ABI special symbols, and template distinctions stay unmatched
    {
        std::set<FrontendIdentity> fe = {
            {"InstantiateClass", "ns::Widget<...>"},
            {"InstantiateFunction", "ns::work<...>"},
        };
        std::set<std::string> opt = {"other::work<...>(...)", "void ns::work(...)"};
        std::set<std::string> elf = {
            "vtable for ns::Widget<...>", "typeinfo for ns::Widget<...>",
            "guard variable for ns::Widget<...>", "ns::Widget<...>::name_", ".L.str.1",
        };
        auto groups = match_families(fe, opt, elf);
        BSSAN_CHECK_EQ(groups.size(), fe.size() + opt.size() + elf.size());
        for (const auto& g : groups) BSSAN_CHECK_EQ(g.match, std::string("unmatched"));
    }

    // 3. Kind collisions preserve exact optimizer+ELF pair
    for (const std::string nm : {"ns::run", "void ns::run(...)"}) {
        std::set<FrontendIdentity> fe = {
            {"InstantiateClass", "ns::run"},
            {"InstantiateFunction", "ns::run"},
        };
        auto groups = match_families(fe, {nm}, {nm});
        BSSAN_CHECK_EQ(groups.size(), 3u);
        int backend_pairs = 0;
        for (const auto& g : groups) {
            BSSAN_CHECK_EQ(g.match, std::string("ambiguous"));
            if (!g.frontend.has_value()) {
                ++backend_pairs;
                BSSAN_CHECK(g.optimizer.has_value() && g.elf.has_value());
                BSSAN_CHECK_EQ(*g.optimizer, *g.elf);
            }
        }
        BSSAN_CHECK_EQ(backend_pairs, 1);
    }

    // 4. Overloads cannot be paired by elimination
    {
        auto groups = match_families({}, {"void ns::fn(int)", "void ns::fn(double)"},
                                     {"void ns::fn(int)", "void ns::fn(float)"});
        BSSAN_CHECK_EQ(groups.size(), 3u);
        for (const auto& g : groups) {
            if (g.optimizer && g.elf) {
                BSSAN_CHECK_EQ(*g.optimizer, std::string("void ns::fn(int)"));
                BSSAN_CHECK_EQ(g.match, std::string("exact"));
            } else {
                BSSAN_CHECK_EQ(g.match, std::string("ambiguous"));
            }
        }
    }

    // 5. Conflicting signatures stay ambiguous even with one per stage
    for (auto [opt, elf] : std::vector<std::pair<std::string, std::string>>{
             {"int ns::f(...)", "void ns::f(...)"},
             {"ns::f(...) &", "ns::f(...) &&"},
             {"void ns::f(int)", "void ns::f(double)"},
         }) {
        auto groups = match_families({{"InstantiateFunction", "ns::f"}}, {opt}, {elf});
        BSSAN_CHECK_EQ(groups.size(), 3u);
        for (const auto& g : groups) BSSAN_CHECK_EQ(g.match, std::string("ambiguous"));
    }

    // 6. Nested closures require a unique parent
    {
        const std::string parent = "ns::work<...>";
        const std::string nested = "ns::work(...)::(...)::operator(...)(...)::(...)::operator(...)<...>";
        const std::string gnu = "void ns::work<...>(...)::{lambda(...)#1}::operator(...)<...>(...) const";
        const std::string orphan = "void ns::missing(...)::'lambda0'(...)::operator(...) const";
        std::set<FrontendIdentity> fe = {{"InstantiateFunction", parent}, {"InstantiateFunction", nested}};
        auto groups = match_families(fe, {gnu, orphan}, {orphan});
        int linked = 0, unlinked = 0;
        for (const auto& g : groups) {
            if (g.related_to.has_value()) {
                BSSAN_CHECK_EQ(*g.related_to, parent);
                ++linked;
            } else {
                ++unlinked;
            }
        }
        BSSAN_CHECK_EQ(linked, 2);
        BSSAN_CHECK_EQ(unlinked, 2);

        fe.insert({"InstantiateFunction", "ns::work"});
        auto amb = match_families(fe, {}, {});
        for (const auto& g : amb) BSSAN_CHECK(!g.related_to.has_value());
    }

    return bssan::test::finish("test_identity");
}
