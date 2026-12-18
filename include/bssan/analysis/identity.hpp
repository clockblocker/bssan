#pragma once

#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace bssan {

// (kind, full_family) pair for frontend identities.
using FrontendIdentity = std::pair<std::string, std::string>;

struct FamilyMatchGroup {
    std::optional<FrontendIdentity> frontend;
    std::optional<std::string> optimizer;
    std::optional<std::string> elf;
    std::string match;  // "exact", "normalized", "ambiguous", "unmatched"
    std::optional<std::string> related_to;
};

bool is_closure_family(std::string_view name);

std::string normalize_family_name(std::string_view name,
                                  std::optional<bool> allow_return_type = std::nullopt);

std::vector<FamilyMatchGroup> match_families(
    const std::set<FrontendIdentity>& frontend,
    const std::set<std::string>& optimizer,
    const std::set<std::string>& elf);

}  // namespace bssan
