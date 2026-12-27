#pragma once

#include "core/ProtectionPolicy.hpp"
#include "core/Types.hpp"

#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace rampage {

struct CachedMetadata {
    std::optional<std::string> executablePath;
    std::optional<bool> isOsCritical;
    std::optional<bool> isOsProtected;
    ProcessOwnerKind owner = ProcessOwnerKind::Unknown;
    bool queriedPath = false;
    bool queriedProtection = false;
    bool queriedOwner = false;
};

class MetadataCache {
public:
    CachedMetadata* find(const ProcessIdentity& identity);
    CachedMetadata& getOrCreate(const ProcessIdentity& identity);
    void pruneMissing(const std::unordered_set<ProcessIdentity, ProcessIdentityHash>& active);
    void clear();

private:
    std::unordered_map<ProcessIdentity, CachedMetadata, ProcessIdentityHash> entries_;
};

} // namespace rampage
