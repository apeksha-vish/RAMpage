#include "core/MetadataCache.hpp"

namespace rampage {

CachedMetadata* MetadataCache::find(const ProcessIdentity& identity) {
    auto it = entries_.find(identity);
    if (it == entries_.end()) {
        return nullptr;
    }
    return &it->second;
}

CachedMetadata& MetadataCache::getOrCreate(const ProcessIdentity& identity) {
    return entries_[identity];
}

void MetadataCache::pruneMissing(const std::unordered_set<ProcessIdentity, ProcessIdentityHash>& active) {
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (active.find(it->first) == active.end()) {
            it = entries_.erase(it);
        } else {
            ++it;
        }
    }
}

void MetadataCache::clear() {
    entries_.clear();
}

} // namespace rampage
