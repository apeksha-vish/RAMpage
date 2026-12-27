#include "core/SnapshotStore.hpp"

#include <utility>

namespace rampage {

void SnapshotStore::publish(std::shared_ptr<const SystemSnapshot> snapshot) {
    std::lock_guard<std::mutex> lock(mutex_);
    current_ = std::move(snapshot);
}

std::shared_ptr<const SystemSnapshot> SnapshotStore::load() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return current_;
}

} // namespace rampage
