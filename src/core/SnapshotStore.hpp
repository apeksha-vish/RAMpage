#pragma once

#include "core/Types.hpp"

#include <memory>
#include <mutex>

namespace rampage {

// holds the latest read-only snapshot so readers never block polling
class SnapshotStore {
public:
    void publish(std::shared_ptr<const SystemSnapshot> snapshot);
    std::shared_ptr<const SystemSnapshot> load() const;

private:
    mutable std::mutex mutex_;
    std::shared_ptr<const SystemSnapshot> current_;
};

} // namespace rampage
