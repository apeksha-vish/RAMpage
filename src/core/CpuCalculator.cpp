#include "core/CpuCalculator.hpp"

#include <algorithm>

namespace rampage {

std::optional<double> CpuCalculator::update(
    const ProcessIdentity& identity,
    std::optional<std::uint64_t> totalProcessTime100ns,
    std::uint64_t wallTime100ns,
    std::uint32_t logicalCoreCount) {
    if (!identity.isValid() || !totalProcessTime100ns.has_value() || logicalCoreCount == 0) {
        return std::nullopt;
    }

    const std::uint64_t currentProc = *totalProcessTime100ns;
    auto it = previous_.find(identity);
    if (it == previous_.end()) {
        // first time seeing this pid + creation time, save baseline for next tick
        previous_[identity] = Sample{currentProc, wallTime100ns};
        return std::nullopt;
    }

    const Sample prev = it->second;
    it->second = Sample{currentProc, wallTime100ns};

    if (wallTime100ns <= prev.wallTime100ns || currentProc < prev.processTime100ns) {
        return std::nullopt;
    }

    const double deltaProc = static_cast<double>(currentProc - prev.processTime100ns);
    const double deltaWall = static_cast<double>(wallTime100ns - prev.wallTime100ns);
    const double capacity = deltaWall * static_cast<double>(logicalCoreCount);
    if (capacity <= 0.0) {
        return std::nullopt;
    }

    const double percent = (deltaProc / capacity) * 100.0;
    return std::clamp(percent, 0.0, 100.0);
}

void CpuCalculator::pruneMissing(const std::unordered_set<ProcessIdentity, ProcessIdentityHash>& active) {
    for (auto it = previous_.begin(); it != previous_.end();) {
        if (active.find(it->first) == active.end()) {
            it = previous_.erase(it);
        } else {
            ++it;
        }
    }
}

void CpuCalculator::clear() {
    previous_.clear();
}

} // namespace rampage
