#pragma once

#include "core/Types.hpp"

#include <cstdint>
#include <optional>
#include <unordered_map>
#include <unordered_set>

namespace rampage {

class CpuCalculator {
public:
    // returns nullopt on the first sample for a process or if anything looks weird
    std::optional<double> update(
        const ProcessIdentity& identity,
        std::optional<std::uint64_t> totalProcessTime100ns,
        std::uint64_t wallTime100ns,
        std::uint32_t logicalCoreCount);

    void pruneMissing(const std::unordered_set<ProcessIdentity, ProcessIdentityHash>& active);
    void clear();

private:
    struct Sample {
        std::uint64_t processTime100ns = 0;
        std::uint64_t wallTime100ns = 0;
    };

    std::unordered_map<ProcessIdentity, Sample, ProcessIdentityHash> previous_;
};

} // namespace rampage
