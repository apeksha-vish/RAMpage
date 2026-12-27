#pragma once

#include "core/CpuCalculator.hpp"
#include "core/MetadataCache.hpp"
#include "core/Types.hpp"
#include "system/ProcessApi.hpp"

#include <memory>
#include <optional>
#include <string>

namespace rampage {

class ProcessScanner {
public:
    explicit ProcessScanner(ProcessApi& api);

    // returns nullopt if process enumeration fails so callers keep the last good snapshot
    std::optional<std::shared_ptr<const SystemSnapshot>> scan();

    static bool isHelperProcess(const std::string& name,
                                const std::optional<std::string>& exePath,
                                const std::optional<std::string>& selfDir);

private:
    ProcessApi& api_;
    CpuCalculator cpu_;
    MetadataCache cache_;
    std::optional<ProcessIdentity> selfIdentity_;
    std::optional<std::string> selfDir_;
    std::uint64_t nextSequence_ = 1;
};

} // namespace rampage
