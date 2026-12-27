#pragma once

#include "system/ProcessApi.hpp"

namespace rampage {

class Win32ProcessApi : public ProcessApi {
public:
    std::optional<std::vector<RawProcessEntry>> enumerateProcesses() override;
    std::optional<RawProcessTimes> queryProcessTimes(std::uint32_t pid) override;
    std::optional<RawMemoryUsage> queryProcessMemory(std::uint32_t pid) override;
    std::optional<std::string> queryExecutablePath(std::uint32_t pid) override;
    RawProtectionInfo queryOsProtection(std::uint32_t pid) override;
    ProcessOwnerKind queryProcessOwner(std::uint32_t pid) override;
    std::optional<RawSystemMemory> querySystemMemory() override;
    std::uint32_t queryLogicalCoreCount() override;
    std::uint64_t queryWallTime100ns() override;
    std::optional<ProcessIdentity> querySelfIdentity() override;
    std::optional<std::string> querySelfDirectory() override;

    bool requestGracefulClose(const ProcessIdentity& identity) override;
    bool forceTerminate(const ProcessIdentity& identity) override;
};

} // namespace rampage
