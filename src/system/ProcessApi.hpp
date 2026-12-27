#pragma once

#include "core/ProtectionPolicy.hpp"
#include "core/Types.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace rampage {

struct RawProcessEntry {
    std::uint32_t pid = 0;
    std::string nameUtf8;
};

struct RawProcessTimes {
    std::uint64_t creationTime100ns = 0;
    std::uint64_t kernelTime100ns = 0;
    std::uint64_t userTime100ns = 0;
};

struct RawMemoryUsage {
    std::uint64_t workingSetBytes = 0;
    std::uint64_t privateBytes = 0;
};

struct RawSystemMemory {
    std::uint64_t totalPhysicalBytes = 0;
    std::uint64_t availablePhysicalBytes = 0;
    std::uint32_t memoryLoadPercent = 0;
};

struct RawProtectionInfo {
    std::optional<bool> isOsCritical;
    std::optional<bool> isOsProtected;
};

// thin layer over win32 so tests can fake failures and pid reuse safely
class ProcessApi {
public:
    virtual ~ProcessApi() = default;

    virtual std::optional<std::vector<RawProcessEntry>> enumerateProcesses() = 0;
    virtual std::optional<RawProcessTimes> queryProcessTimes(std::uint32_t pid) = 0;
    virtual std::optional<RawMemoryUsage> queryProcessMemory(std::uint32_t pid) = 0;
    virtual std::optional<std::string> queryExecutablePath(std::uint32_t pid) = 0;
    virtual RawProtectionInfo queryOsProtection(std::uint32_t pid) = 0;
    virtual ProcessOwnerKind queryProcessOwner(std::uint32_t pid) = 0;
    virtual std::optional<RawSystemMemory> querySystemMemory() = 0;
    virtual std::uint32_t queryLogicalCoreCount() = 0;
    virtual std::uint64_t queryWallTime100ns() = 0;
    virtual std::optional<ProcessIdentity> querySelfIdentity() = 0;
    virtual std::optional<std::string> querySelfDirectory() = 0;

    // both re-open a fresh handle and check pid + creation time before doing anything
    virtual bool requestGracefulClose(const ProcessIdentity& identity) = 0;
    virtual bool forceTerminate(const ProcessIdentity& identity) = 0;
};

} // namespace rampage
