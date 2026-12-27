#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace rampage {

// pid + creation time so we don't confuse a new process with an old one that reused the same pid
struct ProcessIdentity {
    std::uint32_t pid = 0;
    std::uint64_t creationTime100ns = 0;

    bool isValid() const {
        return pid != 0 && creationTime100ns != 0;
    }

    bool operator==(const ProcessIdentity& other) const {
        return pid == other.pid && creationTime100ns == other.creationTime100ns;
    }

    bool operator!=(const ProcessIdentity& other) const {
        return !(*this == other);
    }
};

struct ProcessIdentityHash {
    std::size_t operator()(const ProcessIdentity& id) const noexcept {
        std::size_t h1 = std::hash<std::uint32_t>{}(id.pid);
        std::size_t h2 = std::hash<std::uint64_t>{}(id.creationTime100ns);
        return h1 ^ (h2 + 0x9e3779b9 + (h1 << 6) + (h1 >> 2));
    }
};

enum class ProtectionTier {
    Normal,
    Uncertain,
    Protected,
    Critical
};

inline const char* toString(ProtectionTier tier) {
    switch (tier) {
    case ProtectionTier::Critical:
        return "CRITICAL";
    case ProtectionTier::Protected:
        return "PROTECTED";
    case ProtectionTier::Uncertain:
        return "UNCERTAIN";
    case ProtectionTier::Normal:
        return "NORMAL";
    }
    return "UNCERTAIN";
}

struct ProcessInfo {
    ProcessIdentity identity;
    std::string name;
    std::string executablePath;
    // machine-normalized 0..100 across all cores; empty means we couldn't measure it yet
    std::optional<double> cpuPercent;
    std::optional<std::uint64_t> workingSetBytes;
    std::optional<std::uint64_t> privateBytes;
    ProtectionTier protection = ProtectionTier::Uncertain;
    std::string protectionReason;
    bool isSelf = false;
    bool isHelper = false;
};

struct SystemStats {
    std::uint64_t timestampMs = 0;
    std::uint32_t logicalCoreCount = 0;
    std::optional<std::uint64_t> totalPhysicalBytes;
    std::optional<std::uint64_t> availablePhysicalBytes;
    std::optional<std::uint32_t> memoryLoadPercent;
    std::size_t processCount = 0;
    std::size_t unavailableCpuCount = 0;
    std::size_t unavailableMemoryCount = 0;
};

struct SystemSnapshot {
    std::uint64_t sequence = 0;
    SystemStats stats;
    std::vector<ProcessInfo> processes;
};

} // namespace rampage
