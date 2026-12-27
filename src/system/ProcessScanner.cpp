#include "system/ProcessScanner.hpp"

#include "core/ProtectionPolicy.hpp"

#include <algorithm>
#include <unordered_set>

namespace rampage {

namespace {

std::uint64_t wallTimeToMs(std::uint64_t wall100ns) {
    return wall100ns / 10000ULL;
}

std::string normalizeDir(const std::string& path) {
    std::string out = ProtectionPolicy::toLowerAscii(path);
    std::replace(out.begin(), out.end(), '/', '\\');
    while (!out.empty() && out.back() == '\\') {
        out.pop_back();
    }
    return out;
}

std::string parentDir(const std::string& path) {
    const std::string norm = ProtectionPolicy::toLowerAscii(path);
    const std::size_t pos = norm.find_last_of("\\/");
    if (pos == std::string::npos) {
        return {};
    }
    return normalizeDir(path.substr(0, pos));
}

} // namespace

ProcessScanner::ProcessScanner(ProcessApi& api)
    : api_(api),
      selfIdentity_(api.querySelfIdentity()),
      selfDir_(api.querySelfDirectory()) {}

bool ProcessScanner::isHelperProcess(const std::string& name,
                                     const std::optional<std::string>& exePath,
                                     const std::optional<std::string>& selfDir) {
    const std::string lowerName = ProtectionPolicy::toLowerAscii(name);
    if (lowerName.rfind("rampage", 0) != 0) {
        return false;
    }
    if (!selfDir.has_value() || selfDir->empty() || !exePath.has_value() || exePath->empty()) {
        return false;
    }
    return parentDir(*exePath) == normalizeDir(*selfDir);
}

std::optional<std::shared_ptr<const SystemSnapshot>> ProcessScanner::scan() {
    auto entries = api_.enumerateProcesses();
    if (!entries.has_value()) {
        return std::nullopt;
    }

    const std::uint64_t wall100ns = api_.queryWallTime100ns();
    const std::uint32_t coreCount = api_.queryLogicalCoreCount();
    const auto sysMem = api_.querySystemMemory();

    auto snapshot = std::make_shared<SystemSnapshot>();
    snapshot->sequence = nextSequence_++;
    snapshot->stats.timestampMs = wallTimeToMs(wall100ns);
    snapshot->stats.logicalCoreCount = coreCount;
    if (sysMem.has_value()) {
        snapshot->stats.totalPhysicalBytes = sysMem->totalPhysicalBytes;
        snapshot->stats.availablePhysicalBytes = sysMem->availablePhysicalBytes;
        snapshot->stats.memoryLoadPercent = sysMem->memoryLoadPercent;
    }

    std::unordered_set<ProcessIdentity, ProcessIdentityHash> activeIds;
    snapshot->processes.reserve(entries->size());

    for (const auto& entry : *entries) {
        ProcessInfo info;
        info.name = entry.nameUtf8;
        info.identity.pid = entry.pid;

        const auto times = api_.queryProcessTimes(entry.pid);
        bool accessDenied = false;
        std::optional<std::uint64_t> totalCpu100ns;
        if (times.has_value() && times->creationTime100ns != 0) {
            info.identity.creationTime100ns = times->creationTime100ns;
            totalCpu100ns = times->kernelTime100ns + times->userTime100ns;
            activeIds.insert(info.identity);
        } else {
            accessDenied = true;
        }

        if (info.identity.isValid()) {
            info.cpuPercent = cpu_.update(info.identity, totalCpu100ns, wall100ns, coreCount);
        } else {
            info.cpuPercent = std::nullopt;
        }
        if (!info.cpuPercent.has_value()) {
            ++snapshot->stats.unavailableCpuCount;
        }

        const auto mem = api_.queryProcessMemory(entry.pid);
        if (mem.has_value()) {
            info.workingSetBytes = mem->workingSetBytes;
            info.privateBytes = mem->privateBytes;
        } else {
            ++snapshot->stats.unavailableMemoryCount;
        }

        ProtectionInput protInput;
        protInput.identity = info.identity;
        protInput.name = info.name;
        protInput.identityAccessDenied = accessDenied;

        if (info.identity.isValid()) {
            CachedMetadata& meta = cache_.getOrCreate(info.identity);
            if (!meta.queriedPath) {
                meta.executablePath = api_.queryExecutablePath(entry.pid);
                meta.queriedPath = true;
            }
            if (!meta.queriedProtection) {
                const RawProtectionInfo osProt = api_.queryOsProtection(entry.pid);
                meta.isOsCritical = osProt.isOsCritical;
                meta.isOsProtected = osProt.isOsProtected;
                meta.queriedProtection = true;
            }
            if (!meta.queriedOwner) {
                meta.owner = api_.queryProcessOwner(entry.pid);
                meta.queriedOwner = true;
            }

            if (meta.executablePath.has_value()) {
                info.executablePath = *meta.executablePath;
            }
            protInput.executablePath = meta.executablePath;
            protInput.isOsCritical = meta.isOsCritical;
            protInput.isOsProtected = meta.isOsProtected;
            protInput.owner = meta.owner;
        }

        if (selfIdentity_.has_value() && info.identity == *selfIdentity_) {
            info.isSelf = true;
        } else if (isHelperProcess(info.name, protInput.executablePath, selfDir_)) {
            info.isHelper = true;
        }
        protInput.isSelf = info.isSelf;
        protInput.isHelper = info.isHelper;

        const ProtectionDecision decision = ProtectionPolicy::evaluate(protInput);
        info.protection = decision.tier;
        info.protectionReason = decision.reason;

        snapshot->processes.push_back(std::move(info));
    }

    snapshot->stats.processCount = snapshot->processes.size();
    cpu_.pruneMissing(activeIds);
    cache_.pruneMissing(activeIds);

    return snapshot;
}

} // namespace rampage
