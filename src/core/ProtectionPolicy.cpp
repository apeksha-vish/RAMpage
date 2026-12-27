#include "core/ProtectionPolicy.hpp"

#include <algorithm>
#include <cctype>
#include <unordered_set>

namespace rampage {

namespace {

bool isCriticalName(const std::string& lowerName) {
    static const std::unordered_set<std::string> kCriticalNames = {
        "system",
        "system idle process",
        "idle",
        "secure system",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "lsaiso.exe",
        "smss.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "win32k"
    };
    return kCriticalNames.find(lowerName) != kCriticalNames.end();
}

bool isProtectedName(const std::string& lowerName) {
    static const std::unordered_set<std::string> kProtectedNames = {
        "explorer.exe",
        "svchost.exe",
        "spoolsv.exe",
        "audiodg.exe",
        "msmpeng.exe",
        "securityhealthservice.exe",
        "securityhealthsystray.exe",
        "sihost.exe",
        "wmiprvse.exe",
        "trustedinstaller.exe",
        "tiworker.exe",
        "registry",
        "memory compression"
    };
    return kProtectedNames.find(lowerName) != kProtectedNames.end();
}

bool isServiceOwner(ProcessOwnerKind owner) {
    return owner == ProcessOwnerKind::System ||
           owner == ProcessOwnerKind::LocalService ||
           owner == ProcessOwnerKind::NetworkService;
}

std::string normalizePath(const std::string& path) {
    std::string out = ProtectionPolicy::toLowerAscii(path);
    std::replace(out.begin(), out.end(), '/', '\\');
    return out;
}

bool isWindowsDirPath(const std::string& path) {
    const std::string norm = normalizePath(path);
    return norm.find("\\windows\\") != std::string::npos ||
           norm.rfind("c:\\windows", 0) == 0;
}

} // namespace

std::string ProtectionPolicy::toLowerAscii(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return text;
}

bool ProtectionPolicy::isSystemDirectoryPath(const std::string& path) {
    if (path.empty()) {
        return false;
    }
    const std::string norm = normalizePath(path);
    return norm.find("\\windows\\system32\\") != std::string::npos ||
           norm.find("\\windows\\syswow64\\") != std::string::npos ||
           norm.find("\\windows\\winsxs\\") != std::string::npos ||
           norm.find("\\programdata\\microsoft\\windows defender\\") != std::string::npos ||
           norm.find("\\windows\\servicing\\") != std::string::npos;
}

ProtectionDecision ProtectionPolicy::evaluate(const ProtectionInput& input) {
    if (input.isSelf) {
        return {ProtectionTier::Critical, "RAMpage protects itself"};
    }
    if (input.isHelper) {
        return {ProtectionTier::Critical, "RAMpage helper process"};
    }

    // pid 0 and 4 are always kernel/system on windows
    if (input.identity.pid == 0 || input.identity.pid == 4) {
        return {ProtectionTier::Critical, "Windows kernel/system PID"};
    }

    if (input.isOsCritical.has_value() && *input.isOsCritical) {
        return {ProtectionTier::Critical, "OS reports critical process"};
    }

    if (input.identityAccessDenied || !input.identity.isValid()) {
        return {ProtectionTier::Uncertain, "process identity or access could not be verified"};
    }

    const std::string lowerName = toLowerAscii(input.name);
    const bool hasPath = input.executablePath.has_value() && !input.executablePath->empty();
    const bool inSysDir = hasPath && isSystemDirectoryPath(*input.executablePath);
    const bool inWinDir = hasPath && isWindowsDirPath(*input.executablePath);
    const bool serviceOwned = isServiceOwner(input.owner);

    if (input.isOsProtected.has_value() && *input.isOsProtected) {
        return {ProtectionTier::Protected, "OS reports protected process"};
    }

    // name alone is never enough proof — double check path and owner too
    if (isCriticalName(lowerName)) {
        if (lowerName == "secure system") {
            if (serviceOwned || input.owner == ProcessOwnerKind::Unknown) {
                return {ProtectionTier::Critical, "Windows secure system process"};
            }
            return {ProtectionTier::Uncertain, "name matches Secure System but owner is unverified"};
        }
        if (inSysDir && serviceOwned) {
            return {ProtectionTier::Critical, "verified critical Windows process"};
        }
        if (inSysDir || serviceOwned) {
            return {ProtectionTier::Uncertain, "name matches critical process but full verification is incomplete"};
        }
        return {ProtectionTier::Uncertain, "name matches critical Windows process but path/owner is unverified"};
    }

    if (isProtectedName(lowerName)) {
        if (lowerName == "registry" || lowerName == "memory compression") {
            return {ProtectionTier::Protected, "Windows memory/registry system process"};
        }
        if (lowerName == "explorer.exe" || lowerName == "sihost.exe" || lowerName == "securityhealthsystray.exe") {
            if (inWinDir) {
                return {ProtectionTier::Protected, "Windows shell/security component"};
            }
            return {ProtectionTier::Uncertain, "name matches Windows shell process but path is unverified"};
        }
        if (inSysDir && serviceOwned) {
            return {ProtectionTier::Protected, "verified Windows system/security service"};
        }
        return {ProtectionTier::Uncertain, "name matches protected Windows process but path/owner is unverified"};
    }

    if (inSysDir && serviceOwned) {
        return {ProtectionTier::Protected, "system-owned process in Windows system directory"};
    }

    if (!hasPath || input.owner == ProcessOwnerKind::Unknown) {
        return {ProtectionTier::Uncertain, "executable path or owner could not be verified"};
    }

    return {ProtectionTier::Normal, "verified user process"};
}

bool ProtectionPolicy::canForceTerminate(ProtectionTier tier) {
    return tier == ProtectionTier::Normal;
}

bool ProtectionPolicy::canRequestGracefulClose(ProtectionTier tier, bool isSelf, bool isHelper) {
    if (isSelf || isHelper) {
        return false;
    }
    return tier == ProtectionTier::Normal;
}

} // namespace rampage
