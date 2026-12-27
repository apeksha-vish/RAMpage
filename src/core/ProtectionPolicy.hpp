#pragma once

#include "core/Types.hpp"

#include <optional>
#include <string>

namespace rampage {

enum class ProcessOwnerKind {
    Unknown,
    System,
    LocalService,
    NetworkService,
    User
};

struct ProtectionInput {
    ProcessIdentity identity;
    std::string name;
    std::optional<std::string> executablePath;
    std::optional<bool> isOsCritical;
    std::optional<bool> isOsProtected;
    ProcessOwnerKind owner = ProcessOwnerKind::Unknown;
    bool identityAccessDenied = false;
    bool isSelf = false;
    bool isHelper = false;
};

struct ProtectionDecision {
    ProtectionTier tier = ProtectionTier::Uncertain;
    std::string reason;
};

class ProtectionPolicy {
public:
    static ProtectionDecision evaluate(const ProtectionInput& input);

    static bool canForceTerminate(ProtectionTier tier);
    static bool canRequestGracefulClose(ProtectionTier tier, bool isSelf, bool isHelper);

    static bool isSystemDirectoryPath(const std::string& path);
    static std::string toLowerAscii(std::string text);
};

} // namespace rampage
