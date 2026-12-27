#pragma once

#include "core/Types.hpp"
#include "system/ProcessApi.hpp"

#include <optional>
#include <string>

namespace rampage {

enum class ActionResult {
    Succeeded,
    DeniedProtected,
    DeniedUncertain,
    DeniedSelf,
    DeniedIdentityMismatch,
    DeniedNotConfirmed,
    FailedOpenOrQuery,
    FailedOsCall
};

inline const char* toString(ActionResult result) {
    switch (result) {
    case ActionResult::Succeeded:
        return "Succeeded";
    case ActionResult::DeniedProtected:
        return "Denied: protected or critical process";
    case ActionResult::DeniedUncertain:
        return "Denied: uncertain process identity or status";
    case ActionResult::DeniedSelf:
        return "Denied: RAMpage protects itself and its helpers";
    case ActionResult::DeniedIdentityMismatch:
        return "Denied: PID creation time no longer matches (possible PID reuse)";
    case ActionResult::DeniedNotConfirmed:
        return "Denied: explicit confirmation required for force termination";
    case ActionResult::FailedOpenOrQuery:
        return "Failed: could not open or query target process";
    case ActionResult::FailedOsCall:
        return "Failed: OS call did not succeed";
    }
    return "Failed";
}

class ProcessController {
public:
    explicit ProcessController(ProcessApi& api);

    ActionResult requestGracefulClose(const ProcessIdentity& target, const std::string& expectedName);
    ActionResult forceTerminate(const ProcessIdentity& target,
                                const std::string& expectedName,
                                bool userConfirmed);

private:
    ActionResult validateTarget(const ProcessIdentity& target, const std::string& expectedName);

    ProcessApi& api_;
    std::optional<ProcessIdentity> selfIdentity_;
    std::optional<std::string> selfDir_;
};

} // namespace rampage
