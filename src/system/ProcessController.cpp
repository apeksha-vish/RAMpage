#include "system/ProcessController.hpp"

#include "core/ProtectionPolicy.hpp"
#include "system/ProcessScanner.hpp"

namespace rampage {

ProcessController::ProcessController(ProcessApi& api)
    : api_(api),
      selfIdentity_(api.querySelfIdentity()),
      selfDir_(api.querySelfDirectory()) {}

ActionResult ProcessController::validateTarget(const ProcessIdentity& target,
                                               const std::string& expectedName) {
    if (!target.isValid()) {
        return ActionResult::DeniedUncertain;
    }

    if (selfIdentity_.has_value() && target == *selfIdentity_) {
        return ActionResult::DeniedSelf;
    }

    // never trust old ui/snapshot data — re-check directly against the os right now
    const auto liveTimes = api_.queryProcessTimes(target.pid);
    if (!liveTimes.has_value() || liveTimes->creationTime100ns == 0) {
        return ActionResult::FailedOpenOrQuery;
    }

    if (liveTimes->creationTime100ns != target.creationTime100ns) {
        return ActionResult::DeniedIdentityMismatch;
    }

    const auto exePath = api_.queryExecutablePath(target.pid);
    const RawProtectionInfo osProt = api_.queryOsProtection(target.pid);
    const ProcessOwnerKind owner = api_.queryProcessOwner(target.pid);

    const bool isSelf = selfIdentity_.has_value() && target == *selfIdentity_;
    const bool isHelper = ProcessScanner::isHelperProcess(expectedName, exePath, selfDir_);
    if (isSelf || isHelper) {
        return ActionResult::DeniedSelf;
    }

    ProtectionInput input;
    input.identity = target;
    input.name = expectedName;
    input.executablePath = exePath;
    input.isOsCritical = osProt.isOsCritical;
    input.isOsProtected = osProt.isOsProtected;
    input.owner = owner;
    input.isSelf = isSelf;
    input.isHelper = isHelper;

    const ProtectionDecision decision = ProtectionPolicy::evaluate(input);
    if (decision.tier == ProtectionTier::Critical || decision.tier == ProtectionTier::Protected) {
        return ActionResult::DeniedProtected;
    }
    if (decision.tier == ProtectionTier::Uncertain) {
        return ActionResult::DeniedUncertain;
    }
    return ActionResult::Succeeded;
}

ActionResult ProcessController::requestGracefulClose(const ProcessIdentity& target,
                                                     const std::string& expectedName) {
    const ActionResult check = validateTarget(target, expectedName);
    if (check != ActionResult::Succeeded) {
        return check;
    }
    return api_.requestGracefulClose(target) ? ActionResult::Succeeded : ActionResult::FailedOsCall;
}

ActionResult ProcessController::forceTerminate(const ProcessIdentity& target,
                                               const std::string& expectedName,
                                               bool userConfirmed) {
    if (!userConfirmed) {
        return ActionResult::DeniedNotConfirmed;
    }

    const ActionResult check = validateTarget(target, expectedName);
    if (check != ActionResult::Succeeded) {
        return check;
    }
    return api_.forceTerminate(target) ? ActionResult::Succeeded : ActionResult::FailedOsCall;
}

} // namespace rampage
