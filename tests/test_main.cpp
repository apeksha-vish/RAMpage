#include "core/CpuCalculator.hpp"
#include "core/ProtectionPolicy.hpp"
#include "core/SnapshotStore.hpp"
#include "system/PollingWorker.hpp"
#include "system/ProcessApi.hpp"
#include "system/ProcessController.hpp"
#include "system/ProcessScanner.hpp"

#include <chrono>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#ifdef _WIN32
#include "core/Win32Handle.hpp"
#include "system/Win32ProcessApi.hpp"
#include <windows.h>
#endif

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const char* label) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << label << "\n";
    }
}

bool approxEq(double a, double b, double eps = 1e-6) {
    return std::fabs(a - b) <= eps;
}

class FakeProcessApi : public rampage::ProcessApi {
public:
    struct FakeProc {
        rampage::RawProcessEntry entry;
        std::optional<rampage::RawProcessTimes> times;
        std::optional<rampage::RawMemoryUsage> mem;
        std::optional<std::string> exePath;
        rampage::RawProtectionInfo osProt;
        rampage::ProcessOwnerKind owner = rampage::ProcessOwnerKind::User;
    };

    bool failEnumerate = false;
    bool failSystemMemory = false;
    std::uint32_t coreCount = 4;
    std::uint64_t wallTime100ns = 10000000ULL;
    std::optional<rampage::ProcessIdentity> selfId = rampage::ProcessIdentity{999, 5000ULL};
    std::optional<std::string> selfDir = "C:\\Apps\\RAMpage";
    std::vector<FakeProc> procs;
    int gracefulCalls = 0;
    int terminateCalls = 0;

    std::optional<std::vector<rampage::RawProcessEntry>> enumerateProcesses() override {
        if (failEnumerate) {
            return std::nullopt;
        }
        std::vector<rampage::RawProcessEntry> out;
        for (const auto& p : procs) {
            out.push_back(p.entry);
        }
        return out;
    }

    std::optional<rampage::RawProcessTimes> queryProcessTimes(std::uint32_t pid) override {
        for (const auto& p : procs) {
            if (p.entry.pid == pid) {
                return p.times;
            }
        }
        return std::nullopt;
    }

    std::optional<rampage::RawMemoryUsage> queryProcessMemory(std::uint32_t pid) override {
        for (const auto& p : procs) {
            if (p.entry.pid == pid) {
                return p.mem;
            }
        }
        return std::nullopt;
    }

    std::optional<std::string> queryExecutablePath(std::uint32_t pid) override {
        for (const auto& p : procs) {
            if (p.entry.pid == pid) {
                return p.exePath;
            }
        }
        return std::nullopt;
    }

    rampage::RawProtectionInfo queryOsProtection(std::uint32_t pid) override {
        for (const auto& p : procs) {
            if (p.entry.pid == pid) {
                return p.osProt;
            }
        }
        return {};
    }

    rampage::ProcessOwnerKind queryProcessOwner(std::uint32_t pid) override {
        for (const auto& p : procs) {
            if (p.entry.pid == pid) {
                return p.owner;
            }
        }
        return rampage::ProcessOwnerKind::Unknown;
    }

    std::optional<rampage::RawSystemMemory> querySystemMemory() override {
        if (failSystemMemory) {
            return std::nullopt;
        }
        return rampage::RawSystemMemory{16ULL * 1024 * 1024 * 1024, 8ULL * 1024 * 1024 * 1024, 50};
    }

    std::uint32_t queryLogicalCoreCount() override { return coreCount; }
    std::uint64_t queryWallTime100ns() override { return wallTime100ns; }
    std::optional<rampage::ProcessIdentity> querySelfIdentity() override { return selfId; }
    std::optional<std::string> querySelfDirectory() override { return selfDir; }

    bool requestGracefulClose(const rampage::ProcessIdentity&) override {
        ++gracefulCalls;
        return true;
    }

    bool forceTerminate(const rampage::ProcessIdentity&) override {
        ++terminateCalls;
        return true;
    }
};

void testCpuCalculations() {
    rampage::CpuCalculator calc;
    const rampage::ProcessIdentity id{100, 1000};

    // first sample has no baseline yet
    auto s1 = calc.update(id, 5000000ULL, 10000000ULL, 4);
    check(!s1.has_value(), "cpu first sample is nullopt");

    // 1s wall delta across 4 cores = 4s capacity; 1s proc delta = 25%
    auto s2 = calc.update(id, 15000000ULL, 20000000ULL, 4);
    check(s2.has_value() && approxEq(*s2, 25.0), "cpu normalized across 4 cores is 25%");

    // unavailable cpu time stays nullopt (never fake 0%)
    auto s3 = calc.update(id, std::nullopt, 30000000ULL, 4);
    check(!s3.has_value(), "unavailable cpu time stays nullopt");

    // zero or backwards wall delta returns nullopt
    auto s4 = calc.update(id, 20000000ULL, 20000000ULL, 4);
    check(!s4.has_value(), "zero wall delta returns nullopt");

    // pid reuse with new creation time resets baseline instead of spiking
    const rampage::ProcessIdentity reused{100, 2000};
    auto s5 = calc.update(reused, 99999999ULL, 40000000ULL, 4);
    check(!s5.has_value(), "pid reuse resets cpu baseline");
}

void testProtectionRules() {
    using rampage::ProcessOwnerKind;
    using rampage::ProtectionInput;
    using rampage::ProtectionPolicy;
    using rampage::ProtectionTier;

    // self protection
    ProtectionInput self;
    self.identity = {10, 100};
    self.name = "RAMpage.exe";
    self.isSelf = true;
    check(ProtectionPolicy::evaluate(self).tier == ProtectionTier::Critical, "self is critical");
    check(!ProtectionPolicy::canForceTerminate(ProtectionTier::Critical), "critical cannot be force-terminated");

    // verified critical windows process
    ProtectionInput csrss;
    csrss.identity = {500, 100};
    csrss.name = "csrss.exe";
    csrss.executablePath = "C:\\Windows\\System32\\csrss.exe";
    csrss.owner = ProcessOwnerKind::System;
    check(ProtectionPolicy::evaluate(csrss).tier == ProtectionTier::Critical, "verified csrss is critical");

    // fake name in user downloads folder must NOT be trusted as genuine windows component
    ProtectionInput fakeSvchost;
    fakeSvchost.identity = {600, 200};
    fakeSvchost.name = "svchost.exe";
    fakeSvchost.executablePath = "C:\\Users\\test\\Downloads\\svchost.exe";
    fakeSvchost.owner = ProcessOwnerKind::User;
    check(ProtectionPolicy::evaluate(fakeSvchost).tier == ProtectionTier::Uncertain,
          "fake svchost name outside system dir is uncertain");

    // newly added protected process (TiWorker.exe)
    ProtectionInput tiWorker;
    tiWorker.identity = {700, 300};
    tiWorker.name = "TiWorker.exe";
    tiWorker.executablePath = "C:\\Windows\\WinSxS\\amd64\\TiWorker.exe";
    tiWorker.owner = ProcessOwnerKind::System;
    check(ProtectionPolicy::evaluate(tiWorker).tier == ProtectionTier::Protected, "TiWorker is protected");
    check(!ProtectionPolicy::canForceTerminate(ProtectionTier::Protected), "protected cannot be force-terminated");
    check(!ProtectionPolicy::canForceTerminate(ProtectionTier::Uncertain), "uncertain cannot be force-terminated");

    // verified normal user app
    ProtectionInput normal;
    normal.identity = {800, 400};
    normal.name = "notepad.exe";
    normal.executablePath = "C:\\Users\\test\\Apps\\demo.exe";
    normal.owner = ProcessOwnerKind::User;
    check(ProtectionPolicy::evaluate(normal).tier == ProtectionTier::Normal, "verified user app is normal");
    check(ProtectionPolicy::canForceTerminate(ProtectionTier::Normal), "normal can be force-terminated when confirmed");
}

void testPidReuseAndControllerSafety() {
    FakeProcessApi api;
    FakeProcessApi::FakeProc userApp;
    userApp.entry = {2000, "demo.exe"};
    userApp.times = rampage::RawProcessTimes{1111ULL, 100ULL, 100ULL};
    userApp.mem = rampage::RawMemoryUsage{1024, 512};
    userApp.exePath = "C:\\Users\\test\\demo.exe";
    userApp.owner = rampage::ProcessOwnerKind::User;
    api.procs.push_back(userApp);

    rampage::ProcessController ctrl(api);

    // wrong creation time (simulated PID reuse) must be denied
    auto reuseRes = ctrl.forceTerminate({2000, 9999ULL}, "demo.exe", true);
    check(reuseRes == rampage::ActionResult::DeniedIdentityMismatch, "pid reuse blocks force terminate");
    check(api.terminateCalls == 0, "pid reuse never calls OS terminate");

    // unconfirmed force terminate must be denied
    auto unconfirmed = ctrl.forceTerminate({2000, 1111ULL}, "demo.exe", false);
    check(unconfirmed == rampage::ActionResult::DeniedNotConfirmed, "unconfirmed force terminate is denied");
    check(api.terminateCalls == 0, "unconfirmed terminate never calls OS terminate");

    // confirmed matching normal target succeeds
    auto ok = ctrl.forceTerminate({2000, 1111ULL}, "demo.exe", true);
    check(ok == rampage::ActionResult::Succeeded, "confirmed normal target allowed");
    check(api.terminateCalls == 1, "confirmed normal target called OS terminate once");

    // self target is always denied
    auto selfRes = ctrl.forceTerminate(*api.selfId, "RAMpage.exe", true);
    check(selfRes == rampage::ActionResult::DeniedSelf, "self termination denied");
}

void testFailedApiCallsAndSnapshots() {
    FakeProcessApi api;
    FakeProcessApi::FakeProc p;
    p.entry = {3000, "mystery.exe"};
    p.times = std::nullopt; // access denied
    p.mem = std::nullopt;   // unavailable
    api.procs.push_back(p);
    api.failSystemMemory = true;

    rampage::ProcessScanner scanner(api);
    rampage::SnapshotStore store;

    auto first = scanner.scan();
    check(first.has_value(), "scan succeeds with partial api failures");
    if (first.has_value()) {
        const auto& snap = **first;
        check(snap.stats.unavailableCpuCount == 1, "failed times counted as unavailable cpu");
        check(snap.stats.unavailableMemoryCount == 1, "failed mem counted as unavailable mem");
        check(!snap.stats.totalPhysicalBytes.has_value(), "failed system mem stays nullopt");
        check(snap.processes.size() == 1 && !snap.processes[0].cpuPercent.has_value(),
              "failed process cpu stays nullopt not zero");
        check(snap.processes[0].protection == rampage::ProtectionTier::Uncertain,
              "access denied process classified uncertain");
        store.publish(*first);
    }

    // hold onto old immutable snapshot
    auto oldSnap = store.load();
    api.failEnumerate = true;
    auto failedScan = scanner.scan();
    check(!failedScan.has_value(), "failed enumerate returns nullopt");

    // polling worker keeps running cleanly and shuts down cleanly
    api.failEnumerate = false;
    api.procs[0].entry.nameUtf8 = "updated.exe";
    rampage::PollingWorker worker(scanner, store, std::chrono::milliseconds(200));
    worker.start();
    std::this_thread::sleep_for(std::chrono::milliseconds(250));
    worker.stop();

    check(!worker.isRunning(), "polling worker stops cleanly");
    auto newSnap = store.load();
    check(oldSnap && newSnap && newSnap->sequence > oldSnap->sequence, "snapshot store advances sequence");
    check(oldSnap->processes[0].name == "mystery.exe", "old immutable snapshot was not mutated");
}

#ifdef _WIN32
void testDisposableProcessTermination() {
    wchar_t cmdLine[] = L"rampage_disposable_target.exe";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmdLine, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        // don't fail if helper exe isn't in cwd during manual runs, just log clearly
        std::cout << "[INFO] skipping disposable target test (helper exe not in cwd)\n";
        return;
    }

    rampage::Win32Handle procHandle(pi.hProcess);
    rampage::Win32Handle threadHandle(pi.hThread);

    rampage::Win32ProcessApi api;
    auto times = api.queryProcessTimes(pi.dwProcessId);
    check(times.has_value(), "queried disposable target times");

    if (times.has_value()) {
        const rampage::ProcessIdentity id{pi.dwProcessId, times->creationTime100ns};
        rampage::ProcessController ctrl(api);

        auto denied = ctrl.forceTerminate(id, "rampage_disposable_target.exe", false);
        check(denied == rampage::ActionResult::DeniedNotConfirmed,
              "disposable target denied without confirmation");

        auto ok = ctrl.forceTerminate(id, "rampage_disposable_target.exe", true);
        // note: helper starting with "rampage" in same dir is protected as a helper!
        check(ok == rampage::ActionResult::DeniedSelf,
              "helper process in RAMpage dir is protected from termination");
    }

    // clean up our own disposable child process
    TerminateProcess(procHandle.get(), 0);
    WaitForSingleObject(procHandle.get(), 3000);
}
#endif

} // namespace

int main() {
    testCpuCalculations();
    testProtectionRules();
    testPidReuseAndControllerSafety();
    testFailedApiCallsAndSnapshots();
#ifdef _WIN32
    testDisposableProcessTermination();
#endif

    std::cout << "Tests passed: " << g_passed << ", failed: " << g_failed << "\n";
    return (g_failed == 0) ? 0 : 1;
}
