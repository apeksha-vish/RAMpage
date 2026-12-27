#include "system/Win32ProcessApi.hpp"

#ifdef _WIN32

#include "core/Win32Handle.hpp"

#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>

#include <vector>

namespace rampage {

namespace {

std::uint64_t fileTimeToUint64(const FILETIME& ft) {
    ULARGE_INTEGER value{};
    value.LowPart = ft.dwLowDateTime;
    value.HighPart = ft.dwHighDateTime;
    return value.QuadPart;
}

std::string wideToUtf8(const wchar_t* text) {
    if (!text || text[0] == L'\0') {
        return {};
    }
    const int needed = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) {
        return {};
    }
    std::string out(static_cast<std::size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), needed, nullptr, nullptr);
    return out;
}

bool readProcessTimesFromHandle(HANDLE handle, RawProcessTimes& out) {
    FILETIME created{};
    FILETIME exited{};
    FILETIME kernel{};
    FILETIME user{};
    if (!GetProcessTimes(handle, &created, &exited, &kernel, &user)) {
        return false;
    }
    out.creationTime100ns = fileTimeToUint64(created);
    out.kernelTime100ns = fileTimeToUint64(kernel);
    out.userTime100ns = fileTimeToUint64(user);
    return true;
}

struct CloseWindowContext {
    DWORD pid = 0;
    int posted = 0;
};

BOOL CALLBACK enumWindowsCloseProc(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<CloseWindowContext*>(lParam);
    DWORD windowPid = 0;
    GetWindowThreadProcessId(hwnd, &windowPid);
    if (windowPid == ctx->pid && IsWindowVisible(hwnd)) {
        if (PostMessageW(hwnd, WM_CLOSE, 0, 0)) {
            ++ctx->posted;
        }
    }
    return TRUE;
}

bool isWellKnownSidType(PSID sid, WELL_KNOWN_SID_TYPE type) {
    return IsWellKnownSid(sid, type) != FALSE;
}

std::string directoryOfPath(const std::string& path) {
    const std::size_t pos = path.find_last_of("\\/");
    if (pos == std::string::npos) {
        return {};
    }
    return path.substr(0, pos);
}

} // namespace

std::optional<std::vector<RawProcessEntry>> Win32ProcessApi::enumerateProcesses() {
    Win32Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snapshot) {
        return std::nullopt;
    }

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(PROCESSENTRY32W);
    if (!Process32FirstW(snapshot.get(), &entry)) {
        return std::nullopt;
    }

    std::vector<RawProcessEntry> list;
    do {
        RawProcessEntry item;
        item.pid = entry.th32ProcessID;
        item.nameUtf8 = wideToUtf8(entry.szExeFile);
        list.push_back(std::move(item));
    } while (Process32NextW(snapshot.get(), &entry));

    return list;
}

std::optional<RawProcessTimes> Win32ProcessApi::queryProcessTimes(std::uint32_t pid) {
    if (pid == 0) {
        return std::nullopt;
    }
    Win32Handle handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!handle) {
        return std::nullopt;
    }
    RawProcessTimes times{};
    if (!readProcessTimesFromHandle(handle.get(), times)) {
        return std::nullopt;
    }
    return times;
}

std::optional<RawMemoryUsage> Win32ProcessApi::queryProcessMemory(std::uint32_t pid) {
    if (pid == 0) {
        return std::nullopt;
    }
    Win32Handle handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid));
    if (!handle) {
        // try limited info as a fallback in case VM_READ is blocked
        handle.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    }
    if (!handle) {
        return std::nullopt;
    }

    PROCESS_MEMORY_COUNTERS_EX counters{};
    counters.cb = sizeof(counters);
    if (!GetProcessMemoryInfo(handle.get(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters), sizeof(counters))) {
        return std::nullopt;
    }

    RawMemoryUsage mem{};
    mem.workingSetBytes = static_cast<std::uint64_t>(counters.WorkingSetSize);
    mem.privateBytes = static_cast<std::uint64_t>(counters.PrivateUsage);
    return mem;
}

std::optional<std::string> Win32ProcessApi::queryExecutablePath(std::uint32_t pid) {
    if (pid == 0) {
        return std::nullopt;
    }
    Win32Handle handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!handle) {
        return std::nullopt;
    }

    std::vector<wchar_t> buffer(1024, L'\0');
    DWORD size = static_cast<DWORD>(buffer.size());
    if (!QueryFullProcessImageNameW(handle.get(), 0, buffer.data(), &size)) {
        return std::nullopt;
    }
    return wideToUtf8(buffer.data());
}

RawProtectionInfo Win32ProcessApi::queryOsProtection(std::uint32_t pid) {
    RawProtectionInfo info{};
    if (pid == 0) {
        return info;
    }

    Win32Handle handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!handle) {
        return info;
    }

    BOOL criticalFlag = FALSE;
    if (IsProcessCritical(handle.get(), &criticalFlag)) {
        info.isOsCritical = (criticalFlag != FALSE);
    }

#if defined(PROCESS_PROTECTION_LEVEL_NONE)
    PROCESS_PROTECTION_LEVEL_INFORMATION protInfo{};
    if (GetProcessInformation(handle.get(), ProcessProtectionLevelInfo, &protInfo, sizeof(protInfo))) {
        info.isOsProtected = (protInfo.ProtectionLevel != PROTECTION_LEVEL_NONE);
    }
#endif

    return info;
}

ProcessOwnerKind Win32ProcessApi::queryProcessOwner(std::uint32_t pid) {
    if (pid == 0) {
        return ProcessOwnerKind::Unknown;
    }

    Win32Handle proc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!proc) {
        return ProcessOwnerKind::Unknown;
    }

    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(proc.get(), TOKEN_QUERY, &rawToken)) {
        return ProcessOwnerKind::Unknown;
    }
    Win32Handle token(rawToken);

    DWORD needed = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &needed);
    if (needed == 0) {
        return ProcessOwnerKind::Unknown;
    }

    std::vector<unsigned char> buffer(needed);
    if (!GetTokenInformation(token.get(), TokenUser, buffer.data(), needed, &needed)) {
        return ProcessOwnerKind::Unknown;
    }

    auto* tokenUser = reinterpret_cast<TOKEN_USER*>(buffer.data());
    PSID sid = tokenUser->User.Sid;
    if (isWellKnownSidType(sid, WinLocalSystemSid)) {
        return ProcessOwnerKind::System;
    }
    if (isWellKnownSidType(sid, WinLocalServiceSid)) {
        return ProcessOwnerKind::LocalService;
    }
    if (isWellKnownSidType(sid, WinNetworkServiceSid)) {
        return ProcessOwnerKind::NetworkService;
    }
    return ProcessOwnerKind::User;
}

std::optional<RawSystemMemory> Win32ProcessApi::querySystemMemory() {
    MEMORYSTATUSEX status{};
    status.dwLength = sizeof(status);
    if (!GlobalMemoryStatusEx(&status)) {
        return std::nullopt;
    }

    RawSystemMemory mem{};
    mem.totalPhysicalBytes = static_cast<std::uint64_t>(status.ullTotalPhys);
    mem.availablePhysicalBytes = static_cast<std::uint64_t>(status.ullAvailPhys);
    mem.memoryLoadPercent = static_cast<std::uint32_t>(status.dwMemoryLoad);
    return mem;
}

std::uint32_t Win32ProcessApi::queryLogicalCoreCount() {
    DWORD count = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    if (count > 0) {
        return static_cast<std::uint32_t>(count);
    }
    SYSTEM_INFO sysInfo{};
    GetSystemInfo(&sysInfo);
    return sysInfo.dwNumberOfProcessors;
}

std::uint64_t Win32ProcessApi::queryWallTime100ns() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return fileTimeToUint64(ft);
}

std::optional<ProcessIdentity> Win32ProcessApi::querySelfIdentity() {
    const DWORD pid = GetCurrentProcessId();
    RawProcessTimes times{};
    if (!readProcessTimesFromHandle(GetCurrentProcess(), times)) {
        return std::nullopt;
    }
    return ProcessIdentity{static_cast<std::uint32_t>(pid), times.creationTime100ns};
}

std::optional<std::string> Win32ProcessApi::querySelfDirectory() {
    std::vector<wchar_t> buffer(1024, L'\0');
    const DWORD len = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (len == 0 || len >= buffer.size()) {
        return std::nullopt;
    }
    return directoryOfPath(wideToUtf8(buffer.data()));
}

bool Win32ProcessApi::requestGracefulClose(const ProcessIdentity& identity) {
    if (!identity.isValid()) {
        return false;
    }

    // open a fresh handle just to verify pid + creation time match before sending WM_CLOSE
    Win32Handle handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, identity.pid));
    if (!handle) {
        return false;
    }
    RawProcessTimes times{};
    if (!readProcessTimesFromHandle(handle.get(), times) ||
        times.creationTime100ns != identity.creationTime100ns) {
        return false;
    }

    CloseWindowContext ctx{identity.pid, 0};
    EnumWindows(enumWindowsCloseProc, reinterpret_cast<LPARAM>(&ctx));
    return ctx.posted > 0;
}

bool Win32ProcessApi::forceTerminate(const ProcessIdentity& identity) {
    if (!identity.isValid()) {
        return false;
    }

    // fresh handle + creation time check right before TerminateProcess
    Win32Handle handle(OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, identity.pid));
    if (!handle) {
        return false;
    }
    RawProcessTimes times{};
    if (!readProcessTimesFromHandle(handle.get(), times) ||
        times.creationTime100ns != identity.creationTime100ns) {
        return false;
    }

    return TerminateProcess(handle.get(), 1) != FALSE;
}

} // namespace rampage

#else

namespace rampage {

std::optional<std::vector<RawProcessEntry>> Win32ProcessApi::enumerateProcesses() { return std::nullopt; }
std::optional<RawProcessTimes> Win32ProcessApi::queryProcessTimes(std::uint32_t) { return std::nullopt; }
std::optional<RawMemoryUsage> Win32ProcessApi::queryProcessMemory(std::uint32_t) { return std::nullopt; }
std::optional<std::string> Win32ProcessApi::queryExecutablePath(std::uint32_t) { return std::nullopt; }
RawProtectionInfo Win32ProcessApi::queryOsProtection(std::uint32_t) { return {}; }
ProcessOwnerKind Win32ProcessApi::queryProcessOwner(std::uint32_t) { return ProcessOwnerKind::Unknown; }
std::optional<RawSystemMemory> Win32ProcessApi::querySystemMemory() { return std::nullopt; }
std::uint32_t Win32ProcessApi::queryLogicalCoreCount() { return 0; }
std::uint64_t Win32ProcessApi::queryWallTime100ns() { return 0; }
std::optional<ProcessIdentity> Win32ProcessApi::querySelfIdentity() { return std::nullopt; }
std::optional<std::string> Win32ProcessApi::querySelfDirectory() { return std::nullopt; }
bool Win32ProcessApi::requestGracefulClose(const ProcessIdentity&) { return false; }
bool Win32ProcessApi::forceTerminate(const ProcessIdentity&) { return false; }

} // namespace rampage

#endif
