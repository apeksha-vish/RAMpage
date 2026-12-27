#include "app/ConsoleView.hpp"
#include "core/SnapshotStore.hpp"
#include "system/PollingWorker.hpp"
#include "system/ProcessScanner.hpp"
#include "system/Win32ProcessApi.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

std::atomic<bool> g_stopRequested{false};

#ifdef _WIN32
BOOL WINAPI consoleCtrlHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT || ctrlType == CTRL_CLOSE_EVENT) {
        g_stopRequested.store(true);
        return TRUE;
    }
    return FALSE;
}

bool tryReadQuitCommand() {
    HANDLE stdinHandle = GetStdHandle(STD_INPUT_HANDLE);
    if (stdinHandle == nullptr || stdinHandle == INVALID_HANDLE_VALUE) {
        return false;
    }

    // non-blocking read so Ctrl+C can exit right away without a stuck getline thread
    if (GetFileType(stdinHandle) == FILE_TYPE_CHAR) {
        static std::string typed;
        DWORD available = 0;
        while (GetNumberOfConsoleInputEvents(stdinHandle, &available) && available > 0) {
            INPUT_RECORD rec{};
            DWORD readCount = 0;
            if (!ReadConsoleInputW(stdinHandle, &rec, 1, &readCount) || readCount == 0) {
                break;
            }
            if (rec.EventType != KEY_EVENT || !rec.Event.KeyEvent.bKeyDown) {
                continue;
            }
            const wchar_t ch = rec.Event.KeyEvent.uChar.UnicodeChar;
            if (ch == L'\r' || ch == L'\n') {
                std::cout << "\n" << std::flush;
                const bool quit = (typed == "q" || typed == "Q");
                typed.clear();
                if (quit) {
                    return true;
                }
            } else if (ch == L'\b') {
                if (!typed.empty()) {
                    typed.pop_back();
                }
            } else if (ch >= 32 && ch < 127) {
                typed.push_back(static_cast<char>(ch));
            }
        }
        return false;
    }

    if (WaitForSingleObject(stdinHandle, 0) == WAIT_OBJECT_0) {
        std::string line;
        if (std::getline(std::cin, line) && (line == "q" || line == "Q")) {
            return true;
        }
    }
    return false;
}
#else
bool tryReadQuitCommand() {
    return false;
}
#endif

enum class RunMode {
    Interactive,
    Once,
    Samples
};

struct CliOptions {
    RunMode mode = RunMode::Interactive;
    int samples = 0;
    int intervalMs = 1000;
    bool showHelp = false;
};

void printHelp(std::ostream& out) {
    out << "RAMpage - lightweight Windows process monitor (read-only console demo)\n\n"
        << "Usage: RAMpage [options]\n"
        << "  --once            Take one usable snapshot (after CPU baseline) and exit\n"
        << "  --samples N       Collect N snapshots and exit (N >= 1)\n"
        << "  --interval N      Polling interval in milliseconds (200..60000, default 1000)\n"
        << "  --help            Show this help message\n\n"
        << "Default (no mode flag): interactive monitoring until 'q' + Enter or Ctrl+C.\n";
}

bool parsePositiveInt(const char* text, int& outValue) {
    if (!text || text[0] == '\0') {
        return false;
    }
    char* end = nullptr;
    long parsed = std::strtol(text, &end, 10);
    if (end == text || *end != '\0' || parsed <= 0 || parsed > 1000000) {
        return false;
    }
    outValue = static_cast<int>(parsed);
    return true;
}

bool parseArgs(int argc, char* argv[], CliOptions& opts, std::string& error) {
    constexpr int kMinMs = static_cast<int>(rampage::PollingWorker::kMinInterval.count());
    constexpr int kMaxMs = static_cast<int>(rampage::PollingWorker::kMaxInterval.count());

    bool modeSet = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            opts.showHelp = true;
            return true;
        }
        if (arg == "--once") {
            if (modeSet) {
                error = "cannot combine --once and --samples";
                return false;
            }
            opts.mode = RunMode::Once;
            opts.samples = 1;
            modeSet = true;
            continue;
        }
        if (arg == "--samples") {
            if (modeSet) {
                error = "cannot combine --once and --samples";
                return false;
            }
            if (i + 1 >= argc) {
                error = "--samples needs a positive integer";
                return false;
            }
            int value = 0;
            if (!parsePositiveInt(argv[++i], value)) {
                error = "--samples value must be a positive integer";
                return false;
            }
            opts.mode = RunMode::Samples;
            opts.samples = value;
            modeSet = true;
            continue;
        }
        if (arg == "--interval") {
            if (i + 1 >= argc) {
                error = "--interval needs a value in milliseconds";
                return false;
            }
            int value = 0;
            if (!parsePositiveInt(argv[++i], value) || value < kMinMs || value > kMaxMs) {
                error = "--interval must be between " + std::to_string(kMinMs) +
                        " and " + std::to_string(kMaxMs) + " ms";
                return false;
            }
            opts.intervalMs = value;
            continue;
        }
        error = "unknown argument: " + arg;
        return false;
    }
    return true;
}

std::shared_ptr<const rampage::SystemSnapshot> waitForNextSnapshot(
    const rampage::SnapshotStore& store,
    std::uint64_t lastSeq,
    std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!g_stopRequested.load() && std::chrono::steady_clock::now() < deadline) {
        auto snap = store.load();
        if (snap && snap->sequence > lastSeq) {
            return snap;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return nullptr;
}

} // namespace

int main(int argc, char* argv[]) {
    CliOptions opts;
    std::string error;
    if (!parseArgs(argc, argv, opts, error)) {
        std::cerr << "Error: " << error << "\nUse --help to see valid options.\n";
        return 1;
    }

    if (opts.showHelp) {
        printHelp(std::cout);
        return 0;
    }

#ifdef _WIN32
    SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);
#endif

    rampage::Win32ProcessApi api;
    rampage::ProcessScanner scanner(api);
    rampage::SnapshotStore store;
    const auto interval = std::chrono::milliseconds(opts.intervalMs);
    rampage::PollingWorker worker(scanner, store, interval);

    worker.start();

    // take one baseline sample first so cpu% has real data instead of N/A or fake 0%
    const auto baselineTimeout = interval + std::chrono::milliseconds(2000);
    auto baseline = waitForNextSnapshot(store, 0, baselineTimeout);
    std::uint64_t lastSeq = baseline ? baseline->sequence : 0;

    if (opts.mode == RunMode::Once || opts.mode == RunMode::Samples) {
        int printed = 0;
        while (!g_stopRequested.load() && printed < opts.samples) {
            auto snap = waitForNextSnapshot(store, lastSeq, interval + std::chrono::milliseconds(2000));
            if (!snap) {
                break;
            }
            lastSeq = snap->sequence;
            rampage::ConsoleView::render(*snap, std::cout);
            ++printed;
        }
        worker.stop();
        return (printed > 0) ? 0 : 1;
    }

    std::cout << "RAMpage is starting... type 'q' + Enter (or Ctrl+C) to quit.\n" << std::flush;

    while (!g_stopRequested.load()) {
        if (tryReadQuitCommand()) {
            g_stopRequested.store(true);
            break;
        }
        auto snap = store.load();
        if (snap && snap->sequence > lastSeq) {
            lastSeq = snap->sequence;
            rampage::ConsoleView::render(*snap, std::cout);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    worker.stop();
    std::cout << "RAMpage stopped cleanly.\n";
    return 0;
}
