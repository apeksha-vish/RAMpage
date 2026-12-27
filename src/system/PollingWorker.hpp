#pragma once

#include "core/SnapshotStore.hpp"
#include "system/ProcessScanner.hpp"

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

namespace rampage {

class PollingWorker {
public:
    static constexpr std::chrono::milliseconds kMinInterval{200};
    static constexpr std::chrono::milliseconds kMaxInterval{60000};

    PollingWorker(ProcessScanner& scanner,
                  SnapshotStore& store,
                  std::chrono::milliseconds interval = std::chrono::milliseconds{1000});
    ~PollingWorker();

    PollingWorker(const PollingWorker&) = delete;
    PollingWorker& operator=(const PollingWorker&) = delete;

    void start();
    void stop();
    bool isRunning() const;

    void setInterval(std::chrono::milliseconds interval);
    std::chrono::milliseconds interval() const;

private:
    void run();

    ProcessScanner& scanner_;
    SnapshotStore& store_;
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::chrono::milliseconds interval_;
    bool stopRequested_ = false;
    bool running_ = false;
    std::thread worker_;
};

} // namespace rampage
