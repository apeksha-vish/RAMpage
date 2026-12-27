#include "system/PollingWorker.hpp"

#include <algorithm>

namespace rampage {

namespace {

std::chrono::milliseconds clampInterval(std::chrono::milliseconds value) {
    return std::clamp(value, PollingWorker::kMinInterval, PollingWorker::kMaxInterval);
}

} // namespace

PollingWorker::PollingWorker(ProcessScanner& scanner,
                             SnapshotStore& store,
                             std::chrono::milliseconds interval)
    : scanner_(scanner),
      store_(store),
      interval_(clampInterval(interval)) {}

PollingWorker::~PollingWorker() {
    stop();
}

void PollingWorker::start() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (running_) {
        return;
    }
    stopRequested_ = false;
    running_ = true;
    worker_ = std::thread(&PollingWorker::run, this);
}

void PollingWorker::stop() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!running_) {
            return;
        }
        stopRequested_ = true;
    }
    cv_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
    std::lock_guard<std::mutex> lock(mutex_);
    running_ = false;
}

bool PollingWorker::isRunning() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return running_;
}

void PollingWorker::setInterval(std::chrono::milliseconds interval) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        interval_ = clampInterval(interval);
    }
    cv_.notify_all();
}

std::chrono::milliseconds PollingWorker::interval() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return interval_;
}

void PollingWorker::run() {
    while (true) {
        auto snapshot = scanner_.scan();
        if (snapshot.has_value()) {
            store_.publish(*snapshot);
        }

        std::unique_lock<std::mutex> lock(mutex_);
        const auto waitTime = interval_;
        if (cv_.wait_for(lock, waitTime, [this]() { return stopRequested_; })) {
            break;
        }
    }
}

} // namespace rampage
