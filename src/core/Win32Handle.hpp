#pragma once

#ifdef _WIN32
#include <windows.h>

namespace rampage {

// simple wrapper so we never forget to call CloseHandle
class Win32Handle {
public:
    Win32Handle() = default;
    explicit Win32Handle(HANDLE handle) : handle_(handle) {}

    ~Win32Handle() {
        reset();
    }

    Win32Handle(const Win32Handle&) = delete;
    Win32Handle& operator=(const Win32Handle&) = delete;

    Win32Handle(Win32Handle&& other) noexcept : handle_(other.handle_) {
        other.handle_ = nullptr;
    }

    Win32Handle& operator=(Win32Handle&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = other.handle_;
            other.handle_ = nullptr;
        }
        return *this;
    }

    HANDLE get() const { return handle_; }

    bool isValid() const {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }

    explicit operator bool() const {
        return isValid();
    }

    void reset(HANDLE newHandle = nullptr) {
        if (isValid()) {
            CloseHandle(handle_);
        }
        handle_ = newHandle;
    }

private:
    HANDLE handle_ = nullptr;
};

} // namespace rampage
#endif
