#ifdef _WIN32
#include <windows.h>

int main() {
    // tiny dummy process we launch only during tests so we never touch real apps
    Sleep(30000);
    return 0;
}
#else
#include <chrono>
#include <thread>

int main() {
    std::this_thread::sleep_for(std::chrono::seconds(30));
    return 0;
}
#endif
