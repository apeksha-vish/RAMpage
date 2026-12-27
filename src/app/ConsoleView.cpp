#include "app/ConsoleView.hpp"

#include <algorithm>
#include <iomanip>
#include <sstream>
#include <vector>

namespace rampage {

namespace {

std::string formatBytes(const std::optional<std::uint64_t>& bytes) {
    if (!bytes.has_value()) {
        return "N/A";
    }
    const double mb = static_cast<double>(*bytes) / (1024.0 * 1024.0);
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1) << mb << " MB";
    return oss.str();
}

std::string formatCpu(const std::optional<double>& cpu) {
    if (!cpu.has_value()) {
        return "N/A";
    }
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1) << *cpu << "%";
    return oss.str();
}

std::string formatSystemRam(const SystemStats& stats) {
    if (!stats.totalPhysicalBytes.has_value() || !stats.availablePhysicalBytes.has_value()) {
        return "N/A";
    }
    const std::uint64_t used = *stats.totalPhysicalBytes - *stats.availablePhysicalBytes;
    const double usedGb = static_cast<double>(used) / (1024.0 * 1024.0 * 1024.0);
    const double totalGb = static_cast<double>(*stats.totalPhysicalBytes) / (1024.0 * 1024.0 * 1024.0);
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2) << usedGb << " / " << totalGb << " GB";
    if (stats.memoryLoadPercent.has_value()) {
        oss << " (" << *stats.memoryLoadPercent << "%)";
    }
    return oss.str();
}

} // namespace

void ConsoleView::render(const SystemSnapshot& snapshot, std::ostream& out, std::size_t maxRows) {
    const auto& s = snapshot.stats;
    out << "========================================================================\n";
    out << "RAMpage Core Engine | Snapshot #" << snapshot.sequence
        << " | Cores: " << s.logicalCoreCount
        << " | Processes: " << s.processCount << "\n";
    out << "System RAM: " << formatSystemRam(s)
        << " | CPU N/A: " << s.unavailableCpuCount
        << " | RAM N/A: " << s.unavailableMemoryCount << "\n";
    out << "------------------------------------------------------------------------\n";
    out << std::left
        << std::setw(8) << "PID"
        << std::setw(26) << "NAME"
        << std::setw(9) << "CPU"
        << std::setw(12) << "RAM"
        << "PROTECTION\n";
    out << "------------------------------------------------------------------------\n";

    std::vector<const ProcessInfo*> sorted;
    sorted.reserve(snapshot.processes.size());
    for (const auto& proc : snapshot.processes) {
        sorted.push_back(&proc);
    }

    // show busiest processes first, then by ram
    std::sort(sorted.begin(), sorted.end(), [](const ProcessInfo* a, const ProcessInfo* b) {
        const double cpuA = a->cpuPercent.value_or(-1.0);
        const double cpuB = b->cpuPercent.value_or(-1.0);
        if (cpuA != cpuB) {
            return cpuA > cpuB;
        }
        const std::uint64_t ramA = a->workingSetBytes.value_or(0);
        const std::uint64_t ramB = b->workingSetBytes.value_or(0);
        if (ramA != ramB) {
            return ramA > ramB;
        }
        return a->identity.pid < b->identity.pid;
    });

    const std::size_t count = std::min(sorted.size(), maxRows);
    for (std::size_t i = 0; i < count; ++i) {
        const ProcessInfo& p = *sorted[i];
        std::string displayName = p.name;
        if (displayName.size() > 24) {
            displayName = displayName.substr(0, 21) + "...";
        }
        out << std::left
            << std::setw(8) << p.identity.pid
            << std::setw(26) << displayName
            << std::setw(9) << formatCpu(p.cpuPercent)
            << std::setw(12) << formatBytes(p.workingSetBytes)
            << toString(p.protection);
        if (!p.protectionReason.empty()) {
            out << " (" << p.protectionReason << ")";
        }
        out << "\n";
    }

    out << "------------------------------------------------------------------------\n";
    out << "Destructive actions: DISABLED (read-only demo)\n";
    out << "========================================================================\n" << std::flush;
}

} // namespace rampage
