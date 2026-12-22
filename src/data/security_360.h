#pragma once

#include "common.h"
#include "runtime/exec.h"
#include <filesystem>

namespace investigator {

struct Safe360DefenseRecord {
    UtcTime time; // Source Unix seconds, not a reconstructed first/last occurrence.
    std::string action, operation, detail;
    std::uint32_t occurrences;
};

struct Safe360DetectionRecord {
    UtcTime scan_started_at; // The scan header's local time, not a per-object detection time.
    std::string target, md5, threat, action, result;
};

// Source order; visit borrows each record only during the callback. Callback exceptions propagate.
// succeeded means the captured file range was completely read and parsed; partial facts survive failure.
Result<void> read_safe360_defense(const std::filesystem::path& path, const std::function<void(const Safe360DefenseRecord&)>& visit, StopEvents stop = {});
Result<void> read_safe360_scan_log(const std::filesystem::path& path, const std::function<void(const Safe360DetectionRecord&)>& visit, StopEvents stop = {});

} // namespace investigator
