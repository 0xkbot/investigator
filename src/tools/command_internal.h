#pragma once

#include "tools/command.h"
#include <functional>

namespace investigator {
struct CommandTextSummary {
    std::string activity_key;
    std::string library_class, library_hash;
};
struct CommandObservation {
    CommandRecord record; // Identity and final completeness; text is empty after summarizing.
    CommandTextSummary text;
};
struct CommandActivityScan {
    std::optional<UtcTime> first_seen; // Channel observation boundary; absent metadata is never filled from a type match.
    bool frequency_complete = true;
};
class CommandDigests {
    ULONG_PTR provider_ = 0;
public:
    CommandDigests();
    ~CommandDigests();
    CommandDigests(const CommandDigests&) = delete;
    CommandDigests& operator=(const CommandDigests&) = delete;
    std::string digest(std::string_view text) const;
};
// Streams one retained source before until without a lower bound; callbacks borrow only for this call.
// summarize observes available text once; visit receives final identity/completeness with no body.
Result<CommandActivityScan> scan_command_activity(std::string_view source, UtcTime until,
    const std::function<CommandTextSummary(const CommandRecord&)>& summarize,
    const std::function<void(CommandObservation&&)>& visit, StopEvents stop = {});

// Domain-private complete standard-library recognition; changes priority, not membership.
std::vector<bool> recognize_library_records(std::span<const CommandRecord* const> records, StopEvents stop = {});
} // namespace investigator
