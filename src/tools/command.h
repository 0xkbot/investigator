#pragma once

#include "tools/tools.h"
#include "runtime/exec.h"
#include <array>
#include <span>
#include <utility>

namespace investigator {

struct CommandRecord {
    std::string source;
    // Event/last-fragment observation, or PSReadLine file mtime; never infer per-line execution time.
    std::optional<UtcTime> time;
    std::string text;
    std::optional<std::string> user;
    std::vector<std::uint64_t> record_ids;
    std::optional<std::string> script_block_id;
    std::optional<std::string> history_path;
    std::optional<std::uint32_t> history_line;
    bool command_line_recorded = true;
    bool script_block_complete = true;
    std::vector<std::pair<std::string, std::string>> event_context{};
    std::optional<std::string> process_id{};
    bool text_complete = true;
};
struct CommandSourceCoverage {
    std::string source;
    bool obtained = false, collection_complete = false, reconstruction_complete = true;
    std::optional<bool> profile_scope_complete;
};
struct CommandHistory {
    std::vector<CommandRecord> records;
    std::vector<CommandSourceCoverage> sources;
};
Result<CommandHistory> collect_command_history(std::optional<UtcTime> since,
    std::optional<std::string> script_block_id = std::nullopt, std::span<const std::string> sources = {}, StopEvents stop = {}, std::optional<UtcTime> until = std::nullopt);

inline constexpr std::size_t kCommandPreviewBytes = 1024;
inline constexpr std::size_t kActivitySampleLimit = 3;
struct CommandActivitySample {
    CommandRecord record; // Bounded preview only; identity belongs to the captured source.
    std::size_t records = 0;
    std::string activity_key; // Computed from the complete text and source context, not the preview.
};
struct CommandActivityHour {
    UtcTime start{}, end{};
    std::string user;
    std::size_t records = 0;
    std::vector<CommandActivitySample> samples;
};
struct CommandSourceActivity {
    bool obtained = false, frequency_complete = false;
    std::optional<UtcTime> first_seen; // Earliest retained channel time, corrected only when a known boundary moves earlier.
    std::string filter_note;
    std::vector<CommandActivityHour> hours;
};
// Fixed 4688/4104 source order; streams retained history before until without a lower time bound.
std::array<CommandSourceActivity, 2> collect_command_activity(UtcTime until, StopEvents stop = {});
inline constexpr std::uint32_t kScriptBlockDisplayLimit = 8000;
struct CommandActivity {
    // Borrowed records, ordered by time and source identity; keep their storage stable while using the group.
    std::vector<const CommandRecord*> records;
};
// Borrows stable source storage; incomplete text or unknown users remain individual.
std::vector<CommandActivity> group_command_activities(std::span<const CommandRecord* const> records);
ToolExecution query_commands(ToolInvocation& invocation);
extern const Tool command_query_tool;

} // namespace investigator
