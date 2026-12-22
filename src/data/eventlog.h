#pragma once

#include "common.h"
#include "runtime/exec.h"

namespace investigator {

// Reads only the oldest event's system timestamp. Failure leaves data absent;
// a confirmed empty channel has data with an empty inner optional.
Result<std::optional<UtcTime>> query_event_channel(std::string_view name);

struct EventField {
    std::optional<std::string> name; // Absent Name differs from a present empty Name attribute.
    std::string value; // Full decoded XML text; duplicate and unnamed fields retain source order.
    auto operator<=>(const EventField&) const = default;
};
struct EventRecord {
    std::string channel;
    std::uint64_t record_id;
    UtcTime time_created;
    std::string provider;
    std::uint32_t event_id;
    std::uint8_t level;
    std::optional<std::string> user_sid;
    std::vector<EventField> fields;
    bool event_data_complete = true; // Also true when EventData was confirmed absent; independent of record loss.
    std::optional<std::string> user_data_xml;
    bool user_data_complete = true; // Same distinction for the separately retained UserData XML.
    std::optional<std::string> keywords{};
    std::optional<std::uint8_t> version{};
};
inline constexpr std::uint32_t kEventQueryMax = 5000;
inline constexpr std::uint32_t kEventXmlMaxBytes = 4 * 1024 * 1024;
inline constexpr std::uint32_t kEventBatchSize = 64;
enum class EventQueryOrder { NewestFirst, OldestFirst };
struct EventQuery {
    std::string channel;
    std::string xpath;
    std::optional<std::uint64_t> record_id; // Overrides XPath and time filters when present.
    std::optional<UtcTime> start; // Inclusive, exact.
    std::optional<UtcTime> end; // Exclusive, exact.
    std::uint32_t limit;
    EventQueryOrder order = EventQueryOrder::NewestFirst;
};
struct EventQueryResult {
    std::vector<EventRecord> records;
    bool exhausted = false; // Only a normal end of enumeration; limits/stops are not exhaustion.
    bool records_complete = true; // No entire event was lost to render/required-field failure.
};
// Ordered as requested; returns partial records on mid-read failure with the affected scope in gap.
// A missing channel is failure; an existing channel with no matching record is a successful empty result.
Result<EventQueryResult> query_events(const EventQuery& query, StopEvents stop = {});
struct EventScanResult {
    bool exhausted = false;
    bool records_complete = true;
};
// Ignore query.limit; visit borrows one record only for the callback and may return false to stop.
// Callback exceptions propagate after releasing every event handle; false leaves exhausted=false.
Result<EventScanResult> scan_events(const EventQuery& query,
    const std::function<bool(const EventRecord&)>& visit, StopEvents stop = {});
// Startup-only, before host modifications; exports nonempty channels and continues past failed channels.
Result<std::vector<std::string>> export_channels();

} // namespace investigator
