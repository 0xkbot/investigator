#pragma once

#include "common.h"
#include "runtime/exec.h"
#include <span>

namespace investigator {

struct FileEntry {
    std::string path;
    std::optional<std::uint64_t> size;
    std::optional<std::uint32_t> attributes;
    std::optional<UtcTime> created;
    std::optional<UtcTime> modified;
};
// Literal-path metadata only, including directories; confirmed absence is nullopt.
Result<std::optional<FileEntry>> query_file_entry(std::string_view path);

struct FileReadRange {
    std::uint64_t file_size;
    std::vector<std::byte> bytes;
};
inline constexpr std::uint32_t kFileReadMaxBytes = 1024;
// Caller validates byte_offset <= INT64_MAX and byte_count in [1, kFileReadMaxBytes].
// A missing file is nullopt; empty bytes means EOF. No handles survive this call.
Result<std::optional<FileReadRange>> read_file_range(std::string_view path, std::uint64_t byte_offset, std::uint32_t byte_count);

struct DirectoryListing {
    std::vector<FileEntry> entries;
    bool complete = true;
};
// Direct children, including hidden/system entries, sorted by name. A partial read retains entries;
// successful empty directory differs from a missing directory (nullopt) or failed open (no data).
// max_entries bounds retained non-dot children in native enumeration order, not a sorted prefix.
// One further child confirms truncation; a zero limit still distinguishes empty from partial.
Result<std::optional<DirectoryListing>> list_directory(std::string_view path, StopEvents stop = {}, std::optional<std::size_t> max_entries = std::nullopt);

struct AlternateStream { std::string name; std::uint64_t size; };
// complete distinguishes a finished empty enumeration from partial/failed stream reads.
Result<std::optional<std::vector<AlternateStream>>> list_alternate_streams(std::string_view path, bool* complete = nullptr);
struct ShortcutTarget {
    std::string path;
    std::optional<std::string> arguments; // Absent when unknown; present and empty when no arguments.
};
// Caller initializes COM. An invalid shortcut is nullopt; a known target survives unknown arguments.
Result<std::optional<ShortcutTarget>> read_shortcut(std::string_view path);

struct UsnEvent {
    std::optional<UtcTime> timestamp;
    std::uint64_t usn;
    std::string file_name;
    std::uint64_t parent_file_id;
    std::uint32_t reason_mask;
    bool is_directory;
};
struct UsnFileChange {
    std::uint64_t file_id;
    std::optional<std::string> current_path; // Uses current directory mappings only; deleted/historically resolved paths stay absent.
    std::vector<UsnEvent> events;
    std::uint64_t volume_serial = 0;
    std::uint64_t journal_id = 0;
    std::optional<std::string> last_parent_path; // Location hint from the latest USN; not necessarily its event-time location.
    bool parent_path_historical = false;
};
struct UsnChangeQuery {
    std::string path;
    bool recursive = false;
    std::optional<UtcTime> since; // Absent: all retained history.
    std::optional<UtcTime> until;
};
Result<std::optional<UtcTime>> query_usn_start(std::string_view volume, StopEvents stop = {});
struct UsnQueryCoverage {
    bool obtained = false;
    bool journal_complete = false;
    bool directories_complete = true;
    std::optional<UtcTime> earliest_available;
};
// Reads/indexes each volume once in this call only. coverage resets to queries.size() in input order,
// including unstarted/failed queries; at least one obtained scope permits partial aggregate data.
// Matches file identities, then returns their whole in-window chains, including renames out of scope.
Result<std::vector<UsnFileChange>> query_usn_changes_batch(std::span<const UsnChangeQuery> queries, StopEvents stop = {}, std::vector<UsnQueryCoverage>* coverage = nullptr);

struct FileSearchResult {
    std::vector<FileEntry> entries;
    bool truncated = false; // A further source window exists; independent of acquisition completeness.
    bool complete = true; // Requested source window decoding and indexed volume coverage.
};
inline constexpr std::uint32_t kEverythingReadyWaitSeconds = 60;
std::optional<std::string> start_everything();
// Path-sorted live query; offset/limit form a source window rather than a cached snapshot.
// scope_volume is supplied only when the caller can prove this query is restricted to that volume.
Result<FileSearchResult> search_files(std::string_view query, std::uint32_t limit, std::uint32_t offset = 0, StopEvents stop = {}, std::optional<std::string_view> scope_volume = std::nullopt);
void stop_everything();

struct PrefetchRecord {
    std::string path;
    std::string image_name;
    std::optional<UtcTime> last_run;
    std::optional<UtcTime> earliest_run{}; // Earliest retained timestamp, not necessarily the first execution.
    std::optional<std::uint32_t> run_count{};
};
// complete concerns directory identities only; malformed bodies retain their .pf source path.
Result<std::vector<PrefetchRecord>> query_prefetch(StopEvents stop = {}, bool* complete = nullptr);
struct BrowserDownload {
    std::string browser;
    std::string user_sid;
    std::string url;
    std::optional<std::string> target_path;
    std::optional<UtcTime> started_at;
    std::string target_source;
};
// Queries disposable main-file copies only; no WAL copy or transaction snapshot is promised.
// complete also covers user/profile/database enumeration; per-row optional fields may stay unknown.
Result<std::vector<BrowserDownload>> query_browser_downloads(StopEvents stop = {}, bool* complete = nullptr);

} // namespace investigator
