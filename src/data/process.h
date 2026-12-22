#pragma once

#include "common.h"
#include "runtime/exec.h"

#include <shared_mutex>
#include <map>
#include <initializer_list>

namespace investigator {

struct ProcessModule {
    std::string path;
    std::uint64_t base;
    std::uint64_t size;
    std::optional<std::uint32_t> image_timestamp;
    std::optional<bool> on_disk;
    std::optional<std::uint32_t> disk_timestamp;
    std::optional<UtcTime> disk_modified;
};
struct ProcessThread {
    std::uint32_t thread_id;
    std::uint64_t start_address; // Win32StartAddress from the extended thread record; zero means unknown.
};
struct HandleRecord { std::string type_name; std::string object_name; };
struct MemoryRegion {
    std::uint64_t base;
    std::uint64_t size;
    std::uint32_t protect; // Allocation-wide union of committed subregion permissions; not per-page RWX evidence.
    std::uint32_t type;
    std::optional<std::string> mapped_file;
};
struct NetworkEndpoint {
    std::string protocol;
    std::string local_address;
    std::uint16_t local_port;
    std::string remote_address;
    std::uint16_t remote_port;
    std::string state;
};
enum class ProcessBitness { X86, X64 };
std::string_view process_bitness_name(ProcessBitness value);
enum class ProcessPart { List, Basic, Threads, Modules, Memory, Handles, Endpoints };
// Scope belongs to the owner: a snapshot/query range or one ProcessRecord.
struct ProcessGaps : std::map<ProcessPart, Gap> {
    void merge(const ProcessGaps& other);
    Gap select(std::initializer_list<ProcessPart> parts) const;
    Gap all() const;
};
struct ProcessRecord {
    std::uint32_t pid;
    std::optional<std::uint32_t> parent_pid;
    std::optional<UtcTime> created_at;
    std::string name; // System enumeration name; missing names are filled from the image path during basic collection.
    std::optional<ProcessBitness> bitness;
    std::string image_path;
    std::string command_line;
    std::string user_sid;
    std::vector<ProcessModule> modules;
    bool module_ranges_complete = false; // Address coverage only; disk metadata/path failures do not erase ranges.
    std::vector<ProcessThread> threads;
    bool threads_complete = false;
    std::vector<MemoryRegion> regions;
    bool memory_ranges_complete = false;
    std::vector<HandleRecord> handles;
    bool handles_complete = false;
    std::vector<NetworkEndpoint> endpoints;
    bool endpoints_complete = false;
    std::optional<UtcTime> modules_read_at; // May predate snapshot time; a failed refresh retaining old facts keeps old time.
    std::optional<UtcTime> memory_read_at;
    std::optional<UtcTime> handles_read_at;
    bool protected_system_process = false; // Confirmed protected/secure under Windows; collection policy skips details. False is unconfirmed.
    ProcessGaps gaps;
};
struct ProcessSnapshot {
    UtcTime taken_at;
    std::vector<ProcessRecord> processes;
    ProcessGaps gaps;
    bool identities_complete = true;
    bool endpoints_complete = false;
};
// Collects outside the snapshot lock, then publishes once; stopping retains the previous snapshot.
// Partial identity enumeration retains unseen old processes instead of declaring them exited.
Result<void> refresh_snapshot(StopEvents stop = {});

// Owns a shared lock. The pointer and all references into it are valid only while this view lives;
// do not transfer it across threads or call refresh/detail-writing queries while holding it.
class SnapshotRead {
public:
    const ProcessSnapshot* get() const { return snapshot_; }
    SnapshotRead(SnapshotRead&&) = default;
    SnapshotRead& operator=(SnapshotRead&&) = default;
    SnapshotRead(const SnapshotRead&) = delete;
    SnapshotRead& operator=(const SnapshotRead&) = delete;
private:
    friend SnapshotRead read_snapshot();
    SnapshotRead(std::shared_lock<std::shared_mutex> lock, const ProcessSnapshot* snapshot)
        : lock_(std::move(lock)), snapshot_(snapshot) {}
    std::shared_lock<std::shared_mutex> lock_;
    const ProcessSnapshot* snapshot_ = nullptr;
};
SnapshotRead read_snapshot();

inline constexpr std::uint32_t kProcessDetailsTtlSeconds = 45;
struct ProcessQuery {
    std::optional<std::uint32_t> pid;
    std::optional<std::vector<std::uint32_t>> pids;
    std::optional<std::string> image_path;
    std::optional<std::string> module_path;
    bool modules = false;
    bool threads = false;
    bool memory = false;
    bool handles = false;
    bool endpoints = false;
};
struct ProcessQueryResult {
    std::optional<UtcTime> snapshot_at;
    bool identities_complete = true;
    bool endpoints_complete = false;
    std::vector<ProcessRecord> records;
    std::vector<ProcessRecord> unresolved_records; // Known candidates whose requested identity/filter could not be confirmed.
    ProcessGaps gaps;
};
// Unknown requested filter fields leave data absent; known mismatches have no gap.
Result<bool> match_process(const ProcessRecord& record,
    std::optional<std::string_view> image_path = {}, std::optional<std::string_view> name = {});
// Missing filters select the snapshot range; supplied filters combine with AND.
// Copies only requested/dependent detail groups. TTL applies independently to each group's observation;
// memory refresh also rereads modules because known module images are subtracted from regions.
// System calls run without the snapshot lock; writeback rechecks PID plus creation time.
Result<ProcessQueryResult> query_processes(const ProcessQuery& query = {}, StopEvents stop = {});

struct DriverPaths {
    std::vector<std::string> paths;
    bool complete = true;
};
// Preserve system path spelling; a failed path read leaves the other paths and complete=false.
Result<DriverPaths> query_driver_paths(StopEvents stop = {});
struct NeighborEntry { std::string family; std::string address; std::string mac; std::string state; };
Result<std::vector<NeighborEntry>> query_neighbors();
struct MemoryDump { std::string path; std::uint64_t bytes_written; };
inline constexpr std::uint64_t kMemoryDumpLimitBytes = 512ull * 1024 * 1024;
// Creates a distinct output file. An unreadable suffix retains the written prefix with a gap;
// open/write failure leaves data absent. Does not overwrite earlier dumps.
Result<MemoryDump> dump_memory(std::uint32_t pid, std::uint64_t base, std::uint64_t size);

} // namespace investigator
