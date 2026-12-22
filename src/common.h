#pragma once

#include <winsock2.h>
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace investigator {

using UtcTicks = std::chrono::duration<std::int64_t, std::ratio<1, 10'000'000>>;
using UtcTime = std::chrono::sys_time<UtcTicks>;
UtcTime now_utc();
// Display in the investigated host's local zone, without a zone suffix.
std::string format_time(UtcTime time);
std::string format_time_precise(UtcTime time);
// Exact host-local query argument; use an ISO offset when the local time is ambiguous.
std::string format_time_argument(UtcTime time);
std::string format_time_compact(UtcTime time);
std::string format_time_directory(UtcTime time);
// ISO 8601; absent offset means host-local time. Invalid or ambiguous local times fail.
std::optional<UtcTime> parse_time(std::string_view text);

// Missing requested facts; API diagnostics belong in the system log.
struct Gap : std::set<std::string> {
    using std::set<std::string>::set;
    // Copy and deduplicate; unlike set::merge, this never drains the source.
    void merge(const Gap& other) {
        std::set<std::string>::insert(other.begin(), other.end());
    }
};
template <class T> struct Result {
    std::optional<T> data; // Missing: not obtained; an engaged empty collection: obtained, no entries.
    Gap gap; // Domain completeness is carried by T, not inferred from this set.
};
template <> struct Result<void> {
    bool succeeded = false;
    Gap gap;
};

std::string win32_failure(std::uint32_t error);
std::string nt_failure(std::uint32_t status);
std::string hresult_failure(std::uint32_t result);

enum class ToolStatus { Ok, Limited, Failed };
struct ToolExecution {
    ToolStatus status;
    std::string details; // Request-relevant feedback; the dispatcher fences it separately.
    std::string content; // One business window; ignored for Failed.
    bool has_more = false; // Captured continuation, independent of acquisition completeness.
};

using TaskId = std::uint32_t;
enum class TaskPhase { Investigation, Disposal };
enum class TaskStatus { Running, AwaitingUser, Completed, Failed, Cancel };
const char* task_status_name(TaskStatus status);

// Owns CloseHandle resources with nullptr as the invalid value; normalize INVALID_HANDLE_VALUE first.
struct HandleCloser { void operator()(void* handle) const noexcept; };
using UniqueHandle = std::unique_ptr<void, HandleCloser>;

// Preserve lone UTF-16 surrogates as visible escapes; not a reversible identity encoding.
std::string to_utf8(std::wstring_view text);
// Requires valid UTF-8; does not interpret visible escapes.
std::wstring to_utf16(std::string_view text);
// For display/serialization: replace invalid bytes; source owners retain original evidence.
std::string to_valid_utf8(std::string_view bytes);
// Requires valid UTF-8; never split a multibyte character at max_bytes.
std::size_t utf8_prefix_size(std::string_view text, std::size_t max_bytes);
bool equals_ignore_case(std::wstring_view left, std::wstring_view right);
bool starts_with_ignore_case(std::wstring_view text, std::wstring_view prefix);
std::wstring fold_case(std::wstring_view text);

struct SystemFunctions {
    LONG (NTAPI* query_system_information)(ULONG, PVOID, ULONG, PULONG) = nullptr;
    LONG (NTAPI* query_information_process)(HANDLE, ULONG, PVOID, ULONG, PULONG) = nullptr;
    LONG (NTAPI* query_virtual_memory)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T) = nullptr;
    LONG (NTAPI* query_object)(HANDLE, ULONG, PVOID, ULONG, PULONG) = nullptr;
    LONG (NTAPI* read_virtual_memory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T) = nullptr;
    LONG (NTAPI* get_version)(OSVERSIONINFOW*) = nullptr;
    LONG (NTAPI* decompress_buffer_ex)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, PVOID) = nullptr;
    LONG (NTAPI* get_compression_workspace_size)(USHORT, PULONG, PULONG) = nullptr;
};

struct PlatformState {
    HMODULE ntdll_module = nullptr; // Borrowed from the loader; never FreeLibrary.
    SystemFunctions system{}; // Bound once during startup, then read-only across tasks.
};
extern PlatformState g_platform;
bool bind_system_functions();

// Inner nullopt: unresolved non-system variables; outer absence: expansion failed.
Result<std::optional<std::wstring>> expand_system_variables(const std::wstring& raw);
struct SplitCommandLine {
    std::wstring executable;
    std::wstring arguments;
};
// Text-only split; does not search the filesystem or prove which executable Windows launched.
SplitCommandLine split_command_line(const std::wstring& command_line);
bool path_under(std::wstring_view path, std::wstring_view directory, bool direct_only);
bool path_in_windows(std::string_view path);
struct DevicePathMappings {
    bool initialized = false;
    std::vector<std::pair<std::wstring, std::wstring>> prefixes;
};
// mappings is caller-owned for one batch; no filesystem/link resolution or cross-query cache.
// Relative/unmappable paths return nullopt; callers retain the original evidence identity.
std::optional<std::wstring> device_path_to_dos(std::wstring_view path, DevicePathMappings* mappings = nullptr);
bool is_loopback_address(const std::wstring& address);
bool is_private_or_loopback(const std::wstring& address);
// Caller passes a SID already validated at its source boundary.
std::optional<std::wstring> sid_to_string(PSID sid);

} // namespace investigator
