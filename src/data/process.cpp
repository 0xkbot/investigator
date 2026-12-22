#include "data/process.h"

#include "runtime/exec.h"
#include "runtime/startup.h"
#include "store.h"
#include "win32_internal.h"

#include <winternl.h>
#include <ws2ipdef.h>
#include <netioapi.h>
#include <iphlpapi.h>
#include <psapi.h>
#include <sddl.h>
#include <ws2tcpip.h>

#include <filesystem>
#include <algorithm>
#include <map>
#include <fstream>
#include <format>
#include <set>
#include <cerrno>
#include <system_error>
#include <cstring>
#include <span>

namespace investigator {
namespace {

struct ProcessState {
    std::shared_mutex snapshot_mutex;
    std::optional<ProcessSnapshot> snapshot;
} g_process;

// Windows 10+ x64 common process prefix; the SDK reserves creation/parent fields.
struct SystemProcessPrefix {
    ULONG next_entry_offset;
    ULONG thread_count;
    ULONGLONG private_working_set;
    ULONG hard_fault_count;
    ULONG thread_high_watermark;
    ULONGLONG cycle_time;
    LARGE_INTEGER created_at;
    LARGE_INTEGER user_time;
    LARGE_INTEGER kernel_time;
    UNICODE_STRING image_name;
    KPRIORITY base_priority;
    HANDLE pid;
    HANDLE parent_pid;
};
static_assert(sizeof(SystemProcessPrefix) == 96);
static_assert(offsetof(SystemProcessPrefix, created_at) == 32);
static_assert(offsetof(SystemProcessPrefix, image_name) == offsetof(SYSTEM_PROCESS_INFORMATION, ImageName));
static_assert(offsetof(SystemProcessPrefix, pid) == offsetof(SYSTEM_PROCESS_INFORMATION, UniqueProcessId));
static_assert(sizeof(SystemProcessPrefix) <= sizeof(SYSTEM_PROCESS_INFORMATION));

// User-mode layout of the WDK's PROCESS_EXTENDED_BASIC_INFORMATION.
struct ProcessExtendedBasicInformation {
    SIZE_T size;
    PROCESS_BASIC_INFORMATION basic;
    ULONG flags;
};
static_assert(sizeof(ProcessExtendedBasicInformation) == 64);
static_assert(offsetof(ProcessExtendedBasicInformation, flags) == 56);

constexpr ULONG kSystemExtendedProcessInformation = 57;
struct SystemExtendedThreadInformation {
    SYSTEM_THREAD_INFORMATION basic;
    void* reserved_stack[2];
    void* win32_start_address;
    void* reserved_teb;
    ULONG_PTR reserved[3];
};
static_assert(sizeof(SYSTEM_THREAD_INFORMATION) == 0x50);
static_assert(sizeof(SystemExtendedThreadInformation) == 0x88);
static_assert(offsetof(SystemExtendedThreadInformation, win32_start_address) == 0x60);

struct SystemHandleEntry {
    void* object;
    ULONG_PTR pid;
    ULONG_PTR value;
    ULONG access;
    USHORT backtrace_index;
    USHORT type_index;
    ULONG attributes;
    ULONG reserved;
};

std::optional<std::vector<SystemHandleEntry>> system_handles(StopEvents stop) {
    std::vector<std::byte> buffer(1024 * 1024);
    ULONG needed = 0;
    NTSTATUS status = 0;
    for (;;) {
        if (stop.requested()) return std::nullopt;
        status = g_platform.system.query_system_information(64, buffer.data(),
            static_cast<ULONG>(buffer.size()), &needed);
        if (status >= 0) break;
        if ((static_cast<std::uint32_t>(status) != 0xC0000004 &&
            static_cast<std::uint32_t>(status) != 0xC0000023) || buffer.size() >= 256 * 1024 * 1024) {
            return std::nullopt;
        }
        if (needed > 256 * 1024 * 1024) return std::nullopt;
        buffer.resize(std::max<std::size_t>(needed, buffer.size() * 2));
    }
    constexpr std::size_t header_size = 2 * sizeof(ULONG_PTR);
    if (buffer.size() < header_size) return std::nullopt;
    ULONG_PTR count = 0;
    std::memcpy(&count, buffer.data(), sizeof(count));
    if (count > (buffer.size() - header_size) / sizeof(SystemHandleEntry)) return std::nullopt;
    if (stop.requested()) return std::nullopt;
    std::vector<SystemHandleEntry> entries(count);
    std::memcpy(entries.data(), buffer.data() + header_size, entries.size() * sizeof(SystemHandleEntry));
    std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) { return a.pid < b.pid; });
    return entries;
}

using HandleTypes = std::map<USHORT, std::wstring>;

struct ObjectTypeInfo {
    UNICODE_STRING name;
    ULONG counts_and_attributes[13];
    GENERIC_MAPPING mapping;
    ULONG valid_access;
    BOOLEAN security_required;
    BOOLEAN maintain_count;
    UCHAR index;
    CHAR reserved;
    ULONG pool_type;
    ULONG paged_charge;
    ULONG nonpaged_charge;
};
static_assert(sizeof(ObjectTypeInfo) == 104);
static_assert(offsetof(ObjectTypeInfo, index) == 90);

HandleTypes handle_types(StopEvents stop) {
    std::vector<std::byte> buffer(65536);
    ULONG needed = 0;
    for (;;) {
        if (stop.requested()) return {};
        const auto status = g_platform.system.query_object(nullptr, 3, buffer.data(),
            static_cast<ULONG>(buffer.size()), &needed);
        if (status >= 0) break;
        if ((static_cast<std::uint32_t>(status) != 0xC0000004 &&
            static_cast<std::uint32_t>(status) != 0xC0000023) ||
            needed > 1024 * 1024 || buffer.size() >= 1024 * 1024) return {};
        buffer.resize(std::max<std::size_t>(needed, buffer.size() * 2));
    }
    if (needed < sizeof(ULONG) || needed > buffer.size()) return {};
    ULONG count = 0;
    std::memcpy(&count, buffer.data(), sizeof(count));
    HandleTypes result;
    std::size_t offset = sizeof(void*);
    for (ULONG i = 0; i < count; ++i) {
        if (stop.requested()) break;
        if (offset > needed || sizeof(ObjectTypeInfo) > needed - offset) break;
        ObjectTypeInfo type{};
        std::memcpy(&type, buffer.data() + offset, sizeof(type));
        const auto pointer = reinterpret_cast<std::uintptr_t>(type.name.Buffer);
        const auto start = reinterpret_cast<std::uintptr_t>(buffer.data());
        if (!type.name.Buffer || type.name.Length % sizeof(wchar_t) ||
            type.name.Length > type.name.MaximumLength || pointer < start ||
            pointer > start + needed || type.name.Length > start + needed - pointer ||
            type.name.MaximumLength > needed - offset - sizeof(type)) break;
        if (type.name.Length && type.index)
            result.emplace(type.index, std::wstring(type.name.Buffer, type.name.Length / sizeof(wchar_t)));
        offset += sizeof(type) + type.name.MaximumLength;
        offset = (offset + sizeof(void*) - 1) & ~(sizeof(void*) - 1);
    }
    return result;
}

std::optional<std::wstring> driver_handle_name(HANDLE driver, const SystemHandleEntry& entry,
    bool file, std::span<wchar_t> output) {
    struct Request {
        ULONG pid;
        ULONG padding;
        void* object;
        ULONG file_object;
        ULONG padding2;
        HANDLE value;
    } request{static_cast<ULONG>(entry.pid), 0, entry.object, file ? 1u : 0u, 0,
        reinterpret_cast<HANDLE>(entry.value)};
    static_assert(sizeof(Request) == 32);
    static_assert(offsetof(Request, value) == 24);
    DWORD received = 0;
    if (!entry.object || !DeviceIoControl(driver, 0x83350048, &request, sizeof(request),
        output.data(), static_cast<DWORD>(output.size_bytes()), &received, nullptr) ||
        received < sizeof(DWORD) + sizeof(wchar_t) || received > output.size_bytes() ||
        (received - sizeof(DWORD)) % sizeof(wchar_t)) return std::nullopt;
    const auto name = output.subspan(sizeof(DWORD) / sizeof(wchar_t),
        (received - sizeof(DWORD)) / sizeof(wchar_t));
    const auto end = std::ranges::find(name, L'\0');
    if (end == name.end()) return std::nullopt;
    return std::wstring(name.begin(), end);
}

void read_handles(ProcessRecord& record, const std::vector<SystemHandleEntry>& entries, const HandleTypes& types,
    DevicePathMappings& mappings, StopEvents stop) {
    auto& gap = record.gaps[ProcessPart::Handles];
    const auto driver = handle_query_driver();
    if (!driver || types.empty()) {
        gap.insert(std::format("PID {} named handle targets were not read because the query device or object types were unavailable.", record.pid));
        return;
    }
    record.handles_complete = true;
    std::vector<wchar_t> output(32768);
    auto first = std::lower_bound(entries.begin(), entries.end(), record.pid,
        [](const SystemHandleEntry& entry, std::uint32_t pid) { return entry.pid < pid; });
    for (auto it = first; it != entries.end() && it->pid == record.pid; ++it) {
        if (stop.requested()) {
            record.handles_complete = false;
            gap.insert(std::format("PID {} named handle targets were not fully read because collection was stopped.", record.pid));
            break;
        }
        const auto type = types.find(it->type_index);
        if (type == types.end()) {
            record.handles_complete = false;
            gap.insert(std::format("PID {} named handle targets were not fully read because some object types were unavailable.", record.pid));
            continue;
        }
        const auto& name = type->second;
        const auto object = driver_handle_name(driver, *it, name == L"File", output);
        if (!object) {
            record.handles_complete = false;
            gap.insert(std::format("PID {} named handle targets were not fully read because some name queries failed.", record.pid));
            continue;
        }
        if (object->empty()) continue;
        const auto dos = device_path_to_dos(*object, &mappings);
        record.handles.push_back({to_utf8(name), to_utf8(dos ? *dos : *object)});
    }
    std::sort(record.handles.begin(), record.handles.end(), [](const auto& a, const auto& b) {
        if (a.type_name != b.type_name) return a.type_name < b.type_name;
        return a.object_name < b.object_name;
    });
}

std::optional<UtcTime> ticks_to_utc(LONGLONG ticks) {
    if (ticks <= 0) return std::nullopt;
    return filetime_to_utc(FILETIME{static_cast<DWORD>(ticks),
        static_cast<DWORD>(static_cast<std::uint64_t>(ticks) >> 32)});
}

std::string address_text(ADDRESS_FAMILY family, const void* address) {
    wchar_t buffer[INET6_ADDRSTRLEN]{};
    return InetNtopW(family, const_cast<void*>(address), buffer, INET6_ADDRSTRLEN) ? to_utf8(buffer) : "";
}

bool same_process(const ProcessRecord& a, const ProcessRecord& b) {
    return a.pid == b.pid && a.created_at && b.created_at && a.created_at == b.created_at;
}

bool verify_process_identity(HANDLE process, ProcessRecord& record, Gap& gap) {
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) {
        const auto failure = GetLastError();
        log_failure(std::format("GetProcessTimes PID {}", record.pid), win32_failure(failure));
        gap.emplace(std::format("PID {} facts were not read because its process identity could not be verified: {}.", record.pid, win32_failure(failure)));
        return false;
    }
    const auto actual = filetime_to_utc(created);
    if (!actual || (record.created_at && record.created_at != actual)) {
        log_failure(std::format("verifying process identity PID {}", record.pid),
            std::format("expected creation {}, opened creation {}",
                record.created_at ? format_time_precise(*record.created_at) : "unknown",
                actual ? format_time_precise(*actual) : "unavailable"));
        gap.emplace(std::format("PID {} facts were not read because its current identity did not match the recorded process.", record.pid));
        return false;
    }
    record.created_at = actual;
    return true;
}

template <class Records>
auto find_pid(Records& records, std::uint32_t pid) {
    auto found = std::lower_bound(records.begin(), records.end(), pid,
        [](const ProcessRecord& record, std::uint32_t key) { return record.pid < key; });
    return found != records.end() && found->pid == pid ? found : records.end();
}

void basic_details(ProcessRecord& record, Gap& gap) {
    HANDLE raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, record.pid);
    if (!raw) raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, record.pid);
    if (!raw) {
        const auto failure = GetLastError();
        if (failure != ERROR_ACCESS_DENIED && !(record.pid == 0 && failure == ERROR_INVALID_PARAMETER))
            log_failure(std::format("OpenProcess(basic information) PID {}", record.pid), win32_failure(failure));
        gap.emplace(std::format("PID {} bitness, image path, command line and token user were not read because the process could not be opened: {}.", record.pid, win32_failure(failure)));
        return;
    }
    UniqueHandle process(raw);
    if (!verify_process_identity(process.get(), record, gap)) return;
    std::wstring path(32768, L'\0');
    DWORD length = static_cast<DWORD>(path.size());
    if (QueryFullProcessImageNameW(process.get(), 0, path.data(), &length)) {
        path.resize(length);
        record.image_path = to_utf8(path);
        if (record.name.empty()) record.name = to_utf8(std::filesystem::path(path).filename().wstring());
    } else {
        const auto failure = GetLastError();
        if (failure != ERROR_ACCESS_DENIED)
            log_failure(std::format("QueryFullProcessImageNameW PID {}", record.pid), win32_failure(failure));
        gap.emplace(std::format("PID {} image path was not read because the process query failed: {}.", record.pid, win32_failure(failure)));
    }
    if (path_in_windows(record.image_path)) {
        PROCESS_PROTECTION_LEVEL_INFORMATION protection{};
        if (GetProcessInformation(process.get(), ProcessProtectionLevelInfo, &protection, sizeof(protection))) {
            record.protected_system_process = protection.ProtectionLevel != PROTECTION_LEVEL_NONE;
        } else {
            const auto failure = GetLastError();
            if (failure != ERROR_ACCESS_DENIED)
                log_failure(std::format("GetProcessInformation(ProcessProtectionLevelInfo) PID {}", record.pid), win32_failure(failure));
        }
        ProcessExtendedBasicInformation extended{};
        extended.size = sizeof(extended);
        const auto status = g_platform.system.query_information_process(process.get(), 0, &extended, sizeof(extended), nullptr);
        if (status >= 0) {
            constexpr ULONG kIsSecureProcess = 1u << 7;
            record.protected_system_process |= (extended.flags & kIsSecureProcess) != 0;
        } else if (static_cast<std::uint32_t>(status) != 0xC0000022) {
            log_failure(std::format("NtQueryInformationProcess(ExtendedBasicInformation) PID {}", record.pid),
                nt_failure(static_cast<std::uint32_t>(status)));
        }
        if (record.protected_system_process) return;
    }
    USHORT process_machine = IMAGE_FILE_MACHINE_UNKNOWN, native_machine = IMAGE_FILE_MACHINE_UNKNOWN;
    if (IsWow64Process2(process.get(), &process_machine, &native_machine)) {
        const auto machine = process_machine == IMAGE_FILE_MACHINE_UNKNOWN ? native_machine : process_machine;
        if (machine == IMAGE_FILE_MACHINE_I386) record.bitness = ProcessBitness::X86;
        else if (machine == IMAGE_FILE_MACHINE_AMD64) record.bitness = ProcessBitness::X64;
    } else {
        const auto failure = GetLastError();
        log_failure(std::format("IsWow64Process2 PID {}", record.pid), win32_failure(failure));
    }
    std::vector<std::byte> command(4096);
    ULONG needed = 0;
    NTSTATUS status = 0;
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        status = g_platform.system.query_information_process(process.get(), 60, command.data(),
            static_cast<ULONG>(command.size()), &needed);
        if (status >= 0) break;
        if (static_cast<std::uint32_t>(status) != 0xC0000004 &&
            static_cast<std::uint32_t>(status) != 0xC0000023) break;
        command.resize(std::max<std::size_t>(needed, command.size() * 2));
    }
    if (status >= 0 && command.size() >= sizeof(UNICODE_STRING)) {
        const auto* line = reinterpret_cast<const UNICODE_STRING*>(command.data());
        const auto begin = reinterpret_cast<std::uintptr_t>(line->Buffer);
        const auto buffer_start = reinterpret_cast<std::uintptr_t>(command.data());
        if (line->Length % sizeof(wchar_t) == 0 && begin >= buffer_start + sizeof(UNICODE_STRING) &&
            begin <= buffer_start + command.size() && line->Length <= buffer_start + command.size() - begin)
            record.command_line = to_utf8(std::wstring_view(line->Buffer, line->Length / sizeof(wchar_t)));
        else {
            log_failure(std::format("NtQueryInformationProcess(CommandLine) PID {}", record.pid),
                std::format("invalid UNICODE_STRING buffer: length {}, buffer bytes {}", line->Length, command.size()));
            gap.insert(std::format("PID {} command line was not read because its returned buffer was invalid.", record.pid));
        }
    } else {
        log_failure(std::format("NtQueryInformationProcess(CommandLine) PID {}", record.pid),
            status < 0 ? nt_failure(static_cast<std::uint32_t>(status)) : "returned buffer was too small");
        gap.emplace(std::format("PID {} command line was not read because {}.", record.pid,
            status < 0 ? nt_failure(static_cast<std::uint32_t>(status)) : "the returned buffer was too small"));
    }
    HANDLE token_raw = nullptr;
    if (OpenProcessToken(process.get(), TOKEN_QUERY, &token_raw)) {
        UniqueHandle token(token_raw);
        DWORD size = 0;
        (void)GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
        std::vector<std::byte> buffer(size);
        if (size && GetTokenInformation(token.get(), TokenUser, buffer.data(), size, &size)) {
            const auto* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
            if (auto sid = sid_to_string(user->User.Sid)) record.user_sid = to_utf8(*sid);
        } else {
            const auto failure = GetLastError();
            log_failure(std::format("GetTokenInformation(TokenUser) PID {}", record.pid), win32_failure(failure));
            gap.emplace(std::format("PID {} token user was not read because token querying failed: {}.", record.pid, win32_failure(failure)));
        }
    } else {
        const auto failure = GetLastError();
        log_failure(std::format("OpenProcessToken PID {}", record.pid), win32_failure(failure));
        gap.emplace(std::format("PID {} token user was not read because the token could not be opened: {}.", record.pid, win32_failure(failure)));
    }
}

std::string tcp_state_name(DWORD state) {
    switch (state) {
    case MIB_TCP_STATE_CLOSED: return "CLOSED";
    case MIB_TCP_STATE_LISTEN: return "LISTEN";
    case MIB_TCP_STATE_SYN_SENT: return "SYN_SENT";
    case MIB_TCP_STATE_SYN_RCVD: return "SYN_RCVD";
    case MIB_TCP_STATE_ESTAB: return "ESTABLISHED";
    case MIB_TCP_STATE_FIN_WAIT1: return "FIN_WAIT1";
    case MIB_TCP_STATE_FIN_WAIT2: return "FIN_WAIT2";
    case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
    case MIB_TCP_STATE_CLOSING: return "CLOSING";
    case MIB_TCP_STATE_LAST_ACK: return "LAST_ACK";
    case MIB_TCP_STATE_TIME_WAIT: return "TIME_WAIT";
    case MIB_TCP_STATE_DELETE_TCB: return "DELETE_TCB";
    default: return std::to_string(state);
    }
}

std::set<std::string> add_network(std::vector<ProcessRecord>& processes, Gap& gap) {
    std::set<std::string> failed;
    std::map<DWORD, ProcessRecord*> by_pid;
    for (auto& record : processes) by_pid[record.pid] = &record;
    for (int family : {AF_INET, AF_INET6}) {
        DWORD bytes = 0;
        (void)GetExtendedTcpTable(nullptr, &bytes, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0);
        std::vector<std::byte> tcp(bytes);
        DWORD status = NO_ERROR;
        for (;;) {
            status = GetExtendedTcpTable(tcp.data(), &bytes, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0);
            if (status != ERROR_INSUFFICIENT_BUFFER) break;
            tcp.resize(bytes);
        }
        if (status == NO_ERROR) {
            if (family == AF_INET) {
                const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(tcp.data());
                for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                    const auto& row = table->table[i];
                    if (auto found = by_pid.find(row.dwOwningPid); found != by_pid.end()) {
                        found->second->endpoints.push_back({"tcp", address_text(AF_INET, &row.dwLocalAddr),
                            ntohs(static_cast<u_short>(row.dwLocalPort)),
                            row.dwState == MIB_TCP_STATE_LISTEN ? "*" : address_text(AF_INET, &row.dwRemoteAddr),
                            ntohs(static_cast<u_short>(row.dwRemotePort)), tcp_state_name(row.dwState)});
                    }
                }
            } else {
                const auto* table = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(tcp.data());
                for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                    const auto& row = table->table[i];
                    if (auto found = by_pid.find(row.dwOwningPid); found != by_pid.end())
                        found->second->endpoints.push_back({"tcp6", address_text(AF_INET6, row.ucLocalAddr),
                            ntohs(static_cast<u_short>(row.dwLocalPort)),
                            row.dwState == MIB_TCP_STATE_LISTEN ? "*" : address_text(AF_INET6, row.ucRemoteAddr),
                            ntohs(static_cast<u_short>(row.dwRemotePort)),
                            tcp_state_name(row.dwState)});
                }
            }
        } else {
            const std::string protocol = family == AF_INET ? "tcp" : "tcp6";
            failed.insert(protocol);
            log_failure(std::format("GetExtendedTcpTable family {}", family), win32_failure(status));
            gap.emplace(std::format("Current {} endpoints were not read; prior endpoints for unchanged processes were retained.", protocol));
        }
        bytes = 0;
        (void)GetExtendedUdpTable(nullptr, &bytes, FALSE, family, UDP_TABLE_OWNER_PID, 0);
        std::vector<std::byte> udp(bytes);
        for (;;) {
            status = GetExtendedUdpTable(udp.data(), &bytes, FALSE, family, UDP_TABLE_OWNER_PID, 0);
            if (status != ERROR_INSUFFICIENT_BUFFER) break;
            udp.resize(bytes);
        }
        if (status == NO_ERROR) {
            if (family == AF_INET) {
                const auto* table = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(udp.data());
                for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                    const auto& row = table->table[i];
                    if (auto found = by_pid.find(row.dwOwningPid); found != by_pid.end())
                        found->second->endpoints.push_back({"udp", address_text(AF_INET, &row.dwLocalAddr),
                            ntohs(static_cast<u_short>(row.dwLocalPort)), "*", 0, "LISTEN"});
                }
            } else {
                const auto* table = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID*>(udp.data());
                for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                    const auto& row = table->table[i];
                    if (auto found = by_pid.find(row.dwOwningPid); found != by_pid.end())
                        found->second->endpoints.push_back({"udp6", address_text(AF_INET6, row.ucLocalAddr),
                            ntohs(static_cast<u_short>(row.dwLocalPort)), "*", 0, "LISTEN"});
                }
            }
        } else {
            const std::string protocol = family == AF_INET ? "udp" : "udp6";
            failed.insert(protocol);
            log_failure(std::format("GetExtendedUdpTable family {}", family), win32_failure(status));
            gap.emplace(std::format("Current {} endpoints were not read; prior endpoints for unchanged processes were retained.", protocol));
        }
    }
    return failed;
}

void read_modules(HANDLE process, ProcessRecord& record, Gap& gap, DevicePathMappings& mappings, StopEvents stop) {
    const auto stopped = [&] {
        if (!stop.requested()) return false;
        gap.insert(std::format("PID {} modules were not fully read because collection was stopped.", record.pid));
        return true;
    };
    std::vector<HMODULE> modules(256);
    DWORD needed = 0;
    for (;;) {
        if (stopped()) return;
        const auto bytes = static_cast<DWORD>(modules.size() * sizeof(HMODULE));
        if (!EnumProcessModulesEx(process, modules.data(), bytes, &needed, LIST_MODULES_ALL)) {
            const auto failure = GetLastError();
            log_failure(std::format("EnumProcessModulesEx PID {}", record.pid), win32_failure(failure));
            gap.emplace(std::format("PID {} modules were not read because module enumeration failed: {}.", record.pid, win32_failure(failure)));
            return;
        }
        if (needed % sizeof(HMODULE)) {
            gap.insert(std::format("PID {} module ranges were not read because enumeration returned an invalid length.", record.pid));
            return;
        }
        if (needed <= bytes) break;
        modules.resize((static_cast<std::size_t>(needed) + sizeof(HMODULE) - 1) / sizeof(HMODULE));
    }
    const auto count = std::min<std::size_t>(needed / sizeof(HMODULE), modules.size());
    bool ranges_complete = needed / sizeof(HMODULE) <= count;
    struct PeHeader { DWORD signature; IMAGE_FILE_HEADER file; };
    static_assert(sizeof(PeHeader) == 24);
    for (std::size_t i = 0; i < count; ++i) {
        if (stopped()) return;
        MODULEINFO info{};
        if (!GetModuleInformation(process, modules[i], &info, sizeof(info))) {
            ranges_complete = false;
            const auto failure = GetLastError();
            log_failure(std::format("GetModuleInformation PID {} module 0x{:x}",
                record.pid, reinterpret_cast<std::uint64_t>(modules[i])), win32_failure(failure));
            gap.emplace(std::format("PID {} module information was not read because the process query failed: {}.", record.pid, win32_failure(failure)));
            continue;
        }
        // Read the actual mapped file's device path, not its loader spelling: a WOW64
        // System32 path could otherwise inspect a different on-disk architecture.
        std::wstring name(32768, L'\0');
        const DWORD length = GetMappedFileNameW(process, info.lpBaseOfDll, name.data(), static_cast<DWORD>(name.size()));
        if (!length || length >= name.size()) {
            const auto failure = length ? ERROR_INSUFFICIENT_BUFFER : GetLastError();
            log_failure(std::format("GetMappedFileNameW PID {} module 0x{:x}",
                record.pid, reinterpret_cast<std::uint64_t>(modules[i])), win32_failure(failure));
            gap.emplace(std::format("PID {} module paths were not read because their mapped names were unavailable or too long: {}.", record.pid, win32_failure(failure)));
            name.clear();
        } else {
            name.resize(length);
            if (auto path = device_path_to_dos(name, &mappings)) name = std::move(*path);
            else {
                log_failure(std::format("device_path_to_dos PID {} module 0x{:x}",
                    record.pid, reinterpret_cast<std::uint64_t>(modules[i])),
                    std::format("no DOS path mapping for {}", to_utf8(name)));
                gap.emplace(std::format("PID {}: Some process module disk paths were not resolved from their mapped device paths.", record.pid));
                name.clear();
            }
        }
        const auto base_address = reinterpret_cast<std::uint64_t>(info.lpBaseOfDll);
        ProcessModule module{to_utf8(name), base_address,
            info.SizeOfImage, std::nullopt, std::nullopt, std::nullopt, std::nullopt};
        if (!name.empty()) {
            WIN32_FILE_ATTRIBUTE_DATA disk{};
            if (GetFileAttributesExW(name.c_str(), GetFileExInfoStandard, &disk)) {
                module.on_disk = true;
                module.disk_modified = filetime_to_utc(disk.ftLastWriteTime);
            } else {
                const auto error = GetLastError();
                if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) module.on_disk = false;
                else {
                    log_failure(std::format("GetFileAttributesExW PID {} module {}", record.pid, module.path), win32_failure(error));
                    gap.insert(std::format("PID {} module {} disk metadata was not read because {}.", record.pid, module.path, win32_failure(error)));
                }
            }
        }
        IMAGE_DOS_HEADER dos{};
        SIZE_T got = 0;
        if (ReadProcessMemory(process, info.lpBaseOfDll, &dos, sizeof(dos), &got) &&
            dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0 && dos.e_lfanew < 1024 * 1024) {
            PeHeader pe{};
            const auto base = reinterpret_cast<const std::byte*>(info.lpBaseOfDll);
            if (ReadProcessMemory(process, base + dos.e_lfanew, &pe, sizeof(pe), &got) && pe.signature == IMAGE_NT_SIGNATURE)
                module.image_timestamp = pe.file.TimeDateStamp;
        }
        if (module.on_disk == true) {
            std::ifstream file(std::filesystem::path(name), std::ios::binary);
            if (!file) {
                const int error = errno;
                log_failure(std::format("opening process module file PID {} path {}", record.pid, module.path),
                    std::format("errno {} ({})", error, std::error_code(error, std::generic_category()).message()));
                gap.insert(std::format("PID {} module {} disk PE header was not read because the file could not be opened: errno {} ({}).",
                    record.pid, module.path, error, std::error_code(error, std::generic_category()).message()));
            } else {
                IMAGE_DOS_HEADER disk_dos{};
                std::string failure;
                if (!file.read(reinterpret_cast<char*>(&disk_dos), sizeof(disk_dos))) {
                    const int error = errno;
                    failure = std::format("DOS header read failed: errno {} ({})", error, std::error_code(error, std::generic_category()).message());
                } else if (disk_dos.e_magic != IMAGE_DOS_SIGNATURE || disk_dos.e_lfanew <= 0 ||
                    disk_dos.e_lfanew >= 1024 * 1024) {
                    failure = std::format("invalid DOS header: magic 0x{:x}, PE offset {}", disk_dos.e_magic, disk_dos.e_lfanew);
                } else {
                    file.seekg(disk_dos.e_lfanew);
                    PeHeader pe{};
                    if (!file.read(reinterpret_cast<char*>(&pe), sizeof(pe))) {
                        const int error = errno;
                        failure = std::format("PE header read at byte {} failed: errno {} ({})",
                            disk_dos.e_lfanew, error, std::error_code(error, std::generic_category()).message());
                    } else if (pe.signature != IMAGE_NT_SIGNATURE)
                        failure = std::format("invalid PE signature 0x{:x} at byte {}", pe.signature, disk_dos.e_lfanew);
                    else module.disk_timestamp = pe.file.TimeDateStamp;
                }
                if (!module.disk_timestamp) {
                    log_failure(std::format("reading PE header PID {} path {}", record.pid, module.path),
                        failure);
                    gap.insert(std::format("PID {} module {} disk PE header was not obtained because {}.", record.pid, module.path, failure));
                }
            }
        }
        record.modules.push_back(std::move(module));
    }
    record.module_ranges_complete = ranges_complete;
}

void read_regions(HANDLE process, ProcessRecord& record, Gap& gap, DevicePathMappings& mappings, StopEvents stop) {
    auto protection_bits = [](DWORD value) -> std::uint32_t {
        const DWORD access = value & 0xff;
        std::uint32_t bits = 0;
        if (access == PAGE_READONLY || access == PAGE_READWRITE || access == PAGE_WRITECOPY ||
            access == PAGE_EXECUTE_READ || access == PAGE_EXECUTE_READWRITE || access == PAGE_EXECUTE_WRITECOPY)
            bits |= 1u;
        if (access == PAGE_READWRITE || access == PAGE_EXECUTE_READWRITE) bits |= 2u;
        if (access == PAGE_EXECUTE || access == PAGE_EXECUTE_READ ||
            access == PAGE_EXECUTE_READWRITE || access == PAGE_EXECUTE_WRITECOPY) bits |= 4u;
        if (value & PAGE_GUARD) bits |= 8u;
        if (access == PAGE_NOACCESS) bits |= 16u;
        if (access == PAGE_WRITECOPY || access == PAGE_EXECUTE_WRITECOPY) bits |= 32u;
        return bits;
    };
    auto mapped_file = [&](std::uint64_t base) -> std::optional<std::string> {
        std::vector<std::byte> buffer(1024);
        for (unsigned attempt = 0; attempt < 5; ++attempt) {
            if (stop.requested()) return std::nullopt;
            SIZE_T needed = 0;
            const NTSTATUS status = g_platform.system.query_virtual_memory(process,
                reinterpret_cast<void*>(base), 2, buffer.data(), buffer.size(), &needed);
            if (status >= 0) {
                if (buffer.size() < sizeof(UNICODE_STRING)) return std::nullopt;
                UNICODE_STRING value{};
                std::memcpy(&value, buffer.data(), sizeof(value));
                const auto begin = reinterpret_cast<std::uintptr_t>(value.Buffer);
                const auto start = reinterpret_cast<std::uintptr_t>(buffer.data());
                if (!value.Length || value.Length % sizeof(wchar_t) || begin < start ||
                    begin > start + buffer.size() || value.Length > start + buffer.size() - begin)
                    return std::nullopt;
                const std::wstring path(value.Buffer, value.Length / sizeof(wchar_t));
                if (auto dos = device_path_to_dos(path, &mappings)) return to_utf8(*dos);
                return to_utf8(path);
            }
            if (needed <= buffer.size() || needed > 65536) break;
            buffer.resize(needed);
        }
        return std::nullopt;
    };
    record.memory_ranges_complete = false;
    SYSTEM_INFO information{};
    GetSystemInfo(&information);
    const auto maximum = record.bitness == ProcessBitness::X86 ? std::uint64_t{0x7fffffff} :
        reinterpret_cast<std::uint64_t>(information.lpMaximumApplicationAddress);
    std::uint64_t address = 0;
    for (;;) {
        if (stop.requested()) {
            gap.insert(std::format("PID {} memory regions were not fully read because collection was stopped.", record.pid));
            break;
        }
        MEMORY_BASIC_INFORMATION memory{};
        SIZE_T needed = 0;
        const auto status = g_platform.system.query_virtual_memory(process,
            reinterpret_cast<void*>(address), 0, &memory, sizeof(memory), &needed);
        if (status < 0) {
            if (static_cast<std::uint32_t>(status) == 0xC000000D && address > maximum)
                record.memory_ranges_complete = true;
            else {
                log_failure(std::format("NtQueryVirtualMemory(MemoryBasicInformation) PID {} address 0x{:x}", record.pid, address),
                    nt_failure(static_cast<std::uint32_t>(status)));
                gap.emplace(std::format("PID {}: Some process memory regions were not read because the virtual memory query failed.", record.pid));
            }
            break;
        }
        const auto base = reinterpret_cast<std::uint64_t>(memory.BaseAddress);
        const auto allocation = reinterpret_cast<std::uint64_t>(memory.AllocationBase);
        if (memory.RegionSize == 0 || base > UINT64_MAX - memory.RegionSize || base + memory.RegionSize <= address) {
            gap.insert(std::format("PID {} memory ranges were not fully read because an invalid range was returned.", record.pid));
            break;
        }
        address = base + memory.RegionSize;
        if (memory.State == MEM_FREE) continue;
        const bool module_image = memory.Type == MEM_IMAGE && std::ranges::any_of(record.modules,
            [&](const auto& module) { return module.base == allocation; });
        if (module_image) continue;
        // Regions describe allocations, not pages. Permission bits below are a union
        // across committed subregions and must not be interpreted as same-page RWX.
        if (!record.regions.empty() && record.regions.back().base == allocation) {
            auto& previous = record.regions.back();
            previous.size = address - allocation;
            if (memory.State == MEM_COMMIT) previous.protect |= protection_bits(memory.Protect);
        } else record.regions.push_back({allocation, address - allocation,
            memory.State == MEM_COMMIT ? protection_bits(memory.Protect) : 0, memory.Type,
            (memory.Type == MEM_IMAGE || memory.Type == MEM_MAPPED) ? mapped_file(base) : std::nullopt});
    }
}

} // namespace

void ProcessGaps::merge(const ProcessGaps& other) {
    for (const auto& [part, gap] : other) (*this)[part].merge(gap);
}

Gap ProcessGaps::select(std::initializer_list<ProcessPart> parts) const {
    Gap selected;
    for (const auto part : parts)
        if (const auto found = find(part); found != end()) selected.merge(found->second);
    return selected;
}

Gap ProcessGaps::all() const {
    Gap selected;
    for (const auto& [part, gap] : *this) selected.merge(gap);
    return selected;
}

std::string_view process_bitness_name(ProcessBitness value) {
    switch (value) {
    case ProcessBitness::X86: return "x86";
    case ProcessBitness::X64: return "x64";
    }
    return "unknown";
}

Result<void> refresh_snapshot(StopEvents stop) {
    Result<void> result;
    const auto stopped = [&] {
        if (!stop.requested()) return false;
        result.gap.insert("The process snapshot was not refreshed because collection was stopped; the previous snapshot was retained.");
        return true;
    };
    std::vector<std::byte> buffer(1024 * 1024);
    ULONG needed = 0;
    NTSTATUS status = 0;
    for (;;) {
        if (stopped()) return result;
        status = g_platform.system.query_system_information(kSystemExtendedProcessInformation,
            buffer.data(), static_cast<ULONG>(buffer.size()), &needed);
        if (status >= 0) break;
        if (static_cast<std::uint32_t>(status) != 0xC0000004 || buffer.size() > 256 * 1024 * 1024) {
            log_failure("NtQuerySystemInformation(SystemExtendedProcessInformation)", nt_failure(static_cast<std::uint32_t>(status)));
            result.gap.emplace("The process list was not refreshed because the system query failed.");
            return result;
        }
        buffer.resize(std::max<std::size_t>(needed, buffer.size() * 2));
    }
    if (needed < sizeof(SYSTEM_PROCESS_INFORMATION) || needed > buffer.size()) {
        log_failure("NtQuerySystemInformation(SystemExtendedProcessInformation)",
            std::format("invalid returned length {} for buffer bytes {}", needed, buffer.size()));
        result.gap.insert("The process list was not refreshed because the returned length was invalid.");
        return result;
    }
    buffer.resize(needed);
    std::vector<ProcessRecord> processes;
    std::size_t offset = 0;
    bool complete = true;
    for (;;) {
        if (stopped()) return result;
        if (sizeof(SYSTEM_PROCESS_INFORMATION) > buffer.size() - offset) {
            log_failure("decoding SystemExtendedProcessInformation",
                std::format("truncated process entry at byte {} of {}", offset, buffer.size()));
            result.gap.insert("Some process entries were not decoded because the returned buffer was truncated.");
            complete = false;
            break;
        }
        SystemProcessPrefix item{};
        std::memcpy(&item, buffer.data() + offset, sizeof(item));
        const auto entry_bytes = item.next_entry_offset ? item.next_entry_offset : buffer.size() - offset;
        if (entry_bytes < sizeof(SYSTEM_PROCESS_INFORMATION) || entry_bytes > buffer.size() - offset) {
            log_failure("decoding SystemExtendedProcessInformation",
                std::format("invalid process entry at byte {}: record bytes {}, buffer bytes {}",
                    offset, entry_bytes, buffer.size()));
            result.gap.insert("Some process entries were not decoded because record offsets were invalid.");
            complete = false;
            break;
        }
        const auto pid = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(item.pid));
        if (!is_harness_process(pid, ticks_to_utc(item.created_at.QuadPart))) {
            ProcessRecord record{};
            record.pid = pid;
            record.parent_pid = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(item.parent_pid));
            record.created_at = ticks_to_utc(item.created_at.QuadPart);
            const auto name_start = reinterpret_cast<std::uintptr_t>(item.image_name.Buffer);
            const auto buffer_start = reinterpret_cast<std::uintptr_t>(buffer.data());
            if (item.image_name.Length && item.image_name.Length % sizeof(wchar_t) == 0 &&
                name_start >= buffer_start && name_start <= buffer_start + buffer.size() &&
                item.image_name.Length <= buffer_start + buffer.size() - name_start) {
                record.name = to_utf8(std::wstring_view(item.image_name.Buffer, item.image_name.Length / sizeof(wchar_t)));
            } else if (item.image_name.Length) {
                log_failure(std::format("decoding SystemExtendedProcessInformation PID {} name", pid), "invalid ImageName buffer");
                record.gaps[ProcessPart::Basic].insert(std::format("PID {} name was not decoded because its source name buffer was invalid.", pid));
            } else if (pid == 0) record.name = "System Idle Process";
            if (stopped()) return result;
            if (pid) basic_details(record, record.gaps[ProcessPart::Basic]);
            if (!record.protected_system_process &&
                item.thread_count <= (entry_bytes - sizeof(SYSTEM_PROCESS_INFORMATION)) / sizeof(SystemExtendedThreadInformation)) {
                for (ULONG i = 0; i < item.thread_count; ++i) {
                    if (stopped()) return result;
                    SystemExtendedThreadInformation thread{};
                    std::memcpy(&thread, buffer.data() + offset + sizeof(SYSTEM_PROCESS_INFORMATION) +
                        static_cast<std::size_t>(i) * sizeof(thread), sizeof(thread));
                    record.threads.push_back({static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(thread.basic.ClientId.UniqueThread)),
                        reinterpret_cast<std::uint64_t>(thread.win32_start_address)});
                }
                record.threads_complete = true;
            } else if (!record.protected_system_process) {
                log_failure(std::format("decoding SystemExtendedProcessInformation PID {}", pid),
                    std::format("thread count {} exceeds record bytes {}", item.thread_count, entry_bytes));
                record.gaps[ProcessPart::Threads].insert(std::format("PID {} threads were not decoded because the thread table was truncated.", record.pid));
            }
            if (stopped()) return result;
            processes.push_back(std::move(record));
        }
        if (item.next_entry_offset == 0) break;
        offset += entry_bytes;
    }
    Gap endpoint_table_gap;
    if (stopped()) return result;
    const auto failed_network = add_network(processes, endpoint_table_gap);
    if (stopped()) return result;
    std::sort(processes.begin(), processes.end(), [](const auto& a, const auto& b) { return a.pid < b.pid; });
    ProcessSnapshot snapshot{now_utc(), std::move(processes), {}};
    snapshot.endpoints_complete = failed_network.empty();
    for (auto& record : snapshot.processes) record.endpoints_complete = snapshot.endpoints_complete;
    snapshot.gaps[ProcessPart::List] = result.gap;
    snapshot.gaps[ProcessPart::Endpoints] = std::move(endpoint_table_gap);
    std::set<std::uint32_t> current_pids;
    for (const auto& record : snapshot.processes) current_pids.insert(record.pid);
    {
        std::shared_lock lock(g_process.snapshot_mutex);
        if (g_process.snapshot) for (auto& current : snapshot.processes) {
            const auto found = find_pid(g_process.snapshot->processes, current.pid);
            if (found != g_process.snapshot->processes.end() && same_process(*found, current)) {
                if (!current.protected_system_process) {
                    current.modules = found->modules;
                    current.regions = found->regions;
                    current.handles = found->handles;
                    current.handles_complete = found->handles_complete;
                    current.modules_read_at = found->modules_read_at;
                    current.memory_read_at = found->memory_read_at;
                    current.memory_ranges_complete = found->memory_ranges_complete;
                    current.handles_read_at = found->handles_read_at;
                    current.module_ranges_complete = found->module_ranges_complete;
                    for (const auto part : {ProcessPart::Modules, ProcessPart::Memory, ProcessPart::Handles})
                        if (const auto previous = found->gaps.find(part); previous != found->gaps.end())
                            current.gaps[part] = previous->second;
                }
                for (const auto& endpoint : found->endpoints)
                    if (failed_network.contains(endpoint.protocol)) current.endpoints.push_back(endpoint);
            }
        }
        // Only complete identity enumeration can establish that an old PID disappeared.
        // Retained records must not present old threads/endpoints as a fresh complete observation.
        if (!complete && g_process.snapshot) for (const auto& old : g_process.snapshot->processes) {
            if (!current_pids.contains(old.pid)) {
                auto retained = old;
                retained.endpoints_complete = false;
                retained.threads_complete = false;
                snapshot.processes.push_back(std::move(retained));
            }
        }
    }
    std::sort(snapshot.processes.begin(), snapshot.processes.end(),
        [](const auto& a, const auto& b) { return a.pid < b.pid; });
    for (const auto& record : snapshot.processes) result.gap.merge(record.gaps.select({ProcessPart::Basic, ProcessPart::Threads}));
    result.gap.merge(snapshot.gaps.all());
    {
        std::unique_lock lock(g_process.snapshot_mutex);
        if (stopped()) return result;
        snapshot.identities_complete = complete;
        g_process.snapshot = std::move(snapshot);
    }
    result.succeeded = true;
    return result;
}

SnapshotRead read_snapshot() {
    std::shared_lock lock(g_process.snapshot_mutex);
    return SnapshotRead(std::move(lock), g_process.snapshot ? &*g_process.snapshot : nullptr);
}

Result<bool> match_process(const ProcessRecord& record, std::optional<std::string_view> image_path,
    std::optional<std::string_view> name) {
    Result<bool> result;
    const auto path_key = [](std::string_view path) {
        const auto raw = to_utf16(path);
        return fold_case(device_path_to_dos(raw).value_or(raw));
    };
    if ((image_path && !record.image_path.empty() && path_key(record.image_path) != path_key(*image_path)) ||
        (name && !record.name.empty() &&
            fold_case(to_utf16(record.name)).find(fold_case(to_utf16(*name))) == std::wstring::npos)) {
        result.data = false;
        return result;
    }
    if (image_path && record.image_path.empty()) result.gap.insert(std::format(
        "PID {} was not tested against the image_path filter because its image path was not obtained.", record.pid));
    if (name && record.name.empty()) result.gap.insert(std::format(
        "PID {} was not tested against the name filter because its image name was not obtained.", record.pid));
    if ((!image_path || !record.image_path.empty()) && (!name || !record.name.empty())) result.data = true;
    return result;
}

Result<ProcessQueryResult> query_processes(const ProcessQuery& query, StopEvents stop) {
    Result<ProcessQueryResult> result;
    if (stop.requested()) {
        result.gap.insert("Requested process facts were not read because collection was stopped.");
        return result;
    }
    ProcessQueryResult selected;
    auto& records = selected.records;
    const bool include_modules = query.modules || query.memory || query.module_path.has_value();
    bool pid_in_snapshot = false;
    std::set<std::uint32_t> unresolved;
    std::map<std::uint32_t, Gap> filter_gaps;
    {
        auto view = read_snapshot();
        if (!view.get()) {
            result.gap.insert("Processes were not read because no process snapshot is available.");
            return result;
        }
        selected.snapshot_at = view.get()->taken_at;
        selected.identities_complete = view.get()->identities_complete;
        selected.endpoints_complete = view.get()->endpoints_complete;
        selected.gaps[ProcessPart::List] = view.get()->gaps.select({ProcessPart::List});
        if (query.endpoints) selected.gaps[ProcessPart::Endpoints] = view.get()->gaps.select({ProcessPart::Endpoints});
        for (const auto& source : view.get()->processes) {
            if (stop.requested()) {
                selected.identities_complete = false;
                selected.gaps[ProcessPart::List].insert("Some requested process identities were not delivered because collection was stopped.");
                break;
            }
            if (query.pid && source.pid != *query.pid) continue;
            if (query.pids && std::ranges::find(*query.pids, source.pid) == query.pids->end()) continue;
            pid_in_snapshot = true;
            const auto matched = match_process(source, query.image_path);
            if (matched.data && !*matched.data) continue;
            if (!matched.data) {
                unresolved.insert(source.pid);
                filter_gaps[source.pid].merge(matched.gap);
            }
            ProcessRecord record{};
            record.pid = source.pid;
            record.parent_pid = source.parent_pid;
            record.created_at = source.created_at;
            record.name = source.name;
            record.bitness = source.bitness;
            record.image_path = source.image_path;
            record.command_line = source.command_line;
            record.user_sid = source.user_sid;
            record.protected_system_process = source.protected_system_process;
            if (query.endpoints) {
                record.endpoints = source.endpoints;
                record.endpoints_complete = source.endpoints_complete;
            }
            if ((query.threads || query.memory) && !source.protected_system_process) {
                record.threads = source.threads;
                record.threads_complete = source.threads_complete;
            }
            record.gaps[ProcessPart::Basic] = source.gaps.select({ProcessPart::Basic});
            if (query.threads || query.memory) record.gaps[ProcessPart::Threads] = source.gaps.select({ProcessPart::Threads});
            if (include_modules) {
                record.modules = source.modules;
                record.module_ranges_complete = source.module_ranges_complete;
                record.modules_read_at = source.modules_read_at;
                record.gaps[ProcessPart::Modules] = source.gaps.select({ProcessPart::Modules});
            }
            if (query.memory) {
                record.regions = source.regions;
                record.memory_read_at = source.memory_read_at;
                record.memory_ranges_complete = source.memory_ranges_complete;
                record.gaps[ProcessPart::Memory] = source.gaps.select({ProcessPart::Memory});
            }
            if (query.handles) {
                record.handles = source.handles;
                record.handles_complete = source.handles_complete;
                record.handles_read_at = source.handles_read_at;
                record.gaps[ProcessPart::Handles] = source.gaps.select({ProcessPart::Handles});
            }
            records.push_back(std::move(record));
        }
    }
    const bool live_only = query.pid && !pid_in_snapshot &&
        (!query.pids || std::ranges::find(*query.pids, *query.pid) != query.pids->end());
    if (live_only && !stop.requested() && !is_harness_process(*query.pid)) {
        selected.snapshot_at.reset();
        ProcessRecord record{};
        record.pid = *query.pid;
        basic_details(record, record.gaps[ProcessPart::Basic]);
        const auto matched = match_process(record, query.image_path);
        if (!matched.data || *matched.data) {
            const bool identity_unknown = !record.created_at && record.image_path.empty() && record.name.empty();
            if (!matched.data || identity_unknown) {
                unresolved.insert(record.pid);
                filter_gaps[record.pid].merge(matched.gap);
                if (identity_unknown) {
                    selected.identities_complete = false;
                    filter_gaps[record.pid].insert("The requested PID's live identity was not confirmed; empty basic fields do not establish absence.");
                }
            }
            records.push_back(std::move(record));
            selected.gaps[ProcessPart::Basic].insert("The requested PID was not in the snapshot; live basic information was attempted without snapshot details.");
        }
    }
    const auto expired = [](const std::optional<UtcTime>& time) {
        return !time || now_utc() - *time > std::chrono::seconds{kProcessDetailsTtlSeconds};
    };
    std::optional<std::vector<SystemHandleEntry>> handles;
    HandleTypes types;
    DevicePathMappings mappings;
    if (!stop.requested() && query.handles && !live_only &&
        std::ranges::any_of(records, [&](const auto& record) {
            return !record.protected_system_process && (!record.handles_complete || expired(record.handles_read_at));
        }) &&
        handle_query_driver()) {
        handles = system_handles(stop);
        if (handles) types = handle_types(stop);
    }
    for (auto& record : records) {
        if (stop.requested()) {
            if (include_modules) record.module_ranges_complete = false;
            if (query.memory) record.memory_ranges_complete = false;
            if (query.handles) record.handles_complete = false;
            if (include_modules) record.gaps[ProcessPart::Modules].insert(std::format("PID {} requested modules were not refreshed because collection was stopped.", record.pid));
            if (query.memory) record.gaps[ProcessPart::Memory].insert(std::format("PID {} requested memory regions were not refreshed because collection was stopped.", record.pid));
            continue;
        }
        if (record.protected_system_process) {
            const auto reason = std::format("PID {} requested detailed collection was skipped for a protected system process.", record.pid);
            if (include_modules) record.gaps[ProcessPart::Modules].insert(reason);
            if (query.memory) record.gaps[ProcessPart::Memory].insert(reason);
            if (query.handles) record.gaps[ProcessPart::Handles].insert(reason);
            continue;
        }
        // Regions exclude known module images. A newer module observation invalidates
        // the old subtraction result, so refresh these two groups together when needed.
        const bool read_memory = !live_only && query.memory &&
            (!record.memory_ranges_complete || expired(record.memory_read_at) || query.module_path ||
                (record.modules_read_at && record.memory_read_at && record.modules_read_at > record.memory_read_at));
        const bool read_module_list = query.module_path ||
            (!live_only && include_modules && (!record.module_ranges_complete || expired(record.modules_read_at))) || read_memory;
        const bool read_handle_names = !live_only && query.handles && (!record.handles_complete || expired(record.handles_read_at));
        if (!(read_module_list || read_memory || read_handle_names)) continue;
        const auto read_at = now_utc();
        auto previous_modules = read_module_list ? std::move(record.modules) : std::vector<ProcessModule>{};
        auto previous_regions = read_memory ? std::move(record.regions) : std::vector<MemoryRegion>{};
        auto previous_handles = read_handle_names ? std::move(record.handles) : std::vector<HandleRecord>{};
        const auto previous_modules_at = record.modules_read_at;
        const auto previous_memory_at = record.memory_read_at;
        const auto previous_handles_at = record.handles_read_at;
        if (read_module_list) {
            record.modules.clear(); record.gaps[ProcessPart::Modules].clear();
            record.module_ranges_complete = false;
            record.modules_read_at = read_at;
        }
        if (read_memory) {
            record.regions.clear(); record.gaps[ProcessPart::Memory].clear();
            record.memory_read_at = read_at;
            record.memory_ranges_complete = false;
        }
        if (read_handle_names) {
            record.handles.clear();
            record.handles_complete = false;
            record.gaps[ProcessPart::Handles].clear();
            record.handles_read_at = read_at;
        }
        bool identity_matches = true;
        if (read_module_list || read_memory) {
            UniqueHandle process(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, record.pid));
            if (!process) {
                const auto failure = GetLastError();
                if (failure != ERROR_ACCESS_DENIED && !(record.pid == 0 && failure == ERROR_INVALID_PARAMETER))
                    log_failure(std::format("OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ) PID {}", record.pid),
                        win32_failure(failure));
                if (read_module_list) record.gaps[ProcessPart::Modules].emplace(std::format("PID {} modules were not read because the process could not be opened.", record.pid));
                if (read_memory) record.gaps[ProcessPart::Memory].emplace(std::format("PID {} memory was not read because the process could not be opened.", record.pid));
            } else {
                Gap identity_gap;
                identity_matches = verify_process_identity(process.get(), record, identity_gap);
                if (!identity_matches) {
                    if (read_module_list) record.gaps[ProcessPart::Modules].merge(identity_gap);
                    if (read_memory) record.gaps[ProcessPart::Memory].merge(identity_gap);
                } else {
                    if (read_module_list) read_modules(process.get(), record, record.gaps[ProcessPart::Modules], mappings, stop);
                    if (read_memory) read_regions(process.get(), record, record.gaps[ProcessPart::Memory], mappings, stop);
                }
            }
        }
        if (read_handle_names) {
            if (identity_matches && handles) read_handles(record, *handles, types, mappings, stop);
            else record.gaps[ProcessPart::Handles].insert(std::format(
                "PID {} named handle targets were not read because their collection sources were unavailable.", record.pid));
        }
        // Never mix members from different observations. A wholly empty failed read can
        // retain the old collection/time, but it is incomplete and cannot confirm a live filter.
        if (read_module_list && !record.module_ranges_complete && record.modules.empty() && !previous_modules.empty()) {
            record.modules = std::move(previous_modules);
            record.modules_read_at = previous_modules_at;
            if (query.module_path) {
                unresolved.insert(record.pid);
                filter_gaps[record.pid].insert(std::format(
                    "PID {} module-path membership was not refreshed; earlier module observations were retained as unresolved.", record.pid));
            }
        }
        if (read_memory && !record.memory_ranges_complete && record.regions.empty() && !previous_regions.empty()) {
            record.regions = std::move(previous_regions);
            record.memory_read_at = previous_memory_at;
        }
        if (read_handle_names && !record.handles_complete && record.handles.empty() && !previous_handles.empty()) {
            record.handles = std::move(previous_handles);
            record.handles_read_at = previous_handles_at;
        }
        if (stop.requested()) continue;
        // Collection ran without the lock: another refresh may have replaced this PID.
        // Write back only the groups read here, and only for the same creation-time identity.
        std::unique_lock lock(g_process.snapshot_mutex);
        if (g_process.snapshot) {
            auto found = find_pid(g_process.snapshot->processes, record.pid);
            if (found == g_process.snapshot->processes.end() || !same_process(*found, record)) continue;
            if (read_module_list) {
                found->modules = record.modules;
                found->modules_read_at = record.modules_read_at;
                found->gaps[ProcessPart::Modules] = record.gaps[ProcessPart::Modules];
                found->module_ranges_complete = record.module_ranges_complete;
            }
            if (read_memory) {
                found->regions = record.regions;
                found->memory_read_at = record.memory_read_at;
                found->memory_ranges_complete = record.memory_ranges_complete;
                found->gaps[ProcessPart::Memory] = record.gaps[ProcessPart::Memory];
            }
            if (read_handle_names) {
                found->handles = record.handles;
                found->handles_complete = record.handles_complete;
                found->handles_read_at = record.handles_read_at;
                found->gaps[ProcessPart::Handles] = record.gaps[ProcessPart::Handles];
            }
        }
    }
    if (query.module_path) {
        const auto requested = device_path_to_dos(to_utf16(*query.module_path), &mappings);
        const auto key = requested ? std::optional(fold_case(*requested)) : std::nullopt;
        std::erase_if(records, [&](const auto& record) {
            if (record.protected_system_process) {
                unresolved.insert(record.pid);
                filter_gaps[record.pid].insert(std::format(
                    "PID {} module_path membership was not evaluated.", record.pid));
                return false;
            }
            bool paths_complete = key.has_value();
            for (const auto& module : record.modules) {
                const auto path = module.path.empty() ? std::nullopt :
                    device_path_to_dos(to_utf16(module.path), &mappings);
                if (!path) { paths_complete = false; continue; }
                if (key && fold_case(*path) == *key) return false;
            }
            if (record.module_ranges_complete && paths_complete) {
                unresolved.erase(record.pid);
                filter_gaps.erase(record.pid);
                return true;
            }
            unresolved.insert(record.pid);
            if (!record.module_ranges_complete) filter_gaps[record.pid].insert(std::format(
                "PID {} was not fully tested against the module_path filter because module ranges were incomplete.", record.pid));
            if (!paths_complete) filter_gaps[record.pid].insert(std::format(
                "PID {} was not fully tested against the module_path filter because some module paths or the requested path could not be compared.", record.pid));
            return false;
        });
    }
    std::erase_if(records, [&](auto& record) {
        if (!unresolved.contains(record.pid)) return false;
        selected.gaps[ProcessPart::List].merge(filter_gaps[record.pid]);
        selected.gaps.merge(record.gaps);
        selected.unresolved_records.push_back(std::move(record));
        return true;
    });
    for (const auto& record : records) selected.gaps.merge(record.gaps);
    if (stop.requested()) {
        selected.identities_complete = false;
        selected.gaps[ProcessPart::List].insert("Some requested process facts were not obtained because collection was stopped.");
    }
    result.gap.merge(selected.gaps.all());
    if (stop.requested() && records.empty() && selected.unresolved_records.empty()) return result;
    result.data.emplace(std::move(selected));
    return result;
}

Result<DriverPaths> query_driver_paths(StopEvents stop) {
    Result<DriverPaths> result;
    if (stop.requested()) {
        result.gap.insert("Loaded driver paths were not read because collection was stopped.");
        return result;
    }
    std::vector<void*> bases(256);
    DWORD needed = 0;
    if (!EnumDeviceDrivers(bases.data(), static_cast<DWORD>(bases.size() * sizeof(void*)), &needed)) {
        const DWORD error = GetLastError();
        log_failure("EnumDeviceDrivers", win32_failure(error));
        result.gap.insert("Loaded drivers were not read because module enumeration failed.");
        return result;
    }
    if (needed > bases.size() * sizeof(void*)) {
        bases.resize(needed / sizeof(void*));
        if (!EnumDeviceDrivers(bases.data(), static_cast<DWORD>(bases.size() * sizeof(void*)), &needed)) {
            const DWORD error = GetLastError();
            log_failure("EnumDeviceDrivers", win32_failure(error));
            result.gap.insert("Loaded drivers were not read because module enumeration failed.");
            return result;
        }
    }
    DriverPaths drivers;
    for (std::size_t i = 0; i < needed / sizeof(void*); ++i) {
        if (stop.requested()) {
            drivers.complete = false;
            result.gap.insert("Some loaded driver paths were not read because collection was stopped.");
            break;
        }
        wchar_t path[32768]{};
        const DWORD length = GetDeviceDriverFileNameW(bases[i], path, 32768);
        if (!length) {
            drivers.complete = false;
            const DWORD error = GetLastError();
            log_failure(std::format("GetDeviceDriverFileNameW base 0x{:x}",
                reinterpret_cast<std::uintptr_t>(bases[i])), win32_failure(error));
            result.gap.insert("Some loaded driver paths were not read because their image names were unavailable.");
            continue;
        }
        drivers.paths.push_back(to_utf8(std::wstring_view(path, length)));
    }
    std::sort(drivers.paths.begin(), drivers.paths.end());
    result.data.emplace(std::move(drivers));
    return result;
}

Result<std::vector<NeighborEntry>> query_neighbors() {
    Result<std::vector<NeighborEntry>> result;
    PMIB_IPNET_TABLE2 table = nullptr;
    const DWORD status = GetIpNetTable2(AF_UNSPEC, &table);
    if (status != NO_ERROR) {
        log_failure("GetIpNetTable2(AF_UNSPEC)", win32_failure(status));
        result.gap.insert("Neighbor cache was not read because the network table query failed.");
        return result;
    }
    std::vector<NeighborEntry> neighbors;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto& row = table->Table[i];
        const auto family = row.Address.si_family;
        if (family != AF_INET && family != AF_INET6) continue;
        const void* address = family == AF_INET ? static_cast<const void*>(&row.Address.Ipv4.sin_addr) :
            static_cast<const void*>(&row.Address.Ipv6.sin6_addr);
        std::string mac;
        for (ULONG j = 0; j < row.PhysicalAddressLength; ++j) {
            if (!mac.empty()) mac += '-';
            mac += std::format("{:02X}", row.PhysicalAddress[j]);
        }
        std::string state;
        switch (row.State) {
        case NlnsUnreachable: state = "unreachable"; break;
        case NlnsIncomplete: state = "incomplete"; break;
        case NlnsProbe: state = "probe"; break;
        case NlnsDelay: state = "delay"; break;
        case NlnsStale: state = "stale"; break;
        case NlnsReachable: state = "reachable"; break;
        case NlnsPermanent: state = "permanent"; break;
        case NlnsMaximum: state = "maximum"; break;
        default: state = std::format("{}", static_cast<unsigned>(row.State)); break;
        }
        neighbors.push_back({family == AF_INET ? "ipv4" : "ipv6", address_text(family, address), mac, state});
    }
    FreeMibTable(table);
    result.data.emplace(std::move(neighbors));
    return result;
}

Result<MemoryDump> dump_memory(std::uint32_t pid, std::uint64_t base, std::uint64_t size) {
    Result<MemoryDump> result;
    if (size > kMemoryDumpLimitBytes || base + size < base) {
        result.gap.insert("Memory was not dumped because the requested range exceeds the supported limit.");
        return result;
    }
    HANDLE opened = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!opened) {
        const DWORD error = GetLastError();
        log_failure(std::format("OpenProcess(memory dump) PID {}", pid), win32_failure(error));
        result.gap.insert("Memory was not dumped because the process could not be opened.");
        return result;
    }
    UniqueHandle process(opened);
    static std::atomic<std::uint64_t> dump_sequence{0};
    const auto path = std::format("dumps/{}_{}_{}_{}_0x{:x}_0x{:x}.bin", format_time_compact(now_utc()),
        GetCurrentProcessId(), dump_sequence.fetch_add(1), pid, base, size);
    std::filesystem::create_directories("dumps");
    std::ofstream output(std::filesystem::path(to_utf16(path)), std::ios::binary | std::ios::noreplace);
    if (!output) {
        const int error = errno;
        log_failure("opening memory dump " + path,
            std::format("errno {} ({})", error, std::error_code(error, std::generic_category()).message()));
        result.gap.insert("Memory was not dumped because the output file could not be opened.");
        return result;
    }
    std::vector<std::byte> page(4096);
    std::uint64_t written = 0;
    while (written < size) {
        const SIZE_T requested = static_cast<SIZE_T>(std::min<std::uint64_t>(page.size(), size - written));
        SIZE_T read = 0;
        const auto status = g_platform.system.read_virtual_memory(process.get(),
            reinterpret_cast<void*>(base + written), page.data(), requested, &read);
        if (read) {
            output.write(reinterpret_cast<const char*>(page.data()), static_cast<std::streamsize>(read));
            if (!output) {
                const int error = errno;
                log_failure(std::format("writing memory dump {} at byte {}", path, written),
                    std::format("errno {} ({})", error, std::error_code(error, std::generic_category()).message()));
                result.gap.insert("Memory dump was not completed because writing the output file failed.");
                return result;
            }
        }
        written += read;
        if (status < 0 || read != requested) {
            log_failure(std::format("NtReadVirtualMemory PID {} address 0x{:x} requested {} read {}",
                pid, base + written - read, requested, read),
                status < 0 ? nt_failure(static_cast<std::uint32_t>(status)) : "the readable range was shorter than requested");
            result.gap.insert(std::format("Memory after 0x{:x} was not dumped because the range was unreadable.", base + written));
            break;
        }
    }
    output.close();
    if (!output) {
        const int error = errno;
        log_failure("writing memory dump " + path,
            std::format("errno {} ({})", error, std::error_code(error, std::generic_category()).message()));
        result.gap.insert("Memory dump was not completed because writing the output file failed.");
        return result;
    }
    result.data.emplace(MemoryDump{path, written});
    return result;
}

} // namespace investigator
