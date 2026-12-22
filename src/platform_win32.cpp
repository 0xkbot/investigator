#include "common.h"
#include "store.h"

#include <sddl.h>
#include <shellapi.h>
#include <mstcpip.h>
#include <userenv.h>
#include <ws2tcpip.h>

#include <array>
#include <bit>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include <format>

namespace investigator {

PlatformState g_platform;

namespace {
std::wstring system_message(DWORD code, HMODULE module = nullptr) {
    LPWSTR allocated = nullptr;
    const DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS |
        (module ? FORMAT_MESSAGE_FROM_HMODULE : FORMAT_MESSAGE_FROM_SYSTEM);
    const DWORD count = FormatMessageW(flags, module, code, 0,
        reinterpret_cast<LPWSTR>(&allocated), 0, nullptr);
    if (!count || !allocated) return {};
    std::unique_ptr<wchar_t, decltype(&LocalFree)> owner(allocated, &LocalFree);
    std::wstring message(allocated, allocated + count);
    while (!message.empty() && iswspace(message.back())) message.pop_back();
    return message;
}

template <class T> bool bind_one(const char* name, T& target) {
    target = std::bit_cast<T>(GetProcAddress(g_platform.ntdll_module, name));
    if (target) return true;
    log_failure(std::format("binding ntdll export {}", name), win32_failure(GetLastError()));
    return false;
}
} // namespace

std::string win32_failure(std::uint32_t error) {
    const auto message = system_message(error);
    return message.empty() ? std::format("{}", error) :
        std::format("{} ({})", error, to_utf8(message));
}
std::string nt_failure(std::uint32_t status) {
    auto message = system_message(status, g_platform.ntdll_module);
    if (message.empty() && g_platform.ntdll_module) message = system_message(status);
    return message.empty() ? std::format("0x{:08x}", status) :
        std::format("0x{:08x} ({})", status, to_utf8(message));
}
std::string hresult_failure(std::uint32_t result) {
    const auto message = system_message(result);
    return message.empty() ? std::format("0x{:08x}", result) :
        std::format("0x{:08x} ({})", result, to_utf8(message));
}

bool bind_system_functions() {
    g_platform.ntdll_module = GetModuleHandleW(L"ntdll.dll");
    SystemFunctions functions;
#define BIND(field, name) if (!bind_one(name, functions.field)) return false
    BIND(query_system_information, "NtQuerySystemInformation");
    BIND(query_information_process, "NtQueryInformationProcess");
    BIND(query_virtual_memory, "NtQueryVirtualMemory");
    BIND(query_object, "NtQueryObject");
    BIND(read_virtual_memory, "NtReadVirtualMemory");
    BIND(get_version, "RtlGetVersion");
    BIND(decompress_buffer_ex, "RtlDecompressBufferEx");
    BIND(get_compression_workspace_size, "RtlGetCompressionWorkSpaceSize");
#undef BIND
    // Publish the complete table only after every required export is bound.
    g_platform.system = functions;
    return true;
}

Result<std::optional<std::wstring>> expand_system_variables(const std::wstring& raw) {
    Result<std::optional<std::wstring>> result;
    std::wstring expanded(32768, L'\0');
    if (!ExpandEnvironmentStringsForUserW(nullptr, raw.c_str(), expanded.data(),
                                          static_cast<DWORD>(expanded.size()))) {
        const DWORD error = GetLastError();
        log_failure("ExpandEnvironmentStringsForUserW " + to_utf8(raw), win32_failure(error));
        result.gap.insert(std::format("System environment variables could not be expanded because {}.",
            win32_failure(error)));
        return result;
    }
    expanded.resize(wcslen(expanded.c_str()));
    const auto percent = expanded.find(L'%');
    if (percent != std::wstring::npos && expanded.find(L'%', percent + 1) != std::wstring::npos) {
        result.data.emplace(std::nullopt);
        return result;
    }
    result.data.emplace(std::move(expanded));
    return result;
}

SplitCommandLine split_command_line(const std::wstring& command_line) {
    const auto start = command_line.find_first_not_of(L" \t");
    if (start == std::wstring::npos) return {};
    const std::wstring_view line(command_line.c_str() + start);
    std::size_t end = 0;
    std::wstring executable;
    if (line.front() == L'"') {
        int argument_count = 0;
        LPWSTR* arguments = CommandLineToArgvW(command_line.c_str() + start, &argument_count);
        if (!arguments) return {};
        std::unique_ptr<wchar_t*, decltype(&LocalFree)> argument_owner(arguments, &LocalFree);
        executable = arguments[0];
        end = line.find(L'"', 1);
        if (end == std::wstring_view::npos) end = line.size();
        if (end < line.size()) ++end;
    } else {
        const auto first_end = line.find_first_of(L" \t");
        const auto first = line.substr(0, first_end);
        if (first.find_first_of(L"\\/:") == std::wstring_view::npos)
            end = first_end == std::wstring_view::npos ? line.size() : first_end;
        for (std::size_t i = 0; i < line.size() && !end; ++i) {
            for (const std::wstring_view suffix : {L".exe", L".com", L".bat", L".cmd", L".scr", L".ps1", L".dll"}) {
                if (i + suffix.size() <= line.size() &&
                    _wcsnicmp(line.data() + i, suffix.data(), suffix.size()) == 0 &&
                    (i + suffix.size() == line.size() || line[i + suffix.size()] == L' ' ||
                     line[i + suffix.size()] == L'\t')) {
                    end = i + suffix.size();
                    break;
                }
            }
        }
        if (!end) end = line.find_first_of(L" \t");
        if (end == std::wstring_view::npos) end = line.size();
        executable = line.substr(0, end);
    }
    const auto args_start = line.find_first_not_of(L" \t", end);
    return {std::move(executable), args_start == std::wstring_view::npos ? L"" :
        std::wstring(line.substr(args_start))};
}

bool path_under(std::wstring_view path, std::wstring_view directory, bool direct_only) {
    while (!directory.empty() && (directory.back() == L'\\' || directory.back() == L'/'))
        directory.remove_suffix(1);
    if (!starts_with_ignore_case(path, directory) || path.size() <= directory.size()) return false;
    if (path[directory.size()] != L'\\' && path[directory.size()] != L'/') return false;
    if (!direct_only) return true;
    return path.find_first_of(L"\\/", directory.size() + 1) == std::wstring_view::npos;
}

bool path_in_windows(std::string_view path) {
    const auto normalized = device_path_to_dos(to_utf16(path));
    if (!normalized) return false;
    wchar_t directory[MAX_PATH]{};
    const auto length = GetWindowsDirectoryW(directory, MAX_PATH);
    if (!length || length >= MAX_PATH) return false;
    const auto root = std::filesystem::path(directory).lexically_normal().wstring();
    return equals_ignore_case(*normalized, root) || path_under(*normalized, root, false);
}

std::optional<std::wstring> device_path_to_dos(std::wstring_view path, DevicePathMappings* mappings) {
    std::wstring storage(path);
    std::replace(storage.begin(), storage.end(), L'/', L'\\');
    path = storage;
    const bool namespaced = path.starts_with(L"\\??\\") || path.starts_with(L"\\\\?\\");
    if (namespaced) {
        path.remove_prefix(4);
        if (starts_with_ignore_case(path, L"UNC\\")) {
            storage = L"\\\\" + std::wstring(path.substr(4));
            path = storage;
        } else if (starts_with_ignore_case(path, L"Volume{")) {
            // Volume GUID paths are already usable file paths, even without a drive letter.
            return std::filesystem::path(L"\\\\?\\" + std::wstring(path)).lexically_normal().wstring();
        }
    }
    if (starts_with_ignore_case(path, L"\\SystemRoot\\")) {
        wchar_t windows[MAX_PATH]{};
        const UINT length = GetWindowsDirectoryW(windows, MAX_PATH);
        if (!length || length >= MAX_PATH) {
            const DWORD error = length ? ERROR_INSUFFICIENT_BUFFER : GetLastError();
            log_failure("GetWindowsDirectoryW normalizing " + to_utf8(path), win32_failure(error));
            return std::nullopt;
        }
        storage = std::wstring(windows, length) + std::wstring(path.substr(11));
        path = storage;
    }
    const bool drive_path = path.size() >= 3 &&
        ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) &&
        path[1] == L':' && path[2] == L'\\';
    if (drive_path || (path.starts_with(L"\\\\") && !path.starts_with(L"\\\\.\\")))
        return std::filesystem::path(path).lexically_normal().wstring();
    if (!starts_with_ignore_case(path, L"\\Device\\")) return std::nullopt;
    DevicePathMappings local;
    if (!mappings) mappings = &local;
    if (!mappings->initialized) {
        mappings->initialized = true;
        std::array<wchar_t, 65536> names{};
        if (QueryDosDeviceW(nullptr, names.data(), static_cast<DWORD>(names.size())))
            for (const wchar_t* name = names.data(); *name; name += wcslen(name) + 1) {
                const bool drive = ((name[0] >= L'A' && name[0] <= L'Z') ||
                                    (name[0] >= L'a' && name[0] <= L'z')) &&
                                   name[1] == L':' && name[2] == L'\0';
                const bool volume = std::wstring_view(name).starts_with(L"Volume{");
                if (!drive && !volume) continue;
                std::array<wchar_t, 32768> target{};
                if (!QueryDosDeviceW(name, target.data(), static_cast<DWORD>(target.size()))) continue;
                std::array<wchar_t, 32768> mounts{};
                if (drive) {
                    mounts[0] = name[0];
                    mounts[1] = L':';
                } else {
                    const std::wstring guid_path = L"\\\\?\\" + std::wstring(name) + L"\\";
                    DWORD needed = 0;
                    if (!GetVolumePathNamesForVolumeNameW(guid_path.c_str(), mounts.data(),
                            static_cast<DWORD>(mounts.size()), &needed)) continue;
                }
                for (const wchar_t* mount = mounts.data(); *mount; mount += wcslen(mount) + 1) {
                    std::wstring prefix(mount);
                    while (!prefix.empty() && prefix.back() == L'\\') prefix.pop_back();
                    if (!prefix.empty()) mappings->prefixes.emplace_back(target.data(), std::move(prefix));
                }
            }
    }
    // Device names can nest; choose the longest boundary match, then a drive letter or shortest mount.
    std::size_t best_length = 0;
    std::wstring best_prefix;
    for (const auto& [mapped, prefix] : mappings->prefixes) {
        if (mapped.size() < best_length || !starts_with_ignore_case(path, mapped) ||
            (path.size() != mapped.size() && path[mapped.size()] != L'\\')) continue;
        const bool letter = prefix.size() == 2 && prefix[1] == L':';
        const bool best_letter = best_prefix.size() == 2 && best_prefix[1] == L':';
        if (mapped.size() > best_length || (mapped.size() == best_length &&
            ((letter && !best_letter) ||
             (letter == best_letter && (best_prefix.empty() || prefix.size() < best_prefix.size()))))) {
            best_length = mapped.size();
            best_prefix = prefix;
        }
    }
    if (best_prefix.empty()) return std::nullopt;
    if (path.size() == best_length && best_prefix.size() == 2 && best_prefix[1] == L':')
        best_prefix += L'\\';
    return std::filesystem::path(best_prefix + std::wstring(path.substr(best_length))).lexically_normal().wstring();
}

bool is_loopback_address(const std::wstring& address) {
    IN_ADDR ipv4{};
    if (InetPtonW(AF_INET, address.c_str(), &ipv4) == 1)
        return reinterpret_cast<const unsigned char*>(&ipv4)[0] == 127;
    IN6_ADDR ipv6{};
    if (InetPtonW(AF_INET6, address.c_str(), &ipv6) != 1) return false;
    return IN6_IS_ADDR_LOOPBACK(&ipv6) || (IN6_IS_ADDR_V4MAPPED(&ipv6) && ipv6.u.Byte[12] == 127);
}

bool is_private_or_loopback(const std::wstring& address) {
    const auto private_v4 = [](const IN_ADDR& ip) {
        const auto* bytes = reinterpret_cast<const unsigned char*>(&ip);
        return bytes[0] == 10 || (bytes[0] == 172 && (bytes[1] & 0xf0) == 16) ||
            (bytes[0] == 192 && bytes[1] == 168) || bytes[0] == 127 ||
            (bytes[0] == 169 && bytes[1] == 254);
    };
    IN_ADDR ipv4{};
    if (InetPtonW(AF_INET, address.c_str(), &ipv4) == 1) {
        return private_v4(ipv4);
    }
    IN6_ADDR ipv6{};
    if (InetPtonW(AF_INET6, address.c_str(), &ipv6) != 1) return false;
    if (IN6_IS_ADDR_V4MAPPED(&ipv6)) {
        std::memcpy(&ipv4, ipv6.u.Byte + 12, sizeof(ipv4));
        return private_v4(ipv4);
    }
    return IN6_IS_ADDR_LOOPBACK(&ipv6) || IN6_IS_ADDR_LINKLOCAL(&ipv6) ||
        (ipv6.u.Byte[0] & 0xfe) == 0xfc; // fc00::/7 has no Windows classifier.
}

std::optional<std::wstring> sid_to_string(PSID sid) {
    LPWSTR allocated = nullptr;
    if (!ConvertSidToStringSidW(sid, &allocated)) return std::nullopt;
    std::unique_ptr<wchar_t, decltype(&LocalFree)> owner(allocated, &LocalFree);
    return std::wstring(allocated);
}

} // namespace investigator
