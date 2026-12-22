#include "tools/host_baseline.h"

#include "tools/overview.h"
#include "data/file.h"
#include "data/registry.h"
#include "data/wmi.h"
#include "store.h"
#include "win32_internal.h"

#include <winhttp.h>
#include <lm.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <format>
#include <set>
#include <sstream>
#include <tuple>

namespace investigator {
namespace {
std::optional<std::string> registry_text(std::string_view path, std::string_view name, Gap& gap) {
    auto read = query_value(path, name);
    gap.merge(read.gap);
    if (!read.data || !*read.data) return std::nullopt;
    const auto& value = **read.data;
    if (value.type == REG_SZ || value.type == REG_EXPAND_SZ) return value.text;
    log_failure(std::format("decoding registry {} value {}", path, name), "expected REG_SZ or REG_EXPAND_SZ");
    gap.insert(std::format("Registry value {} in {} was not interpreted because its type was not text.", name, path));
    return std::nullopt;
}

std::optional<std::uint32_t> registry_dword(std::string_view path, std::string_view name, Gap& gap) {
    auto read = query_value(path, name);
    gap.merge(read.gap);
    if (!read.data || !*read.data) return std::nullopt;
    const auto& value = **read.data;
    if (value.type == REG_DWORD && value.data.size() == sizeof(std::uint32_t)) {
        std::uint32_t number;
        std::memcpy(&number, value.data.data(), sizeof(number));
        return number;
    }
    log_failure(std::format("decoding registry {} value {}", path, name), "expected a four-byte REG_DWORD");
    gap.insert(std::format("Registry value {} in {} was not interpreted because it was not a four-byte DWORD.", name, path));
    return std::nullopt;
}

} // namespace

namespace {
Result<std::vector<RdpClientRecord>> collect_rdp_clients() {
    Result<std::vector<RdpClientRecord>> result;
    std::vector<RdpClientRecord> records;
    auto profiles = profile_sids();
    if (!profiles.data || !profiles.data->complete)
        result.gap.insert("The profile identities needed for user RDP sources were not fully obtained.");
    if (!profiles.data) return result;
    for (const auto& sid : profiles.data->names) {
        if (!readable_user_hive(sid, result.gap)) continue;
        const auto root = "HKU\\" + sid +
            "\\Software\\Microsoft\\Terminal Server Client\\Servers";
        auto servers = query_subkeys(root);
        if (!servers.data || (*servers.data && !(**servers.data).complete))
            result.gap.insert("The RDP server identities for user " + sid + " were not fully obtained.");
        if (!servers.data || !*servers.data) continue;
        for (const auto& name : (**servers.data).names) {
            Gap property_gap;
            auto username = registry_text(root + "\\" + name, "UsernameHint", property_gap);
            records.push_back({sid, name, std::move(username)});
        }
    }
    std::sort(records.begin(), records.end(), [](const auto& a, const auto& b) {
        return std::tie(a.user_sid, a.server) < std::tie(b.user_sid, b.server);
    });
    result.data.emplace(std::move(records));
    return result;
}

Result<std::vector<ShareRecord>> collect_shares() {
    Result<std::vector<ShareRecord>> result;
    std::vector<ShareRecord> shares;
    DWORD resume = 0;
    for (;;) {
        LPBYTE raw = nullptr;
        DWORD count = 0, total = 0;
        const auto status = NetShareEnum(nullptr, 2, &raw, MAX_PREFERRED_LENGTH, &count, &total, &resume);
        const auto* entries = reinterpret_cast<SHARE_INFO_2*>(raw);
        if (status != NERR_Success && status != ERROR_MORE_DATA) {
            if (raw) NetApiBufferFree(raw);
            log_failure(std::format("NetShareEnum level=2 resume={}", resume), win32_failure(status));
            result.gap.insert(std::format("Shares were not read because {}.", win32_failure(status)));
            if (shares.empty()) return result;
            break;
        }
        for (DWORD i = 0; i < count; ++i)
            shares.push_back({to_utf8(entries[i].shi2_netname),
                entries[i].shi2_path ? to_utf8(entries[i].shi2_path) : ""});
        if (raw) NetApiBufferFree(raw);
        if (status == NERR_Success) break;
    }
    std::sort(shares.begin(), shares.end(), [](const auto& a, const auto& b) { return a.name < b.name; });
    result.data.emplace(std::move(shares));
    return result;
}
} // namespace

Result<std::vector<DnsCacheEntry>> query_dns_cache(StopEvents stop) {
    Result<std::vector<DnsCacheEntry>> result;
    if (stop.requested()) return result;
    auto dns = query_instances("root\\StandardCimv2", "SELECT Entry,Data FROM MSFT_DNSClientCache", stop);
    if (!dns.data || !dns.data->identities_complete)
        result.gap.insert("The DNS cache identity list was not fully obtained.");
    if (!dns.data) return result;
    auto& records = result.data.emplace();
    for (const auto& item : dns.data->records) {
        if (stop.requested()) {
            result.gap.insert("The DNS cache identity list was not fully delivered because collection stopped.");
            break;
        }
        DnsCacheEntry entry{item.path, {}, {}};
        if (auto at = item.properties.find("Entry"); at != item.properties.end())
            if (const auto* value = std::get_if<std::string>(&at->second)) entry.name = *value;
        if (auto at = item.properties.find("Data"); at != item.properties.end())
            if (const auto* value = std::get_if<std::string>(&at->second)) entry.data = *value;
        records.push_back(std::move(entry));
    }
    return result;
}

bool is_defender_registration(const SecurityProduct& product) {
    const auto name = to_utf16(product.name);
    if (equals_ignore_case(to_utf16(product.path), L"windowsdefender://") ||
        equals_ignore_case(name, L"Windows Defender") || equals_ignore_case(name, L"Microsoft Defender") ||
        equals_ignore_case(name, L"Windows Defender Antivirus") || equals_ignore_case(name, L"Microsoft Defender Antivirus") ||
        equals_ignore_case(name, L"Windows Defender 防病毒") || equals_ignore_case(name, L"Microsoft Defender 防病毒")) return true;
    if (product.path.empty()) return false;
    const auto path = device_path_to_dos(to_utf16(product.path));
    if (!path || !equals_ignore_case(std::filesystem::path(*path).filename().wstring(), L"MsMpEng.exe")) return false;
    const auto engine = expand_system_variables(L"%ProgramFiles%\\Windows Defender\\MsMpEng.exe");
    const auto platform = expand_system_variables(L"%ProgramData%\\Microsoft\\Windows Defender\\Platform");
    return (engine.data && *engine.data && equals_ignore_case(*path, **engine.data)) ||
        (platform.data && *platform.data && path_under(*path, **platform.data, false));
}

bool prefer_security_product_registration(const SecurityProduct& candidate, const SecurityProduct& current) {
    if (candidate.timestamp != current.timestamp) return candidate.timestamp > current.timestamp;
    const auto candidate_name = fold_case(to_utf16(candidate.name));
    const auto current_name = fold_case(to_utf16(current.name));
    const auto candidate_path = fold_case(to_utf16(candidate.path));
    const auto current_path = fold_case(to_utf16(current.path));
    return std::tie(candidate_name, candidate_path, candidate.name, candidate.path) <
        std::tie(current_name, current_path, current.name, current.path);
}

HostBaseline query_host_baseline() {
    HostBaseline host{};
    Gap optional_gap;
    auto& identity_gap = host.section_gaps["Host name, run account, Windows version and time zone"];
    wchar_t computer_name[256]{};
    DWORD size = 256;
    if (GetComputerNameExW(ComputerNameDnsHostname, computer_name, &size)) host.computer_name = to_utf8(computer_name);
    else {
        const auto code = GetLastError();
        log_failure("GetComputerNameExW ComputerNameDnsHostname", win32_failure(code));
    }
    HANDLE token_raw = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token_raw)) {
        UniqueHandle token(token_raw);
        DWORD bytes = 0;
        GetTokenInformation(token.get(), TokenUser, nullptr, 0, &bytes);
        std::vector<std::byte> data(bytes);
        if (GetTokenInformation(token.get(), TokenUser, data.data(), bytes, &bytes)) {
            const auto* user = reinterpret_cast<TOKEN_USER*>(data.data());
            if (auto sid = sid_to_string(user->User.Sid)) {
                host.run_as_sid = to_utf8(*sid);
                auto account = resolve_sid_name(host.run_as_sid);
                if (account) host.run_as_name = *account;
            }
        } else {
            const auto code = GetLastError();
            log_failure("GetTokenInformation TokenUser for host baseline", win32_failure(code));
        }
    } else {
        const auto code = GetLastError();
        log_failure("OpenProcessToken TOKEN_QUERY for host baseline", win32_failure(code));
    }
    OSVERSIONINFOW version{};
    version.dwOSVersionInfoSize = sizeof(version);
    const auto version_status = g_platform.system.get_version(&version);
    if (version_status >= 0)
        host.os_version = std::format("{}.{}.{}", version.dwMajorVersion, version.dwMinorVersion, version.dwBuildNumber);
    else {
        log_failure("RtlGetVersion for host version", nt_failure(static_cast<std::uint32_t>(version_status)));
    }
    constexpr std::string_view windows = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    host.product_name = registry_text(windows, "ProductName", optional_gap).value_or("");
    if (auto installed = registry_dword(windows, "InstallDate", optional_gap))
        host.installed_at = UtcTime{std::chrono::seconds{*installed}};
    OSVERSIONINFOEXW version_details{};
    version_details.dwOSVersionInfoSize = sizeof(version_details);
    const auto product_status = g_platform.system.get_version(reinterpret_cast<OSVERSIONINFOW*>(&version_details));
    if (product_status >= 0)
        host.product_type = version_details.wProductType == VER_NT_WORKSTATION ? "workstation" :
            version_details.wProductType == VER_NT_DOMAIN_CONTROLLER ? "domain_controller" : "server";
    else {
        log_failure("RtlGetVersion for host product type", nt_failure(static_cast<std::uint32_t>(product_status)));
    }
    host.booted_at = now_utc() - std::chrono::milliseconds(GetTickCount64());
    try {
        host.timezone = std::chrono::current_zone()->name();
    } catch (const std::exception& error) {
        log_failure("reading host time zone", error.what());
        identity_gap.insert("Time zone was not read.");
    }
    if (auto value = registry_dword("HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
        "UEFISecureBootEnabled", optional_gap)) host.secure_boot_enabled = *value == 1;
    LPWSTR join_name = nullptr;
    NETSETUP_JOIN_STATUS join_status{};
    const auto join_result = NetGetJoinInformation(nullptr, &join_name, &join_status);
    if (join_result == NERR_Success) {
        host.domain = join_name ? to_utf8(join_name) : "";
        if (join_name) NetApiBufferFree(join_name);
        if (join_status == NetSetupDomainName) {
            wchar_t dns_domain[256]{};
            DWORD length = 256;
            if (GetComputerNameExW(ComputerNameDnsDomain, dns_domain, &length)) {
                if (length) host.domain = to_utf8(dns_domain);
            } else {
                const auto code = GetLastError();
                log_failure("GetComputerNameExW ComputerNameDnsDomain", win32_failure(code));
            }
        }
    } else {
        log_failure("NetGetJoinInformation local host", win32_failure(join_result));
    }
    auto& volume_gap = host.section_gaps["Volumes"];
    const DWORD drive_bytes = GetLogicalDriveStringsW(0, nullptr);
    const auto drive_size_error = drive_bytes ? ERROR_SUCCESS : GetLastError();
    std::vector<wchar_t> drives(drive_bytes + 1);
    const auto drive_count = drive_bytes ? GetLogicalDriveStringsW(static_cast<DWORD>(drives.size()), drives.data()) : 0;
    const auto drive_error = drive_count ? ERROR_SUCCESS : (drive_bytes ? GetLastError() : drive_size_error);
    if (drive_count) {
        for (const wchar_t* drive = drives.data(); *drive; drive += wcslen(drive) + 1) {
            wchar_t system[64]{};
            VolumeRecord volume{to_utf8(drive), "", std::nullopt};
            if (GetVolumeInformationW(drive, nullptr, 0, nullptr, nullptr, nullptr, system, 64))
                volume.file_system = to_utf8(system);
            else {
                const auto failure = GetLastError();
                const auto type = GetDriveTypeW(drive);
                if ((type == DRIVE_CDROM || type == DRIVE_REMOVABLE) &&
                    (failure == ERROR_NOT_READY || failure == ERROR_NO_MEDIA_IN_DRIVE)) continue;
                log_failure("GetVolumeInformationW " + to_utf8(drive), win32_failure(failure));
            }
            if (volume.file_system == "NTFS") {
                auto usn = query_usn_start(volume.root);
                if (usn.data) volume.usn_first_record = *usn.data;
            }
            host.volumes.push_back(std::move(volume));
        }
    } else {
        log_failure("GetLogicalDriveStringsW", win32_failure(drive_error));
        volume_gap.insert("Volumes were not enumerated.");
    }
    auto& interface_gap = host.section_gaps["Network interfaces"];
    ULONG adapter_bytes = 0;
    auto adapter_status = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr, nullptr, &adapter_bytes);
    std::vector<std::byte> adapters(adapter_bytes);
    if (adapter_bytes) adapter_status = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, nullptr,
        reinterpret_cast<IP_ADAPTER_ADDRESSES*>(adapters.data()), &adapter_bytes);
    if (adapter_bytes && adapter_status == NO_ERROR) {
        for (auto* adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(adapters.data()); adapter;
             adapter = adapter->Next) {
            if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            NetworkInterface network{to_utf8(adapter->FriendlyName), to_utf8(adapter->Description),
                adapter->OperStatus == IfOperStatusUp, {}};
            for (auto* address = adapter->FirstUnicastAddress; address; address = address->Next) {
                wchar_t text[INET6_ADDRSTRLEN]{};
                const auto family = address->Address.lpSockaddr->sa_family;
                const void* bytes = family == AF_INET ?
                    static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(address->Address.lpSockaddr)->sin_addr) :
                    static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(address->Address.lpSockaddr)->sin6_addr);
                if (family == AF_INET || family == AF_INET6) {
                    if (InetNtopW(family, const_cast<void*>(bytes), text, INET6_ADDRSTRLEN))
                        network.addresses.push_back(to_utf8(text));
                    else {
                        const auto code = WSAGetLastError();
                        log_failure(std::format("InetNtopW for adapter {} family={}", network.name, family), win32_failure(code));
                    }
                }
            }
            host.interfaces.push_back(std::move(network));
        }
    } else {
        if (adapter_status != NO_ERROR && adapter_status != ERROR_NO_DATA)
            log_failure("GetAdaptersAddresses AF_UNSPEC GAA_FLAG_INCLUDE_PREFIX", win32_failure(adapter_status));
        interface_gap.insert("Network interfaces were not read.");
    }
    auto users = query_users();
    if (!users.data || !users.data->identities_complete)
        host.section_gaps["Local accounts"].insert("The local-account identity list was not fully obtained.");
    if (users.data) host.users = std::move(users.data->records);
    auto groups = query_groups();
    if (!groups.data || !groups.data->identities_complete)
        host.section_gaps["Local groups"].insert("The local-group identity list was not fully obtained.");
    if (groups.data) host.groups = std::move(groups.data->records);
    bool profile_identities_complete = false;
    auto profiles = query_profiles({}, nullptr, &profile_identities_complete);
    if (!profiles.data || !profile_identities_complete)
        host.section_gaps["User profiles"].insert("The user-profile identity list was not fully obtained.");
    if (profiles.data) host.profiles = std::move(*profiles.data);
    auto sessions = query_logon_sessions();
    if (!sessions.data)
        host.section_gaps["Logon sessions"].insert("The logon-session identity list was not fully obtained.");
    if (sessions.data) host.logon_sessions = std::move(*sessions.data);
    auto shares = collect_shares(); host.section_gaps["Shares"].merge(shares.gap);
    if (shares.data) host.shares = std::move(*shares.data);
    auto smb = query_smb_sessions();
    if (!smb.data || !smb.data->identities_complete)
        host.section_gaps["SMB sessions"].insert("The SMB-session identity list was not fully obtained.");
    if (smb.data) host.smb_sessions = std::move(smb.data->records);
    auto rdp = collect_rdp_clients(); host.section_gaps["RDP clients"].merge(rdp.gap);
    if (rdp.data) host.rdp_clients = std::move(*rdp.data);
    auto& hosts_gap = host.section_gaps["Hosts file"];
    wchar_t windows_path[MAX_PATH]{};
    const auto windows_length = GetWindowsDirectoryW(windows_path, MAX_PATH);
    if (!windows_length) {
        const auto code = GetLastError();
        log_failure("GetWindowsDirectoryW for hosts file", win32_failure(code));
        hosts_gap.insert("Hosts file was not read.");
    } else if (windows_length >= MAX_PATH) {
        log_failure("GetWindowsDirectoryW for hosts file", std::format("required path length {} exceeds buffer {}", windows_length, MAX_PATH));
        hosts_gap.insert("Hosts file was not read.");
    }
    const auto hosts_path = windows_length && windows_length < MAX_PATH ?
        std::filesystem::path(windows_path) / L"System32\\drivers\\etc\\hosts" : std::filesystem::path{};
    std::ifstream hosts;
    if (!hosts_path.empty()) {
        errno = 0;
        hosts.open(hosts_path);
        if (!hosts) {
            const auto code = errno;
            log_failure("opening hosts file " + to_utf8(hosts_path.wstring()),
                std::format("stream open failed, errno={} ({})", code, std::generic_category().message(code)));
            hosts_gap.insert("Hosts file was not read.");
        }
    }
    if (hosts.is_open()) {
        std::string line;
        while (std::getline(hosts, line)) {
            const auto comment = line.find('#');
            if (comment != std::string::npos) line.resize(comment);
            std::istringstream fields(line);
            HostsEntry entry;
            if (!(fields >> entry.address)) continue;
            std::string name;
            while (fields >> name) entry.names.push_back(name);
            if (!entry.names.empty()) host.hosts_entries.push_back(std::move(entry));
        }
        if (hosts.bad()) {
            const auto code = errno;
            log_failure("reading hosts file " + to_utf8(hosts_path.wstring()),
                std::format("stream read failed, errno={} ({})", code, std::generic_category().message(code)));
            hosts_gap.insert("Hosts file was only partially read.");
        }
    }
    if (!host.run_as_sid.empty()) {
        const auto proxy = "HKU\\" + host.run_as_sid +
            "\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
        host.proxy_server = registry_text(proxy, "ProxyServer", optional_gap);
        host.proxy_bypass = registry_text(proxy, "ProxyOverride", optional_gap);
    }
    auto security = query_instances("root\\SecurityCenter2", "SELECT displayName,productState,pathToSignedProductExe,timestamp FROM AntiVirusProduct");
    if (!security.data || !security.data->identities_complete)
        host.section_gaps["Security products"].insert("The registered security-product identity list was not fully obtained.");
    if (security.data) for (const auto& item : security.data->records) {
        SecurityProduct product;
        if (const auto it = item.properties.find("displayName"); it != item.properties.end())
            if (const auto* text = std::get_if<std::string>(&it->second)) product.name = *text;
        if (const auto it = item.properties.find("productState"); it != item.properties.end()) {
            if (const auto* state = std::get_if<std::int64_t>(&it->second)) product.state = std::to_string(*state);
            if (const auto* state = std::get_if<std::uint64_t>(&it->second)) product.state = std::to_string(*state);
        }
        if (const auto it = item.properties.find("pathToSignedProductExe"); it != item.properties.end())
            if (const auto* text = std::get_if<std::string>(&it->second)) product.path = *text;
        if (const auto it = item.properties.find("timestamp"); it != item.properties.end()) {
            if (const auto* text = std::get_if<std::string>(&it->second); text && !text->empty()) {
                SYSTEMTIME time{};
                FILETIME file_time{};
                if (!text->ends_with(" GMT") || text->find('\0') != std::string::npos) {
                    log_failure("decoding SecurityCenter timestamp for " + item.path, "expected an RFC 1123 GMT timestamp");
                } else if (!WinHttpTimeToSystemTime(to_utf16(*text).c_str(), &time)) {
                    const auto code = GetLastError();
                    log_failure("WinHttpTimeToSystemTime for SecurityCenter product " + item.path, win32_failure(code));
                } else if (!SystemTimeToFileTime(&time, &file_time)) {
                    const auto code = GetLastError();
                    log_failure("SystemTimeToFileTime for SecurityCenter product " + item.path, win32_failure(code));
                } else product.timestamp = filetime_to_utc(file_time);
            } else if (!std::holds_alternative<std::monostate>(it->second) &&
                !std::holds_alternative<std::string>(it->second)) {
                log_failure("decoding SecurityCenter timestamp for " + item.path, "expected text");
            }
        }
        host.security_products.push_back(std::move(product));
    }
    auto dns = query_dns_cache();
    host.section_gaps["DNS cache"].merge(dns.gap);
    if (dns.data) host.dns_cache = std::move(*dns.data);
    const auto setting = [&](std::string_view area, std::string_view name,
                             std::string_view path, std::uint32_t default_value) {
        auto value = query_value(path, name);
        if (!value.data) {
            host.security_settings.push_back({std::string(area), std::string(name), "unknown",
                std::string(path)});
            return;
        }
        std::optional<std::uint32_t> actual;
        if (*value.data && (**value.data).type == REG_DWORD && (**value.data).data.size() == sizeof(std::uint32_t)) {
            std::uint32_t number;
            std::memcpy(&number, (**value.data).data.data(), sizeof(number));
            actual = number;
        }
        if (*value.data && !actual) {
            log_failure(std::format("decoding security setting {} value {}", path, name), "expected a REG_DWORD with four bytes");
            host.security_settings.push_back({std::string(area), std::string(name), "unknown",
                std::string(path)});
            return;
        }
        host.security_settings.push_back({std::string(area), std::string(name),
            std::to_string(actual.value_or(default_value)),
            std::string(path)});
    };
    setting("rdp", "fDenyTSConnections", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server", 1);
    setting("wdigest", "UseLogonCredential", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest", 0);
    return host;
}

} // namespace investigator
