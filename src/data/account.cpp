#include "data/account.h"

#include "data/registry.h"
#include "store.h"
#include "win32_internal.h"

#include <lm.h>
#include <ntsecapi.h>
#include <sddl.h>

#include <format>
#include <unordered_map>

namespace investigator {
namespace {

struct AccountNameCache {
    using Entries = std::unordered_map<std::string, std::optional<std::string>>;
    std::atomic<std::shared_ptr<const Entries>> names;
} g_names;

using NetBuffer = std::unique_ptr<void,
    decltype([](void* pointer) { if (pointer) NetApiBufferFree(pointer); })>;
using LsaBuffer = std::unique_ptr<void,
    decltype([](void* pointer) { if (pointer) LsaFreeReturnBuffer(pointer); })>;
using LsaMemory = std::unique_ptr<void,
    decltype([](void* pointer) { if (pointer) LsaFreeMemory(pointer); })>;
using Policy = std::unique_ptr<void,
    decltype([](void* handle) { if (handle) LsaClose(handle); })>;

std::string from_lsa(const LSA_UNICODE_STRING& value) {
    return value.Buffer ? to_utf8(std::wstring_view(value.Buffer, value.Length / sizeof(wchar_t))) : "";
}
std::string from_sid(PSID sid) {
    return sid ? to_utf8(sid_to_string(sid).value_or(L"")) : "";
}
std::optional<std::string> lookup_sid(std::wstring_view name) {
    DWORD sid_size = 0, domain_size = 0;
    SID_NAME_USE kind{};
    std::wstring terminated(name);
    (void)LookupAccountNameW(nullptr, terminated.c_str(), nullptr, &sid_size, nullptr, &domain_size, &kind);
    const DWORD probe_error = GetLastError();
    if (probe_error != ERROR_INSUFFICIENT_BUFFER) {
        log_failure("LookupAccountNameW sizing " + to_utf8(name), win32_failure(probe_error));
        return std::nullopt;
    }
    std::vector<std::byte> sid(sid_size);
    std::wstring domain(domain_size, L'\0');
    if (!LookupAccountNameW(nullptr, terminated.c_str(), sid.data(), &sid_size,
        domain.data(), &domain_size, &kind)) {
        const DWORD error = GetLastError();
        log_failure("LookupAccountNameW " + to_utf8(name), win32_failure(error));
        return std::nullopt;
    }
    return from_sid(sid.data());
}

std::optional<std::vector<std::byte>> machine_domain_sid() {
    LSA_OBJECT_ATTRIBUTES attributes{};
    LSA_HANDLE opened = nullptr;
    const auto open_status = LsaOpenPolicy(nullptr, &attributes, POLICY_VIEW_LOCAL_INFORMATION, &opened);
    if (open_status != 0) {
        log_failure("LsaOpenPolicy(POLICY_VIEW_LOCAL_INFORMATION)", nt_failure(static_cast<std::uint32_t>(open_status)));
        return std::nullopt;
    }
    Policy policy(opened);
    PPOLICY_ACCOUNT_DOMAIN_INFO raw = nullptr;
    const auto query_status = LsaQueryInformationPolicy(policy.get(), PolicyAccountDomainInformation,
        reinterpret_cast<PVOID*>(&raw));
    if (query_status != 0 || !raw || !raw->DomainSid) {
        log_failure("LsaQueryInformationPolicy(PolicyAccountDomainInformation)",
            query_status != 0 ? nt_failure(static_cast<std::uint32_t>(query_status)) : "account domain SID was absent");
        if (raw) LsaFreeMemory(raw);
        return std::nullopt;
    }
    LsaMemory owner(raw);
    std::vector<std::byte> sid(GetLengthSid(raw->DomainSid));
    if (!CopySid(static_cast<DWORD>(sid.size()), sid.data(), raw->DomainSid)) {
        const DWORD error = GetLastError();
        log_failure("CopySid local account domain", win32_failure(error));
        return std::nullopt;
    }
    return sid;
}

std::optional<bool> belongs_to_machine(PSID sid, PSID machine) {
    if (!sid || !machine) return std::nullopt;
    std::vector<std::byte> domain(SECURITY_MAX_SID_SIZE);
    DWORD length = static_cast<DWORD>(domain.size());
    if (!GetWindowsAccountDomainSid(sid, domain.data(), &length)) {
        const DWORD error = GetLastError();
        log_failure("GetWindowsAccountDomainSid " + from_sid(sid), win32_failure(error));
        return std::nullopt;
    }
    return EqualSid(domain.data(), machine) != FALSE;
}

} // namespace

std::optional<std::string> resolve_sid_name(std::string_view sid) {
    const std::string key(sid);
    if (auto snapshot = g_names.names.load()) {
        if (const auto found = snapshot->find(key); found != snapshot->end()) return found->second;
    }
    PSID binary = nullptr;
    const auto wide = to_utf16(sid);
    if (!ConvertStringSidToSidW(wide.c_str(), &binary)) return std::nullopt;
    std::unique_ptr<void, decltype(&LocalFree)> owner(binary, &LocalFree);
    DWORD name_length = 0, domain_length = 0;
    SID_NAME_USE kind{};
    (void)LookupAccountSidW(nullptr, binary, nullptr, &name_length, nullptr, &domain_length, &kind);
    DWORD failure = GetLastError();
    std::optional<std::string> display;
    if (failure == ERROR_INSUFFICIENT_BUFFER) {
        std::wstring name(name_length, L'\0'), domain(domain_length, L'\0');
        if (LookupAccountSidW(nullptr, binary, name.data(), &name_length,
            domain.data(), &domain_length, &kind)) {
            name.resize(name_length); domain.resize(domain_length);
            display = to_utf8(domain + L"\\" + name);
        } else failure = GetLastError();
    }
    // Publish immutable copies so readers can retain snapshots without a map lock.
    // A concurrent winner owns both the cached outcome and its one-time failure log.
    for (auto old = g_names.names.load();;) {
        if (old) if (const auto found = old->find(key); found != old->end()) return found->second;
        auto next = old ? std::make_shared<AccountNameCache::Entries>(*old) :
            std::make_shared<AccountNameCache::Entries>();
        (*next)[key] = display;
        std::shared_ptr<const AccountNameCache::Entries> replacement = next;
        if (g_names.names.compare_exchange_weak(old, replacement)) break;
    }
    if (!display) log_failure("LookupAccountSidW " + key, win32_failure(failure));
    return display;
}

std::optional<std::string> resolve_account_sid(std::string_view name) {
    if (const auto snapshot = g_names.names.load()) {
        const auto expected = fold_case(to_utf16(name));
        for (const auto& [sid, display] : *snapshot)
            if (display && fold_case(to_utf16(*display)) == expected) return sid;
    }
    auto sid = lookup_sid(to_utf16(name));
    if (sid) (void)resolve_sid_name(*sid);
    return sid;
}

Result<UserCollection> query_users() {
    Result<UserCollection> result;
    std::vector<UserRecord> users;
    bool identities_complete = true;
    DWORD resume = 0;
    for (;;) {
        LPBYTE raw = nullptr;
        DWORD read = 0, total = 0;
        const NET_API_STATUS status = NetUserEnum(nullptr, 3, FILTER_NORMAL_ACCOUNT, &raw,
            MAX_PREFERRED_LENGTH, &read, &total, &resume);
        NetBuffer owner(raw);
        if (status != NERR_Success && status != ERROR_MORE_DATA) {
            log_failure("NetUserEnum level 3", win32_failure(status));
            result.gap.insert("Local accounts identities were not fully obtained.");
            identities_complete = false;
            if (users.empty()) return result;
            break;
        }
        const auto* items = static_cast<USER_INFO_3*>(static_cast<void*>(raw));
        for (DWORD i = 0; i < read; ++i) {
            const auto& entry = items[i];
            const auto account = to_utf8(entry.usri3_name ? entry.usri3_name : L"");
            LPBYTE detailed = nullptr;
            const auto detailed_status = NetUserGetInfo(nullptr, entry.usri3_name, 4, &detailed);
            NetBuffer detailed_owner(detailed);
            std::string id;
            if (detailed_status == NERR_Success && detailed)
                id = from_sid(static_cast<USER_INFO_4*>(static_cast<void*>(detailed))->usri4_user_sid);
            else log_failure("NetUserGetInfo level 4 " + account, win32_failure(detailed_status));
            UserRecord user{account, id, (entry.usri3_flags & UF_ACCOUNTDISABLE) == 0,
                (entry.usri3_flags & UF_LOCKOUT) != 0, std::nullopt, std::nullopt,
                std::nullopt, {}};
            if (entry.usri3_password_age && entry.usri3_password_age != UINT32_MAX)
                user.password_set_at = now_utc() - std::chrono::seconds{entry.usri3_password_age};
            if (entry.usri3_last_logon) user.last_logon_at =
                std::chrono::time_point_cast<UtcTicks>(std::chrono::sys_seconds{std::chrono::seconds{entry.usri3_last_logon}});
            user.logon_count = entry.usri3_num_logons;
            LPBYTE groups_raw = nullptr;
            DWORD groups_read = 0, groups_total = 0;
            const auto groups_status = NetUserGetLocalGroups(nullptr, entry.usri3_name, 0,
                LG_INCLUDE_INDIRECT, &groups_raw, MAX_PREFERRED_LENGTH, &groups_read, &groups_total);
            NetBuffer groups_owner(groups_raw);
            if (groups_status == NERR_Success || groups_status == ERROR_MORE_DATA) {
                user.local_groups_complete = groups_status == NERR_Success;
                const auto* groups = static_cast<LOCALGROUP_USERS_INFO_0*>(static_cast<void*>(groups_raw));
                for (DWORD j = 0; j < groups_read; ++j) {
                    auto group_sid = lookup_sid(groups[j].lgrui0_name);
                    if (group_sid) user.local_group_sids.push_back(*group_sid);
                    else { user.unresolved_local_group_names.push_back(to_utf8(groups[j].lgrui0_name)); }
                }
                std::sort(user.local_group_sids.begin(), user.local_group_sids.end());
            } else {
                log_failure("NetUserGetLocalGroups " + account, win32_failure(groups_status));
                user.local_groups_complete = false;
            }
            users.push_back(std::move(user));
        }
        if (status == NERR_Success) break;
    }
    std::sort(users.begin(), users.end(), [](const auto& a, const auto& b) { return a.name < b.name; });
    result.data.emplace(UserCollection{std::move(users), identities_complete});
    return result;
}

Result<GroupCollection> query_groups() {
    Result<GroupCollection> result;
    std::vector<GroupRecord> groups;
    bool identities_complete = true;
    std::optional<std::vector<std::byte>> machine;
    bool domain_checked = false;
    DWORD_PTR resume = 0;
    for (;;) {
        LPBYTE raw = nullptr;
        DWORD read = 0, total = 0;
        const NET_API_STATUS status = NetLocalGroupEnum(nullptr, 0, &raw, MAX_PREFERRED_LENGTH,
            &read, &total, &resume);
        NetBuffer owner(raw);
        if (status != NERR_Success && status != ERROR_MORE_DATA) {
            log_failure("NetLocalGroupEnum level 0", win32_failure(status));
            result.gap.insert("Local groups identities were not fully obtained.");
            identities_complete = false;
            if (groups.empty()) return result;
            break;
        }
        const auto* entries = static_cast<LOCALGROUP_INFO_0*>(static_cast<void*>(raw));
        for (DWORD i = 0; i < read; ++i) {
            const auto group_name = to_utf8(entries[i].lgrpi0_name);
            auto resolved_sid = lookup_sid(entries[i].lgrpi0_name);
            const auto group_sid = resolved_sid.value_or("");
            if (!domain_checked) {
                machine = machine_domain_sid();
                domain_checked = true;
            }
            GroupRecord group{group_name, group_sid, {}};
            DWORD_PTR member_resume = 0;
            for (;;) {
                LPBYTE members_raw = nullptr;
                DWORD members_read = 0, members_total = 0;
                const auto member_status = NetLocalGroupGetMembers(nullptr, entries[i].lgrpi0_name,
                    2, &members_raw, MAX_PREFERRED_LENGTH, &members_read, &members_total, &member_resume);
                NetBuffer members_owner(members_raw);
                if (member_status != NERR_Success && member_status != ERROR_MORE_DATA) {
                    log_failure("NetLocalGroupGetMembers level 2 " + group_name, win32_failure(member_status));
                    group.members_complete = false;
                    break;
                }
                const auto* members = static_cast<LOCALGROUP_MEMBERS_INFO_2*>(static_cast<void*>(members_raw));
                for (DWORD j = 0; j < members_read; ++j) {
                    const auto& member = members[j];
                    std::string kind = "other";
                    const auto member_sid = from_sid(member.lgrmi2_sid);
                    const bool built_in = member_sid.starts_with("S-1-5-32-");
                    const bool account_kind = member.lgrmi2_sidusage == SidTypeUser ||
                        member.lgrmi2_sidusage == SidTypeGroup || member.lgrmi2_sidusage == SidTypeAlias;
                    const auto local = machine && !built_in && account_kind ?
                        belongs_to_machine(member.lgrmi2_sid, machine->data()) : std::nullopt;
                    if (member.lgrmi2_sidusage == SidTypeWellKnownGroup)
                        kind = "well_known";
                    else if (member.lgrmi2_sidusage == SidTypeUser && local)
                        kind = *local ? "local_account" : "domain_account";
                    else if (member.lgrmi2_sidusage == SidTypeGroup || member.lgrmi2_sidusage == SidTypeAlias) {
                        if (built_in) kind = "local_group";
                        else if (local) kind = *local ? "local_group" : "domain_group";
                    }
                    if (kind == "other") {
                        if (machine && (!account_kind || local))
                            log_failure(std::format("classifying local group {} member {}", group_name, member_sid),
                                std::format("unsupported SID_NAME_USE {}", static_cast<unsigned>(member.lgrmi2_sidusage)));
                    }
                    group.members.push_back({member_sid, kind, to_utf8(member.lgrmi2_domainandname ? member.lgrmi2_domainandname : L"")});
                }
                if (member_status == NERR_Success) break;
            }
            groups.push_back(std::move(group));
        }
        if (status == NERR_Success) break;
    }
    std::sort(groups.begin(), groups.end(), [](const auto& a, const auto& b) { return a.name < b.name; });
    result.data.emplace(GroupCollection{std::move(groups), identities_complete});
    return result;
}

Result<std::vector<ProfileRecord>> query_profiles(StopEvents stop, bool* complete, bool* identities_complete) {
    if (complete) *complete = false;
    if (identities_complete) *identities_complete = false;
    Result<std::vector<ProfileRecord>> result;
    if (stop.requested()) {
        result.gap.insert("User profile directories were not read because collection was stopped.");
        return result;
    }
    constexpr std::string_view root = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
    auto listed = query_subkeys(root, stop);
    result.gap.merge(listed.gap);
    if (!listed.data) return result;
    // Profile SID coverage can be complete even when one required directory is unknown.
    // Keep the two outcomes separate for identity baselines versus directory consumers.
    bool covered = !*listed.data || (**listed.data).complete;
    const bool identities_read = covered;
    std::vector<ProfileRecord> profiles;
    if (*listed.data) for (const auto& id : (*listed.data)->names) {
        if (stop.requested()) break;
        PSID parsed = nullptr;
        if (!ConvertStringSidToSidW(to_utf16(id).c_str(), &parsed)) continue;
        LocalFree(parsed);
        const auto path = std::string(root) + "\\" + id;
        auto key = query_value(path, "ProfileImagePath");
        result.gap.merge(key.gap);
        if (!key.data) { covered = false; profiles.push_back({id, "", std::nullopt}); continue; }
        const auto* value = *key.data ? &**key.data : nullptr;
        if (!value || (value->type != REG_SZ && value->type != REG_EXPAND_SZ) ||
            !value->text || value->text->empty()) {
            covered = false;
            if (key.gap.empty()) {
                log_failure("reading profile directory " + path,
                    !value ? "ProfileImagePath is missing" : "ProfileImagePath must be nonempty REG_SZ or REG_EXPAND_SZ text");
                result.gap.insert(std::format("The profile directory scope for {} was not obtained because ProfileImagePath was missing, empty or not usable path text.", id));
            }
            profiles.push_back({id, "", std::nullopt});
            continue;
        }
        auto profile = *(**key.data).text;
        if (profile.find('%') != std::string::npos) {
            auto expanded = expand_system_variables(to_utf16(profile));
            result.gap.merge(expanded.gap);
            if (expanded.data && *expanded.data) profile = to_utf8(**expanded.data);
            else { covered = false; result.gap.insert(std::format("Profile path for {} retained unresolved environment variables.", id)); }
        }
        const auto slash = profile.find_last_of("\\/");
        const auto directory = slash == std::string::npos ? profile : profile.substr(slash + 1);
        profiles.push_back({id, directory, profile});
    }
    if (stop.requested()) {
        result.gap.insert("Some user profile directories were not read because collection was stopped.");
        if (profiles.empty()) return result;
    }
    std::sort(profiles.begin(), profiles.end(), [](const auto& a, const auto& b) { return a.sid < b.sid; });
    if (complete) *complete = covered && !stop.requested();
    if (identities_complete) *identities_complete = identities_read && !stop.requested();
    result.data.emplace(std::move(profiles));
    return result;
}

Result<std::vector<LogonSession>> query_logon_sessions() {
    Result<std::vector<LogonSession>> result;
    ULONG count = 0;
    PLUID ids = nullptr;
    NTSTATUS status = LsaEnumerateLogonSessions(&count, &ids);
    if (status != 0) {
        log_failure("LsaEnumerateLogonSessions", nt_failure(static_cast<std::uint32_t>(status)));
        result.gap.emplace("Logon sessions were not read because LSA enumeration failed.");
        return result;
    }
    LsaBuffer owner(ids);
    std::vector<LogonSession> sessions;
    for (ULONG i = 0; i < count; ++i) {
        const std::uint64_t logon_id = (static_cast<std::uint64_t>(static_cast<std::uint32_t>(ids[i].HighPart)) << 32) | ids[i].LowPart;
        // LocalSystem has a fixed LUID and may have no normal LSA logon details.
        if (logon_id == 0x3e7ULL) continue;
        PSECURITY_LOGON_SESSION_DATA raw = nullptr;
        status = LsaGetLogonSessionData(&ids[i], &raw);
        if (status != 0 || !raw) {
            log_failure(std::format("LsaGetLogonSessionData LUID {:08x}:{:08x}", static_cast<std::uint32_t>(ids[i].HighPart), ids[i].LowPart),
                status != 0 ? nt_failure(static_cast<std::uint32_t>(status)) : "session data was absent");
            sessions.push_back({logon_id, {}, {}, {}, std::nullopt, std::nullopt, std::nullopt});
            continue;
        }
        LsaBuffer data(raw);
        const auto id = from_sid(raw->Sid);
        if (id == "S-1-5-18" || id == "S-1-5-19" || id == "S-1-5-20" ||
            id.starts_with("S-1-5-90-") || id.starts_with("S-1-5-96-")) continue;
        const auto user = from_lsa(raw->UserName);
        if (id.empty() && user.empty() && raw->LogonType == UndefinedLogonType) continue;
        const auto zone = from_lsa(raw->LogonDomain);
        const auto ticks = static_cast<std::uint64_t>(raw->LogonTime.QuadPart);
        auto when = filetime_to_utc(FILETIME{static_cast<DWORD>(ticks), static_cast<DWORD>(ticks >> 32)});
        sessions.push_back({logon_id, user, zone, id, raw->LogonType, when, raw->Session});
    }
    std::sort(sessions.begin(), sessions.end(), [](const auto& a, const auto& b) {
        if (a.logon_at != b.logon_at) return a.logon_at > b.logon_at;
        return a.logon_id < b.logon_id;
    });
    result.data.emplace(std::move(sessions));
    return result;
}

Result<SmbSessionCollection> query_smb_sessions() {
    Result<SmbSessionCollection> result;
    std::vector<SmbSession> sessions;
    bool identities_complete = true;
    DWORD resume = 0;
    for (;;) {
        LPBYTE raw = nullptr;
        DWORD count = 0, total = 0;
        const auto status = NetSessionEnum(nullptr, nullptr, nullptr, 502, &raw,
            MAX_PREFERRED_LENGTH, &count, &total, &resume);
        NetBuffer owner(raw);
        if (status != NERR_Success && status != ERROR_MORE_DATA) {
            log_failure("NetSessionEnum level 502", win32_failure(status));
            result.gap.insert("SMB sessions identities were not fully obtained.");
            identities_complete = false;
            if (sessions.empty()) return result;
            break;
        }
        const auto* items = static_cast<SESSION_INFO_502*>(static_cast<void*>(raw));
        for (DWORD i = 0; i < count; ++i) {
            sessions.push_back({to_utf8(items[i].sesi502_cname ? items[i].sesi502_cname : L""),
                to_utf8(items[i].sesi502_username ? items[i].sesi502_username : L"")});
        }
        if (status == NERR_Success) break;
    }
    result.data.emplace(SmbSessionCollection{std::move(sessions), identities_complete});
    return result;
}

} // namespace investigator
