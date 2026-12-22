#pragma once

#include "common.h"
#include "runtime/exec.h"

namespace investigator {

struct UserRecord {
    std::string name;
    std::string sid;
    bool enabled;
    bool locked;
    std::optional<UtcTime> password_set_at;
    std::optional<UtcTime> last_logon_at;
    std::optional<std::uint32_t> logon_count;
    std::vector<std::string> local_group_sids;
    bool local_groups_complete = true; // Membership enumeration, independent of SID name resolution.
    std::vector<std::string> unresolved_local_group_names;
};
struct GroupMember { std::string sid; std::string kind; std::string name; };
struct GroupRecord {
    std::string name;
    std::string sid;
    std::vector<GroupMember> members;
    bool members_complete = true;
};
struct ProfileRecord {
    std::string sid;
    std::string name;
    std::optional<std::string> profile_path; // Unknown path does not erase an enumerated SID.
};
struct LogonSession {
    std::uint64_t logon_id; // Full LUID; the high 32 bits are part of the session identity.
    std::string user;
    std::string domain;
    std::string sid;
    std::optional<std::uint32_t> logon_type;
    std::optional<UtcTime> logon_at;
    std::optional<std::uint32_t> session_id;
};

struct UserCollection { std::vector<UserRecord> records; bool identities_complete = true; };
struct GroupCollection { std::vector<GroupRecord> records; bool identities_complete = true; };

// Users/groups are local only and sorted by name; missing details retain enumerated identities.
// identities_complete concerns enumeration, not optional property acquisition.
Result<UserCollection> query_users();
Result<GroupCollection> query_groups();
// Sorted by SID. Valid SID entries with missing/malformed paths leave a per-user scope gap.
// Both outputs reset on entry: complete covers directories, identities_complete covers SID enumeration.
Result<std::vector<ProfileRecord>> query_profiles(StopEvents stop = {}, bool* complete = nullptr, bool* identities_complete = nullptr);
// Sorted newest first; excludes fixed background identities.
// Also excludes records with neither a SID nor a user name when the logon type is undefined.
// Other detail failures retain LUIDs; see the account owner contract for the exact return scope.
Result<std::vector<LogonSession>> query_logon_sessions();
// Thread-safe run-lifetime cache, including lookup failures; unresolved names are optional display facts.
// The first lookup may contact a domain controller; cache hits do not retry it.
std::optional<std::string> resolve_sid_name(std::string_view sid);
// Uses the same cache first, then resolves a single name; never enumerates directory accounts.
std::optional<std::string> resolve_account_sid(std::string_view name);

struct SmbSession {
    std::string client;
    std::string user; // Full source username, including any domain prefix.
};
struct SmbSessionCollection { std::vector<SmbSession> records; bool identities_complete = true; };
Result<SmbSessionCollection> query_smb_sessions();

} // namespace investigator
