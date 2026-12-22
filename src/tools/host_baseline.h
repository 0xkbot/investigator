#pragma once

#include "common.h"
#include "data/account.h"
#include "runtime/exec.h"
#include <map>

namespace investigator {
struct RdpClientRecord {
    std::string user_sid;
    std::string server;
    std::optional<std::string> username;
};
struct ShareRecord { std::string name; std::string path; };

struct VolumeRecord {
    std::string root;
    std::string file_system;
    std::optional<UtcTime> usn_first_record;
};
struct NetworkInterface {
    std::string name;
    std::string description;
    bool connected;
    std::vector<std::string> addresses;
};
struct HostsEntry {
    std::string address;
    std::vector<std::string> names;
};
struct DnsCacheEntry {
    std::string source_path;
    std::optional<std::string> name;
    std::optional<std::string> data;
};
Result<std::vector<DnsCacheEntry>> query_dns_cache(StopEvents stop = {});
struct SecurityProduct {
    std::string name;
    std::string state;
    std::string path;
    std::optional<UtcTime> timestamp; // SecurityCenter timestamp; absent when missing or not decoded.
};
// Recognize only registration identity; do not probe installed files or protection state.
bool is_defender_registration(const SecurityProduct& product);
// Compare repeated registrations of the same product: valid/latest time, then stable name/path.
bool prefer_security_product_registration(const SecurityProduct& candidate, const SecurityProduct& current);
struct SecuritySetting {
    std::string area;
    std::string name;
    std::string value;
    std::string source;
};
struct HostBaseline {
    std::string computer_name;
    std::string run_as_sid;
    std::string run_as_name;
    std::string os_version;
    std::string product_name;
    std::string product_type;
    std::optional<UtcTime> installed_at;
    std::optional<UtcTime> booted_at;
    std::string timezone;
    std::optional<bool> secure_boot_enabled;
    std::string domain;
    std::vector<VolumeRecord> volumes;
    std::vector<NetworkInterface> interfaces;
    std::vector<DnsCacheEntry> dns_cache;
    std::vector<HostsEntry> hosts_entries;
    std::optional<std::string> proxy_server;
    std::optional<std::string> proxy_bypass;
    std::vector<SecurityProduct> security_products;
    std::vector<SecuritySetting> security_settings;
    std::vector<UserRecord> users;
    std::vector<GroupRecord> groups;
    std::vector<ProfileRecord> profiles;
    std::vector<LogonSession> logon_sessions; // Already filtered by query_logon_sessions; baseline adds no exclusions.
    std::vector<ShareRecord> shares;
    std::vector<SmbSession> smb_sessions;
    std::vector<RdpClientRecord> rdp_clients;
    std::map<std::string, Gap, std::less<>> section_gaps;
};
HostBaseline query_host_baseline();

} // namespace investigator
