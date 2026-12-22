#pragma once

#include "common.h"
#include "runtime/exec.h"

namespace investigator {

struct RegistryValue {
    std::string name; // Empty means the default value.
    std::optional<std::uint32_t> type;
    std::vector<std::byte> data;
    std::optional<std::string> text; // Decoded string types only; REG_EXPAND_SZ variables remain unexpanded.
    bool data_obtained = true; // A retained name with unknown content is not a confirmed empty value.
};

// Opens only: false means confirmed absence; failed opens leave data absent.
Result<bool> registry_key_exists(std::string_view key_path);

// Only the named value is read; an empty name selects the default value.
// Missing key/value is nullopt; a failed read leaves data absent.
Result<std::optional<RegistryValue>> query_value(std::string_view key_path, std::string_view value_name);

struct RegistryNames {
    std::vector<std::string> names;
    bool complete = true;
};
// Missing key is nullopt; a partial enumeration retains names with complete=false.
// Neither operation reads payloads or the last-write timestamp.
Result<std::optional<RegistryNames>> query_subkeys(std::string_view key_path, StopEvents stop = {});
Result<std::optional<RegistryNames>> query_value_names(std::string_view key_path, StopEvents stop = {});

// Reads only the key's last-write time, without enumerating values or subkeys.
// A missing key or zero time is nullopt; a failed read leaves data absent.
Result<std::optional<UtcTime>> query_key_last_write_time(std::string_view key_path);

struct RegistryKey {
    std::optional<UtcTime> last_write_time;
    std::vector<RegistryValue> values;
    std::vector<std::string> subkeys;
    bool complete = true; // Requested value/subkey identity enumeration; payload acquisition is per value.
};

// Unknown payloads retain their enumerated value names; only confirmed absence omits that value.
// Reads direct subkey names only when include_subkeys is true; named-value reads use query_value.
Result<std::optional<RegistryKey>> query_key(std::string_view key_path, StopEvents stop = {}, bool include_subkeys = true);

struct RegistryHit {
    std::string key_path;
    std::optional<std::string> value_name;
};

struct RegistrySearchResult {
    std::vector<RegistryHit> hits;
    bool complete = true;
};
// Case-insensitive substring search of names, never value contents; no depth or hit-count cap.
// Stops/failures retain partial hits with complete=false; a missing root is nullopt.
Result<std::optional<RegistrySearchResult>> search_tree(std::string_view root_path,
    std::string_view needle, StopEvents stop = {});
Result<void> load_hive(std::string_view hive_file, std::string_view mount_id);
Result<void> unload_hive(std::string_view mount_id);

struct ExecutionValue {
    std::string source;
    std::string name;
    std::optional<std::string> path;
    std::optional<UtcTime> last_run;
    std::string user_sid;
    std::string source_key; // Full source key/value identity, including the original encoded UserAssist name.
};
struct ExecutionValueCoverage {
    bool bam_obtained = false, bam_complete = false;
    bool userassist_obtained = false, userassist_complete = false;
};
// Source identity coverage, independent of optional timestamp/count decoding.
// Resets coverage on entry; an unavailable user hive cannot establish an empty UserAssist range.
Result<std::vector<ExecutionValue>> query_execution_values(StopEvents stop = {}, ExecutionValueCoverage* coverage = nullptr);

} // namespace investigator
