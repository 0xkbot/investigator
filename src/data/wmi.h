#pragma once

#include "common.h"
#include "runtime/exec.h"

#include <map>
#include <set>
#include <variant>

namespace investigator {

using ComValue = std::variant<std::monostate, std::string, std::int64_t, std::uint64_t,
    bool, double, std::vector<std::byte>, std::vector<std::string>>;
struct WmiInstance {
    std::string path;
    std::string class_name;
    std::map<std::string, ComValue> properties; // Known NULL/EMPTY is monostate; unread/unsupported fields are absent.
    std::set<std::string> incomplete_properties; // Present properties whose array members were only partly read.
};
struct WmiQueryResult {
    std::vector<WmiInstance> records;
    bool identities_complete = true;
};
inline constexpr std::uint32_t kWmiQueryTimeoutMs = 30000;
// Caller initializes COM. Each call owns its connection/enumerator and returns records sorted by
// case-folded __RELPATH; column-selective WQL still obtains __RELPATH and __CLASS.
// Mid-enumeration failure retains records with identities_complete=false; property loss is independent.
Result<WmiQueryResult> query_instances(std::string_view wmi_namespace, std::string_view wql, StopEvents stop = {});

struct WmiSubscription {
    std::string filter_name;
    std::string trigger_condition;
    std::string consumer_name;
    std::string consumer_class;
    std::string binding_path;
    std::map<std::string, ComValue> consumer_fields;
    bool filter_name_known = false; // Separates unknown filter names from confirmed empty names.
    bool payload_complete = false; // One alternative main payload is nonempty, or both are confirmed empty/NULL.
};
struct WmiSubscriptionCollection {
    std::vector<WmiSubscription> records;
    bool identities_complete = true;
    bool properties_complete = true;
};
// Binding identities survive missing filter/consumer properties; no bindings means no further queries.
Result<WmiSubscriptionCollection> query_event_subscriptions(StopEvents stop = {});

} // namespace investigator
