#include "tools/log.h"
#include "tools/overview.h"

#include "data/eventlog.h"
#include <agent.h>

#include <objbase.h>

#include <algorithm>
#include <charconv>
#include <array>
#include <filesystem>
#include <ranges>
#include <set>
#include <format>
#include <map>
#include <tuple>

namespace investigator {
namespace {

enum class EventActivityKind { ExactPayload, SecurityOperation, SysmonDirectory, DefenderConfiguration, DefenderOperation, PowerShellContext };
struct EventActivity {
    EventActivityKind kind = EventActivityKind::ExactPayload;
    std::vector<const EventRecord*> records;
    std::string configuration;
};
bool event_activity_instance_field(const EventRecord& event, EventActivityKind kind, std::string_view name);

struct EventPage {
    Gap gap;
    struct Row {
        std::string provider;
        std::uint32_t event_id;
        std::string text;
        std::size_t count; // Original events represented by this complete display item.
        std::uint8_t level;
        UtcTime sort_time;
        std::uint64_t sort_id;
        bool unresolved = false;
    };
    std::vector<Row> events;
    bool unresolved_candidates = false;
    bool event_data_incomplete = false, user_data_incomplete = false;
    std::string overview;
    std::vector<TextPageItem> display;
    TextPagePosition position;
    bool obtained = false;
    bool exhausted = false;
    bool records_complete = true;
    std::size_t row_limit = 200;
    std::string scope;
};

std::string level_name(std::uint8_t level) {
    switch (level) {
    case 1: return "Critical";
    case 2: return "Error";
    case 3: return "Warning";
    case 4: return "Information";
    case 5: return "Verbose";
    default: return std::to_string(level);
    }
}

std::string field(const EventRecord& event, std::string_view name) {
    for (const auto& item : event.fields) if (item.name && *item.name == name) return item.value;
    return {};
}

bool security_operation(const EventRecord& event) {
    if (event.channel != "Security" || event.provider != "Microsoft-Windows-Security-Auditing") return false;
    switch (event.event_id) {
    case 4624: case 4625: case 4648: case 4672: case 5140: case 5145: case 5156: return true;
    default: return false;
    }
}

using Fields = std::vector<std::pair<std::string, std::string>>;

bool unique_fields(const EventRecord& event) {
    std::set<std::string_view> names;
    for (const auto& [name, value] : event.fields) {
        (void)value;
        if (name && !names.insert(*name).second) return false;
    }
    return true;
}

std::string configuration_item(const EventRecord& event) {
    if (!unique_fields(event)) return {};
    const auto old_value = field(event, "Old Value"), new_value = field(event, "New Value");
    const auto old_end = old_value.find(" = "), new_end = new_value.find(" = ");
    if (old_end == std::string::npos || new_end == std::string::npos || old_end != new_end ||
        old_value.rfind(" = ") != old_end || new_value.rfind(" = ") != new_end ||
        old_value.compare(0, old_end, new_value, 0, new_end) != 0) return {};
    const auto item = old_value.substr(0, old_end);
    if (!item.starts_with("HKLM\\") && !item.starts_with("HKCU\\") &&
        !item.starts_with("HKEY_LOCAL_MACHINE\\") && !item.starts_with("HKEY_CURRENT_USER\\")) return {};
    return item;
}

bool powershell_instance(const EventRecord& event, std::string_view name) {
    return name == "SequenceNumber" || name == "HostId" || name == "RunspaceId" || name == "PipelineId" ||
        ((event.event_id == 600 || event.event_id == 601) && name == "ProviderName");
}

std::optional<Fields> powershell_context(const EventRecord& event) {
    if (event.channel != "Windows PowerShell" || event.provider != "PowerShell" || event.version != 0 ||
        (event.event_id != 400 && event.event_id != 403 && event.event_id != 600 && event.event_id != 601) ||
        !event.event_data_complete || !event.user_data_complete || !unique_fields(event)) return std::nullopt;
    std::vector<std::string_view> unnamed;
    for (const auto& item : event.fields) if (!item.name) unnamed.push_back(item.value);
    if (unnamed.size() != 3) return std::nullopt;
    constexpr std::array known{"NewEngineState", "PreviousEngineState", "ProviderName", "NewProviderState",
        "SequenceNumber", "HostName", "HostVersion", "HostId", "HostApplication", "EngineVersion", "RunspaceId",
        "PipelineId", "CommandName", "CommandType", "ScriptName", "CommandPath", "CommandLine"};
    const auto raw = unnamed[2];
    Fields fields;
    std::set<std::string> names;
    for (std::size_t start = 0; start < raw.size();) {
        const auto end = raw.find('\n', start);
        auto line = std::string_view(raw).substr(start, end == std::string::npos ? raw.size() - start : end - start);
        start = end == std::string::npos ? raw.size() : end + 1;
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        while (!line.empty() && (line.front() == '\t' || line.front() == ' ')) line.remove_prefix(1);
        if (line.empty()) continue;
        const auto equals = line.find('=');
        if (equals == std::string_view::npos) return std::nullopt;
        const std::string name(line.substr(0, equals));
        if (std::ranges::find(known, name) == known.end() || !names.insert(name).second) return std::nullopt;
        fields.emplace_back(name, line.substr(equals + 1));
    }
    const auto get = [&](std::string_view name) -> std::optional<std::string_view> {
        for (const auto& [key, value] : fields) if (key == name) return value;
        return std::nullopt;
    };
    for (const auto name : {"SequenceNumber", "HostName", "HostVersion", "HostId", "HostApplication", "EngineVersion",
                             "RunspaceId", "PipelineId", "CommandName", "CommandType", "ScriptName", "CommandPath", "CommandLine"})
        if (!get(name)) return std::nullopt;
    if (fields.size() != 15 || get("HostName")->empty() || get("HostApplication")->empty()) return std::nullopt;
    const auto sequence = *get("SequenceNumber");
    if (sequence.empty() || sequence.find_first_not_of("0123456789") != std::string_view::npos) return std::nullopt;
    const bool engine = event.event_id == 400 || event.event_id == 403;
    const auto first = get(engine ? "NewEngineState" : "ProviderName");
    const auto second = get(engine ? "PreviousEngineState" : "NewProviderState");
    if (!first || !second || *first != unnamed[0] || *second != unnamed[1]) return std::nullopt;
    return fields;
}

std::string event_field_label(const std::optional<std::string>& name, std::size_t unnamed) {
    return name ? "EventData/" + nlohmann::json(*name).dump() : std::format("EventData/[unnamed:{}]", unnamed);
}

std::string event_field_value(std::string_view label, std::string_view value) {
    return label.ends_with("Sid\"") && value.starts_with("S-1-") ? account_display(value) : std::string(value);
}

std::string dynamic_tsv(const std::vector<std::string>& cells) {
    std::string row;
    for (const auto& cell : cells) { auto encoded = tsv_row({cell}); encoded.back() = '\t'; row += encoded; }
    if (!row.empty()) row.back() = '\n';
    return row;
}


Fields activity_fields(const EventRecord& event, EventActivityKind kind, bool instances) {
    Fields fields;
    std::size_t unnamed = 0;
    for (const auto& item : event.fields) {
        if (!item.name) ++unnamed;
        const auto name = item.name ? *item.name : std::format("Data{}", unnamed);
        const auto label = event_field_label(item.name, unnamed);
        if (kind == EventActivityKind::PowerShellContext && !item.name && unnamed == 3) {
            const auto context = powershell_context(event);
            for (const auto& [key, content] : *context)
                if (powershell_instance(event, key) == instances) fields.emplace_back(label + '/' + nlohmann::json(key).dump(), content);
        } else {
            const bool instance = kind == EventActivityKind::PowerShellContext ?
                !item.name && event_activity_instance_field(event, kind, name) : event_activity_instance_field(event, kind, name);
            if (instance == instances) fields.emplace_back(label, item.value);
        }
    }
    return fields;
}

EventActivityKind activity_kind(const EventRecord& event, std::string& directory, std::string& configuration) {
    if (!event.event_data_complete || !event.user_data_complete) return EventActivityKind::ExactPayload;
    if (security_operation(event) && unique_fields(event)) return EventActivityKind::SecurityOperation;
    if (powershell_context(event)) return EventActivityKind::PowerShellContext;
    const bool defender = (event.channel == "Microsoft-Windows-Windows Defender/Operational" ||
        event.channel == "Microsoft-Windows-Windows Defender/WHC") &&
        event.provider == "Microsoft-Windows-Windows Defender" && event.version == 0 && unique_fields(event);
    if (defender) {
        if (event.event_id == 5007) {
            configuration = configuration_item(event);
            if (!configuration.empty()) return EventActivityKind::DefenderConfiguration;
        }
        switch (event.event_id) {
        case 1000: case 1001: case 1002: case 1006: case 1007: case 1116: case 1117: case 1150: case 1151:
            return EventActivityKind::DefenderOperation;
        default: break;
        }
    }
    if (event.channel != "Microsoft-Windows-Sysmon/Operational" || event.provider != "Microsoft-Windows-Sysmon" ||
        !event.version) return EventActivityKind::ExactPayload;
    std::vector<std::string_view> required;
    if (event.event_id == 11 && *event.version == 2)
        required = {"RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "TargetFilename", "CreationUtcTime", "User"};
    else if ((event.event_id == 23 || event.event_id == 26) && *event.version == 5) {
        required = {"RuleName", "UtcTime", "ProcessGuid", "ProcessId", "User", "Image", "TargetFilename", "Hashes", "IsExecutable"};
        if (event.event_id == 23) required.push_back("Archived");
    } else return EventActivityKind::ExactPayload;
    for (const auto name : required)
        if (std::ranges::count_if(event.fields, [&](const auto& item) { return item.name && *item.name == name; }) != 1)
            return EventActivityKind::ExactPayload;
    const auto process = field(event, "ProcessId");
    std::uint32_t pid = 0;
    const auto [end, error] = std::from_chars(process.data(), process.data() + process.size(), pid);
    if (error != std::errc{} || end != process.data() + process.size() || pid == 0)
        return EventActivityKind::ExactPayload;
    GUID guid{};
    const auto guid_text = field(event, "ProcessGuid");
    if (guid_text.size() != 38 || guid_text.front() != '{' || guid_text.back() != '}')
        return EventActivityKind::ExactPayload;
    const auto process_guid = to_utf16(guid_text);
    if (FAILED(CLSIDFromString(process_guid.c_str(), &guid)) || IsEqualGUID(guid, GUID{}))
        return EventActivityKind::ExactPayload;
    const auto image = field(event, "Image"), user = field(event, "User");
    if (image.empty() || image == "-" || user.empty() || user == "-") return EventActivityKind::ExactPayload;
    const std::filesystem::path target(to_utf16(field(event, "TargetFilename")));
    if (!target.is_absolute() || target.filename().empty() || target.parent_path().empty())
        return EventActivityKind::ExactPayload;
    directory = to_utf8(target.parent_path().wstring());
    return EventActivityKind::SysmonDirectory;
}

bool raw_event_field(std::string_view name) {
    return name == "EventData/\"ScriptBlockText\"" || name == "EventData/\"CommandLine\"";
}

std::string event_fields(const EventRecord& event, EventActivityKind kind = EventActivityKind::ExactPayload,
                         bool common_only = false) {
    std::string result;
    bool artifact = false;
    if (event.version) result += tsv_row({"System/Version", std::to_string(*event.version)});
    if (event.keywords) result += tsv_row({"System/Keywords", *event.keywords});
    if (event.user_sid) result += tsv_row({"System/Security/@UserID", account_display(*event.user_sid)});
    if (!event.event_data_complete) result += tsv_row({"EventData", "not completely obtained"});
    if (!event.user_data_complete) result += tsv_row({"UserData", "not completely obtained"});
    const auto fields = activity_fields(event, common_only ? kind : EventActivityKind::ExactPayload, false);
    for (const auto& [name, value] : fields) {
        artifact |= run_artifact_path(value);
        if (raw_event_field(name)) continue;
        result += tsv_row({name, event_field_value(name, value)});
    }
    if (artifact) result += tsv_row({"flags", "run_artifact"});
    return result;
}

std::string event_raw_fields(const EventRecord& event) {
    std::string result;
    std::size_t unnamed = 0;
    for (const auto& item : event.fields) {
        if (!item.name) ++unnamed;
        const auto label = event_field_label(item.name, unnamed);
        if (raw_event_field(label)) result += "\n" + label + ":\n" + fence_host_text(item.value);
    }
    if (event.user_data_xml) result += "\nUserData XML:\n" + fence_host_text(*event.user_data_xml);
    return result;
}

std::string event_text(const EventRecord& event) {
    return "field\tvalue\n" + tsv_row({"record_id", std::to_string(event.record_id)}) +
        tsv_row({"time", format_time_precise(event.time_created)}) + tsv_row({"channel", event.channel}) +
        tsv_row({"provider", event.provider}) + tsv_row({"event_id", std::to_string(event.event_id)}) +
        tsv_row({"level", level_name(event.level)}) +
        event_fields(event) + event_raw_fields(event);
}

bool event_activity_instance_field(const EventRecord& event, EventActivityKind kind, std::string_view name) {
    switch (kind) {
    case EventActivityKind::ExactPayload: return false;
    case EventActivityKind::DefenderConfiguration: return name == "Old Value" || name == "New Value";
    case EventActivityKind::PowerShellContext:
        return name == "Data3" || ((event.event_id == 600 || event.event_id == 601) && name == "Data1");
    case EventActivityKind::DefenderOperation:
        switch (event.event_id) {
        case 1000: return name == "Scan ID";
        case 1001: case 1002:
            return name == "Scan ID" || name == "Scan Time Hours" || name == "Scan Time Minutes" || name == "Scan Time Seconds";
        case 1006: case 1007: case 1116: case 1117: return name == "Detection ID" || name == "Detection Time";
        case 1150: case 1151:
            return name == "Last AV security intelligence age" || name == "Last AS security intelligence age" ||
                name == "Last quick scan age" || name == "Last full scan age" ||
                name == "AV security intelligence creation time" || name == "AS security intelligence creation time" ||
                name == "Last quick scan start time" || name == "Last quick scan end time" ||
                name == "Last full scan start time" || name == "Last full scan end time";
        default: return false;
        }
    case EventActivityKind::SysmonDirectory:
        return name == "UtcTime" || name == "TargetFilename" ||
            (event.event_id == 11 ? name == "CreationUtcTime" : name == "Hashes");
    case EventActivityKind::SecurityOperation:
        if (!security_operation(event)) return false;
        switch (event.event_id) {
        case 4672: return name == "SubjectLogonId";
        case 4624:
            return name == "SubjectLogonId" || name == "TargetLogonId" || name == "TargetLinkedLogonId" ||
                name == "LogonGuid" || name == "IpPort" || name == "ProcessId";
        case 4625: return name == "SubjectLogonId" || name == "IpPort" || name == "ProcessId";
        case 4648:
            return name == "SubjectLogonId" || name == "LogonGuid" || name == "TargetLogonGuid" ||
                name == "ProcessId" || name == "IpPort";
        case 5140: case 5145: return name == "SubjectLogonId" || name == "IpPort";
        case 5156: {
            const auto direction = field(event, "Direction");
            return name == "SourcePort" && (direction == "%%14592" || direction == "%%14593");
        }
        default: return false;
        }
    }
    return false;
}

std::vector<EventActivity> group_event_activities(std::span<const EventRecord* const> records) {
    struct Key {
        const EventRecord* event;
        EventActivityKind kind;
        std::string directory;
        std::string configuration;
        Fields fields;
        std::uint64_t partial_identity = 0;
    };
    const auto less = [](const Key& a, const Key& b) {
        const auto left = std::tie(a.event->channel, a.event->provider, a.event->event_id, a.event->version,
            a.event->level, a.event->user_sid, a.event->keywords, a.event->user_data_xml, a.event->event_data_complete, a.event->user_data_complete, a.partial_identity, a.kind, a.directory, a.configuration);
        const auto right = std::tie(b.event->channel, b.event->provider, b.event->event_id, b.event->version,
            b.event->level, b.event->user_sid, b.event->keywords, b.event->user_data_xml, b.event->event_data_complete, b.event->user_data_complete, b.partial_identity, b.kind, b.directory, b.configuration);
        return left != right ? left < right : a.fields < b.fields;
    };
    std::map<Key, std::vector<const EventRecord*>, decltype(less)> groups(less);
    for (const auto* event : records) {
        Key key{event, EventActivityKind::ExactPayload, {}, {}, {},
            event->event_data_complete && event->user_data_complete ? 0 : event->record_id};
        key.kind = activity_kind(*event, key.directory, key.configuration);
        key.fields.reserve(event->fields.size());
        std::size_t unnamed = 0;
        for (const auto& item : event->fields) {
            if (!item.name) ++unnamed;
            const auto label = event_field_label(item.name, unnamed);
            const auto name = item.name ? *item.name : std::format("Data{}", unnamed);
            if (key.kind == EventActivityKind::PowerShellContext && !item.name && unnamed == 3) {
                const auto context = powershell_context(*event);
                for (const auto& [context_name, content] : *context)
                    key.fields.emplace_back(label + '/' + nlohmann::json(context_name).dump(), powershell_instance(*event, context_name) ? std::string{} : content);
            } else {
                const bool instance = key.kind == EventActivityKind::PowerShellContext ?
                    !item.name && event_activity_instance_field(*event, key.kind, name) : event_activity_instance_field(*event, key.kind, name);
                key.fields.emplace_back(label, instance ? std::string{} : item.value);
            }
        }
        groups[std::move(key)].push_back(event);
    }
    std::vector<EventActivity> result;
    result.reserve(groups.size());
    for (auto& [key, events] : groups) {
        std::sort(events.begin(), events.end(), [](const auto* a, const auto* b) {
            return std::tie(a->time_created, a->record_id, a->channel) < std::tie(b->time_created, b->record_id, b->channel);
        });
        result.push_back({key.kind, std::move(events), key.configuration});
    }
    return result;
}

std::string event_activity_detail_text(const EventActivity& activity, EventQueryOrder order) {
    const auto& first = *activity.records.front();
    if (activity.records.size() == 1) return event_text(first);
    std::string text = "field\tvalue\n";
    text += tsv_row({"channel", first.channel});
    text += tsv_row({"provider", first.provider});
    text += tsv_row({"event_id", std::to_string(first.event_id)});
    text += tsv_row({"level", level_name(first.level)});
    if (!activity.configuration.empty()) text += tsv_row({"configuration", activity.configuration});
    text += event_fields(first, activity.kind, true);
    const auto instance_fields = activity_fields(first, activity.kind, true);
    std::vector<std::string> header{"record_id", "time"};
    for (const auto& [name, value] : instance_fields) { (void)value; header.push_back(name); }
    text += "\ninstances:\n" + dynamic_tsv(header);
    for (std::size_t i = 0; i < activity.records.size(); ++i) {
        const auto& event = *activity.records[order == EventQueryOrder::OldestFirst ? i : activity.records.size() - 1 - i];
        std::vector<std::string> cells{std::to_string(event.record_id), format_time_precise(event.time_created)};
        for (const auto& [name, value] : activity_fields(event, activity.kind, true))
            cells.push_back(value.empty() ? "\"\"" : event_field_value(name, value));
        text += dynamic_tsv(cells);
    }
    text += event_raw_fields(first);
    return text;
}

enum class QueryMatch { Confirmed, Excluded, Unresolved };
struct ExactFieldMatch {
    bool system = false;
    std::string name;
    std::vector<std::string> values;
};
struct LogOptions {
    std::vector<std::string> group_by;
    std::vector<ExactFieldMatch> matches;
};

std::vector<std::string> field_values(const EventRecord& event, std::string_view name) {
    std::vector<std::string> values;
    for (const auto& item : event.fields) if (item.name && *item.name == name) values.push_back(item.value);
    return values;
}

std::optional<std::string> input_field_value(std::string_view name, std::string_view value) {
    if (!name.ends_with("Sid") || value.empty() || value == "-" || value.starts_with("S-1-")) return std::string(value);
    if (value.find('\\') != std::string_view::npos || value.starts_with("<unresolved account ")) return account_sid(value);
    return std::string(value);
}

std::expected<LogOptions, std::string> log_options(const ToolArguments& args) {
    LogOptions result;
    std::set<std::string> groups;
    if (args.contains("group_by")) for (const auto& item : args["group_by"]) {
        auto name = item.get<std::string>();
        if (!groups.insert(name).second) return std::unexpected("group_by: duplicate field name");
        result.group_by.push_back(std::move(name));
    }
    std::set<std::pair<bool, std::string>> conditions;
    if (args.contains("field_match")) for (const auto& item : args["field_match"]) {
        if (item.contains("field") == item.contains("system")) return std::unexpected("field_match: specify exactly one of field and system");
        ExactFieldMatch condition{item.contains("system"), item.at(item.contains("system") ? "system" : "field").get<std::string>(), item.at("values").get<std::vector<std::string>>()};
        if (!conditions.emplace(condition.system, condition.name).second) return std::unexpected("field_match: duplicate condition");
        if (condition.system) {
            if (condition.values.size() != 1) return std::unexpected("field_match: System identities require one value");
            if (condition.name != "provider") {
                const auto& text = condition.values.front();
                std::uint32_t value = 0;
                const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
                if ((condition.name != "event_id" && condition.name != "version") || error != std::errc{} ||
                    end != text.data() + text.size() || text != std::to_string(value) || (condition.name == "version" && value > 255))
                    return std::unexpected("field_match: event_id/version require a canonical decimal value in range");
            }
        } else for (auto& value : condition.values) {
            auto original = input_field_value(condition.name, value);
            if (!original) return std::unexpected("field_match: account identity could not be resolved");
            value = std::move(*original);
        }
        result.matches.push_back(std::move(condition));
    }
    return result;
}

QueryMatch match_event(const EventRecord& event, const LogOptions& options, std::wstring_view folded_needle) {
    bool unresolved = false;
    for (const auto& condition : options.matches) {
        if (condition.system) {
            if (condition.name == "version" && !event.version) { unresolved = true; continue; }
            const auto actual = condition.name == "provider" ? event.provider : condition.name == "event_id" ?
                std::to_string(event.event_id) : std::to_string(*event.version);
            if (actual != condition.values.front()) return QueryMatch::Excluded;
        } else {
            const auto actual = field_values(event, condition.name);
            if (event.event_data_complete) {
                if (actual != condition.values) return QueryMatch::Excluded;
            } else {
                auto expected = condition.values.begin();
                for (const auto& value : actual) {
                    expected = std::find(expected, condition.values.end(), value);
                    if (expected == condition.values.end()) return QueryMatch::Excluded;
                    ++expected;
                }
                unresolved = true;
            }
        }
    }
    if (!folded_needle.empty()) {
        const auto contains = [&](std::string_view value) { return fold_case(to_utf16(value)).find(folded_needle) != std::wstring::npos; };
        const bool hit = std::ranges::any_of(event.fields, [&](const auto& item) { return contains(item.value); }) ||
            (event.user_data_xml && contains(*event.user_data_xml));
        if (!hit) {
            if (event.event_data_complete && event.user_data_complete) return QueryMatch::Excluded;
            unresolved = true;
        }
    }
    return unresolved ? QueryMatch::Unresolved : QueryMatch::Confirmed;
}

using EventCohort = std::tuple<std::string, std::uint32_t, std::optional<std::uint8_t>>;
using JointValues = std::vector<std::vector<std::string>>;
struct LogCohort {
    EventCohort identity;
    std::vector<const EventRecord*> records;
    std::map<JointValues, std::vector<const EventRecord*>> joint;
    std::size_t unknown_group_records = 0;
};


std::string log_scope_brief(const EventQuery& query) {
    auto text = "Channel:\n" + tsv_row({query.channel});
    if (query.record_id) return text + "Record:\n" + tsv_row({std::to_string(*query.record_id)});
    return text + "Time range (start inclusive, end exclusive):\n" +
        tsv_row({query.start ? format_time_precise(*query.start) : "-", format_time_precise(*query.end)});
}

std::optional<nlohmann::json> refined_log_query(const ToolArguments& original, const EventQuery& query,
    const EventCohort& cohort, const std::vector<std::string>& names, const JointValues* values,
    std::optional<UtcTime> hour = std::nullopt) {
    if (!std::get<2>(cohort)) return std::nullopt;
    auto start = query.start;
    if (hour) start = start ? std::max(*start, *hour) : *hour;
    const auto end = hour ? std::min(*query.end, *hour + std::chrono::hours{1}) : *query.end;
    if (start && end <= *start) return std::nullopt;
    auto result = original;
    result.erase("within_hours"); result.erase("record_id");
    if (start) {
        const auto since_text = format_time_argument(*start);
        result["since"] = since_text;
    } else result.erase("since");
    const auto until_text = format_time_argument(end);
    result["until"] = until_text;
    auto& matches = result["field_match"];
    if (!matches.is_array()) matches = nlohmann::json::array();
    const auto add = [&](bool system, const std::string& name, const std::vector<std::string>& desired) {
        for (const auto& item : matches) if (item.contains(system ? "system" : "field") && item.at(system ? "system" : "field") == name) return;
        matches.push_back({{system ? "system" : "field", name}, {"values", desired}});
    };
    add(true, "provider", {std::get<0>(cohort)});
    add(true, "event_id", {std::to_string(std::get<1>(cohort))});
    add(true, "version", {std::to_string(*std::get<2>(cohort))});
    if (values) for (std::size_t i = 0; i < names.size(); ++i) {
        std::vector<std::string> displayed;
        for (const auto& raw : (*values)[i]) {
            auto value = names[i].ends_with("Sid") && raw.starts_with("S-1-") ? account_display(raw) : raw;
            const auto restored = input_field_value(names[i], value);
            if (!restored || *restored != raw) return std::nullopt;
            displayed.push_back(std::move(value));
        }
        add(false, names[i], displayed);
    }
    return result;
}

std::string log_overview(std::span<const EventRecord> selected, const LogOptions& options,
    const ToolArguments& args, const EventQuery& query,
    std::wstring_view folded_needle) {
    std::map<EventCohort, LogCohort> collected;
    for (const auto& event : selected) {
        if (match_event(event, options, folded_needle) != QueryMatch::Confirmed) continue;
        EventCohort identity{event.provider, event.event_id, event.version};
        auto [at, inserted] = collected.try_emplace(identity);
        if (inserted) at->second.identity = identity;
        auto& cohort = at->second;
        cohort.records.push_back(&event);
        if (!options.group_by.empty()) {
            if (!event.event_data_complete) ++cohort.unknown_group_records;
            else {
                JointValues values;
                for (const auto& name : options.group_by) values.push_back(field_values(event, name));
                cohort.joint[std::move(values)].push_back(&event);
            }
        }
    }
    std::vector<const LogCohort*> ranked;
    for (const auto& [identity, cohort] : collected) { (void)identity; ranked.push_back(&cohort); }
    std::sort(ranked.begin(), ranked.end(), [](const auto* a, const auto* b) {
        return a->records.size() != b->records.size() ? a->records.size() > b->records.size() : a->identity < b->identity;
    });
    std::string text = "Confirmed event observations (counts cover obtained records):\n";
    if (options.group_by.empty()) append_query_overview(text, "Event composition:\nprovider\tevent_id\tversion\trecords\tfirst_observed\tlast_observed\tactive_hours\tpeak_hour_start\tpeak_records\tpeak_share\texample_record_id\n", 1024);
    std::size_t shown_types = 0, shown_records = 0, lead_count = 0;
    std::size_t front = 0, back = ranked.size();
    bool take_head = true;
    std::vector<std::string> leads;
    std::vector<const EventRecord*> representatives;
    constexpr std::size_t reserved = 1024;
    while (front < back) {
        const auto* cohort = take_head ? ranked[front++] : ranked[--back];
        take_head = !take_head;
        const auto& [provider, event_id, version] = cohort->identity;
        const auto [first, last] = std::minmax_element(cohort->records.begin(), cohort->records.end(), [](const auto* a, const auto* b) {
            return std::tie(a->time_created, a->record_id) < std::tie(b->time_created, b->record_id);
        });
        std::map<UtcTime, std::size_t> hours;
        for (const auto* event : cohort->records) ++hours[std::chrono::floor<std::chrono::hours>(event->time_created)];
        auto peak = hours.begin();
        for (auto at = hours.begin(); at != hours.end(); ++at) if (at->second > peak->second) peak = at;
        const auto description = (options.group_by.empty() ? std::string{} : std::string{"Event type:\nprovider\tevent_id\tversion\trecords\tfirst_observed\tlast_observed\tactive_hours\tpeak_hour_start\tpeak_records\tpeak_share\texample_record_id\n"}) +
            tsv_row({provider, std::to_string(event_id), version ? std::to_string(*version) : "unknown",
                std::to_string(cohort->records.size()), format_time_precise((*first)->time_created), format_time_precise((*last)->time_created),
                std::to_string(hours.size()), format_time_precise(peak->first), std::to_string(peak->second),
                std::format("{:.2f}%", 100.0 * static_cast<double>(peak->second) / static_cast<double>(cohort->records.size())),
                std::to_string((*last)->record_id)});
        if (!append_query_overview(text, description, reserved + (options.group_by.empty() ? 0 : 512))) continue;
        ++shown_types; shown_records += cohort->records.size();
        representatives.push_back(*last);
        if (!options.group_by.empty()) {
            const auto grouped = cohort->records.size() - cohort->unknown_group_records;
            auto grouping_scope = std::format("{} obtained records participate in joint grouping.\n", grouped);
            if (cohort->unknown_group_records) grouping_scope += std::format(
                "Grouping fields were unavailable for {} confirmed records.\n", cohort->unknown_group_records);
            append_query_overview(text, grouping_scope, reserved + 256);
            std::vector<const std::pair<const JointValues, std::vector<const EventRecord*>>*> joint;
            for (const auto& item : cohort->joint) joint.push_back(&item);
            std::sort(joint.begin(), joint.end(), [](const auto* a, const auto* b) {
                return a->second.size() != b->second.size() ? a->second.size() > b->second.size() : a->first < b->first;
            });
            std::vector<std::string> header;
            for (const auto& name : options.group_by) header.push_back(event_field_label(name, 0));
            header.push_back("records"); header.push_back("observed_share");
            const auto joint_row = [&](const auto* item) {
                std::vector<std::string> cells;
                for (std::size_t i = 0; i < item->first.size(); ++i) {
                    std::vector<std::string> displayed;
                    for (const auto& value : item->first[i]) displayed.push_back(options.group_by[i].ends_with("Sid") && value.starts_with("S-1-") ? account_display(value) : value);
                    cells.push_back(nlohmann::json(displayed).dump());
                }
                cells.push_back(std::to_string(item->second.size()));
                cells.push_back(std::format("{:.2f}%", 100.0 * static_cast<double>(item->second.size()) / static_cast<double>(grouped)));
                return dynamic_tsv(cells);
            };
            const auto heading = "Joint distribution:\n" + dynamic_tsv(header);
            bool expand = !joint.empty();
            if (joint.size() > 1 && std::ranges::all_of(joint, [](const auto* item) { return item->second.size() == 1; })) {
                auto probe = text;
                expand = append_query_overview(probe, heading, reserved + 256);
                for (const auto* item : joint) {
                    if (!expand) break;
                    expand = append_query_overview(probe, joint_row(item), reserved + 256);
                }
                if (!expand) append_query_overview(text, std::format(
                    "{} observed groups each contain one record; grouping provides no compression of this selection.\n", joint.size()), reserved);
            }
            const bool table_shown = expand && append_query_overview(text, heading, reserved + 256);
            std::size_t shown_groups = 0, shown_members = 0, group_front = 0, group_back = joint.size();
            bool group_head = true;
            while (table_shown && group_front < group_back) {
                const auto* item = group_head ? joint[group_front++] : joint[--group_back];
                group_head = !group_head;
                if (!append_query_overview(text, joint_row(item), reserved + 256)) break;
                ++shown_groups; shown_members += item->second.size();
                if (lead_count < 3) {
                    if (const auto next = refined_log_query(args, query, cohort->identity, options.group_by, &item->first))
                        leads.push_back(tsv_row({"select_subset", "log__query", next->dump(), "Select this complete field tuple within the same frozen time range"}));
                    else leads.push_back(tsv_row({"evidence_check", "log__query", nlohmann::json{{"channel", query.channel}, {"record_id", item->second.front()->record_id}}.dump(), "Inspect one original member; not a group replay"}));
                    ++lead_count;
                }
            }
            if (table_shown && shown_groups < joint.size()) append_query_overview(text,
                std::format("{} known groups containing {} records are not expanded.\n", joint.size() - shown_groups, grouped - shown_members), reserved);
        } else if (lead_count < 3) {
            if (const auto next = refined_log_query(args, query, cohort->identity, {}, nullptr, peak->first))
                leads.push_back(tsv_row({"select_subset", "log__query", next->dump(), "Select the observed peak hour within the original scope"}));
            else leads.push_back(tsv_row({"evidence_check", "log__query", nlohmann::json{{"channel", query.channel}, {"record_id", (*last)->record_id}}.dump(), "Inspect a representative original record"}));
            ++lead_count;
        }
    }
    for (const auto* event : representatives) {
        std::set<std::string> names;
        for (const auto& item : event->fields) if (item.name) names.insert(*item.name);
        if (names.empty()) continue;
        auto attachment = "\nRepresentative field names for record:\n" + tsv_row({std::to_string(event->record_id)});
        if (!event->event_data_complete) attachment += "EventData was not completely obtained.\n";
        attachment += "field_name\n";
        if (!append_query_overview(text, attachment, reserved + 128)) continue;
        std::size_t shown = 0;
        for (const auto& name : names)
            if (append_query_overview(text, tsv_row({name.empty() ? "\"\"" : name}), reserved + 128)) ++shown;
        if (shown < names.size()) append_query_overview(text,
            std::format("{} other observed field names are not expanded.\n", names.size() - shown), reserved);
    }
    if (shown_types < ranked.size()) {
        std::size_t total_records = 0;
        for (const auto* cohort : ranked) total_records += cohort->records.size();
        append_query_overview(text, std::format("{} known event types containing {} records are not expanded.\n",
            ranked.size() - shown_types, total_records - shown_records), reserved);
    }
    if (leads.empty() && !ranked.empty()) leads.push_back(tsv_row({"evidence_check", "log__query", nlohmann::json{{"channel", query.channel}, {"record_id", ranked.front()->records.front()->record_id}}.dump(), "Inspect one original record from the obtained scope"}));
    if (!leads.empty()) {
        append_query_overview(text, "Investigation leads:\nintent\ttool\targuments\treason\n");
        for (const auto& lead : leads) if (!append_query_overview(text, lead)) {
            const auto* example = ranked.front()->records.front();
            append_query_overview(text, tsv_row({"evidence_check", "log__query", nlohmann::json{{"channel", query.channel}, {"record_id", example->record_id}}.dump(), "Full refinement parameters do not fit this overview"}));
            break;
        }
    }
    return fence_host_text(text);
}

} // namespace

ToolExecution query_events(ToolInvocation& invocation) {
    const bool continuation = invocation.page != nullptr;
    auto page = std::static_pointer_cast<EventPage>(invocation.page);
    if (!page) {
        page = std::make_shared<EventPage>();
        const auto& args = invocation.arguments;
        const auto limit = uint32_argument(args, "limit", 200u);
        if (limit == 0 || limit > kEventQueryMax) return {ToolStatus::Failed, "limit: expected 1 through 5000", {}, false};
        page->row_limit = limit;
        const auto ordering = args.value("order", std::string{"priority"});
        EventQuery query{args.at("channel").get<std::string>(), args.value("xpath", std::string{"*"}),
            std::nullopt, std::nullopt, std::nullopt, limit};
        if (query.xpath.empty()) query.xpath = "*";
        LogOptions options;
        if (args.contains("record_id")) query.record_id = args["record_id"].get<std::uint64_t>();
        else {
            auto parsed = log_options(args);
            if (!parsed) return {ToolStatus::Failed, parsed.error(), {}, false};
            options = std::move(*parsed);
            query.order = ordering == "oldest_first" ? EventQueryOrder::OldestFirst : EventQueryOrder::NewestFirst;
            const auto [since, until] = query_time_range(args);
            query.start = since; query.end = until;
        }
        const auto needle = query.record_id ? std::string{} : args.value("text", std::string{});
        const auto folded_needle = fold_case(to_utf16(needle));
        page->scope = log_scope_brief(query);
        if (!query.record_id) {
            page->scope += "Order:\n" + tsv_row({ordering});
            if (query.xpath != "*") page->scope += "XPath:\n" + tsv_row({query.xpath});
            if (!needle.empty()) page->scope += "Text filter:\n" + tsv_row({needle});
        }
        std::vector<EventRecord> selected;
        auto found = scan_events(query, [&](const EventRecord& event) {
            const auto matching = query.record_id ? QueryMatch::Confirmed : match_event(event, options, folded_needle);
            if (matching == QueryMatch::Excluded) return true;
            page->unresolved_candidates |= matching == QueryMatch::Unresolved;
            page->event_data_incomplete |= !event.event_data_complete;
            page->user_data_incomplete |= !event.user_data_complete;
            selected.push_back(event);
            return true;
        }, {invocation.task.interrupt_event, invocation.task.cancel_event});
        page->gap.merge(found.gap);
        if (found.data && !found.data->exhausted)
            page->gap.insert("The requested event channel range was not fully enumerated.");
        if (found.data && !found.data->records_complete)
            page->gap.insert("Some records in the requested event channel range were not completely obtained.");
        if (page->unresolved_candidates)
            page->gap.insert("Some obtained event identities could not be classified by the requested filters because required fields were unavailable.");
        page->obtained = found.data.has_value();
        if (found.data) {
            page->exhausted = found.data->exhausted;
            page->records_complete = found.data->records_complete;
            std::vector<const EventRecord*> records;
            records.reserve(selected.size());
            for (const auto& event : selected) records.push_back(&event);
            const auto groups = group_event_activities(records);
            for (const auto& group : groups) {
                const auto* event = query.order == EventQueryOrder::OldestFirst ? group.records.front() : group.records.back();
                const bool unresolved = !query.record_id && match_event(*event, options, folded_needle) == QueryMatch::Unresolved;
                page->events.push_back({event->provider, event->event_id,
                    std::string(unresolved ? "Unresolved candidate: required filter fields were not completely obtained.\n" : "") +
                    (query.record_id ? event_text(*event) : event_activity_detail_text(group, query.order)),
                    group.records.size(), event->level, event->time_created, event->record_id, unresolved});
            }
            std::sort(page->events.begin(), page->events.end(), [&](const auto& a, const auto& b) {
                if (ordering == "priority") {
                    if (a.unresolved != b.unresolved) return !a.unresolved;
                    const auto severity = [](std::uint8_t level) { return level >= 1 && level <= 3 ? level : 4; };
                    if (severity(a.level) != severity(b.level)) return severity(a.level) < severity(b.level);
                    if (a.count != b.count) return a.count > b.count;
                }
                if (a.sort_time != b.sort_time) return query.order == EventQueryOrder::OldestFirst ? a.sort_time < b.sort_time : a.sort_time > b.sort_time;
                return std::tie(a.provider, a.event_id, a.sort_id) < std::tie(b.provider, b.event_id, b.sort_id);
            });
        }
        // Scope is metadata and does not consume the activity limit.
        const bool long_scope = page->scope.size() > kQueryOverviewBytes;
        page->display.push_back({{}, std::move(page->scope), false});
        for (auto& event : page->events) page->display.push_back({{}, std::move(event.text)});
        if (page->events.empty()) page->display.push_back({{}, "No matching event observations were obtained.\n", false});
        page->events.clear();
        if (!query.record_id && (options.group_by.size() || (selected.size() > 1 && text_page_overflows(page->display, limit))))
            page->overview = log_overview(selected, options, args, query, folded_needle);
        else if (long_scope) {
            std::string brief = "Query scope:\n";
            append_query_overview(brief, log_scope_brief(query));
            page->overview = fence_host_text(brief);
        }
        invocation.page = page;
    }
    const auto status = !page->obtained ? ToolStatus::Failed :
        (!page->exhausted || !page->records_complete || page->event_data_incomplete ||
            page->user_data_incomplete || page->unresolved_candidates) ? ToolStatus::Limited : ToolStatus::Ok;
    if (status == ToolStatus::Failed) return tool_result(status, page->gap, {});
    auto overview = std::move(page->overview); page->overview.clear();
    const auto window = take_text_page(page->display, page->position, page->row_limit, kOutputPreviewBytes - 2048 - overview.size());
    auto result = tool_result(status, page->gap, overview + window.content, continuation);
    result.has_more = window.has_more;
    return result;
}

// 中文审计译文：log__query
// 按请求的方向，用 XPath 筛选条件查询一个事件通道，或按记录号读取单条记录。
// channel：完整通道名，如 Security、Microsoft-Windows-Sysmon/Operational，
// 或 Microsoft-Windows-Windows Defender/Operational。
// xpath：不带 Query 元素的 Windows Event Log XPath 子集，如 *[System[(EventID=4624)]]。
// 不支持 contains() 和 starts-with()；按事件 ID 和时间选择，载荷子串匹配使用 text。默认 *。
// text：在一个原始 EventData 值或 UserData XML 中匹配的子串，不区分大小写；
// 在请求范围内、分组之前应用。
// record_id：用于读取单个事件的记录号；给出后忽略 xpath、text、field_match、group_by、
// since、within_hours、until 和 order。
// since：包含式时间下界（ISO 8601；无时区偏移时按主机本地时间解释）。
// 与 within_hours 同时给出时采用较晚的下界。
// within_hours：相对于实际生效 until 向前回溯的小时数。与 since 同时给出时采用较晚的下界；
// 两者均省略时查询全部保留历史。
// until：排除式时间上界（ISO 8601，小数秒最多 7 位；无时区偏移时按主机本地时间解释）。
// 默认为首次查询时的当前时间；续窗保留该范围。
// order：活动排序。
// limit：每个展示窗口的活动组数；默认 200，最多 5000。
// group_by：用于联合分组的原始 EventData Name 属性，各 provider/event_id/version 群组分别处理。
// 完整事实仍通过分页交付。
// field_match：与原始 XPath、text 和时间范围以 AND 组合的精确条件。
// 每个条件指定 field 或 system。
// field_match[].field：原始 EventData Name 属性；与 system 互斥。
// field_match[].system：解析后的事件身份；与 field 互斥。
// field_match[].values：精确、完整、有序的值向量。空向量表示指定的 EventData 字段不存在。
// SID 字段接受展示的账号身份。
const Tool log_query_tool{"log__query", "Query one event channel with an XPath filter in the requested direction, or read a single record by number.",
    R"({"type":"object","properties":{"channel":{"type":"string","description":"Full channel name, such as Security, Microsoft-Windows-Sysmon/Operational or Microsoft-Windows-Windows Defender/Operational."},"xpath":{"type":"string","description":"Windows Event Log XPath subset without the Query element, such as *[System[(EventID=4624)]]. contains() and starts-with() are unsupported; select by event ID and time, use text for payload substring matching. Defaults to *."},"text":{"type":"string","description":"Case-insensitive substring in one original EventData value or UserData XML, applied within the requested scope before grouping. Ignored with record_id."},"record_id":{"type":"integer","description":"Record number to read one event; xpath, text, field_match, group_by, since, within_hours, until and order are ignored when given."},"since":{"type":"string","description":"Inclusive lower time bound (ISO 8601; no offset means host-local). With within_hours, the later lower bound applies."},"within_hours":{"type":"integer","description":"Hours before the effective until. With since, the later lower bound applies; omit both for all retained history."},"until":{"type":"string","description":"Exclusive upper time bound (ISO 8601, up to 7 fractional digits; no offset means host-local). Defaults to the first query's current time; continuations retain that range."},"order":{"type":"string","enum":["priority","newest_first","oldest_first"],"default":"priority","description":"Activity ordering; defaults to priority. Use oldest_first to inspect earliest matching records. Ignored with record_id."},"limit":{"type":"integer","description":"Activity groups per display window; defaults to 200, up to 5000."},"group_by":{"type":"array","items":{"type":"string"},"description":"Original EventData Name attributes to group jointly, within separate provider/event_id/version cohorts. Complete facts remain paginated. Ignored with record_id."},"field_match":{"type":"array","items":{"type":"object","properties":{"field":{"type":"string","description":"Original EventData Name attribute; exclusive with system."},"system":{"type":"string","enum":["provider","event_id","version"],"description":"Parsed event identity; exclusive with field."},"values":{"type":"array","items":{"type":"string"},"description":"Exact complete ordered value vector. Empty means the named EventData field is absent. SID fields accept the displayed account identity."}},"required":["values"],"additionalProperties":false},"description":"Exact conditions ANDed with the original XPath, text and time scope. Specify field or system in each condition. Ignored with record_id."}},"required":["channel"],"additionalProperties":false})",
    &query_events};

} // namespace investigator
