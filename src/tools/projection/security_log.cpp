#include "tools/projection/security_log.h"

#include "data/account.h"
#include "data/eventlog.h"
#include "data/file.h"
#include "data/registry.h"
#include "data/signature.h"
#include "data/wmi.h"
#include "store.h"
#include "tools/host_baseline.h"
#include "tools/overview.h"
#include "tools/safe360.h"
#include "tools/tools.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <format>
#include <map>
#include <numeric>
#include <set>
#include <tuple>
#include <type_traits>

namespace investigator {
namespace {
ProjectionSection collect_defender_settings(StopEvents stop) {
    ProjectionSection section{"Defender settings", {}};
    section.header = "name\tvalue\tsource";
    const auto append = [&](std::string_view name, std::string_view value, std::string_view source) {
        section.rows.push_back({tsv_row({name, value, source}), 1, {}, section.rows.size()});
    };
    const auto policy = [&](std::string_view name, std::string_view path) {
        const auto read = query_value(path, name);
        std::string value = "unknown";
        if (read.data) {
            if (!*read.data) value = "not configured";
            else if ((**read.data).type == REG_DWORD && (**read.data).data.size() == sizeof(std::uint32_t)) {
                std::uint32_t number;
                std::memcpy(&number, (**read.data).data.data(), sizeof(number));
                value = std::to_string(number);
            } else log_failure(std::format("decoding Defender policy {} value {}", path, name),
                "expected a REG_DWORD with four bytes");
        }
        append(name, value, path);
    };
    if (stop.requested()) return section;
    policy("DisableAntiSpyware", R"(HKLM\SOFTWARE\Policies\Microsoft\Windows Defender)");
    if (stop.requested()) return section;
    policy("DisableRealtimeMonitoring", R"(HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection)");
    if (stop.requested()) return section;
    const auto preference = query_instances(R"(root\Microsoft\Windows\Defender)",
        "SELECT DisableRealtimeMonitoring,ExclusionPath,ExclusionExtension,ExclusionProcess FROM MSFT_MpPreference", stop);
    if (stop.requested()) return section;
    if (!preference.data || !preference.data->identities_complete || preference.data->records.empty())
        section.note += "Defender preference facts were not fully obtained.\n";
    if (preference.data && preference.data->records.empty())
        log_failure("reading Defender MSFT_MpPreference", "the WMI query returned no instance");
    std::vector<ProjectionRow> exclusions;
    std::set<std::string_view> incomplete_exclusions;
    if (preference.data) for (const auto& item : preference.data->records)
        for (const auto* property : {"DisableRealtimeMonitoring", "ExclusionPath", "ExclusionExtension", "ExclusionProcess"}) {
            const auto found = item.properties.find(property);
            std::string value;
            if (found != item.properties.end()) {
                if (std::string_view(property) == "DisableRealtimeMonitoring") {
                    if (const auto* flag = std::get_if<bool>(&found->second)) value = *flag ? "true" : "false";
                } else if (const auto* entries = std::get_if<std::vector<std::string>>(&found->second)) {
                    const bool incomplete = item.incomplete_properties.contains(property);
                    if (incomplete) incomplete_exclusions.insert(property);
                    for (const auto& entry : *entries) {
                        if (stop.requested()) return section;
                        exclusions.push_back({tsv_row({property, entry, "MSFT_MpPreference"})});
                    }
                    if (!entries->empty()) continue;
                    value = incomplete ? "incomplete: unknown" : "-";
                }
            }
            if (value.empty()) value = "unknown";
            if (std::string_view(property) == "DisableRealtimeMonitoring")
                append(property, value, "MSFT_MpPreference");
            else exclusions.push_back({tsv_row({property, value, "MSFT_MpPreference"})});
        }
    // 中文审计译文：该类排除项未完整取得；说明不随某个成员被预算折叠。
    for (const auto property : incomplete_exclusions)
        section.note += std::string(property) + " was not fully obtained.\n";
    if (stop.requested()) return section;
    const auto status = query_instances(R"(root\Microsoft\Windows\Defender)",
        "SELECT RealTimeProtectionEnabled,AntivirusEnabled,AMServiceEnabled,AMRunningMode,BehaviorMonitorEnabled,IoavProtectionEnabled,IsTamperProtected FROM MSFT_MpComputerStatus", stop);
    if (stop.requested()) return section;
    if (!status.data || !status.data->identities_complete || status.data->records.empty())
        section.note += "Defender runtime-status facts were not fully obtained.\n";
    if (status.data && status.data->records.empty())
        log_failure("reading Defender MSFT_MpComputerStatus", "the WMI query returned no instance");
    if (status.data) for (const auto& item : status.data->records)
        for (const auto* property : {"RealTimeProtectionEnabled", "AntivirusEnabled", "AMServiceEnabled",
                "AMRunningMode", "BehaviorMonitorEnabled", "IoavProtectionEnabled", "IsTamperProtected"}) {
            const auto found = item.properties.find(property);
            std::string value;
            if (found != item.properties.end()) {
                if (std::string_view(property) == "AMRunningMode") {
                    if (const auto* mode = std::get_if<std::string>(&found->second)) value = *mode;
                } else if (const auto* flag = std::get_if<bool>(&found->second)) value = *flag ? "true" : "false";
            }
            if (value.empty()) value = "unknown";
            append(property, value, "MSFT_MpComputerStatus");
        }
    for (auto& exclusion : exclusions) {
        if (stop.requested()) return section;
        exclusion.display_order = section.rows.size();
        section.rows.push_back(std::move(exclusion));
    }
    return section;
}

bool core_defender_configuration(const EventRecord& event) {
    constexpr std::array<std::wstring_view, 3> roots{
        LR"(HKLM\SOFTWARE\Microsoft\Windows Defender\)",
        LR"(HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\)", LR"(Default\)"};
    constexpr std::array<std::wstring_view, 7> controls{
        L"DisableAntiSpyware", L"DisableAntiVirus", LR"(Real-Time Protection\DisableRealtimeMonitoring)",
        LR"(Real-Time Protection\DisableBehaviorMonitoring)", LR"(Real-Time Protection\DisableIOAVProtection)",
        LR"(Real-Time Protection\DisableScriptScanning)", LR"(Features\TamperProtection)"};
    constexpr std::array<std::wstring_view, 3> subtrees{
        LR"(Exclusions\)", LR"(Threats\ThreatIDDefaultAction\)", LR"(Threats\ThreatSeverityDefaultAction\)"};
    for (const auto& field : event.fields) {
        if (field.name != "Old Value" && field.name != "New Value") continue;
        const auto path = to_utf16(std::string_view(field.value).substr(0, field.value.find(" = ")));
        const auto root = std::ranges::find_if(roots, [&](auto prefix) { return starts_with_ignore_case(path, prefix); });
        if (root == roots.end()) continue;
        const auto item = std::wstring_view(path).substr(root->size());
        if (std::ranges::any_of(controls, [&](auto control) { return equals_ignore_case(item, control); }) ||
            std::ranges::any_of(subtrees, [&](auto subtree) { return starts_with_ignore_case(item, subtree); })) return true;
    }
    return false;
}

std::string_view logon_field(const EventRecord& event, std::string_view name) {
    for (const auto& field : event.fields)
        if (field.name == name) return field.value;
    return {};
}

bool local_logon_event(const EventRecord& event, std::set<std::string>& local_logons) {
    if (event.channel != "Security" || event.provider != "Microsoft-Windows-Security-Auditing") return false;
    if (event.event_id == 4608) {
        local_logons.clear();
        return true;
    }
    if (event.event_id == 4624 || event.event_id == 4625) {
        const auto type = logon_field(event, "LogonType");
        const bool local = type == "0" || type == "2" || type == "4" || type == "5" || type == "11" ||
            ((type == "7" || type == "13") && is_loopback_address(to_utf16(logon_field(event, "IpAddress"))));
        if (event.event_id == 4624) {
            const auto id = logon_field(event, "TargetLogonId");
            if (!id.empty()) {
                if (local) local_logons.emplace(id);
                else local_logons.erase(std::string(id));
            }
        }
        return local;
    }
    if (event.event_id == 4648) {
        const auto target = to_utf16(logon_field(event, "TargetServerName"));
        return target == L"." || equals_ignore_case(target, L"localhost") || is_loopback_address(target);
    }
    return event.event_id == 4672 && local_logons.contains(std::string(logon_field(event, "SubjectLogonId")));
}

using TypeKey = std::tuple<std::string, std::string, std::uint32_t>;
using Fields = std::vector<std::pair<std::string, std::string>>;
struct Source {
    std::string channel, xpath;
    std::optional<UtcTime> since;
    bool obtained = false, exhausted = false, records_complete = true;
};
struct Series {
    std::size_t source = 0;
    std::map<UtcTime, FrequencyHour> buckets;
};
struct AlertEvidence {
    Fields trigger;
    std::set<std::string> handling_results;
    std::uint64_t detections = 0;
    UtcTime last{};
};
struct Alert {
    std::string channel, provider;
    Fields reason;
    std::map<Fields, AlertEvidence> evidence;
    bool event_data_complete = true;
};
std::string_view event_name(std::uint32_t id) {
    switch (id) {
    case 4624: return "Successful logon";
    case 4625: return "Failed logon";
    case 4648: return "Explicit credentials";
    case 4672: return "Special privileges assigned";
    case 4720: return "Account created";
    case 4722: return "Account enabled";
    case 4724: return "Password reset attempt";
    case 4728: case 4732: case 4756: return "Security group member added";
    case 5140: return "Share accessed";
    case 5145: return "Share access check";
    case 5156: return "WFP connection permitted";
    case 1102: case 104: return "Event log cleared";
    case 4719: return "Audit policy changed";
    case 5000: return "Real-time protection enabled";
    case 5001: return "Real-time protection disabled";
    case 5004: case 5007: return "Defender configuration changed";
    case 5009: case 5011: return "Defender scanning enabled";
    case 5010: case 5012: return "Defender scanning disabled";
    case 5013: return "Setting change blocked";
    case 1116: case 1006: return "Threat detected";
    case 1117: case 1007: return "Threat action taken";
    case 1118: case 1008: return "Threat action failed";
    case 1119: return "Threat action critically failed";
    default: return "Event";
    }
}
std::string_view alert_stage(std::uint32_t id) {
    switch (id) {
    case 1116: case 1006: return "detection";
    case 1117: case 1007: return "action_taken";
    case 1118: case 1008: return "action_failed";
    case 1119: return "action_critically_failed";
    default: return {};
    }
}
Fields fields(const EventRecord& event, std::initializer_list<std::string_view> names) {
    Fields result;
    for (const auto& [name, value] : event.fields)
        if (name && std::find(names.begin(), names.end(), *name) != names.end())
            result.emplace_back(*name, value);
    return result;
}
bool has_field(const Fields& fields, std::string_view name) {
    return std::ranges::any_of(fields, [&](const auto& field) {
        return field.first == name && !field.second.empty();
    });
}
std::string detection_identity(const EventRecord& event) {
    if (!event.event_data_complete) return {};
    std::set<std::string> identities;
    for (const auto& [name, value] : event.fields) if (name == "Detection ID" && !value.empty() &&
        value != "-" && value != "0" && value != "{00000000-0000-0000-0000-000000000000}" &&
        value != "00000000-0000-0000-0000-000000000000") identities.insert(value);
    return identities.size() == 1 ? *identities.begin() : std::string{};
}
Fields alert_trigger_fields(const Fields& raw) {
    constexpr std::array<std::string_view, 6> prefixes{
        "file:_", "containerfile:_", "webfile:_", "CmdLine:_", "behavior:_", "process:_"};
    Fields parts;
    const auto append = [&](std::string_view kind, std::string_view value) {
        if (value.empty()) return;
        const std::pair<std::string, std::string> part{kind, value};
        if (std::ranges::find(parts, part) == parts.end()) parts.push_back(part);
    };
    for (const auto& [name, value] : raw) {
        std::string_view remaining = value;
        while (!remaining.empty()) {
            const auto prefix = std::ranges::find_if(prefixes, [&](auto candidate) { return remaining.starts_with(candidate); });
            if (prefix == prefixes.end()) {
                append(name == "Path" || name == "Target File Name" ? "file" : "resource", remaining);
                break;
            }
            remaining.remove_prefix(prefix->size());
            // A command may itself contain resource-looking text, semicolons and pipes.
            if (*prefix == "CmdLine:_") { append("command", remaining); break; }
            auto end = remaining.find("; ");
            while (end != std::string_view::npos && !std::ranges::any_of(prefixes, [&](auto candidate) {
                return remaining.substr(end + 2).starts_with(candidate);
            })) end = remaining.find("; ", end + 2);
            const auto resource = remaining.substr(0, end);
            if (*prefix == "webfile:_") {
                const auto separator = resource.find('|');
                append("file", resource.substr(0, separator));
                if (separator != std::string_view::npos) {
                    const auto source = resource.substr(separator + 1);
                    const auto process = source.find("|pid:");
                    append("source", source.substr(0, process));
                    if (process != std::string_view::npos) append("context", source.substr(process + 1));
                }
            } else if (*prefix == "containerfile:_") append("container", resource);
            else if (*prefix == "behavior:_") append("behavior", resource);
            else if (*prefix == "process:_") append("process", resource);
            else append("file", resource);
            if (end == std::string_view::npos) break;
            remaining.remove_prefix(end + 2);
        }
    }
    return parts;
}
std::string alert_action_text(const EventRecord& event) {
    std::set<std::string> names;
    for (const auto& [name, value] : event.fields)
        if (name == "Action Name" && !value.empty()) names.insert(value);
    std::string text;
    for (const auto& name : names) {
        if (!text.empty()) text += " | ";
        text += name;
    }
    if (text.empty()) return alert_stage(event.event_id) == "action_taken" ? "Action taken" : "Action";
    return text;
}
std::string alert_result_text(const EventRecord& event) {
    const auto stage = alert_stage(event.event_id);
    std::string text = stage == "action_failed" ? "Failed" : stage == "action_critically_failed" ? "Critically failed" : "";
    std::set<std::string> descriptions;
    for (const auto& [name, value] : event.fields) {
        if (name != "Status Description" && name != "Error Description" && name != "Additional Actions String") continue;
        if (!value.empty() && value != "Not applicable" && value != "Not Applicable" && value != "N/A" && value != "不适用")
            descriptions.insert(value);
    }
    for (const auto& description : descriptions) {
        if (!text.empty()) text += "; ";
        text += description;
    }
    return text;
}
void add_alert(std::map<std::string, Alert>& alerts, const EventRecord& event, UtcTime hour) {
    auto reason = fields(event, {"Threat Name", "Category Name", "Severity Name"});
    if (!has_field(reason, "Threat Name"))
        for (const auto& value : fields(event, {"Threat ID"})) reason.push_back(value);
    auto target = fields(event, {"Path", "Target File Name", "Resource Path", "Resources"});
    const bool known_target = event.event_data_complete && std::ranges::any_of(target, [](const auto& value) {
        return !value.second.empty();
    });
    const auto identity = detection_identity(event);
    // Correlate raw identities before display normalization; partial payloads cannot establish equivalence.
    const std::string correlation = !event.event_data_complete ? "payload_incomplete" :
        !identity.empty() ? "detection_id" : known_target ? "same_object_hour" : "unlinked";
    auto key = nlohmann::json::array({event.channel, event.provider, correlation});
    if (!identity.empty()) key.push_back(identity);
    else if (known_target) {
        key.push_back(hour.time_since_epoch().count()); key.push_back(reason); key.push_back(target);
    } else key.push_back(event.record_id);
    auto [at, inserted] = alerts.try_emplace(key.dump());
    auto& alert = at->second;
    if (inserted) {
        alert.channel = event.channel;
        alert.provider = event.provider;
        alert.event_data_complete = event.event_data_complete;
    }
    for (const auto& value : reason)
        if ((value.first == "Threat Name" || value.first == "Threat ID") &&
            std::ranges::find(alert.reason, value) == alert.reason.end()) alert.reason.push_back(value);
    const bool detected = alert_stage(event.event_id) == "detection";
    auto trigger = alert_trigger_fields(target);
    auto trigger_identity = trigger;
    // Resource ordering is irrelevant to identity, while the first observed order remains readable output.
    std::sort(trigger_identity.begin(), trigger_identity.end());
    auto [entry, new_entry] = alert.evidence.try_emplace(std::move(trigger_identity));
    auto& item = entry->second;
    if (new_entry) {
        item.trigger = std::move(trigger);
        item.last = event.time_created;
    }
    if (detected) ++item.detections;
    else {
        auto handling = alert_action_text(event);
        const auto result = alert_result_text(event);
        if (!result.empty()) {
            if (!handling.empty()) handling += ": ";
            handling += result;
        }
        if (!handling.empty()) item.handling_results.insert(std::move(handling));
    }
    item.last = std::max(item.last, event.time_created);
}
std::string alert_threat_text(const Fields& reason) {
    std::string text;
    for (const auto& [name, value] : reason) {
        if (value.empty() || (name != "Threat Name" && name != "Threat ID")) continue;
        if (!text.empty()) text += " | ";
        if (name == "Threat ID") text += "Threat ID: ";
        text += value;
    }
    return text;
}
std::string alert_trigger_text(const Fields& trigger) {
    std::string text;
    std::set<std::string> displayed;
    for (const auto& [kind, value] : trigger) {
        std::string part;
        if (kind == "container") part = "Container: ";
        else if (kind == "source") part = "Source: ";
        else if (kind == "behavior") part = "Behavior: ";
        else if (kind == "process") part = "Process: ";
        part += kind == "file" || kind == "container" || kind == "resource" || kind == "process" ? path_display(value) : value;
        if (!displayed.insert(part).second) continue;
        if (!text.empty()) text += " | ";
        text += part;
    }
    return text.empty() ? "Unknown trigger" : text;
}
ProjectionSection collect_defender_section(const std::map<std::string, Alert>& alerts, StopEvents stop) {
    ProjectionSection section{"Security alerts — Defender", {}};
    section.filtered = true;
    section.header = "last_seen\tthreat\ttarget\thandling_results\tdetections";
    if (alerts.empty() || stop.requested()) return section;

    bool profiles_complete = false, directories_complete = false;
    const auto profiles = query_profiles(stop, &profiles_complete);
    if (stop.requested()) return section;
    const auto directories = landing_directories(profiles.data ? std::span<const ProfileRecord>(*profiles.data) :
        std::span<const ProfileRecord>{}, &directories_complete);
    // 中文审计译文：部分落地目录无法定位；未匹配的告警对象仍可入选。
    if (!profiles_complete || !directories_complete)
        section.note += "Some landing directories could not be located; unmatched alert objects remain eligible.\n";

    struct CurrentFile {
        bool valid_signature = false;
        std::string annotation;
    };
    std::map<std::wstring, CurrentFile> current_files;
    const auto current_file = [&](const std::wstring& path) -> const CurrentFile& {
        const auto [at, inserted] = current_files.try_emplace(fold_case(path));
        auto& state = at->second;
        if (!inserted) return state;
        const auto name = to_utf8(path);
        const auto file = query_file_entry(name);
        if (!file.data) state.annotation = "file state unavailable";
        else if (!*file.data) state.annotation = "file does not exist";
        else if (!(**file.data).attributes) state.annotation = "file state unavailable";
        else if (*(**file.data).attributes & FILE_ATTRIBUTE_DIRECTORY) state.annotation = "target is not a file";
        else if (stop.requested()) state.annotation = "signature unchecked";
        else {
            const auto signature = verify_file(name);
            state.valid_signature = signature.data && signature.data->state == SignatureState::Valid;
            if (!signature.data || signature.data->state == SignatureState::Unchecked)
                state.annotation = "signature unchecked";
            else if (signature.data->state == SignatureState::Invalid)
                state.annotation = "signature invalid";
        }
        return state;
    };
    DevicePathMappings mappings;
    const auto file_path = [&](std::string_view raw) -> std::optional<std::wstring> {
        auto path = device_path_to_dos(to_utf16(raw), &mappings);
        if (!path) return std::nullopt;
        auto literal = std::wstring_view(*path);
        if (literal.starts_with(L"\\\\?\\")) literal.remove_prefix(4);
        const auto file = std::filesystem::path(*path);
        if (literal.find_first_of(L"\"<>|*?\r\n\t") != std::wstring_view::npos ||
            literal.find(L'\0') != std::wstring_view::npos || file.filename().empty() || file == file.root_path())
            return std::nullopt;
        return path;
    };
    struct Item {
        std::vector<const Alert*> alerts;
        std::optional<std::wstring> path;
        std::wstring directory;
        std::optional<LandingDirectoryKind> landing;
        UtcTime last{};
    };
    std::vector<Item> items;
    std::map<std::tuple<std::string, std::string, std::wstring>, std::size_t> file_items;
    for (const auto& [identity, alert] : alerts) {
        (void)identity;
        if (stop.requested()) return section;
        bool ordinary_file = alert.event_data_complete, filterable = alert.event_data_complete;
        std::map<std::wstring, std::wstring> payloads;
        auto last = alert.evidence.begin()->second.last;
        for (const auto& [trigger, evidence] : alert.evidence) {
            (void)trigger;
            if (stop.requested()) return section;
            last = std::max(last, evidence.last);
            if (!alert.event_data_complete) continue;
            // A missing target on a correlated action can use the alert's known object;
            // a missing detection target leaves the actual payload unknown.
            if (evidence.trigger.empty() && evidence.detections) ordinary_file = filterable = false;
            for (const auto& [kind, value] : evidence.trigger) {
                if (kind == "file") {
                    if (auto path = file_path(value)) payloads.try_emplace(fold_case(*path), std::move(*path));
                    else ordinary_file = filterable = false;
                } else if (kind == "source" || kind == "context") ordinary_file = false;
                else ordinary_file = filterable = false;
            }
        }
        if (payloads.empty()) ordinary_file = filterable = false;
        if (payloads.size() != 1) ordinary_file = false;
        std::wstring directory;
        std::optional<LandingDirectoryKind> landing;
        if (filterable) {
            bool all_valid = true;
            for (const auto& [key, path] : payloads) {
                (void)key;
                all_valid &= current_file(path).valid_signature;
                if (stop.requested()) return section;
            }
            if (all_valid) continue;
            directory = fold_case(std::filesystem::path(payloads.begin()->second).parent_path().wstring());
            if (!std::ranges::all_of(payloads, [&](const auto& entry) {
                return fold_case(std::filesystem::path(entry.second).parent_path().wstring()) == directory;
            })) directory.clear();
            if (!directory.empty()) landing = landing_directory_kind(payloads.begin()->second, directories);
        }
        if (ordinary_file) {
            const auto& [key, path] = *payloads.begin();
            const auto [at, inserted] = file_items.try_emplace({alert.channel, alert.provider, key}, items.size());
            if (inserted) items.push_back({{}, path, directory, landing, last});
            auto& item = items[at->second];
            item.alerts.push_back(&alert);
            item.last = std::max(item.last, last);
        } else items.push_back({{&alert}, {}, directory, landing, last});
    }
    if (items.empty()) {
        // 中文审计译文：按当前实际文件签名降噪后没有剩余告警对象；不表示来源未出现检出。
        section.note += "No Defender alert objects remained after current-file signature filtering.\n";
        return section;
    }
    std::stable_sort(items.begin(), items.end(), [](const auto& a, const auto& b) {
        if (a.landing.has_value() != b.landing.has_value()) return a.landing.has_value();
        if (a.landing != b.landing) return a.landing < b.landing;
        const auto& left = *a.alerts.front();
        const auto& right = *b.alerts.front();
        if (std::tie(left.channel, left.provider) != std::tie(right.channel, right.provider))
            return std::tie(left.channel, left.provider) < std::tie(right.channel, right.provider);
        if (a.directory.empty() != b.directory.empty()) return !a.directory.empty();
        if (a.directory != b.directory) return a.directory < b.directory;
        if (a.last != b.last) return a.last > b.last;
        if (a.path && b.path) return fold_case(*a.path) < fold_case(*b.path);
        return a.path.has_value() && !b.path.has_value();
    });
    // 中文审计译文：告警对象按初始数量选材；共同展示预算紧张时可减少，有余量时可增加。
    section.note += std::format("The initial selection is up to {} alert objects; the shared display budget may reduce or expand it.\n",
        kSecurityAlertProjectionInitialLimit);
    // 中文审计译文：last_seen 为最近来源事件时刻；detections 只计 1116/1006，缺检出事件写 -。
    section.note += "last_seen is the latest source-event time; detections counts only 1116/1006 records, with - when no detection record was obtained.\n";
    const auto line = [](UtcTime last, const Fields& reason, std::string_view target,
        const std::set<std::string>& handling_results, std::uint64_t detections) {
        std::string handling;
        for (const auto& result : handling_results) {
            if (!handling.empty()) handling += "; ";
            handling += result;
        }
        return tsv_row({projection_time(last), alert_threat_text(reason), target,
            handling.empty() ? "-" : handling, detections ? std::to_string(detections) : "-"});
    };
    for (const auto& item : items) {
        if (stop.requested()) return section;
        std::string text;
        if (item.path) {
            std::string target = to_utf8(std::filesystem::path(*item.path).filename().wstring());
            const auto& annotation = current_files.at(fold_case(*item.path)).annotation;
            if (!annotation.empty()) target += " (" + annotation + ")";
            struct Threat {
                std::set<std::string> handling_results;
                std::uint64_t detections = 0;
                UtcTime last{};
            };
            std::map<Fields, Threat> threats;
            for (const auto* alert : item.alerts) {
                auto reason = alert->reason;
                std::sort(reason.begin(), reason.end());
                const auto [at, inserted] = threats.try_emplace(std::move(reason));
                auto& threat = at->second;
                if (inserted) threat.last = alert->evidence.begin()->second.last;
                for (const auto& [trigger, evidence] : alert->evidence) {
                    (void)trigger;
                    if (stop.requested()) return section;
                    threat.last = std::max(threat.last, evidence.last);
                    threat.detections += evidence.detections;
                    threat.handling_results.insert(evidence.handling_results.begin(), evidence.handling_results.end());
                }
            }
            for (const auto& [reason, threat] : threats)
                text += line(threat.last, reason, target, threat.handling_results, threat.detections);
        } else {
            const auto& alert = *item.alerts.front();
            std::vector<const AlertEvidence*> triggers;
            for (const auto& [identity, evidence] : alert.evidence) { (void)identity; triggers.push_back(&evidence); }
            std::stable_sort(triggers.begin(), triggers.end(), [](const auto* a, const auto* b) { return a->last > b->last; });
            for (const auto* evidence : triggers) {
                if (stop.requested()) return section;
                auto target = alert_trigger_text(evidence->trigger);
                if (!alert.event_data_complete) target += " (partial event payload)";
                text += line(evidence->last, alert.reason, target, evidence->handling_results, evidence->detections);
            }
        }
        const auto& alert = *item.alerts.front();
        section.rows.push_back({std::move(text), 1, {tsv_row({alert.channel}), tsv_row({alert.provider}),
            tsv_row({item.directory.empty() ? "unknown" : path_display(to_utf8(item.directory))})}, section.rows.size()});
        section.rows.back().expansion = section.rows.size() > kSecurityAlertProjectionInitialLimit;
    }
    return section;
}

ProjectionSection collect_safe360_section(UtcTime until, StopEvents stop) {
    ProjectionSection section{"Security alerts — 360 Safe", {}};
    section.filtered = true;
    section.header = "time\treason\ttarget\thandling_results\trecords\toccurrences";
    auto collected = collect_safe360_attacks(std::nullopt, until, std::nullopt, stop);
    if (stop.requested()) return section;
    if (!collected.gap.empty()) section.note = fence_host_text(gap_details(collected.gap));
    if (!collected.data) {
        if (collected.gap.empty()) section.note = "Supported 360 Safe attack sources were not obtained.\n";
        return section;
    }
    if (!collected.data->complete && collected.gap.empty())
        section.note += "Some selected 360 Safe source facts were not obtained.\n";
    if (collected.data->observations.empty()) {
        if (collected.data->complete)
            section.note += "No supported 360 Safe attack observations matched the retained source range.\n";
        return section;
    }
    const auto detection_time = [](const Safe360AttackObservation& observation) {
        return std::visit([](const auto& detection) {
            if constexpr (std::is_same_v<std::decay_t<decltype(detection)>, Safe360DetectionRecord>)
                return detection.scan_started_at;
            else return detection.time;
        }, observation.detection);
    };
    const auto detection_target = [](const Safe360AttackObservation& observation) -> const std::string& {
        return std::visit([](const auto& detection) -> const std::string& { return detection.target; }, observation.detection);
    };
    const auto detection_md5 = [](const Safe360AttackObservation& observation) -> std::string_view {
        if (const auto* scan = std::get_if<Safe360DetectionRecord>(&observation.detection)) return scan->md5;
        return {};
    };

    struct FileTarget {
        std::optional<std::wstring> path;
        std::wstring directory;
        std::optional<LandingDirectoryKind> landing;
        std::string annotation;
        std::map<std::pair<std::size_t, std::wstring>, std::vector<const Safe360AttackObservation*>> detections;
    };
    std::map<std::pair<bool, std::wstring>, FileTarget> targets;
    DevicePathMappings mappings;
    for (const auto& observation : collected.data->observations) {
        if (stop.requested()) return section;
        const auto& target = detection_target(observation);
        auto path = device_path_to_dos(to_utf16(target), &mappings);
        if (path) {
            auto literal = std::wstring_view(*path);
            if (literal.starts_with(L"\\\\?\\")) literal.remove_prefix(4);
            const auto file = std::filesystem::path(*path);
            if (literal.find_first_of(L"\"<>|*?\r\n\t") != std::wstring_view::npos ||
                literal.find(L'\0') != std::wstring_view::npos || file.filename().empty() || file == file.root_path())
                path.reset();
        }
        const auto identity = path ? fold_case(*path) : to_utf16(target);
        const auto [at, inserted] = targets.try_emplace({path.has_value(), identity});
        if (inserted) {
            at->second.path = std::move(path);
            if (at->second.path)
                at->second.directory = fold_case(std::filesystem::path(*at->second.path).parent_path().wstring());
        }
        // Source kinds remain separate: a defense path has no digest identifying the scan's content.
        at->second.detections[{observation.detection.index(), fold_case(to_utf16(detection_md5(observation)))}]
            .push_back(&observation);
    }

    bool profiles_complete = false, directories_complete = false;
    const auto profiles = query_profiles(stop, &profiles_complete);
    if (stop.requested()) return section;
    const auto directories = landing_directories(profiles.data ? std::span<const ProfileRecord>(*profiles.data) :
        std::span<const ProfileRecord>{}, &directories_complete);
    // 中文审计译文：部分落地目录无法定位；未匹配的文件仍可入选。
    if (!profiles_complete || !directories_complete)
        section.note += "Some landing directories could not be located; unmatched files remain eligible.\n";

    struct FileItem {
        const FileTarget* target;
        const std::vector<const Safe360AttackObservation*>* detections;
    };
    std::vector<FileItem> files;
    for (auto& [identity, target] : targets) {
        (void)identity;
        if (stop.requested()) return section;
        if (target.path) {
            const auto path = to_utf8(*target.path);
            const auto file = query_file_entry(path);
            if (stop.requested()) return section;
            if (!file.data) target.annotation = "file state unavailable";
            else if (!*file.data) target.annotation = "file does not exist";
            else if (!(**file.data).attributes) target.annotation = "file state unavailable";
            else if (*(**file.data).attributes & FILE_ATTRIBUTE_DIRECTORY) target.annotation = "target is not a file";
            else {
                const auto signature = verify_file(path);
                if (stop.requested()) return section;
                if (signature.data && signature.data->state == SignatureState::Valid) continue;
                if (!signature.data || signature.data->state == SignatureState::Unchecked)
                    target.annotation = "signature unchecked";
                else if (signature.data->state == SignatureState::Invalid)
                    target.annotation = "signature invalid";
            }
            target.landing = landing_directory_kind(*target.path, directories);
        } else target.annotation = "path unresolved";
        for (const auto& [group_identity, detections] : target.detections) {
            (void)group_identity;
            files.push_back({&target, &detections});
        }
    }
    if (files.empty()) {
        // 中文审计译文：按当前文件签名降噪后没有剩余文件候选，不代表来源没有检出。
        section.note += "No 360 Safe file items remained after current-file signature filtering.\n";
        return section;
    }
    std::stable_sort(files.begin(), files.end(), [&](const auto& left, const auto& right) {
        if (left.target->landing.has_value() != right.target->landing.has_value())
            return left.target->landing.has_value();
        if (left.target->landing != right.target->landing) return left.target->landing < right.target->landing;
        if (left.target->path.has_value() != right.target->path.has_value()) return left.target->path.has_value();
        if (left.target->directory != right.target->directory) return left.target->directory < right.target->directory;
        // The collector orders observations by their actual source time; subgroups preserve it.
        const auto& a = *left.detections->front();
        const auto& b = *right.detections->front();
        if (detection_time(a) != detection_time(b)) return detection_time(a) > detection_time(b);
        const auto a_path = left.target->path ? fold_case(*left.target->path) : to_utf16(detection_target(a));
        const auto b_path = right.target->path ? fold_case(*right.target->path) : to_utf16(detection_target(b));
        if (a_path != b_path) return a_path < b_path;
        if (a.detection.index() != b.detection.index()) return a.detection.index() < b.detection.index();
        return fold_case(to_utf16(detection_md5(a))) < fold_case(to_utf16(detection_md5(b)));
    });
    // 中文审计译文：告警对象按初始数量选材；共同展示预算紧张时可减少，有余量时可增加。
    section.note += std::format("The initial selection is up to {} alert objects; the shared display budget may reduce or expand it.\n",
        kSecurityAlertProjectionInitialLimit);
    // 中文审计译文：查杀时间为最近扫描开始时间；主防检出为来源记录时间。records 计物理来源记录，主防保留来源合并次数，关联防护按文件项展示一次。
    section.note += "Scan times are latest scan-start times; defense detection times are source-record times. Detection records count physical source records. Each defense record retains its own source-merged occurrences; related protection is shown once per file item.\n";
    for (const auto& file : files) {
        if (stop.requested()) return section;
        const auto& latest = *file.detections->front();
        auto target = file.target->path ?
            to_utf8(std::filesystem::path(*file.target->path).filename().wstring()) : path_display(detection_target(latest));
        if (!detection_md5(latest).empty()) target += "; MD5: " + std::string(detection_md5(latest));
        if (!file.target->annotation.empty()) target += " (" + file.target->annotation + ")";
        std::string text;
        const std::filesystem::path* previous_detection_source = nullptr;
        const auto append_source = [&](const Safe360AttackObservation& observation) {
            if (!previous_detection_source || *previous_detection_source != observation.source) {
                text += tsv_row({path_display(to_utf8(observation.source.wstring()))});
                previous_detection_source = &observation.source;
            }
        };
        if (std::holds_alternative<Safe360DetectionRecord>(latest.detection)) {
            struct Threat {
                const Safe360AttackObservation* latest = nullptr;
                std::size_t records = 0;
                std::set<std::string> handling_results;
            };
            std::map<std::string, Threat> threats;
            for (const auto* observation : *file.detections) {
                if (stop.requested()) return section;
                const auto& scan = std::get<Safe360DetectionRecord>(observation->detection);
                auto& threat = threats[scan.threat];
                if (!threat.latest) threat.latest = observation;
                ++threat.records;
                auto handling = scan.action;
                if (!scan.result.empty()) {
                    if (!handling.empty()) handling += ": ";
                    handling += scan.result;
                }
                if (!handling.empty()) threat.handling_results.insert(std::move(handling));
            }
            for (const auto& [reason, threat] : threats) {
                if (stop.requested()) return section;
                append_source(*threat.latest);
                std::string handling;
                for (const auto& result : threat.handling_results) {
                    if (!handling.empty()) handling += "; ";
                    handling += result;
                }
                text += tsv_row({projection_time(detection_time(*threat.latest)) + " (scan start)",
                    reason, target, handling.empty() ? "-" : handling, std::to_string(threat.records), "-"});
            }
        } else {
            for (const auto* observation : *file.detections) {
                if (stop.requested()) return section;
                const auto& defense = std::get<Safe360DefenseDetection>(observation->detection);
                append_source(*observation);
                text += tsv_row({projection_time(defense.time) + " (source record time)", defense.threat,
                    target, defense.action.empty() ? "-" : defense.action, "1", std::to_string(defense.occurrences)});
            }
        }
        const std::filesystem::path* previous_source = nullptr;
        // Association is by path, so repeated detections share this complete list. Keep one
        // representative list rather than deduplicating genuine equal source records.
        for (const auto& evidence : latest.protection) {
            if (stop.requested()) return section;
            if (!previous_source || *previous_source != evidence.source) {
                text += '\n';
                text += tsv_row({"Related protection — " + to_utf8(evidence.source.wstring())});
                previous_source = &evidence.source;
            }
            const auto& record = evidence.record;
            text += tsv_row({projection_time(record.time), record.operation, record.detail,
                record.action, "-", std::to_string(record.occurrences)});
        }
        section.rows.push_back({std::move(text), 1,
            {tsv_row({file.target->path ? path_display(to_utf8(file.target->directory)) : "unknown"})}, section.rows.size()});
        section.rows.back().expansion = section.rows.size() > kSecurityAlertProjectionInitialLimit;
    }
    return section;
}

}

std::vector<ProjectionSection> project_security_log(std::span<const SecurityProduct> security_products, StopEvents stop) {
    if (stop.requested()) return {};
    const auto until = now_utc();
    const SecurityProduct* defender_registration = nullptr;
    const SecurityProduct* safe360_registration = nullptr;
    for (const auto& product : security_products) {
        if (stop.requested()) return {};
        if (product.name == "360安全卫士") {
            if (!safe360_registration || prefer_security_product_registration(product, *safe360_registration))
                safe360_registration = &product;
        } else if (is_defender_registration(product)) {
            if (!defender_registration || prefer_security_product_registration(product, *defender_registration))
                defender_registration = &product;
        }
    }
    // Compare products only after reducing each one's registrations: missing times use product priority.
    const auto* selected_product = safe360_registration;
    if (defender_registration && (!selected_product || (defender_registration->timestamp && selected_product->timestamp &&
        *defender_registration->timestamp > *selected_product->timestamp))) selected_product = defender_registration;
    const bool include_defender = selected_product && selected_product == defender_registration;
    const bool include_safe360 = selected_product && selected_product == safe360_registration;
    ProjectionSection settings;
    if (include_defender) settings = collect_defender_settings(stop);
    if (stop.requested()) return {};
    constexpr std::string_view defender = "Provider[@Name='Microsoft-Windows-Windows Defender']";
    constexpr std::string_view alerts = "EventID=1116 or EventID=1006 or EventID=1117 or EventID=1007 or EventID=1118 or EventID=1119 or EventID=1008";
    std::vector<Source> sources;
    const auto add_source = [&](std::string channel, std::string xpath) {
        Source source;
        source.channel = std::move(channel); source.xpath = std::move(xpath);
        sources.push_back(std::move(source));
    };
    add_source("Security", "*[System[(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4672 or EventID=4720 or EventID=4722 or EventID=4724 or EventID=4728 or EventID=4732 or EventID=4756 or EventID=5140 or EventID=5145 or EventID=5156 or EventID=1102 or EventID=4719 or (EventID=4608 and Provider[@Name='Microsoft-Windows-Security-Auditing']))]]");
    add_source("System", "*[System[(EventID=104)]]");
    if (include_defender) {
        add_source("Microsoft-Windows-Windows Defender/Operational", std::format("*[System[{} and (EventID=5000 or EventID=5001 or EventID=5004 or EventID=5007 or EventID=5009 or EventID=5010 or EventID=5011 or EventID=5012 or EventID=5013 or {})]]", defender, alerts));
        add_source("Microsoft-Windows-Windows Defender/WHC", std::format("*[System[{} and ({})]]", defender, alerts));
    }
    std::map<TypeKey, Series> series;
    std::map<std::string, Alert> alert_groups;
    for (std::size_t source_index = 0; source_index < sources.size(); ++source_index) {
        if (stop.requested()) return {};
        auto& source = sources[source_index];
        auto metadata = query_event_channel(source.channel);
        if (metadata.data) source.since = *metadata.data;
        std::set<std::string> local_logons;
        // Read the retained history without a time lower bound: clock changes can predate the first record's timestamp.
        auto scanned = scan_events({source.channel, source.xpath, std::nullopt, std::nullopt, until,
            kEventQueryMax, EventQueryOrder::OldestFirst}, [&](const EventRecord& event) {
            if (source.since && event.time_created < *source.since) source.since = event.time_created;
            if (local_logon_event(event, local_logons)) return !stop.requested();
            if (event.channel == "Microsoft-Windows-Windows Defender/Operational" &&
                event.provider == "Microsoft-Windows-Windows Defender" && event.event_id == 5007 &&
                !core_defender_configuration(event)) return !stop.requested();
            const TypeKey key{event.channel, event.provider, event.event_id};
            auto [at, inserted] = series.try_emplace(key);
            auto& values = at->second;
            if (inserted) values.source = source_index;
            const auto hour = frequency_hour(event.time_created);
            auto& bucket = values.buckets[hour.start];
            bucket.start = hour.start; bucket.end = hour.end; ++bucket.records;
            if (!alert_stage(event.event_id).empty() && event.provider == "Microsoft-Windows-Windows Defender")
                add_alert(alert_groups, event, hour.start);
            return !stop.requested();
        }, stop);
        source.obtained = scanned.data.has_value();
        source.exhausted = scanned.data && scanned.data->exhausted;
        source.records_complete = scanned.data && scanned.data->records_complete;
    }

    std::vector<TypeKey> candidate_types;
    std::vector<std::vector<FrequencyInterval>> candidates;
    for (const auto& [type, values] : series) {
        if (stop.requested()) return {};
        const auto& source = sources[values.source];
        std::vector<FrequencyHour> hours;
        hours.reserve(values.buckets.size());
        for (const auto& [start, bucket] : values.buckets) {
            (void)start;
            hours.push_back(bucket);
        }
        candidate_types.push_back(type);
        candidates.push_back(frequency_intervals(hours, source.since, until,
            source.obtained && source.exhausted && source.records_complete, stop));
    }
    ProjectionSection activity{"Event activity", {}};
    ProjectionSection alerts_section;
    if (include_defender) alerts_section = collect_defender_section(alert_groups, stop);
    if (stop.requested()) return {};
    activity.filtered = true;
    if (include_defender) {
        // 中文审计译文：选中的安全产品为 Defender。
        activity.note = "Selected security product: Defender.\n";
    } else if (include_safe360) {
        // 中文审计译文：选中的安全产品为安全卫士。
        activity.note = "Selected security product: 360 Safe.\n";
    } else {
        // 中文审计译文：没有匹配到受支持的安全产品登记。
        activity.note = "No supported security product registration matched.\n";
    }
    activity.header = "interval_start\tinterval_end\thour_start\trecords\texpected_records";
    if (std::ranges::none_of(sources, [](const auto& source) { return source.obtained; })) {
        activity.note += "Selected event logs were not obtained.\n";
        if (include_defender) alerts_section.note = "Selected event logs were not obtained.\n";
    } else {
        activity.note += "Observation cutoff (exclusive): " + projection_time(until) + ".\n";
        for (const auto& source : sources) {
            if (stop.requested()) return {};
            const bool defender_source = source.channel.starts_with("Microsoft-Windows-Windows Defender/");
            if (!source.obtained || !source.exhausted || !source.records_complete) {
                const auto note = source.channel + (source.obtained ?
                    ": some selected source events were not obtained; observed counts have no frequency baseline.\n" :
                    ": selected source events were not obtained.\n");
                activity.note += note;
                if (defender_source) alerts_section.note += note;
            }
            if (source.obtained) {
                activity.note += source.channel + (source.since ?
                    ": retained observations from " + projection_time(*source.since) + " to the stated cutoff.\n" :
                    ": retained-history start is unknown; observed counts have no frequency baseline.\n");
            }
        }
        // 中文审计译文：区间下界包含、上界排除；hour_start、records 和 expected_records 描述代表小时，预期缺席表示无可用基线。
        activity.note += "interval_start is inclusive and interval_end exclusive. hour_start, records and expected_records describe the representative hour. Missing expected_records means no usable baseline. Counts are captured log records.\n";
    }
    std::size_t display_order = 0;
    std::vector<std::vector<std::size_t>> display_orders;
    display_orders.reserve(candidates.size());
    for (const auto& intervals : candidates) {
        std::vector<std::size_t> order(intervals.size());
        std::iota(order.begin(), order.end(), 0);
        std::stable_sort(order.begin(), order.end(), [&](auto a, auto b) {
            return intervals[a].peak.start > intervals[b].peak.start;
        });
        auto& positions = display_orders.emplace_back(intervals.size());
        for (const auto index : order) positions[index] = display_order++;
    }
    for (const auto& [series_index, interval_index] : frequency_selection_order(candidates, stop)) {
        if (stop.requested()) return {};
        const auto& type = candidate_types[series_index];
        const auto& interval = candidates[series_index][interval_index];
        const auto expected = interval.expected_count ? std::format("{:.3g}", *interval.expected_count) : "-";
        const auto identity = std::to_string(std::get<2>(type)) + " " + std::string(event_name(std::get<2>(type))) +
            " [" + std::get<1>(type) + "]";
        activity.rows.push_back({tsv_row({projection_time(interval.start), projection_time(interval.end),
            projection_time(interval.peak.start), std::to_string(interval.peak.records), expected}), 1,
            {tsv_row({std::get<0>(type)}), tsv_row({identity})}, display_orders[series_index][interval_index]});
    }
    if (stop.requested()) return {};
    ProjectionSection safe360_section;
    if (include_safe360) safe360_section = collect_safe360_section(until, stop);
    if (stop.requested()) return {};
    std::vector<ProjectionSection> sections;
    if (include_defender) sections.push_back(std::move(settings));
    sections.push_back(std::move(activity));
    if (include_defender) sections.push_back(std::move(alerts_section));
    if (include_safe360) sections.push_back(std::move(safe360_section));
    if (stop.requested()) return {};
    return sections;
}
} // namespace investigator
