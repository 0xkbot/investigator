#include "tools/autoruns.h"
#include <agent.h>

#include "data/wmi.h"
#include "tools/overview.h"

#include <algorithm>
#include <map>
#include <tuple>
#include <set>
#include <utility>

#include <array>
#include <filesystem>
#include <format>

namespace investigator {
namespace {

constexpr auto categories = [] {
    std::array<std::string_view, kAutorunSources.size() + 3> names{};
    auto next = names.begin();
    for (const auto& source : kAutorunSources) *next++ = source.name;
    for (const auto name : {"wmi_subscription", "service", "scheduled_task"}) *next++ = name;
    return names;
}();

struct AutorunRow {
    std::string text, identity;
    bool unresolved = false;
    std::tuple<bool, bool, unsigned> priority;
    std::string details{};
    std::string name{};
};
struct AutorunSection {
    std::string name, header;
    std::vector<AutorunRow> rows;
};
struct AutorunPage {
    Gap gap;
    std::vector<AutorunSection> sections;
    std::vector<TextPageItem> display;
    TextPagePosition position;
    bool obtained = false, incomplete = false, identities_complete = true;
    std::string overview;
};

bool matches(std::string_view text, std::string_view needle) {
    return fold_case(to_utf16(text)).find(fold_case(to_utf16(needle))) != std::wstring::npos;
}

std::string maybe(std::string_view value) { return value.empty() ? "-" : std::string(value); }
std::string run_as_display(std::string_view value) {
    return value.starts_with("S-1-") ? account_display(value) : maybe(value);
}

bool signatures_incomplete(const AutorunTargets& targets) {
    return std::ranges::any_of(targets.targets, [](const auto& target) {
        return target.kind != AutorunTargetKind::Unresolved && !target.path.empty() &&
            (!target.signature || target.signature->state == SignatureState::Unchecked);
    });
}


std::string service_differences(std::string_view name, const ServiceRegistryDifferences& differences) {
    std::string text;
    const auto append = [&](std::string_view field, const auto& difference, auto display) {
        if (!difference) return;
        std::string label(field);
        if constexpr (requires { difference->equivalent; })
            if (difference->equivalent == true) label += " (equivalent configuration)";
        text += tsv_row({name, label,
            difference->scm ? display(*difference->scm) : "-",
            difference->registry ? display(*difference->registry) : "-"});
    };
    append("image_path", differences.image_path, [](const std::string& value) {
        return value.empty() ? std::string{"\"\""} : path_display(value);
    });
    append("account", differences.account, [](const std::string& value) {
        return value.empty() ? std::string{"\"\""} : run_as_display(value);
    });
    append("start_type", differences.start_type, service_start_name);
    append("service_type", differences.service_type, [](std::uint32_t value) {
        return std::format("{} (0x{:x})", service_type_name(value), value);
    });
    return text;
}

} // namespace

std::string autorun_command_display(const AutorunEntry& entry) {
    if (entry.command_complete) return entry.command;
    return entry.command + (entry.command.empty() ? "（命令未取得）" : "（命令未完整读取，目标或参数缺失）");
}

std::string autorun_targets_signature_display(const AutorunTargets& targets) {
    if (targets.targets.empty()) return "Unchecked";
    std::string text;
    for (const auto& target : targets.targets) {
        if (!text.empty()) text += "; ";
        if (targets.targets.size() > 1) text += (target.path.empty() ? std::string{"non-file carrier"} : path_display(target.path)) + ": ";
        text += target.path.empty() && target.kind == AutorunTargetKind::Script ? "not applicable (inline or remote script)" :
            target.signature ? signature_state_name(target.signature->state) : "Unchecked";
        if (target.signature && (target.signature->state == SignatureState::Invalid ||
            target.signature->state == SignatureState::Unchecked) && !target.signature->reason.empty())
            text += " (" + target.signature->reason + ")";
    }
    return text;
}

std::string autorun_signature_display(const AutorunEntry& entry) {
    return autorun_targets_signature_display({entry.targets, entry.targets_complete});
}

std::string autorun_target_paths_display(const AutorunTargets& targets) {
    std::string text;
    for (const auto& target : targets.targets) {
        if (!text.empty()) text += " | ";
        text += target.path.empty() ? target.kind == AutorunTargetKind::Script ? "inline or remote script" : "unresolved" : path_display(target.path);
    }
    return text.empty() ? "unresolved" : text;
}

static std::string wmi_subscription_display(const WmiSubscription& subscription) {
    const auto field = [&](std::string_view name) {
        const auto at = subscription.consumer_fields.find(std::string(name));
        if (at == subscription.consumer_fields.end()) return std::string{"not obtained"};
        if (const auto* text = std::get_if<std::string>(&at->second))
            return text->empty() ? std::string{"\"\""} : *text;
        return std::holds_alternative<std::monostate>(at->second) ? std::string{"NULL (source value)"} : std::string{"other source type"};
    };
    auto text = std::string{"filter_name\tconsumer_name\tconsumer_class\tbinding_path\n"} +
        tsv_row({subscription.filter_name, subscription.consumer_name, subscription.consumer_class, subscription.binding_path}) +
        "\nTrigger:\n" + tsv_row({subscription.trigger_condition});
    if (subscription.consumer_class == "CommandLineEventConsumer")
        text += "\nexecutable_path\tcommand_line_template\tworking_directory\n" +
            tsv_row({field("ExecutablePath"), field("CommandLineTemplate"), field("WorkingDirectory")});
    else if (subscription.consumer_class == "ActiveScriptEventConsumer") {
        text += "\nscripting_engine\tscript_file_name\n" + tsv_row({field("ScriptingEngine"), field("ScriptFileName")});
        const auto script = subscription.consumer_fields.find("ScriptText");
        text += "\nScriptText:\n";
        if (script != subscription.consumer_fields.end() && std::holds_alternative<std::string>(script->second))
            text += fence_host_text(std::get<std::string>(script->second));
        else text += tsv_row({field("ScriptText")});
    }
    return text;
}

std::string autorun_running_pid_display(const AutorunEntry& entry) {
    std::set<std::uint32_t> pids;
    for (const auto& target : entry.targets) if (target.running_pid) pids.insert(*target.running_pid);
    std::string text;
    for (const auto pid : pids) {
        if (!text.empty()) text += ',';
        text += std::to_string(pid);
    }
    return text.empty() ? "-" : text;
}

std::string scheduled_task_name_display(std::string_view name, const ScheduledTaskRecord& task) {
    std::string text(name);
    if (task.only_in == "task_scheduler") text += "（仅在任务计划程序中发现）";
    else if (task.only_in == "task_cache") text += "（仅在 TaskCache 注册表中发现）";
    return text;
}

std::string scheduled_task_action_display(const ScheduledTaskAction* action, const ScheduledTaskRecord& task) {
    if (!action) return task.actions_complete ? "（无动作）" : "（动作未取得）";
    auto text = action->type == "exec" ? action->text :
        action->type + (action->text.empty() ? "" : ": " + action->text);
    return text + (task.actions_complete ? "" : "（动作未完整读取）");
}

ToolExecution query_autoruns(ToolInvocation& invocation) {
    const bool continuation = invocation.page != nullptr;
    auto page = std::static_pointer_cast<AutorunPage>(invocation.page);
    if (!page) {
        page = std::make_shared<AutorunPage>();
        const auto& args = invocation.arguments;
        const StopEvents stop{invocation.task.interrupt_event, invocation.task.cancel_event};
        const auto name = args.value("name", std::string{});
        const auto command = args.value("command", std::string{});
        const bool include_signature = args.value("include_signature", false);
        const auto stopped = [&] {
            if (!stop.requested()) return false;
            page->identities_complete = false;
            page->gap.insert("Some selected persistence identities or properties were not processed because collection was stopped.");
            return true;
        };
        std::vector<std::string> selected;
        if (args.contains("categories")) {
            for (const auto& value : args["categories"]) {
                auto category = value.get<std::string>();
                if (std::ranges::find(selected, category) == selected.end()) selected.push_back(std::move(category));
            }
            if (selected.empty()) return {ToolStatus::Failed, "invalid arguments: categories: expected at least one category", {}, false};
        } else for (auto value : categories) selected.emplace_back(value);
        std::map<std::tuple<std::string, std::string, std::string>, std::size_t> observations;
        const auto describe = [&](std::string_view category, bool unresolved, const AutorunTargets* targets, bool conflict = false) {
            const std::string cohort = unresolved ? "unresolved" : "confirmed";
            ++observations[{cohort, "category", std::string(category)}];
            if (conflict) ++observations[{cohort, "condition", "configuration_conflict"}];
            if (!targets) return;
            bool invalid = false, unsigned_file = false;
            for (const auto& target : targets->targets) {
                if (!target.path.empty()) {
                    if (include_signature) {
                        const auto state = target.signature ? target.signature->state : SignatureState::Unchecked;
                        ++observations[{cohort, "file_target_signature", std::string(signature_state_name(state))}];
                        invalid |= state == SignatureState::Invalid;
                        unsigned_file |= state == SignatureState::Unsigned;
                    }
                } else if (target.kind == AutorunTargetKind::Script) {
                    ++observations[{cohort, "non_file_payload", "inline_or_remote_script"}];
                }
            }
            if (invalid) ++observations[{cohort, "condition", "contains_invalid_file_target"}];
            if (unsigned_file) ++observations[{cohort, "condition", "contains_unsigned_file_target"}];
        };
        const auto priority = [&](const AutorunTargets& targets, bool conflict, std::string_view text) {
            const bool signature_issue = std::ranges::any_of(targets.targets, [](const auto& target) {
                return target.signature && (target.signature->state == SignatureState::Invalid || target.signature->state == SignatureState::Unsigned);
            });
            return std::tuple{conflict, signature_issue, command_feature_count(text)};
        };
        for (const auto category : categories) {
            if (std::find(selected.begin(), selected.end(), category) == selected.end()) continue;
            if (stopped()) break;
            AutorunSection section{std::string(category), {}, {}};
            const auto source = std::ranges::find(kAutorunSources, category, &AutorunSource::name);
            if (source != kAutorunSources.end()) {
                section.header = "name\tlocation\tcommand\tsignature\trunning_pid\n";
                auto found = collect_autoruns(source->category, include_signature,
                    name.empty() ? std::nullopt : std::optional(name), command.empty() ? std::nullopt : std::optional(command), stop);
                page->gap.merge(found.gap); page->obtained |= found.data.has_value();
                page->identities_complete &= found.data && found.data->identities_complete;
                if (found.data) for (const auto& entry : found.data->records) {
                    if (stopped()) break;
                    if (!name.empty() && !equals_ignore_case(to_utf16(entry.name), to_utf16(name))) continue;
                    if (!command.empty() && entry.command_complete && !matches(entry.command, command)) continue;
                    const bool unresolved = !command.empty() && !entry.command_complete && !matches(entry.command, command);
                    const AutorunTargets targets{entry.targets, entry.targets_complete};
                    page->incomplete |= unresolved || !entry.command_complete || (include_signature && signatures_incomplete(targets));
                    describe(category, unresolved, &targets);
                    section.rows.push_back({tsv_row({entry.name, path_display(entry.location), autorun_command_display(entry),
                        include_signature ? autorun_signature_display(entry) : "-", autorun_running_pid_display(entry)}),
                        entry.location + "\n" + entry.name, unresolved, priority(targets, false, entry.command)});
                    section.rows.back().name = entry.name;
                }
            } else if (category == "wmi_subscription") {
                auto found = query_event_subscriptions(stop);
                if (!found.data || !found.data->identities_complete) page->gap.merge(found.gap);
                page->obtained |= found.data.has_value();
                page->identities_complete &= found.data && found.data->identities_complete;
                if (found.data) for (const auto& entry : found.data->records) {
                    if (stopped()) break;
                    bool unresolved = false;
                    if (!name.empty()) {
                        if (!entry.filter_name_known) unresolved = true;
                        else if (!equals_ignore_case(to_utf16(entry.filter_name), to_utf16(name))) continue;
                    }
                    if (!command.empty()) {
                        bool matched = false;
                        const bool command_consumer = entry.consumer_class == "CommandLineEventConsumer";
                        const bool script_consumer = entry.consumer_class == "ActiveScriptEventConsumer";
                        bool known = command_consumer || script_consumer;
                        for (const auto field : command_consumer ? std::array<std::string_view, 3>{"ExecutablePath", "CommandLineTemplate", "WorkingDirectory"} :
                                std::array<std::string_view, 3>{"ScriptingEngine", "ScriptText", "ScriptFileName"}) {
                            const auto at = entry.consumer_fields.find(std::string(field));
                            if (at == entry.consumer_fields.end()) { known = false; continue; }
                            if (const auto* text = std::get_if<std::string>(&at->second)) matched |= matches(*text, command);
                            else if (!std::holds_alternative<std::monostate>(at->second)) known = false;
                        }
                        if (!matched && known) continue;
                        unresolved |= !matched;
                    }
                    page->incomplete |= unresolved || !entry.payload_complete;
                    describe(category, unresolved, nullptr);
                    // Rank the same primary source field as before; optional context
                    // and alternate payload fields do not widen this priority signal.
                    const auto payload = entry.consumer_fields.find(entry.consumer_class == "CommandLineEventConsumer" ?
                        "CommandLineTemplate" : "ScriptText");
                    const auto* text = payload == entry.consumer_fields.end() ? nullptr :
                        std::get_if<std::string>(&payload->second);
                    section.rows.push_back({wmi_subscription_display(entry), entry.binding_path, unresolved,
                        {false, false, command_feature_count(text ? std::string_view(*text) : std::string_view{})}});
                    if (entry.filter_name_known) section.rows.back().name = entry.filter_name;
                }
            } else if (category == "service") {
                section.header = "name\tdisplay_name\tstart_type\tservice_type\timage_path\tservice_dll\tactual_targets\tsignature\taccount\trunning\n";
                auto found = collect_services(name.empty() ? std::nullopt : std::optional(name), stop);
                page->gap.merge(found.gap); page->obtained |= found.data.has_value();
                page->identities_complete &= found.data && found.data->identities_complete;
                if (found.data) for (const auto& entry : found.data->records) {
                    if (stopped()) break;
                    bool unresolved = false;
                    if (!command.empty()) {
                        const bool matched = (entry.image_path_known && matches(entry.image_path, command)) ||
                            (entry.service_dll && *entry.service_dll && matches(**entry.service_dll, command));
                        if (!matched && entry.image_path_known && entry.service_dll) continue;
                        unresolved = !matched;
                    }
                    auto targets = service_targets(entry);
                    if (include_signature) verify_autorun_targets(targets, stop);
                    page->incomplete |= unresolved || !entry.image_path_known || (include_signature && signatures_incomplete(targets));
                    const bool conflict = service_configuration_conflict(entry);
                    describe(category, unresolved, &targets, conflict);
                    section.rows.push_back({tsv_row({entry.name, entry.display_name,
                        entry.start_type ? service_start_name(*entry.start_type) : "-", service_type_name(entry.service_type),
                        path_display(entry.image_path), !entry.service_dll ? "unknown" : !*entry.service_dll ? "not present" : path_display(**entry.service_dll),
                        autorun_target_paths_display(targets), include_signature ? autorun_targets_signature_display(targets) : "-",
                        run_as_display(entry.account), entry.running ? "true" : "false"}), entry.name, unresolved, priority(targets, conflict, entry.image_path)});
                    section.rows.back().details = service_differences(entry.name, entry.registry_differences);
                    section.rows.back().name = entry.name;
                }
            } else if (category == "scheduled_task") {
                auto found = collect_scheduled_tasks(name.empty() ? std::nullopt : std::optional(name), stop);
                page->gap.merge(found.gap); page->obtained |= found.data.has_value();
                page->identities_complete &= found.data && found.data->identities_complete;
                if (found.data) for (const auto& entry : found.data->records) {
                    if (stopped()) break;
                    const bool matched = std::ranges::any_of(entry.actions, [&](const auto& action) { return matches(action.text, command); });
                    if (!command.empty() && !matched && entry.actions_complete) continue;
                    const bool unresolved = !command.empty() && !matched;
                    page->incomplete |= unresolved || !entry.actions_complete;
                    std::string triggers, text, commands;
                    for (const auto& trigger : entry.triggers) { if (!triggers.empty()) triggers += " | "; triggers += trigger; }
                    text = "Task:\n" + tsv_row({scheduled_task_name_display(entry.task_path, entry)}) +
                        "\ntrigger\trun_as\tlast_run_at\tenabled\trunning_pid\n" +
                        tsv_row({maybe(triggers), run_as_display(entry.run_as), entry.last_run ? format_time(*entry.last_run) : "-",
                            entry.enabled ? (*entry.enabled ? "true" : "false") : "-", entry.running_pid ? std::to_string(*entry.running_pid) : "-"}) +
                        "\naction\tactual_targets\tsignature\n";
                    AutorunTargets all_targets{{}, entry.actions_complete};
                    const auto append_action = [&](const ScheduledTaskAction* action) {
                        AutorunTargets targets;
                        if (action && action->type == "exec" && entry.actions_complete) targets = autorun_targets(action->text);
                        if (action) commands += action->text + "\n";
                        if (include_signature && action && action->type == "exec") {
                            verify_autorun_targets(targets, stop);
                            page->incomplete |= signatures_incomplete(targets);
                        }
                        if (action && action->type == "exec") all_targets.complete &= targets.complete;
                        else if (action) ++observations[{unresolved ? "unresolved" : "confirmed", "non_file_payload", action->type}];
                        all_targets.targets.insert(all_targets.targets.end(), targets.targets.begin(), targets.targets.end());
                        text += tsv_row({scheduled_task_action_display(action, entry),
                            action && action->type == "exec" ? autorun_target_paths_display(targets) : "-",
                            !include_signature || !action || action->type != "exec" ? "-" : autorun_targets_signature_display(targets)});

                    };
                    if (entry.actions.empty()) append_action(nullptr); else for (const auto& action : entry.actions) append_action(&action);
                    describe(category, unresolved, &all_targets);
                    section.rows.push_back({std::move(text), entry.task_path, unresolved, priority(all_targets, entry.only_in.has_value(), commands)});
                    section.rows.back().name = entry.task_path;
                }
            }
            if (stop.requested()) page->identities_complete = false;
            page->sections.push_back(std::move(section));
        }
        page->incomplete |= !page->identities_complete;
        std::string scope = "Selected categories:\n";
        for (const auto& category : selected) scope += tsv_row({category});
        if (!name.empty()) scope += "Name filter:\n" + tsv_row({name});
        if (!command.empty()) scope += "Command filter:\n" + tsv_row({command});
        scope += include_signature ? "Current file signatures were requested.\n" : "File signatures were not requested.\n";
        page->display.push_back({{}, std::move(scope), false});
        std::vector<std::pair<std::size_t, std::size_t>> ordered;
        for (std::size_t category = 0; category < page->sections.size(); ++category) {
            auto& section = page->sections[category];
            if (section.rows.empty()) {
                page->display.push_back({"### " + section.name + '\n', "No confirmed matches or unresolved candidates were obtained in this category.\n", false});
            }
            for (std::size_t row = 0; row < section.rows.size(); ++row) ordered.emplace_back(category, row);
        }
        std::sort(ordered.begin(), ordered.end(), [&](const auto& a, const auto& b) {
            const auto& left = page->sections[a.first].rows[a.second];
            const auto& right = page->sections[b.first].rows[b.second];
            if (left.unresolved != right.unresolved) return !left.unresolved;
            if (left.priority != right.priority) return left.priority > right.priority;
            if (a.first != b.first) return a.first < b.first;
            return left.identity < right.identity;
        });
        for (const auto& [category, index] : ordered) {
            auto& section = page->sections[category];
            auto& row = section.rows[index];
            const auto context = "### " + section.name + (row.unresolved ? " unresolved candidates\n" : " confirmed matches\n") + section.header;
            const bool differences = !row.details.empty();
            page->display.push_back({context, std::move(row.text), !differences});
            if (differences)
                page->display.push_back({"### " + section.name + " source differences\nname\tfield\tscm\tregistry\n", std::move(row.details)});
        }
        if (ordered.size() > 1 && text_page_overflows(page->display, kAutorunsRowsPerWindow)) {
            append_query_overview(page->overview, "Persistence observations (entry conditions can overlap):\ncohort\tobservation\tvalue\tcount\tunit\n");
            struct ObservationRemainder { std::size_t groups = 0, members = 0; };
            std::map<std::pair<std::string, std::string>, ObservationRemainder> remainders;
            for (const auto& [key, count] : observations) {
                const auto& [cohort, kind, value] = key;
                const auto unit = kind == "file_target_signature" ? "file_target_observations" :
                    kind == "non_file_payload" ? "non_file_observations" : "entries";
                auto& remainder = remainders[{cohort, kind}];
                if (!append_query_overview(page->overview, tsv_row({cohort, kind, value, std::to_string(count), unit}), 3072)) { ++remainder.groups; remainder.members += count; }
            }
            std::string remaining;
            for (const auto& [key, count] : remainders) {
                const auto& [cohort, kind] = key;
                const auto unit = kind == "file_target_signature" ? "file_target_observations" :
                    kind == "non_file_payload" ? "non_file_observations" : kind == "condition" ? "entry_condition_memberships" : "entries";
                if (!count.groups) continue;
                if (remaining.empty()) remaining = "Unexpanded observations:\ncohort\tobservation\tgroups\tmembers\tunit\n";
                remaining += tsv_row({cohort, kind, std::to_string(count.groups), std::to_string(count.members), unit});
            }
            if (!remaining.empty()) append_query_overview(page->overview, remaining, 1536);
            std::set<std::pair<std::string, std::string>> suggested;
            std::string calls;
            std::size_t call_count = 0;
            for (const auto& [category, index] : ordered) {
                const auto& section = page->sections[category];
                const auto& row = section.rows[index];
                if (row.name.empty() || (selected.size() == 1 && !name.empty()) ||
                    !suggested.emplace(section.name, row.name).second) continue;
                auto narrowed = args;
                narrowed["categories"] = nlohmann::json::array({section.name});
                narrowed["name"] = row.name;
                const auto next = tsv_row({"select_subset", "autoruns__query", narrowed.dump()});
                std::string candidate = calls + next;
                std::string checked = page->overview;
                if (append_query_overview(checked, "intent\ttool\targuments\n" + candidate)) { calls = std::move(candidate); ++call_count; }
                if (call_count >= 3) break;
            }
            if (!calls.empty()) append_query_overview(page->overview, "intent\ttool\targuments\n" + calls);
        }
        page->sections.clear();
        invocation.page = page;
    }
    const auto status = !page->obtained ? ToolStatus::Failed : page->incomplete ? ToolStatus::Limited : ToolStatus::Ok;
    if (status == ToolStatus::Failed) return tool_result(status, page->gap, {});
    const auto overview = std::exchange(page->overview, {});
    const auto prefix = overview.empty() ? std::string{} : fence_host_text(overview);
    const auto window = take_text_page(page->display, page->position, kAutorunsRowsPerWindow, kOutputPreviewBytes - 2048 - prefix.size());
    auto result = tool_result(status, page->gap, prefix + window.content, continuation);
    result.has_more = window.has_more;
    return result;
}

// 中文审计译文：autoruns__query
// 按类别列出持久化条目：注册表和启动文件夹自启动项、WMI 订阅、服务及计划任务，
// 计划任务排除 COM handler 动作，同时给出其命令和匹配的运行进程。
// categories：要包含的类别；省略时包含全部类别。
// name：某个条目的精确身份，不区分大小写：值名或文件名、WMI 筛选器名、服务名，
// 或任务计划程序中的完整任务路径。
// command：仅包含命令中含有此文本的条目，不区分大小写；匹配范围为自启动命令、
// WMI 消费者载荷、服务映像路径或 ServiceDll，以及任意任务动作。
// include_signature：验证注册表/启动文件夹条目、服务以及每个基于文件的任务动作的目标文件签名；默认 false。
const Tool autoruns_query_tool{
    "autoruns__query",
    "List persistence entries by category: registry and startup-folder autoruns, WMI subscriptions, services and scheduled tasks excluding COM handler actions, with their commands and matching running processes.",
    R"({"type":"object","properties":{"categories":{"type":"array","items":{"type":"string","enum":["run_key","run_once","startup_folder","ifeo","winlogon","wmi_subscription","service","scheduled_task"]},"description":"Categories to include; all when omitted."},"name":{"type":"string","description":"Exact identity of one entry, case-insensitive: value or file name, WMI filter name, service name, or full task path as in Task Scheduler. Returns the full record of each match."},"command":{"type":"string","description":"Only entries whose command contains this text, case-insensitive: the autorun command, WMI consumer payload, service image path or ServiceDll, or any task action."},"include_signature":{"type":"boolean","description":"Verify target-file signatures for registry/startup-folder entries, services and each file-based task action; defaults to false."}},"additionalProperties":false})",
    query_autoruns};

} // namespace investigator
