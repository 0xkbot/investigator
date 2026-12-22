#include "tools/command.h"

#include "tools/command_internal.h"
#include "tools/overview.h"
#include <agent.h>
#include <algorithm>
#include <array>
#include <map>
#include <tuple>
#include <unordered_map>

#include <format>

namespace investigator {
namespace {

struct CommandPage {
    bool complete = true;
    Gap gap;
    TextPagePosition position;
    bool obtained = false;
    std::size_t row_limit = 200;
    std::string overview;
    std::vector<TextPageItem> display;
};

std::string evidence(const CommandRecord& record) {
    if (record.history_path)
        return path_display(*record.history_path) + ":" + std::to_string(record.history_line.value_or(0));
    std::string output;
    for (auto id : record.record_ids) {
        if (!output.empty()) output += '|';
        output += std::to_string(id);
    }
    return output.empty() ? "-" : output;
}

bool command_record_less(const CommandRecord* left, const CommandRecord* right) {
    return std::tie(left->time, left->record_ids, left->script_block_id, left->history_path, left->history_line) <
        std::tie(right->time, right->record_ids, right->script_block_id, right->history_path, right->history_line);
}

std::string command_instance_text(const CommandRecord& record) {
    if (record.source == "psreadline") return tsv_row({evidence(record)});
    const auto time = record.time ? format_time_precise(*record.time) : "-";
    if (record.source == "4104")
        return tsv_row({time, evidence(record), record.script_block_id.value_or("-")});
    return tsv_row({time, evidence(record), record.process_id.value_or("-")});
}

} // namespace

std::vector<CommandActivity> group_command_activities(std::span<const CommandRecord* const> records) {
    const auto less = [](const CommandRecord* left, const CommandRecord* right) {
        return std::tie(left->source, left->user, left->text, left->event_context, left->command_line_recorded,
            left->script_block_complete, left->history_path, left->text_complete) <
            std::tie(right->source, right->user, right->text, right->event_context, right->command_line_recorded,
                right->script_block_complete, right->history_path, right->text_complete);
    };
    std::map<const CommandRecord*, std::size_t, decltype(less)> by_key(less);
    std::vector<CommandActivity> groups;
    for (const auto* record : records) {
        // Unknown identity or incomplete payload cannot establish equality with
        // another observation, even when the available text happens to match.
        const bool mergeable = record->user && !record->user->empty() && *record->user != "-" &&
            *record->user != "S-1-0-0" && record->text_complete && (record->source != "4104" || record->script_block_complete);
        if (!mergeable) {
            groups.push_back({{record}});
            continue;
        }
        const auto [at, inserted] = by_key.try_emplace(record, groups.size());
        if (inserted) groups.push_back({{record}});
        else groups[at->second].records.push_back(record);
    }
    for (auto& group : groups) std::sort(group.records.begin(), group.records.end(), command_record_less);
    std::sort(groups.begin(), groups.end(), [&](const auto& left, const auto& right) {
        const auto* a = left.records.front();
        const auto* b = right.records.front();
        if (less(a, b)) return true;
        if (less(b, a)) return false;
        return command_record_less(a, b);
    });
    return groups;
}

namespace {

std::string command_activity_text(const CommandActivity& activity) {
    const auto& first = *activity.records.front();
    // History mtime is shared source context, never an individual execution time.
    const bool history = first.source == "psreadline";
    std::vector<std::string_view> observed_text;
    const auto payload_key = first.source == "4104" ? "EventData/\"ScriptBlockText\"" : "EventData/\"CommandLine\"";
    if (!first.text_complete) for (const auto& [name, value] : first.event_context)
        if (name == payload_key) observed_text.push_back(value);
    if (observed_text.empty()) observed_text.push_back(first.text);
    std::string text = "Source:\n" + tsv_row({first.source}) +
        (history ? "History profile owner:\n" : first.source == "4104" ? "Event logging account:\n" : "Creator subject:\n") +
        tsv_row({first.user ? account_display(*first.user) : "-"});
    if (!first.text_complete) text += "Source text was not completely obtained.\n";
    if (first.source == "4104" && !first.script_block_complete)
        text += "The script block was not completely reconstructed.\n";
    text += "field\tvalue\n";
    text += tsv_row({"text_kind", first.source == "4104" ? (first.script_block_id ? "script_block" : "unassembled_fragment") : !first.text_complete ? "unresolved_payload" :
        first.command_line_recorded ? "command" : first.text.empty() ? "unrecorded" : "image_path"});
    if (history) text += tsv_row({"history_file_modified_at", first.time ? format_time_precise(*first.time) : "-"});
    for (const auto& [name, value] : first.event_context) {
        if (!first.text_complete && name == payload_key) continue; // Raw source text is delivered below, not inside TSV.
        bool sid = name == "System/Security/@UserID";
        if (name.starts_with("EventData/")) {
            const auto key = nlohmann::json::parse(std::string_view(name).substr(10), nullptr, false);
            sid = key.is_string() && key.get_ref<const std::string&>().ends_with("Sid");
        }
        text += tsv_row({"context/" + name, sid && value.starts_with("S-1-") ? account_display(value) : value});
    }
    text += history ? "\ninstances:\nevidence\n" : first.source == "4104" ?
        "\ninstances:\nevent_time\tevidence\tscript_block_id\n" :
        "\ninstances:\nevent_time\tevidence\tprocess_id\n";
    for (const auto* record : activity.records) text += command_instance_text(*record);
    for (std::size_t index = 0; index < observed_text.size(); ++index) {
        text += first.text_complete ? "\ntext:\n" : std::format("\nobserved_text_field: {} (source record identity above; not a complete command or block)\n", index + 1);
        text += fence_host_text(observed_text[index]);
    }
    return text;
}

} // namespace

ToolExecution query_commands(ToolInvocation& invocation) {
    constexpr std::size_t feedback_bytes = 2048;
    const auto& args = invocation.arguments;
    const bool continuation = invocation.page != nullptr;
    auto page = std::static_pointer_cast<CommandPage>(invocation.page);
    const bool point = args.contains("script_block_id");
    if (!page) {
        page = std::make_shared<CommandPage>();
        const StopEvents stop{invocation.task.interrupt_event, invocation.task.cancel_event};
        if (point) {
            const auto id = args.at("script_block_id").get<std::string>();
            if (id.empty() || id.find_first_not_of("0123456789abcdefABCDEF-") != std::string::npos)
                return {ToolStatus::Failed, "invalid arguments: script_block_id: expected a hexadecimal identifier with optional hyphens", {}, false};
            auto found = collect_command_history(std::nullopt, id, {}, stop);
            page->gap = std::move(found.gap);
            page->obtained = found.data && std::ranges::any_of(found.data->sources, [](const auto& source) { return source.obtained; });
            if (found.data) for (const auto& source : found.data->sources) {
                page->complete &= source.obtained && source.collection_complete && source.reconstruction_complete;
                if (!source.reconstruction_complete)
                    page->gap.insert("Reconstruction of the requested 4104 script block was not completed.");
            }
            if (found.data) for (const auto& record : found.data->records) {
                if (record.script_block_id != id) continue;
                page->complete &= record.script_block_complete;
                if (!record.script_block_complete) page->overview = "The requested script block was not completely reconstructed.\n";
                page->display.push_back({{}, "field\tvalue\n" + tsv_row({"script_block_id", id}) +
                    tsv_row({"record_ids", evidence(record)}), false});
                page->display.push_back({"text:\n", record.text});
                break;
            }
        } else {
            const auto limit = uint32_argument(args, "limit", 200u);
            if (limit == 0 || limit > 2000) return {ToolStatus::Failed, "limit: expected 1 through 2000", {}, false};
            const auto [since, until] = query_time_range(args);
            std::vector<std::string> sources;
            if (args.contains("sources")) {
                for (const auto& item : args["sources"]) {
                    const auto source = item.get<std::string>();
                    if (std::ranges::find(sources, source) == sources.end()) sources.push_back(source);
                }
                if (sources.empty()) return {ToolStatus::Failed, "sources: provide at least one source", {}, false};
            }
            auto found = collect_command_history(since, std::nullopt, sources, stop, until);
            page->obtained = found.data && std::ranges::any_of(found.data->sources, [](const auto& source) { return source.obtained; });
            page->gap = std::move(found.gap);
            page->row_limit = limit;
            if (found.data) {
                for (const auto& source : found.data->sources) {
                    page->complete &= source.obtained && source.collection_complete && source.reconstruction_complete && source.profile_scope_complete != false;
                    if (!source.obtained || !source.collection_complete || source.profile_scope_complete == false)
                        page->gap.insert("The requested " + source.source + " source range was not fully obtained.");
                    if (!source.reconstruction_complete)
                        page->gap.insert("Some requested " + source.source + " script blocks were not completely reconstructed.");
                }
                const auto needle = args.contains("text") ? fold_case(to_utf16(args["text"].get<std::string>())) : std::wstring{};
                std::vector<const CommandRecord*> selected;
                for (const auto& record : found.data->records) {
                    const bool contains = needle.empty() || fold_case(to_utf16(record.text)).find(needle) != std::wstring::npos;
                    if (contains || !record.text_complete) selected.push_back(&record);
                }
                const auto recognized_library = recognize_library_records(selected, stop);
                struct Rank { bool unresolved, library; unsigned features; };
                std::unordered_map<const CommandRecord*, Rank> ranks;
                struct Composition {
                    std::size_t confirmed = 0, unresolved = 0, library = 0;
                    std::array<std::size_t, kCommandFeatures.size()> features{};
                };
                std::map<std::string, Composition> composition;
                for (std::size_t i = 0; i < selected.size(); ++i) {
                    const auto& record = *selected[i];
                    const auto folded = fold_case(to_utf16(record.text));
                    const bool contains = needle.empty() || folded.find(needle) != std::wstring::npos;
                    const bool unknown = (!contains && !record.text_complete) || !record.time;
                    page->complete &= record.text_complete && record.time.has_value();
                    ranks.emplace(&record, Rank{unknown, recognized_library[i], command_feature_count(record.text)});
                    auto& part = composition[record.source];
                    if (unknown) ++part.unresolved;
                    else {
                        ++part.confirmed;
                        part.library += recognized_library[i];
                        for (std::size_t feature = 0; feature < kCommandFeatures.size(); ++feature)
                            part.features[feature] += folded.find(fold_case(to_utf16(kCommandFeatures[feature]))) != std::wstring::npos;
                    }
                }
                auto groups = group_command_activities(selected);
                std::sort(groups.begin(), groups.end(), [&](const auto& left, const auto& right) {
                    const auto* a = left.records.back(); const auto* b = right.records.back();
                    const auto ar = ranks.at(a), br = ranks.at(b);
                    if (ar.unresolved != br.unresolved) return !ar.unresolved;
                    if (ar.library != br.library) return !ar.library;
                    if (ar.features != br.features) return ar.features > br.features;
                    if (a->time != b->time) return a->time > b->time;
                    return std::tie(a->source, a->record_ids, a->history_path, a->history_line, a->script_block_id, a->text, a->user, a->event_context) <
                        std::tie(b->source, b->record_ids, b->history_path, b->history_line, b->script_block_id, b->text, b->user, b->event_context);
                });
                for (const auto& group : groups) {
                    const auto* first = group.records.front();
                    page->display.push_back({{}, (ranks.at(first).unresolved ? "Unresolved candidate: source text or time was not completely obtained.\n" : "") +
                        command_activity_text(group)});
                }
                if (groups.empty()) page->display.push_back({{}, "No confirmed matches or unresolved command candidates were obtained.\n", false});
                std::string scope = "Time range (start inclusive, end exclusive):\n" +
                    tsv_row({since ? format_time_precise(*since) : "-", format_time_precise(until)});
                if (args.contains("text")) scope += "Text filter:\n" + tsv_row({args["text"].get<std::string>()});
                page->display.insert(page->display.begin(), {{"scope:\n", std::move(scope), false}});
                const auto fact_budget = kOutputPreviewBytes - feedback_bytes - fence_host_text(page->overview).size();
                if (groups.size() > 1 && text_page_overflows(page->display, limit, fact_budget)) {
                    append_query_overview(page->overview, "Source observations (not distinct executions):\nsource\tconfirmed_objects\tunresolved_objects\n", 1024);
                    for (const auto& [source, part] : composition)
                        append_query_overview(page->overview, tsv_row({source, std::to_string(part.confirmed), std::to_string(part.unresolved)}), 1024);
                    append_query_overview(page->overview, "\nObserved features (overlap; text occurrence only):\nsource\tfeature\tconfirmed_objects\n", 1024);
                    for (const auto& [source, part] : composition) for (std::size_t i = 0; i < part.features.size(); ++i) {
                        if (part.features[i]) append_query_overview(page->overview,
                            tsv_row({source, kCommandFeatures[i], std::to_string(part.features[i])}), 1024);
                    }
                    if (const auto scripts = composition.find("4104"); scripts != composition.end())
                        append_query_overview(page->overview, "\n4104 composition:\ncategory\tconfirmed_objects\n" +
                            tsv_row({"recognized_standard_library", std::to_string(scripts->second.library)}) +
                            tsv_row({"other_or_unrecognized", std::to_string(scripts->second.confirmed - scripts->second.library)}), 1024);
                    if (!groups.empty()) {
                        const auto* lead = groups.front().records.back();
                        nlohmann::json call;
                        std::string tool, kind;
                        if (found.data->sources.size() > 1) {
                            call = args; call.erase("within_hours");
                            if (since) call["since"] = format_time_argument(*since); else call.erase("since");
                            call["until"] = format_time_argument(until);
                            call["sources"] = nlohmann::json::array({lead->source}); tool = "command__query"; kind = "select_subset";
                        } else if (lead->script_block_id) {
                            call = {{"script_block_id", *lead->script_block_id}}; tool = "command__query"; kind = "evidence_check";
                        } else if (!lead->record_ids.empty()) {
                            call = {{"channel", lead->source == "4688" ? "Security" : "Microsoft-Windows-PowerShell/Operational"}, {"record_id", lead->record_ids.front()}};
                            tool = "log__query"; kind = "evidence_check";
                        }
                        if (!tool.empty()) append_query_overview(page->overview, "\nNext query (new live query):\nintent\ttool\targuments\n" + tsv_row({kind, tool, call.dump()}));
                    }
                }
            }
        }
        invocation.page = page;
    }
    const auto status = !page->obtained ? ToolStatus::Failed : page->complete ? ToolStatus::Ok : ToolStatus::Limited;
    if (status == ToolStatus::Failed) return tool_result(status, page->gap, {});
    std::string prefix;
    if (!page->overview.empty()) { prefix = fence_host_text(page->overview); page->overview.clear(); }
    const auto budget = point ? kScriptBlockDisplayLimit : kOutputPreviewBytes;
    const auto window = take_text_page(page->display, page->position, point ? 100 : page->row_limit,
        budget - feedback_bytes - prefix.size());
    auto result = tool_result(status, page->gap, prefix + window.content, continuation);
    result.has_more = window.has_more;
    if (point && page->display.empty()) result.content += "No reassembled block with this identity was obtained.\n";
    return result;
}

// 中文审计译文：command__query
// 按优先级列出记录的命令和脚本块，通过分页交付完整文本，或按 ID 读取一个重组后的脚本块。
// 时间范围对 4688/4104 使用事件时间，对 PSReadLine 使用整个历史文件的修改时间；
// 无法据此确定单条历史记录的时间。
// within_hours：相对于实际生效 until 向前回溯的小时数。与 since 同时给出时采用较晚的下界；
// 两者均省略时查询全部保留历史。
// sources：要包含的来源；省略时包含全部来源。
// text：仅包含正文中含有此子串的条目，不区分大小写。
// script_block_id：按此十六进制 ScriptBlockId（接受连字符）读取重组后的 4104 脚本块；
// 忽略其它筛选条件和 limit。
// limit：每个展示窗口的活动组数；默认 200，最多 2000。
// since：包含式时间下界（ISO 8601；无时区偏移时按主机本地时间解释）。
// 与 within_hours 同时给出时采用较晚的下界。
// until：排除式时间上界（ISO 8601，小数秒最多 7 位；无时区偏移时按主机本地时间解释）。
// 默认为首次调用时间。
const Tool command_query_tool{"command__query",
    "List recorded commands and script blocks by priority with complete paginated text, or read one reassembled script block by ID. Time bounds use event time for 4688/4104 and the whole history file's modification time for PSReadLine; they cannot date individual history entries. Use text to narrow history content.",
    R"({"type":"object","properties":{"within_hours":{"type":"integer","description":"Hours before the effective until. With since, the later lower bound applies; omit both for all retained history. Ignored with script_block_id."},"sources":{"type":"array","items":{"type":"string","enum":["psreadline","4688","4104"]},"description":"Sources to include; all when omitted. Ignored with script_block_id."},"text":{"type":"string","description":"Only entries whose text contains this substring, case-insensitive. Ignored with script_block_id."},"script_block_id":{"type":"string","description":"Read the reassembled 4104 script block with this hexadecimal ScriptBlockId (hyphens accepted); ignores the other filters and limit."},"limit":{"type":"integer","description":"Activity groups per display window; defaults to 200, up to 2000. Ignored with script_block_id."},"since":{"type":"string","description":"Inclusive lower time bound (ISO 8601; no offset means host-local). With within_hours, the later lower bound applies. Ignored with script_block_id."},"until":{"type":"string","description":"Exclusive upper time bound (ISO 8601, up to 7 fractional digits; no offset means host-local). Defaults to the first call time. Ignored with script_block_id."}},"additionalProperties":false})",
    &query_commands};
} // namespace investigator
