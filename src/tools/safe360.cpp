#include "tools/safe360.h"

#include <agent.h>
#include "data/account.h"
#include "data/file.h"
#include "data/registry.h"
#include "tools/host_baseline.h"
#include "tools/overview.h"
#include <map>
#include <stdexcept>
#include <tuple>
#include <type_traits>

namespace investigator {
namespace {

// Engaged means the exact product registration was obtained, even without a path.
std::optional<std::string> registered_product_path;

bool is_md5(std::string_view value) {
    return value.size() == 32 && value.find_first_not_of("0123456789abcdefABCDEF") == std::string_view::npos;
}

std::optional<std::wstring> object_path(std::string_view value, DevicePathMappings& mappings) {
    auto literal = value;
    if (literal.starts_with(R"(\\?\)") || literal.starts_with(R"(\??\)")) literal.remove_prefix(4);
    if (literal.empty() || literal.find_first_of("\"<>|*?\r\n\t") != std::string_view::npos ||
        value.find('\0') != std::string_view::npos) return std::nullopt;
    const auto normalized = device_path_to_dos(to_utf16(value), &mappings);
    if (!normalized || normalized->empty() || normalized->back() == L'\\') return std::nullopt;
    const auto path = std::filesystem::path(*normalized);
    if (path.filename().empty() || path == path.root_path()) return std::nullopt;
    return fold_case(*normalized);
}

bool in_range(UtcTime time, std::optional<UtcTime> since, UtcTime until) {
    return (!since || time >= *since) && time < until;
}

std::string source_text(const std::filesystem::path& path) {
    return path_display(to_utf8(path.wstring()));
}

std::optional<std::filesystem::path> protection_root(Gap& gap) {
    auto registered = std::string_view(*registered_product_path);
    if (registered.size() >= 2 && registered.front() == '"' && registered.back() == '"') {
        registered.remove_prefix(1);
        registered.remove_suffix(1);
    }
    if (const auto normalized = device_path_to_dos(to_utf16(registered))) {
        const std::filesystem::path path(*normalized);
        if (equals_ignore_case(path.filename().wstring(), L"360tray.exe") &&
            equals_ignore_case(path.parent_path().filename().wstring(), L"safemon"))
            return path.parent_path().parent_path();
    }
    auto value = query_value(
        R"(HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\360safe.exe)", "Path");
    if (value.data && *value.data && (**value.data).text) {
        auto root = to_utf16(*(**value.data).text);
        if ((**value.data).type == REG_EXPAND_SZ) {
            auto expanded = expand_system_variables(root);
            if (expanded.data && *expanded.data) root = **expanded.data;
            else root.clear();
        }
        if (const auto normalized = device_path_to_dos(root)) return std::filesystem::path(*normalized);
    }
    gap.merge(value.gap);
    gap.insert("The registered 360 Safe product's protection-log directory could not be located; protection-log detections and attack-object context were not obtained.");
    return std::nullopt;
}

std::string_view detail_line(std::string_view& remaining) {
    const auto end = remaining.find('\n');
    auto value = remaining.substr(0, end);
    if (value.ends_with('\r')) value.remove_suffix(1);
    remaining = end == std::string_view::npos ? std::string_view{} : remaining.substr(end + 1);
    return value;
}

std::optional<Safe360DefenseDetection> defense_detection(const Safe360DefenseRecord& record, bool& complete, Gap& gap) {
    constexpr std::string_view operation_prefix = "发现木马：", name_prefix = "木马名称：", path_prefix = "所在路径：";
    auto detail = std::string_view(record.detail);
    const bool header = detail_line(detail) == "详细描述：";
    if (!record.operation.starts_with(operation_prefix) && !(header && detail.starts_with(name_prefix))) return std::nullopt;
    const auto name = detail_line(detail), path = detail_line(detail);
    if (!header || !name.starts_with(name_prefix) || !path.starts_with(path_prefix) || !detail.empty() ||
        name.substr(name_prefix.size()).find_first_not_of(" \t") == std::string_view::npos ||
        path.size() == path_prefix.size() ||
        record.operation != std::string(operation_prefix) + std::string(name.substr(name_prefix.size()))) {
        complete = false;
        gap.insert("Some protection-log named-detection fields were incomplete or conflicted with their operation name; their detection targets could not be confirmed.");
        return std::nullopt;
    }
    return Safe360DefenseDetection{record.time, std::string(path.substr(path_prefix.size())),
        std::string(name.substr(name_prefix.size())), record.action, record.occurrences};
}

// Only independently delimited, verified object/actor fields establish a relationship.
// Parent-process text and embedded registry/command content are not object identities.
std::optional<std::vector<std::string_view>> protection_objects(std::string_view detail) {
    if (detail_line(detail) != "详细描述：") return std::nullopt;
    std::vector<std::string_view> objects;
    if (detail.starts_with("进程：")) {
        objects.push_back(detail_line(detail).substr(std::string_view("进程：").size()));
        if (detail.empty()) {
            const auto process = objects.front();
            // This source layout appends an unexplained identifier. Even the whole string can
            // collide with a legal filename, so neither it nor a stripped prefix proves identity.
            if (process.size() > 9 && process[process.size() - 9] == ' ' &&
                process.substr(process.size() - 8).find_first_not_of("0123456789abcdefABCDEF") == std::string_view::npos)
                return std::nullopt;
            return objects;
        }
        if (!detail_line(detail).starts_with("动作：")) return std::nullopt;
        const auto target = detail_line(detail);
        if (!target.starts_with("路径：")) return std::nullopt;
        objects.push_back(target.substr(std::string_view("路径：").size()));
        if (detail.starts_with("风险文件："))
            objects.push_back(detail_line(detail).substr(std::string_view("风险文件：").size()));
        if (!detail.starts_with("拦截补充描述：")) return std::nullopt;
        return objects;
    }
    if (detail.starts_with("注册表位置：")) {
        // Registry values can span lines: only the verified trailing field sequence is structural.
        const auto process = detail.rfind("\n进程：");
        if (process == std::string_view::npos) return std::nullopt;
        detail.remove_prefix(process + 1);
        const auto actor = detail_line(detail).substr(std::string_view("进程：").size());
        if (!detail_line(detail).starts_with("父进程：") || !detail.starts_with("防护信息:")) return std::nullopt;
        objects.push_back(actor);
        return objects;
    }
    return std::nullopt;
}

struct Safe360Page {
    bool complete = true;
    Gap gap;
    std::size_t limit = 200;
    std::string overview;
    std::vector<TextPageItem> display;
    TextPagePosition position;
};

UtcTime observation_time(const Safe360AttackObservation& observation) {
    return std::visit([](const auto& detection) {
        if constexpr (std::is_same_v<std::decay_t<decltype(detection)>, Safe360DetectionRecord>) return detection.scan_started_at;
        else return detection.time;
    }, observation.detection);
}

std::string_view observation_target(const Safe360AttackObservation& observation) {
    return std::visit([](const auto& detection) -> std::string_view { return detection.target; }, observation.detection);
}

std::string_view detection_columns(const Safe360AttackObservation& observation) {
    return std::holds_alternative<Safe360DetectionRecord>(observation.detection) ?
        "scan_started_at\ttarget\tmd5\tthreat\taction\tresult\n" : "time\ttarget\tthreat\taction\toccurrences\n";
}

std::string observation_text(const Safe360AttackObservation& observation) {
    // A preceding observation can end in the protection table, so every block resets its schema.
    std::string text = tsv_row({source_text(observation.source)}) + std::string(detection_columns(observation));
    text += std::visit([](const auto& detection) {
        if constexpr (std::is_same_v<std::decay_t<decltype(detection)>, Safe360DetectionRecord>)
            return tsv_row({format_time_precise(detection.scan_started_at), path_display(detection.target),
                detection.md5.empty() ? "-" : detection.md5, detection.threat,
                detection.action.empty() ? "-" : detection.action, detection.result.empty() ? "-" : detection.result});
        else return tsv_row({format_time_precise(detection.time), path_display(detection.target), detection.threat,
            detection.action.empty() ? "-" : detection.action, std::to_string(detection.occurrences)});
    }, observation.detection);
    std::optional<std::filesystem::path> source;
    for (const auto& evidence : observation.protection) {
        if (!source || *source != evidence.source) {
            source = evidence.source;
            text += "\nRelated protection — " + tsv_row({source_text(evidence.source)}) +
                "time\taction\toperation\toccurrences\tdetail\n";
        }
        const auto& record = evidence.record;
        text += tsv_row({format_time_precise(record.time), record.action, record.operation,
            std::to_string(record.occurrences), record.detail});
    }
    return text;
}

} // namespace

void initialize_safe360(std::span<const SecurityProduct> security_products) {
    registered_product_path.reset();
    for (const auto& product : security_products) if (product.name == "360安全卫士") {
        if (!registered_product_path || registered_product_path->empty()) registered_product_path = product.path;
    }
}

bool safe360_enabled() { return registered_product_path.has_value(); }

Result<Safe360AttackResult> collect_safe360_attacks(std::optional<UtcTime> since, UtcTime until,
    std::optional<std::string_view> target, StopEvents stop) {
    Result<Safe360AttackResult> result;
    if (!safe360_enabled()) {
        result.gap.insert("360 Safe was not enabled by the security-product registrations obtained for this run.");
        return result;
    }
    Safe360AttackResult collected;
    DevicePathMappings mappings;
    const bool md5_filter = target && is_md5(*target);
    const auto path_filter = target && !md5_filter ? object_path(*target, mappings) : std::nullopt;
    if (target && !md5_filter && !path_filter) throw std::invalid_argument("target must be a complete Windows file path or 32-digit MD5");
    const auto selected = [&](std::string_view object, std::string_view md5) {
        if (md5_filter) {
            if (md5.empty()) {
                collected.complete = false;
                result.gap.insert("Some in-range malicious detections had no recorded MD5; their membership in the requested MD5 target could not be determined.");
                return false;
            }
            return equals_ignore_case(to_utf16(md5), to_utf16(*target));
        }
        if (path_filter) {
            const auto path = object_path(object, mappings);
            if (!path) {
                collected.complete = false;
                result.gap.insert("Some in-range malicious detection targets could not be resolved as complete object paths; their membership in the requested path target could not be determined.");
                return false;
            }
            return *path == *path_filter;
        }
        return true;
    };

    bool profiles_complete = false, scans_obtained = false;
    auto profiles = query_profiles(stop, &profiles_complete);
    result.gap.merge(profiles.gap);
    collected.complete = profiles.data.has_value() && profiles_complete;
    if (!collected.complete) result.gap.insert("The user-profile directory range for 360 Safe scan logs was not completely obtained.");
    std::set<std::wstring> scanned;
    if (profiles.data) for (const auto& profile : *profiles.data) {
        if (stop.requested()) break;
        if (!profile.profile_path) continue;
        const auto directory = std::filesystem::path(to_utf16(*profile.profile_path)) /
            L"AppData" / L"Roaming" / L"360safe" / L"360ScanLog";
        auto listing = list_directory(to_utf8(directory.wstring()), stop);
        if (!listing.data) {
            collected.complete = false;
            result.gap.merge(listing.gap);
            continue;
        }
        if (!*listing.data) continue; // Absence for one user does not establish an empty scan-log scope.
        collected.complete &= (**listing.data).complete;
        result.gap.merge(listing.gap);
        if (!(**listing.data).complete)
            result.gap.insert("The 360 Safe scan-log file range in " + source_text(directory) + " was not completely enumerated.");
        for (const auto& entry : (**listing.data).entries) {
            if (stop.requested()) break;
            const std::filesystem::path source(to_utf16(entry.path));
            const auto name = fold_case(source.filename().wstring());
            if (!name.starts_with(L"SCANLOG_") || !name.ends_with(L".TXT") ||
                (entry.attributes && (*entry.attributes & FILE_ATTRIBUTE_DIRECTORY))) continue;
            if (!scanned.insert(fold_case(source.lexically_normal().wstring())).second) continue;
            const auto read = read_safe360_scan_log(source, [&](const Safe360DetectionRecord& record) {
                scans_obtained = true; // A valid prefix remains usable if a later row is corrupt.
                if (!in_range(record.scan_started_at, since, until) ||
                    !record.threat.starts_with("木马-") || record.threat.size() == std::string_view("木马-").size()) return;
                if (selected(record.target, record.md5)) collected.observations.push_back({source, record, {}});
            }, stop);
            scans_obtained |= read.succeeded;
            collected.complete &= read.succeeded;
            result.gap.merge(read.gap);
        }
    }
    if (!scans_obtained) {
        collected.complete = false;
        result.gap.insert("No readable per-scan 360 Safe log source was obtained from the requested user-profile range; the scan-detection scope could not be checked.");
    }

    bool defense_obtained = false;
    std::optional<std::filesystem::path> defense_source;
    if (!stop.requested()) {
        if (const auto root = protection_root(result.gap)) {
            defense_source = *root / L"ipc" / L"galaxy.dat";
            const auto read = read_safe360_defense(*defense_source, [&](const Safe360DefenseRecord& record) {
                defense_obtained = true;
                if (!in_range(record.time, since, until)) return;
                if (auto detection = defense_detection(record, collected.complete, result.gap);
                    detection && selected(detection->target, {}))
                    collected.observations.push_back({*defense_source, std::move(*detection), {}});
            }, stop);
            defense_obtained |= read.succeeded;
            collected.complete &= read.succeeded;
            result.gap.merge(read.gap);
        } else collected.complete = false;
    }
    if (defense_source && defense_obtained && !collected.observations.empty() && !stop.requested()) {
        std::map<std::wstring, std::vector<std::size_t>> objects;
        for (std::size_t i = 0; i < collected.observations.size(); ++i) {
            if (const auto path = object_path(observation_target(collected.observations[i]), mappings)) objects[*path].push_back(i);
            else {
                collected.complete = false;
                result.gap.insert("Some selected malicious detection objects could not be resolved as complete paths; their protection context could not be associated.");
            }
        }
        if (!objects.empty()) {
            // Separate bounded reads of an active source: neither observations nor context are atomic snapshots.
            const auto read = read_safe360_defense(*defense_source, [&](const Safe360DefenseRecord& record) {
                if (!in_range(record.time, since, until)) return;
                // Named detections are independent observations, never a second copy of protective context.
                if (defense_detection(record, collected.complete, result.gap)) return;
                const auto fields = protection_objects(record.detail);
                if (!fields) {
                    collected.complete = false;
                    result.gap.insert("Some in-range protection details did not provide unambiguous complete object fields; their attack-object relationships could not be checked.");
                    return;
                }
                std::set<std::size_t> related;
                for (const auto value : *fields) {
                    const auto candidate = object_path(value, mappings);
                    if (candidate) {
                        if (const auto match = objects.find(*candidate); match != objects.end())
                            related.insert(match->second.begin(), match->second.end());
                    } else {
                        collected.complete = false;
                        result.gap.insert("Some in-range protection object fields could not be resolved as complete paths; those possible relationships were not asserted.");
                    }
                }
                for (const auto i : related) collected.observations[i].protection.push_back({*defense_source, record});
            }, stop);
            collected.complete &= read.succeeded;
            result.gap.merge(read.gap);
        }
    }
    if (stop.requested()) {
        collected.complete = false;
        result.gap.insert("360 Safe attack-log collection stopped before the requested range was completely obtained.");
    }
    if (!scans_obtained && !defense_obtained) return result;

    std::stable_sort(collected.observations.begin(), collected.observations.end(), [](const auto& left, const auto& right) {
        const auto left_time = observation_time(left), right_time = observation_time(right);
        if (left_time != right_time) return left_time > right_time;
        const auto identity = [](const auto& observation) {
            const auto fields = std::visit([](const auto& detection) {
                if constexpr (std::is_same_v<std::decay_t<decltype(detection)>, Safe360DetectionRecord>)
                    return std::tuple<std::string_view, std::string_view, std::string_view>{detection.target, detection.md5, detection.threat};
                else return std::tuple<std::string_view, std::string_view, std::string_view>{detection.target, {}, detection.threat};
            }, observation.detection);
            return std::tuple{observation.source, observation.detection.index(), fields};
        };
        return identity(left) < identity(right);
    });
    for (auto& observation : collected.observations)
        std::stable_sort(observation.protection.begin(), observation.protection.end(), [](const auto& left, const auto& right) {
            return std::tie(left.record.time, left.source, left.record.action, left.record.operation, left.record.detail, left.record.occurrences) <
                std::tie(right.record.time, right.source, right.record.action, right.record.operation, right.record.detail, right.record.occurrences);
        });
    result.data = std::move(collected);
    return result;
}

ToolExecution query_safe360(ToolInvocation& invocation) {
    constexpr std::size_t feedback_bytes = 2048;
    const bool continuation = invocation.page != nullptr;
    auto page = std::static_pointer_cast<Safe360Page>(invocation.page);
    if (!page) {
        const auto& args = invocation.arguments;
        const auto limit = uint32_argument(args, "limit", 200);
        if (limit < 1 || limit > 5000)
            return {ToolStatus::Failed, "invalid arguments: limit: expected an integer from 1 through 5000", {}, false};
        std::optional<std::string> target;
        if (args.contains("target")) {
            target = path_from_display(args.at("target").get<std::string>());
            DevicePathMappings mappings;
            if (!is_md5(*target) && !object_path(*target, mappings))
                return {ToolStatus::Failed, "invalid arguments: target: expected one complete Windows file path or 32-digit MD5", {}, false};
        }
        const auto [since, until] = query_time_range(args);
        const StopEvents stop{invocation.task.interrupt_event, invocation.task.cancel_event};
        auto found = collect_safe360_attacks(since, until, target ? std::optional<std::string_view>(*target) : std::nullopt, stop);
        if (!found.data) return tool_result(ToolStatus::Failed, found.gap, {});
        page = std::make_shared<Safe360Page>();
        page->limit = limit;
        page->gap = std::move(found.gap);
        page->complete = found.data->complete;
        std::string scope = "Time range (start inclusive, end exclusive):\n" +
            tsv_row({since ? format_time_precise(*since) : "-", format_time_precise(until)});
        if (target) scope += "Target:\n" + tsv_row({*target});
        page->display.push_back({"scope:\n", std::move(scope), false});
        for (const auto& observation : found.data->observations) {
            std::string context = "Detection source:\n" + tsv_row({source_text(observation.source)}) +
                "Detection columns:\n" + std::string(detection_columns(observation));
            if (!observation.protection.empty()) context += "Related protection source:\n" +
                tsv_row({source_text(observation.protection.front().source)}) +
                "Protection columns: time, action, operation, occurrences, detail.\n";
            page->display.push_back({std::move(context), observation_text(observation)});
        }
        if (found.data->observations.empty())
            page->display.push_back({{}, "No matching malicious detections were confirmed in the supported source range.\n", false});
        if (found.data->observations.size() > 1 &&
            text_page_overflows(page->display, page->limit, kOutputPreviewBytes - feedback_bytes)) {
            std::map<std::filesystem::path, std::size_t> counts;
            for (const auto& observation : found.data->observations) ++counts[observation.source];
            append_query_overview(page->overview, "Observed malicious detections (source records, not distinct attacks):\nobservations\tsource_files\n" +
                tsv_row({std::to_string(found.data->observations.size()), std::to_string(counts.size())}), 2048);
            const bool comparable = std::ranges::any_of(counts, [](const auto& entry) { return entry.second > 1; });
            std::size_t omitted_sources = 0, omitted_observations = 0;
            if (comparable) append_query_overview(page->overview, "\nsource\tobservations\n", 2048);
            for (const auto& [source, count] : counts) if (comparable) {
                if (!append_query_overview(page->overview, tsv_row({source_text(source), std::to_string(count)}), 2048)) {
                    ++omitted_sources;
                    omitted_observations += count;
                }
            }
            if (omitted_sources) append_query_overview(page->overview,
                "Other known sources and observations:\n" + tsv_row({std::to_string(omitted_sources), std::to_string(omitted_observations)}), 1024);
            const auto lead = observation_target(found.data->observations.front());
            DevicePathMappings mappings;
            if (!target && object_path(lead, mappings)) {
                auto next = args;
                next.erase("within_hours");
                if (since) next["since"] = format_time_argument(*since); else next.erase("since");
                next["until"] = format_time_argument(until);
                next["target"] = lead;
                append_query_overview(page->overview, "\nNext query (new live query):\nintent\ttool\targuments\n" +
                    tsv_row({"select_subset", "safe360__query", next.dump()}));
            }
        }
        invocation.page = page;
    }
    const auto status = page->complete ? ToolStatus::Ok : ToolStatus::Limited;
    std::string prefix;
    if (!page->overview.empty()) { prefix = fence_host_text(page->overview); page->overview.clear(); }
    const auto window = take_text_page(page->display, page->position, page->limit, kOutputPreviewBytes - feedback_bytes - prefix.size());
    auto result = tool_result(status, page->gap, prefix + window.content, continuation);
    result.has_more = window.has_more;
    return result;
}

// 中文审计译文：safe360__query
// 查询安全卫士按次查杀恶意检出、主动防御日志具名木马检出、来源动作及攻击对象主防上下文。
// target：一个完整 Windows 文件路径或 32 位 MD5，只筛攻击线索对象，不查询父进程或宿主的普通历史。
// 主防具名检出没有来源 MD5，其对 MD5 查询的归属可能无法确定，并交付未确定范围。
// since：包含式 ISO 8601 下界；无偏移按本机时间，与 within_hours 同给时取较晚下界。
// within_hours：从实际 until 向前的小时数；与 since 均省略则查全部保留历史。
// until：排除式 ISO 8601 上界；默认为首次查询时间，续窗沿用该范围。
// limit：每个展示窗口 1 至 5000 个攻击观察，默认 200，不截断来源采集。
const Tool safe360_query_tool{"safe360__query",
    "Query 360 Safe per-scan malware detections, named malware detections from active protection logs, recorded actions, and attack-object protection context.",
    R"({"type":"object","properties":{"target":{"type":"string","description":"One complete Windows file path or 32-digit MD5. Select attack leads concerning that target; ordinary parent or host process history is outside this query. Named active protection detections have no recorded MD5, so their membership in an MD5 query can remain unresolved."},"since":{"type":"string","description":"Inclusive lower time bound (ISO 8601; no offset means host-local). With within_hours, the later lower bound applies."},"within_hours":{"type":"integer","description":"Hours before the effective until. Omit this and since for all retained history."},"until":{"type":"string","description":"Exclusive upper time bound (ISO 8601). Defaults to the first query time; continuations retain that range."},"limit":{"type":"integer","default":200,"description":"Attack observations per display window, from 1 through 5000; does not truncate source collection."}},"additionalProperties":false})",
    &query_safe360};

} // namespace investigator
