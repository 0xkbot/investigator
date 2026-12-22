#include "tools/projection/process.h"

#include "data/process.h"
#include "data/file.h"
#include "data/signature.h"
#include "tools/overview.h"
#include "tools/host_baseline.h"
#include "tools/command.h"
#include "tools/process.h"
#include "tools/tools.h"

#include <ws2tcpip.h>
#include <filesystem>
#include <algorithm>
#include <format>
#include <array>
#include <map>
#include <set>
#include <tuple>

namespace investigator {
namespace {
bool excluded_system_process(const ProcessRecord& process) {
    return process.pid == 0 || process.pid == 4 ||
        equals_ignore_case(to_utf16(process.name), L"Secure System") ||
        equals_ignore_case(to_utf16(process.name), L"Registry");
}

std::string_view command_line_preview(std::string_view text) {
    std::size_t bytes = 0;
    for (unsigned count = 0; bytes < text.size() && count < 256; ++count) {
        ++bytes;
        while (bytes < text.size() && (static_cast<unsigned char>(text[bytes]) & 0xc0) == 0x80) ++bytes;
    }
    return text.substr(0, bytes);
}

void append_execution_distribution(ProjectionSection& section,
    const std::array<CommandSourceActivity, 2>& histories, UtcTime until, StopEvents stop) {
    if (std::ranges::none_of(histories, [](const auto& history) { return history.obtained; })) {
        section.note = "4688/4104 activity was not obtained.\n";
        return;
    }
    constexpr std::array<std::string_view, 2> sources{"4688", "4104"};
    using HourMap = std::map<UtcTime, const CommandActivityHour*>;
    std::map<std::pair<std::size_t, std::string>, HourMap> grouped;
    for (std::size_t source = 0; source < histories.size(); ++source) {
        for (const auto& hour : histories[source].hours) {
            if (stop.requested()) return;
            grouped[{source, hour.user}].emplace(hour.start, &hour);
        }
    }
    std::vector<const decltype(grouped)::value_type*> series;
    std::vector<std::vector<FrequencyInterval>> candidates;
    std::vector<std::vector<std::size_t>> display_orders;
    for (const auto& group : grouped) {
        if (stop.requested()) return;
        const auto& [identity, hours] = group;
        const auto& history = histories[identity.first];
        std::vector<FrequencyHour> observed;
        observed.reserve(hours.size());
        for (const auto& [start, hour] : hours) observed.push_back({start, hour->end, hour->records});
        candidates.push_back(frequency_intervals(observed, history.first_seen, until,
            history.frequency_complete && !identity.second.empty(), stop));
        series.push_back(&group);
    }
    std::vector<std::size_t> series_order;
    for (std::size_t index = 0; index < series.size(); ++index) series_order.push_back(index);
    std::stable_sort(series_order.begin(), series_order.end(), [&](const auto a, const auto b) {
        return std::tie(series[a]->first.second, series[a]->first.first) <
            std::tie(series[b]->first.second, series[b]->first.first);
    });
    display_orders.resize(series.size());
    std::size_t display_order = 0;
    for (const auto series_index : series_order) {
        if (stop.requested()) return;
        std::vector<std::pair<UtcTime, std::size_t>> ordered;
        for (std::size_t index = 0; index < candidates[series_index].size(); ++index)
            ordered.emplace_back(candidates[series_index][index].peak.start, index);
        std::sort(ordered.begin(), ordered.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
        auto& positions = display_orders[series_index];
        positions.resize(candidates[series_index].size());
        for (const auto& [start, index] : ordered) {
            (void)start;
            positions[index] = display_order++;
        }
    }
    section.note += "Observation cutoff (exclusive): " + projection_time(until) + ".\n";
    for (std::size_t source = 0; source < histories.size(); ++source) {
        const auto& history = histories[source];
        if (!history.obtained) section.note += std::string(sources[source]) + " records were not obtained.\n";
        else {
            section.note += std::string(sources[source]) + (history.first_seen ?
                " retained observations from " + projection_time(*history.first_seen) + " to the stated cutoff.\n" :
                " retained-history start is unknown.\n");
            if (!history.frequency_complete)
                section.note += std::string(sources[source]) + " observation or script processing was incomplete; counts have no frequency baseline.\n";
            if (!history.filter_note.empty()) section.note += history.filter_note + '\n';
        }
    }
    // 中文审计译文：
    // 不同来源不能相加，计数不代表独立执行次数。
    section.note += "Sources are not additive and counts are not independent executions.\n";
    // 中文审计译文：
    // interval_start 为包含边界，interval_end 为排除边界；hour_start、records 和 expected_records 描述代表小时。
    // 截取后的观察范围可能从 hour_start 之后开始。被评估时间块不参与自身基线训练。
    // 缺少 expected_records 表示无可用基线；账号未知不证明身份相同或可共用基线。
    section.note += "interval_start is inclusive and interval_end exclusive. hour_start, records and expected_records describe the representative hour; a clipped observation may start after hour_start. Evaluated time blocks do not train their own baseline. Missing expected_records means no usable baseline. Unknown accounts do not establish a shared identity or baseline.\n";
    // 中文审计译文：
    // 样本按时间与来源身份选取，不按脚本异常程度或频率选取；长脚本保留首尾，预览不是全文。
    // 重复完整活动仅在同一区间块内引用。
    section.note += "Samples are selected by time and source identity, not script abnormality or frequency; long scripts retain the head and tail. Previews are not full text. Repeated complete activity is referenced only within the same interval block.\n";
    section.header = "interval_start\tinterval_end\thour_start\trecords\texpected_records";
    section.details_header = "records\tevidence\tpreview";
    for (const auto& [series_index, candidate_index] : frequency_selection_order(candidates, stop)) {
        if (stop.requested()) return;
        const auto& [identity, hours] = *series[series_index];
        const auto& interval = candidates[series_index][candidate_index];
        const auto& value = *hours.at(interval.peak.start);
        const auto user = identity.second.empty() ? std::string{"unknown"} : account_display(identity.second);
        ProjectionRow row{tsv_row({projection_time(interval.start), projection_time(interval.end),
            projection_time(interval.peak.start), std::to_string(interval.peak.records), interval.expected_count ?
                std::format("{:.3g}", *interval.expected_count) : "-"}), 1,
            {tsv_row({user}), tsv_row({sources[identity.first]})}, display_orders[series_index][candidate_index]};
        std::map<std::string, std::string> script_samples;
        if (interval.expected_count && interval.score && *interval.score > 0) for (const auto& sample : value.samples) {
            const auto& record = sample.record;
            std::string preview = record.text;
            if (record.source == "4104" && !identity.second.empty() && record.script_block_complete &&
                record.script_block_id && !record.script_block_id->empty() && !sample.activity_key.empty()) {
                const auto [at, inserted] = script_samples.try_emplace(sample.activity_key, *record.script_block_id);
                // References stay inside the same indivisible interval/sample block.
                if (!inserted) preview = "same_activity_script_block_id: " + at->second;
            }
            if (record.source == "4688") {
                if (!record.text_complete) preview = "[text incomplete] " + preview;
                else if (!record.command_line_recorded) preview = "[image path only] " + preview;
            } else if (!record.script_block_complete || !record.text_complete) preview = "[partial script] " + preview;
            const auto evidence = record.source == "4104" && record.script_block_id && !record.script_block_id->empty() ?
                "script_block_id:" + *record.script_block_id : record.record_ids.empty() ? std::string{"-"} :
                "record_id:" + std::to_string(record.record_ids.front());
            row.details += tsv_row({std::to_string(sample.records), evidence, preview});
        }
        section.rows.push_back(std::move(row));
    }
}

bool thread_outside_module(const ProcessRecord& process) {
    return std::ranges::any_of(process.threads, [&](const auto& thread) {
        return process_thread_outside_module(process, thread.start_address);
    });
}
bool unsigned_image(SignatureState state) {
    return state == SignatureState::Unsigned || state == SignatureState::Invalid;
}
std::optional<std::string> ip_address_key(std::string_view address) {
    const auto text = to_utf16(address);
    IN_ADDR ipv4{};
    if (InetPtonW(AF_INET, text.c_str(), &ipv4) == 1)
        return std::string(reinterpret_cast<const char*>(&ipv4), sizeof(ipv4));
    IN6_ADDR ipv6{};
    if (InetPtonW(AF_INET6, text.c_str(), &ipv6) != 1) return std::nullopt;
    if (IN6_IS_ADDR_V4MAPPED(&ipv6))
        return std::string(reinterpret_cast<const char*>(ipv6.u.Byte + 12), sizeof(ipv4));
    return std::string(reinterpret_cast<const char*>(&ipv6), sizeof(ipv6));
}


void append_grouped_processes(ProjectionSection& section,
    std::span<const ProcessRecord> processes, std::span<const std::wstring> software,
    const std::map<std::uint32_t, std::string>& flags,
    const std::map<std::uint32_t, SignatureState>& signatures, StopEvents stop) {
    struct Group {
        std::string path;
        std::vector<const ProcessRecord*> members;
        std::optional<UtcTime> earliest;
    };
    std::map<std::wstring, Group> groups;
    std::map<std::wstring, Result<std::optional<FileEntry>>> files;
    SoftwareDirectoryResolver software_directories(stop);
    for (const auto& process : processes) {
        if (stop.requested()) return;
        if (excluded_system_process(process) || process.protected_system_process) continue;
        if (flags.at(process.pid) == "-" && signatures.at(process.pid) == SignatureState::Valid) {
            // This omission affects the first-turn process view, never the source snapshot or tools.
            continue;
        }
        const auto image = std::filesystem::path(to_utf16(process.image_path)).lexically_normal();
        const bool known_path = image.is_absolute() && !image.filename().empty();
        const auto installation = known_path ? installed_for_path(process.image_path, software) : std::wstring_view{};
        const auto directory = known_path ? software_directories.resolve(process.image_path, installation) : std::string{};
        auto root = !directory.empty() ? std::filesystem::path(to_utf16(directory)) :
            known_path ? image.parent_path() : std::filesystem::path{};
        while (!root.empty() && root != root.root_path() && root.filename().empty()) root = root.parent_path();
        const auto key = fold_case(root.wstring());
        auto [at, inserted] = groups.try_emplace(key);
        auto& group = at->second;
        if (inserted) {
            group.path = to_utf8(root.wstring());
        }
        group.members.push_back(&process);
        if (!known_path) continue;
        const auto image_key = fold_case(image.wstring());
        auto [file_at, new_file] = files.try_emplace(image_key);
        if (new_file) file_at->second = query_file_entry(process.image_path);
        const auto& file = file_at->second;
        const auto created = file.data && *file.data ? (**file.data).created : std::nullopt;
        if (created && (!group.earliest || *created < *group.earliest)) group.earliest = created;
    }
    std::vector<const Group*> ordered;
    for (auto& [key, group] : groups) {
        std::sort(group.members.begin(), group.members.end(), [](const auto* a, const auto* b) { return a->pid < b->pid; });
        ordered.push_back(&group);
    }
    std::sort(ordered.begin(), ordered.end(), [](const auto* a, const auto* b) {
        if (a->earliest != b->earliest) return a->earliest > b->earliest;
        if (a->members.size() != b->members.size()) return a->members.size() > b->members.size();
        return a->path < b->path;
    });
    // 中文审计译文：
    // 目录分组既不证明进程关系，也不证明可信。
    section.note += "Directory grouping establishes neither process relationships nor trust.\n";
    // 中文审计译文：目录后括号内的日期为保留映像文件的最早已知创建日期，不是确认的安装日期。命令行最多显示 256 个字符。
    section.note += "Parenthesized directory dates are the earliest known retained-image file creation dates, not confirmed installation dates. Command lines show at most 256 characters.\n";
    section.header = "name\tpid\tbitness\tsignature\tcommand_line\tflags";
    std::vector<std::pair<const ProcessRecord*, ProjectionRow>> choices;
    // Save grouped presentation positions before reordering candidates by investigation facts.
    for (const auto* group : ordered) {
        if (stop.requested()) return;
        const auto date = group->earliest ? std::format("(~{:%Y-%m-%d})",
            std::chrono::zoned_time{std::chrono::current_zone(), *group->earliest}) : "(unknown)";
        const auto text = tsv_row({group->path.empty() ?
            "Process information could not be obtained for the following processes." :
            std::format("{} {}", group->path, date)});
        for (const auto* process : group->members) choices.push_back({process, {
            tsv_row({process->name.empty() ? std::string_view("<unreadable>") : std::string_view(process->name), std::to_string(process->pid),
                process->bitness ? process_bitness_name(*process->bitness) : "unknown",
                signature_state_name(signatures.at(process->pid)),
                process->command_line.empty() ? std::string_view("<unreadable>") : command_line_preview(process->command_line), flags.at(process->pid)}),
            1, {text}, choices.size()}});
    }
    std::stable_sort(choices.begin(), choices.end(), [&](const auto& a, const auto& b) {
        const auto count = [&](std::uint32_t pid) {
            const auto& flags_text = flags.at(pid);
            return flags_text == "-" ? std::size_t{} : std::ranges::count(flags_text, ',') + std::size_t{1};
        };
        const auto left = count(a.first->pid), right = count(b.first->pid);
        if (left != right) return left > right;
        if (a.first->created_at != b.first->created_at) return a.first->created_at > b.first->created_at;
        return a.first->pid < b.first->pid;
    });
    for (auto& choice : choices) section.rows.push_back(std::move(choice.second));
    section.filtered = true;
}

}

std::vector<ProjectionSection> project_processes(StopEvents stop) {
    if (stop.requested()) return {};
    enum Section : std::size_t { Processes, ProtectedProcesses, Activity, Endpoints, Neighbors };
    std::vector<ProjectionSection> sections{
        {"Running processes", {}}, {"Protected system processes (detailed collection skipped)", {}},
        {"Execution activity distribution", {}},
        {"Network endpoints", {}}, {"Network neighbors", {}}};
    sections[ProtectedProcesses].header = "name\tpid\timage_path";
    sections[Endpoints].header = "pid\timage_path\tprotocol\tlocal_address\tconnections";
    sections[Neighbors].header = "address\tmac\tstate";
    for (std::size_t index : {Activity, Endpoints, Neighbors}) sections[index].filtered = true;
    const auto installations = collect_installation_directories(stop);
    if (stop.requested()) return {};
    ProcessQuery process_query;
    process_query.modules = true;
    process_query.threads = true;
    process_query.endpoints = true;
    auto queried = query_processes(process_query, stop);
    if (!queried.data) {
        for (const auto index : {Processes, ProtectedProcesses, Endpoints})
            sections[index].note = "The process snapshot was not obtained.\n";
    } else {
        if (!queried.data->identities_complete)
            for (const auto index : {Processes, ProtectedProcesses, Endpoints})
                sections[index].note = "Some process-list facts were not obtained.\n";
        if (!queried.data->endpoints_complete) sections[Endpoints].note += "Some shared network tables were not obtained.\n";
    }
    struct EndpointRow {
        int group;
        std::string remote;
        std::uint32_t pid;
        std::string image_path, protocol, local_address, connection;
        std::size_t count;
    };
    std::vector<EndpointRow> endpoint_rows;
    std::map<std::string, std::set<std::string>> remote_names;
    const auto dns = query_dns_cache(stop);
    if (stop.requested()) return {};
    if (dns.data) for (const auto& entry : *dns.data) {
        if (stop.requested()) return {};
        if (entry.name && entry.data)
            if (const auto key = ip_address_key(*entry.data)) remote_names[*key].insert(*entry.name);
    }
    const auto remote_display = [&](const std::string& address) {
        // DNS cache names are display aliases; raw addresses continue to define grouping and ordering.
        if (const auto key = ip_address_key(address)) {
            if (const auto found = remote_names.find(*key); found != remote_names.end()) {
                std::string names;
                for (const auto& name : found->second) {
                    if (!names.empty()) names += ' ';
                    names += name;
                }
                return names;
            }
        }
        return address;
    };
    // 中文审计译文：
    // 远端地址有本地 DNS 缓存匹配时显示名称，否则显示原始 IP；分组和计数使用 IP。
    // 缓存关联不证明连接实际使用了哪个名称。
    if (queried.data) sections[Endpoints].note += "Remote addresses show matching local DNS cache names when available, otherwise the original IP; grouping and counts use the IP. Cache association does not establish which name a connection used.\n";
    if (queried.data) {
        auto processes = std::move(queried.data->records);
        std::map<std::uint32_t, std::string> flags_by_pid;
        std::map<std::uint32_t, SignatureState> signatures_by_pid;
        for (const auto& process : processes) {
            if (stop.requested()) return {};
            if (excluded_system_process(process)) continue;
            if (process.protected_system_process) {
                sections[ProtectedProcesses].rows.push_back({tsv_row({process.name.empty() ? "<unreadable>" : process.name,
                    std::to_string(process.pid), process.image_path})});
                continue;
            }
            const bool command = command_feature_count(process.command_line) > 0;
            const bool outside = thread_outside_module(process);
            const auto checked = check_process_signatures(process, stop, false);
            std::set<std::string_view> module_flags;
            for (const auto& module : process.modules) {
                if (stop.requested()) return {};
                const auto flags = process_module_flags(module);
                module_flags.insert(flags.begin(), flags.end());
            }
            std::optional<SignatureInfo> signature;
            for (const auto& file : checked.files) {
                if (!file.module && !signature) signature = file.signature;
                module_flags.insert(file.flags.begin(), file.flags.end());
            }
            signatures_by_pid.emplace(process.pid, signature ? signature->state : SignatureState::Unchecked);
            const bool unsigned_file = signature && unsigned_image(signature->state);
            std::string flags;
            if (command) flags += "command_feature,";
            if (outside) flags += "thread_outside_module,";
            if (unsigned_file) flags += "unsigned,";
            for (const auto flag : module_flags) { flags += flag; flags += ','; }
            if (!flags.empty()) flags.pop_back(); else flags = "-";
            flags_by_pid.emplace(process.pid, std::move(flags));
            for (const auto& endpoint : group_network_endpoints(process.endpoints)) {
                if (is_loopback_address(to_utf16(endpoint.local_address)) ||
                    is_loopback_address(to_utf16(endpoint.remote_address))) continue;
                if (endpoint.state == "LISTEN") {
                    endpoint_rows.push_back({2, endpoint.local_address, process.pid, process.image_path,
                        endpoint.protocol, endpoint.local_address,
                        endpoint.local_ports, endpoint.count});
                    continue;
                }
                if (endpoint.remote_address.empty() || endpoint.remote_address == "*") continue;
                if (is_private_or_loopback(to_utf16(endpoint.remote_address))) continue;
                auto remote = remote_display(endpoint.remote_address);
                if (remote.find(':') != std::string::npos) remote = '[' + remote + ']';
                endpoint_rows.push_back({0, endpoint.remote_address, process.pid, process.image_path,
                    endpoint.protocol, endpoint.local_address,
                    std::format("{} -> {}:{}({})", endpoint.local_ports, remote, endpoint.remote_port, endpoint.state),
                    endpoint.count});
            }
        }
        // 中文审计译文：command_feature 表示预定义文本匹配；image_mismatch 比较内存与磁盘的 PE 时间戳；
        // unsigned_sideload 表示同目录签名混合的观察，不是已确认的加载技术。
        sections[Processes].note += "command_feature is a predefined text match; image_mismatch compares memory/disk PE timestamps; unsigned_sideload is a same-directory mixed-signature observation, not a confirmed loading technique.\n";
        append_grouped_processes(sections[Processes], processes,
            installations, flags_by_pid, signatures_by_pid, stop);
    }
    const auto history_until = now_utc();
    const auto histories = collect_command_activity(history_until, stop);
    append_execution_distribution(sections[Activity], histories, history_until, stop);
    if (stop.requested()) return {};
    auto neighbors = query_neighbors();
    if (!neighbors.data) sections[Neighbors].note = "The neighbor table was not obtained.\n";
    // 中文审计译文：
    // 邻居条目不能证明进程连接。
    else sections[Neighbors].note = "Neighbor entries do not establish a process connection.\n";
    if (neighbors.data) {
        auto entries = std::move(*neighbors.data);
        std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) {
            if (a.address != b.address) return a.address < b.address;
            if (a.mac != b.mac) return a.mac < b.mac;
            return a.state < b.state;
        });
        for (const auto& entry : entries)
            if ((entry.state == "reachable" || entry.state == "stale") &&
                !is_loopback_address(to_utf16(entry.address)))
                sections[Neighbors].rows.push_back({tsv_row({entry.address, entry.mac, entry.state})});
    }
    std::sort(endpoint_rows.begin(), endpoint_rows.end(), [](const auto& a, const auto& b) {
        return std::tie(a.group, a.pid, a.protocol, a.local_address, a.remote, a.connection) <
            std::tie(b.group, b.pid, b.protocol, b.local_address, b.remote, b.connection);
    });
    struct ConnectionRow {
        const EndpointRow* first;
        std::string connections;
        std::size_t count = 0;
        std::set<std::string> listeners;
    };
    std::vector<ConnectionRow> connection_rows;
    std::map<std::tuple<int, std::uint32_t, std::string, std::string>, std::size_t> connection_groups;
    for (const auto& entry : endpoint_rows) {
        if (stop.requested()) return {};
        const auto key = std::tuple{entry.group, entry.pid, entry.protocol, entry.local_address};
        const auto [at, inserted] = connection_groups.try_emplace(key, connection_rows.size());
        if (inserted) connection_rows.push_back({&entry, {}, 0, {}});
        auto& row = connection_rows[at->second];
        if (entry.group != 2 || row.listeners.insert(entry.connection).second) {
            if (!row.connections.empty()) row.connections += ',';
            row.connections += entry.connection;
        }
        // Deduplicated listener text still represents every original endpoint in coverage counts.
        row.count += entry.count;
    }
    for (const auto& row : connection_rows) {
        if (stop.requested()) return {};
        const auto& entry = *row.first;
        sections[Endpoints].rows.push_back({tsv_row({std::to_string(entry.pid), entry.image_path,
            entry.protocol, entry.local_address, row.connections}), row.count,
            {tsv_row({entry.group == 0 ? "connection" : "listener"})}});
    }
    if (stop.requested()) return {};
    return sections;
}
}
