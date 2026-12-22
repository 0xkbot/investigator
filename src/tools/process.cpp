#include "tools/process.h"
#include <agent.h>

#include "data/process.h"
#include "data/signature.h"
#include "tools/overview.h"
#include "data/file.h"
#include "data/eventlog.h"

#include <filesystem>
#include <format>
#include <map>
#include <set>
#include <ranges>
#include <tuple>
#include <utility>

namespace investigator {

Result<DriverCollection> collect_drivers(StopEvents stop) {
    Result<DriverCollection> result;
    if (stop.requested()) {
        result.gap.insert("Loaded drivers were not read because collection was stopped.");
        return result;
    }
    DevicePathMappings mappings;
    auto paths = query_driver_paths(stop);
    result.gap.merge(paths.gap);
    if (!paths.data) return result;
    auto& collected = result.data.emplace();
    collected.identities_complete = paths.data->complete;
    auto& records = collected.records;
    for (const auto& source : paths.data->paths) {
        if (stop.requested()) {
            collected.identities_complete = false;
            result.gap.insert("Some loaded driver identities or disk facts were not delivered because collection was stopped.");
            return result;
        }
        DriverRecord record{source, std::nullopt, std::nullopt, std::nullopt, std::nullopt};
        const auto wide = to_utf16(source);
        const auto disk_path = device_path_to_dos(wide, &mappings);
        if (disk_path) {
            record.disk_path = to_utf8(*disk_path);
            auto file = query_file_entry(*record.disk_path);
            if (file.data) {
                record.on_disk = file.data->has_value();
                if (*file.data) record.disk_modified = (**file.data).modified;
            }
        }
        records.push_back(std::move(record));
    }
    if (records.empty()) return result;
    std::map<std::wstring, std::vector<DriverRecord*>> by_path;
    for (auto& record : records) {
        const auto source_key = fold_case(to_utf16(record.source_path));
        by_path[source_key].push_back(&record);
        if (record.disk_path) {
            const auto disk_key = fold_case(to_utf16(*record.disk_path));
            if (disk_key != source_key) by_path[disk_key].push_back(&record);
        }
    }
    const auto end = now_utc();
    (void)scan_events({"Microsoft-Windows-Sysmon/Operational", "*[System[EventID=6]]",
        std::nullopt, std::nullopt, end, kEventQueryMax}, [&](const EventRecord& event) {
        for (const auto& [key, value] : event.fields) {
            if (!key || (*key != "ImageLoaded" && *key != "Image" && *key != "DriverName")) continue;
            const auto raw = to_utf16(value);
            const auto normalized = device_path_to_dos(raw, &mappings);
            auto found = by_path.find(fold_case(normalized ? *normalized : raw));
            if (found == by_path.end() && normalized) found = by_path.find(fold_case(raw));
            if (found != by_path.end()) for (auto* record : found->second)
                if (!record->loaded_at || event.time_created > *record->loaded_at)
                    record->loaded_at = event.time_created;
        }
        return true;
    }, stop);
    return result;
}

bool process_thread_outside_module(const ProcessRecord& process, std::uint64_t start_address) {
    return process.module_ranges_complete && start_address != 0 &&
        std::ranges::none_of(process.modules, [&](const auto& module) {
            return start_address >= module.base && start_address - module.base < module.size;
        });
}

std::vector<std::string_view> process_module_flags(const ProcessModule& module) {
    std::vector<std::string_view> flags;
    if (module.on_disk == false) flags.push_back("module_file_missing");
    if (module.image_timestamp && module.disk_timestamp && *module.image_timestamp != *module.disk_timestamp)
        flags.push_back("image_mismatch");
    return flags;
}

ProcessSignatures check_process_signatures(const ProcessRecord& process, StopEvents stop, bool include_windows_modules) {
    ProcessSignatures checks;
    const auto image_key = fold_case(std::filesystem::path(to_utf16(process.image_path)).lexically_normal().wstring());
    const auto check = [&](const std::string& path) {
        if (path.empty()) { checks.complete = false; return; }
        if (stop.requested()) {
            checks.complete = false;
            return;
        }
        auto verified = verify_file(path);
        checks.complete &= verified.data && verified.data->state != SignatureState::Unchecked;
        checks.files.push_back({path,
            verified.data ? std::move(*verified.data) : SignatureInfo{SignatureState::Unchecked, {}, {}},
            fold_case(std::filesystem::path(to_utf16(path)).lexically_normal().wstring()) != image_key, {}});
    };
    check(process.image_path);
    for (const auto& module : process.modules) {
        if (stop.requested()) {
            checks.complete = false;
            break;
        }
        if (!include_windows_modules && path_in_windows(module.path)) continue;
        check(module.path);
    }
    const auto directory = [](std::string_view path) {
        return fold_case(std::filesystem::path(to_utf16(path)).lexically_normal().parent_path().wstring());
    };
    // The main image is excluded from this relationship: only co-located
    // loaded modules establish the mixed-signature sideloading observation.
    std::set<std::wstring> signed_directories;
    for (const auto& file : checks.files)
        if (file.module && file.signature.state == SignatureState::Valid)
            signed_directories.insert(directory(file.path));
    for (auto& file : checks.files) {
        if (!file.module || (file.signature.state != SignatureState::Unsigned &&
            file.signature.state != SignatureState::Invalid)) continue;
        file.flags.push_back("unsigned_module");
        if (signed_directories.contains(directory(file.path))) file.flags.push_back("unsigned_sideload");
    }
    return checks;
}

std::vector<NetworkEndpointGroup> group_network_endpoints(std::span<const NetworkEndpoint> endpoints) {
    std::vector<NetworkEndpoint> sorted(endpoints.begin(), endpoints.end());
    const auto key = [](const NetworkEndpoint& endpoint) {
        return std::tie(endpoint.remote_address, endpoint.protocol, endpoint.state,
            endpoint.local_address, endpoint.remote_port);
    };
    std::sort(sorted.begin(), sorted.end(), [&](const auto& a, const auto& b) {
        if (key(a) != key(b)) return key(a) < key(b);
        return a.local_port < b.local_port;
    });
    std::vector<NetworkEndpointGroup> groups;
    for (std::size_t first = 0; first < sorted.size();) {
        const auto& endpoint = sorted[first];
        std::size_t end = first + 1;
        if (endpoint.state != "LISTEN" && !endpoint.remote_address.empty() && endpoint.remote_address != "*")
            while (end < sorted.size() && key(sorted[end]) == key(endpoint)) ++end;
        std::string ports;
        for (std::size_t index = first; index < end; ++index) {
            if (index != first && sorted[index].local_port == sorted[index - 1].local_port) continue;
            if (!ports.empty()) ports += ',';
            ports += std::to_string(sorted[index].local_port);
        }
        groups.push_back({endpoint.protocol, endpoint.local_address, std::move(ports),
            endpoint.remote_address, endpoint.remote_port, endpoint.state, end - first});
        first = end;
    }
    return groups;
}

namespace {

struct ProcessSection {
    std::string title;
    std::string header;
    std::vector<std::string> rows;
    std::size_t rows_per_window = kTsvRowsPerWindow;
    std::string details;
};
struct ConditionCount {
    std::optional<std::size_t> eligible = 0, unknown = 0;
    std::size_t matching = 0;
    std::string unit;
    bool evaluated = true;
};
struct ProcessPage {
    Gap gap;
    std::vector<ProcessSection> sections;
    std::string identity;
    std::string basic_context;
    std::vector<TextPageItem> display;
    TextPagePosition position;
    std::size_t row_limit = kTreeRowsPerWindow;
    std::string read_times;
    bool obtained = false;
    bool incomplete = false;
    bool flat = false;
    std::string snapshot_header;
    std::string metadata_prefix;
    std::string overview;
    std::map<std::pair<std::string, std::string>, ConditionCount> conditions;
    std::map<std::string, std::size_t> images;
    std::size_t unknown_images = 0;
    std::map<std::string, std::size_t> signatures;
    std::map<std::tuple<std::string, std::uint32_t, std::string, std::string, std::uint16_t>,
        std::size_t> endpoint_observations;
};
struct TreeEntry {
    std::uint32_t pid;
    std::optional<std::uint32_t> parent_pid;
    std::string name;
    std::string image_path;
    std::string user_sid;
    std::optional<UtcTime> created_at;
};

std::wstring path_key(std::string_view path) {
    const auto raw = to_utf16(path);
    return fold_case(device_path_to_dos(raw).value_or(raw));
}

std::string optional_time(const std::optional<UtcTime>& value) {
    return value ? format_time(*value) : "-";
}

std::set<std::string> sections(const nlohmann::json& args) {
    std::set<std::string> names;
    if (args.contains("sections")) for (const auto& item : args["sections"]) names.insert(item.get<std::string>());
    else if (args.contains("pid")) names = {"modules", "memory", "handles", "endpoints", "signature"};
    return names;
}

void append_detail(const ProcessRecord& record, const std::set<std::string>& requested,
                   ProcessPage& page, StopEvents stop) {
    page.identity = tsv_row({"pid", std::to_string(record.pid)}) +
        tsv_row({"parent_pid", record.parent_pid ? std::to_string(*record.parent_pid) : "-"}) +
        tsv_row({"name", record.name.empty() ? "<unreadable>" : record.name}) +
        (record.protected_system_process ? std::string{} :
            tsv_row({"bitness", record.bitness ? process_bitness_name(*record.bitness) : "-"})) +
        tsv_row({"image_path", path_display(record.image_path)}) +
        (record.protected_system_process ? std::string{} :
            tsv_row({"user", record.user_sid.empty() ? "-" : account_display(record.user_sid)})) +
        tsv_row({"created_at", optional_time(record.created_at)});
    page.basic_context = record.protected_system_process ?
        "Detailed collection was skipped for this protected system process.\n" :
        "command_line:\n" + fence_host_text(record.command_line);
    if (record.protected_system_process && (requested.contains("modules") || requested.contains("memory") ||
        requested.contains("handles") || requested.contains("signature"))) page.incomplete = true;
    if (!record.protected_system_process &&
        (requested.contains("modules") || requested.contains("memory") || requested.contains("signature"))) {
        page.read_times += "Modules read at: " + optional_time(record.modules_read_at) + ".\n";
        if (!record.module_ranges_complete) page.gap.insert("The requested module address ranges were not fully obtained.");
        page.incomplete |= !record.module_ranges_complete;
    }
    if (!record.protected_system_process && requested.contains("memory")) {
        page.read_times += "Memory read at: " + optional_time(record.memory_read_at) + ".\n";
        if (!record.memory_ranges_complete) page.gap.insert("The requested memory allocation ranges were not fully obtained.");
        page.incomplete |= !record.memory_ranges_complete || !record.threads_complete;
        if (!record.threads_complete) page.gap.insert("The thread identity range was not fully obtained; thread markers cover only observed known starts.");
    }
    if (!record.protected_system_process && requested.contains("handles")) {
        page.read_times += "Handles read at: " + optional_time(record.handles_read_at) + ".\n";
        page.incomplete |= !record.handles_complete;
        if (!record.handles_complete) page.gap.insert("The requested handle target observations were not fully obtained.");
    }
    const auto observe = [&](std::string_view section, std::string_view condition, bool eligible, bool matching, std::string_view unit) {
        auto& count = page.conditions[{std::string(section), std::string(condition)}];
        count.unit = unit;
        if (eligible) { ++*count.eligible; count.matching += matching; }
        else ++*count.unknown;
    };
    if (!record.protected_system_process && requested.contains("modules")) {
        page.sections.push_back({"modules", "path\tbase\tsize_of_image\timage_timestamp\tdisk_timestamp\ton_disk\tdisk_modified\tflags\n", {}});
        auto& rows = page.sections.back().rows;
        std::vector<const ProcessModule*> ordered;
        for (const auto& module : record.modules) ordered.push_back(&module);
        std::sort(ordered.begin(), ordered.end(), [&](const auto* a, const auto* b) {
            const auto ac = process_module_flags(*a).size();
            const auto bc = process_module_flags(*b).size();
            if (ac != bc) return ac > bc;
            const auto ak = path_key(a->path), bk = path_key(b->path);
            return ak != bk ? ak < bk : a->base < b->base;
        });
        for (const auto* item : ordered) {
            const auto& module = *item;
            observe("modules", "module_file_missing", module.on_disk.has_value(), module.on_disk == false, "modules");
            observe("modules", "image_mismatch", module.image_timestamp && module.disk_timestamp,
                module.image_timestamp && module.disk_timestamp && module.image_timestamp != module.disk_timestamp, "modules");
            std::string flags;
            for (const auto flag : process_module_flags(module)) {
                if (!flags.empty()) flags += ',';
                flags += flag;
            }

            rows.push_back(tsv_row({
                path_display(module.path), std::format("0x{:x}", module.base), std::format("0x{:x}", module.size),
                module.image_timestamp ? std::format("0x{:x}", *module.image_timestamp) : "-",
                module.disk_timestamp ? std::format("0x{:x}", *module.disk_timestamp) : "-",
                module.on_disk ? (*module.on_disk ? "true" : "false") : "-", optional_time(module.disk_modified),
                flags.empty() ? "-" : flags}));
        }
    }
    if (!record.protected_system_process && requested.contains("memory")) {
        page.sections.push_back({"memory", "base\tsize\tprotect\ttype\tmapped_file\tthread_ids\tflags\n", {}});
        auto& rows = page.sections.back().rows;
        struct RegionRow { unsigned priority; std::uint64_t base; std::string text; };
        std::vector<RegionRow> ordered;
        for (const auto& region : record.regions) {
            unsigned priority = 0;
            if (region.type == MEM_IMAGE) observe("memory", "image_outside_windows",
                record.module_ranges_complete && region.mapped_file.has_value(),
                region.mapped_file && !path_in_windows(*region.mapped_file), "allocations");
            std::string threads, flags;
            for (const auto& thread : record.threads)
                if (thread.start_address >= region.base && thread.start_address - region.base < region.size) {
                    if (!threads.empty()) threads += '|';
                    threads += std::to_string(thread.thread_id);
                }
            if (record.module_ranges_complete && region.type == MEM_IMAGE && region.mapped_file &&
                !path_in_windows(*region.mapped_file)) {
                if (!flags.empty()) flags += ',';
                flags += "image_outside_windows"; ++priority;
            }
            if (std::ranges::any_of(record.threads, [&](const auto& thread) {
                    return thread.start_address >= region.base && thread.start_address - region.base < region.size &&
                        process_thread_outside_module(record, thread.start_address);
                })) {
                if (!flags.empty()) flags += ',';
                flags += "thread_outside_module"; ++priority;
                auto& count = page.conditions[{"memory", "contains_observed_thread_outside_modules"}];
                count.eligible.reset(); count.unknown.reset(); count.unit = "allocations"; ++count.matching;
            }

            ordered.push_back({priority, region.base, tsv_row({
                std::format("0x{:x}", region.base), std::format("0x{:x}", region.size),
                std::format("0x{:x}", region.protect), std::format("0x{:x}", region.type),
                region.mapped_file ? path_display(*region.mapped_file) : "-",
                threads.empty() ? "-" : threads, flags.empty() ? "-" : flags})});
        }
        auto& thread_regions = page.conditions[{"memory", "contains_observed_thread_outside_modules"}];
        thread_regions.eligible.reset(); thread_regions.unknown.reset(); thread_regions.unit = "allocations";
        thread_regions.evaluated = record.module_ranges_complete;
        page.sections.back().details = "Thread markers use observed known starts only; unknown or unobserved starts cannot be assessed.\n";
        std::sort(ordered.begin(), ordered.end(), [](const auto& a, const auto& b) {
            return a.priority != b.priority ? a.priority > b.priority : a.base < b.base;
        });
        for (auto& row : ordered) rows.push_back(std::move(row.text));
    }
    if (!record.protected_system_process && requested.contains("handles")) {
        page.sections.push_back({"handles", "type\tobject_name\n", {}});
        page.sections.back().details = "Best-effort observations. Only targets with a resolved name are listed; repeated type/name pairs appear once. An empty list does not mean no targets are open.\n";
        auto& rows = page.sections.back().rows;
        std::set<std::pair<std::string, std::string>> targets;
        for (const auto& handle : record.handles) targets.emplace(handle.type_name, handle.object_name);
        for (const auto& [type, name] : targets) {
            rows.push_back(tsv_row({type, path_display(name)}));
        }
    }
    if (requested.contains("endpoints")) {
        page.incomplete |= !record.endpoints_complete;
        if (!record.endpoints_complete) page.gap.insert("The requested network endpoint observations were not fully obtained.");
        page.sections.push_back({"endpoints", "protocol\tlocal_address\tlocal_ports\tremote_address\tremote_port\tstate\n", {}});
        auto& rows = page.sections.back().rows;
        auto groups = group_network_endpoints(record.endpoints);
        std::stable_sort(groups.begin(), groups.end(), [](const auto& a, const auto& b) {
            return (a.state == "LISTEN") > (b.state == "LISTEN");
        });
        for (const auto& endpoint : groups) {
            auto& counts = page.endpoint_observations[{endpoint.state == "LISTEN" ? "listener" :
                endpoint.remote_address.empty() ? "no_remote" : "remote", record.pid, endpoint.protocol, endpoint.remote_address, endpoint.remote_port}];
            counts += endpoint.count;
            rows.push_back(tsv_row({endpoint.protocol,
                endpoint.local_address, endpoint.local_ports, endpoint.remote_address,
                std::to_string(endpoint.remote_port), endpoint.state}));
        }
    }
    if (requested.contains("signature")) {
        page.sections.push_back({"signature", {}, {}});
        auto& rows = page.sections.back().rows;
        const auto checked = check_process_signatures(record, stop);
        page.incomplete |= !checked.complete;
        page.sections.back().details = "Signatures describe current files on disk, including modules under Windows.\n";
        page.sections.back().header = "path\tstate\tsigner\tflags\n";
        page.sections.back().details += "unsigned_sideload marks mixed Valid and Unsigned/Invalid module signatures in the same directory; it does not confirm a sideloading technique.\n";
        std::vector<const ProcessFileSignature*> ordered;
        for (const auto& item : checked.files) ordered.push_back(&item);
        const auto rank = [](SignatureState state) {
            switch (state) {
            case SignatureState::Invalid: return 0;
            case SignatureState::Unsigned: return 1;
            case SignatureState::Unchecked: return 2;
            case SignatureState::Valid: return 3;
            }
            return 2;
        };
        std::sort(ordered.begin(), ordered.end(), [&](const auto* a, const auto* b) {
            if (a->flags.size() != b->flags.size()) return a->flags.size() > b->flags.size();
            if (rank(a->signature.state) != rank(b->signature.state)) return rank(a->signature.state) < rank(b->signature.state);
            return path_key(a->path) < path_key(b->path);
        });
        for (const auto* file : ordered) {
            const auto& item = *file;
            ++page.signatures[std::string(signature_state_name(item.signature.state))];
            std::string flags;
            for (const auto flag : item.flags) {
                if (!flags.empty()) flags += ',';
                flags += flag;
            }
            rows.push_back(tsv_row({path_display(item.path),
                signature_state_name(item.signature.state),
                item.signature.signer.empty() ? "-" : item.signature.signer,
                flags.empty() ? "-" : flags}));
        }
    }
}

bool in_process_subtree(std::uint32_t pid, std::uint32_t root,
    const std::map<std::uint32_t, std::optional<std::uint32_t>>& parents) {
    std::set<std::uint32_t> visited;
    while (visited.insert(pid).second) {
        if (pid == root) return true;
        const auto found = parents.find(pid);
        if (found == parents.end() || !found->second) break;
        pid = *found->second;
    }
    return false;
}

void append_tree(std::uint32_t pid, std::size_t depth,
                 const std::map<std::uint32_t, TreeEntry>& records,
                 const std::map<std::uint32_t, std::vector<std::uint32_t>>& children,
                 std::set<std::uint32_t>& visited, ProcessPage& page) {
    const auto found = records.find(pid);
    if (!visited.insert(pid).second) return;
    if (found == records.end()) {
        if (const auto child = children.find(pid); child != children.end())
            for (const auto child_pid : child->second) append_tree(child_pid, depth, records, children, visited, page);
        return;
    }
    const auto& record = found->second;
    page.sections.front().rows.push_back(tsv_row({std::to_string(pid),
        record.parent_pid ? std::to_string(*record.parent_pid) : "-", std::to_string(depth),
        record.name.empty() ? "<unreadable>" : record.name,
        record.user_sid.empty() ? "-" : account_display(record.user_sid)}));
    if (const auto child = children.find(pid); child != children.end())
        for (const auto child_pid : child->second)
            append_tree(child_pid, depth + 1, records, children, visited, page);
}

} // namespace

ToolExecution query_processes(ToolInvocation& invocation) {
    const bool continuation = invocation.page != nullptr;
    auto page = std::static_pointer_cast<ProcessPage>(invocation.page);
    if (!page) {
        page = std::make_shared<ProcessPage>();
        const auto& args = invocation.arguments;
        page->flat = !args.contains("pid") && args.value("flat", false);
        bool refreshed_snapshot = false;
        const auto requested = sections(args);
        for (const auto& name : requested)
            if (name != "modules" && name != "memory" && name != "handles" &&
                name != "endpoints" && name != "signature" && name != "drivers" && name != "neighbors")
                return {ToolStatus::Failed, "sections: unknown section " + name, {}, false};
        if (!args.contains("pid") && (requested.contains("modules") || requested.contains("memory") ||
                requested.contains("handles") || requested.contains("signature")))
            return {ToolStatus::Failed, "modules, memory, handles and signature require pid", {}, false};
        const bool machine_only = !args.contains("pid") && !requested.empty() &&
            std::all_of(requested.begin(), requested.end(), [](const auto& name) {
                return name == "drivers" || name == "neighbors";
            });
        if (!machine_only && args.value("refresh", false)) {
            auto refreshed = refresh_snapshot({invocation.task.interrupt_event, invocation.task.cancel_event});
            refreshed_snapshot = refreshed.succeeded;
            if (!refreshed.succeeded) {
                page->incomplete = true;
                page->gap.merge(refreshed.gap);
            }
        }
        if (!machine_only) {
            const StopEvents stop{invocation.task.interrupt_event, invocation.task.cancel_event};
            ProcessQuery query;
            if (args.contains("pid")) {
                query.pid = uint32_argument(args, "pid");
                if (args.contains("module_path")) query.module_path = path_from_display(args["module_path"].get<std::string>());
                query.modules = requested.contains("modules") || requested.contains("signature");
                query.memory = requested.contains("memory");
                query.handles = requested.contains("handles");
            }
            query.endpoints = requested.contains("endpoints");
            auto queried = investigator::query_processes(query, stop);
            page->obtained = queried.data.has_value();
            page->incomplete |= !queried.data;
            if (queried.data) {
                page->incomplete |= !queried.data->identities_complete || (query.endpoints && !queried.data->endpoints_complete);
                page->snapshot_header = "Snapshot: " +
                    (queried.data->snapshot_at ? format_time(*queried.data->snapshot_at) : "not in snapshot") +
                    (refreshed_snapshot ? " (refreshed).\n" : ".\n");
            }
            if (query.pid) {
                if (!queried.data) page->gap.merge(queried.gap);
                else if (queried.data->records.empty() && queried.data->unresolved_records.empty())
                    page->gap.merge(queried.data->gaps.select({ProcessPart::List, ProcessPart::Endpoints}));
                const auto deliver = [&](const ProcessRecord& record, bool module_unknown) {
                    const auto image = args.contains("image_path") ?
                        std::optional(path_from_display(args["image_path"].get<std::string>())) : std::nullopt;
                    const auto name = args.contains("name") ? std::optional(args["name"].get<std::string>()) : std::nullopt;
                    const auto matched = match_process(record, image, name);
                    if (matched.data && !*matched.data) return;
                    page->gap.merge(queried.data->gaps.select({ProcessPart::List, ProcessPart::Endpoints}));
                    page->gap.merge(matched.gap);
                    const bool unresolved = module_unknown || !matched.data;
                    page->incomplete |= unresolved;
                    append_detail(record, requested, *page, stop);
                };
                if (queried.data) {
                    for (const auto& record : queried.data->records) deliver(record, false);
                    for (const auto& record : queried.data->unresolved_records) deliver(record, true);
                }
            } else {
                if (queried.data) page->gap.merge(queried.data->gaps.select({ProcessPart::List, ProcessPart::Endpoints}));
                else page->gap.merge(queried.gap);
                const auto all = queried.data ? std::move(queried.data->records) : std::vector<ProcessRecord>{};
                std::map<std::uint32_t, std::optional<std::uint32_t>> parents;
                for (const auto& record : all) parents.emplace(record.pid, record.parent_pid);
                std::vector<const ProcessRecord*> scoped;
                for (const auto& record : all) {
                    if (args.contains("parent_pid") && !in_process_subtree(record.pid,
                            uint32_argument(args, "parent_pid"), parents)) continue;
                    scoped.push_back(&record);
                }
                auto matches = scoped;
                const auto image = args.contains("image_path") ?
                    std::optional(path_from_display(args["image_path"].get<std::string>())) : std::nullopt;
                const auto name = args.contains("name") ?
                    std::optional(args["name"].get<std::string>()) : std::nullopt;
                std::set<std::uint32_t> unresolved_ids;
                std::map<std::uint32_t, Gap> predicate_gaps;
                std::erase_if(matches, [&](const auto* record) {
                    const auto matched = match_process(*record, image, name);
                    if (matched.data && !*matched.data) return true;
                    if (!matched.data) {
                        unresolved_ids.insert(record->pid);
                        predicate_gaps[record->pid].merge(matched.gap);
                    }
                    return false;
                });
                if (args.contains("module_path") && !matches.empty()) {
                    ProcessQuery modules;
                    modules.pids.emplace();
                    for (const auto* record : matches) modules.pids->push_back(record->pid);
                    modules.module_path = path_from_display(args["module_path"].get<std::string>());
                    auto filtered = investigator::query_processes(modules, stop);
                    std::set<std::uint32_t> module_matches, module_unknown;
                    if (filtered.data) {
                        for (const auto& record : filtered.data->records) module_matches.insert(record.pid);
                        for (const auto& record : filtered.data->unresolved_records) {
                            module_unknown.insert(record.pid);
                            predicate_gaps[record.pid].merge(record.gaps.select({ProcessPart::Modules}));
                        }
                    }
                    std::erase_if(matches, [&](const auto* record) {
                        if (module_matches.contains(record->pid)) return false;
                        if (!filtered.data || module_unknown.contains(record->pid)) {
                            unresolved_ids.insert(record->pid);
                            if (!filtered.data || !record->protected_system_process)
                                predicate_gaps[record->pid].insert(std::format(
                                    "PID {} was not fully tested against module_path because its modules were not fully obtained.", record->pid));
                            return false;
                        }
                        unresolved_ids.erase(record->pid);
                        return true;
                    });
                }
                std::vector<const ProcessRecord*> unresolved;
                std::erase_if(matches, [&](const auto* record) {
                    if (!unresolved_ids.contains(record->pid)) return false;
                    unresolved.push_back(record);
                    page->gap.merge(predicate_gaps[record->pid]);
                    return true;
                });
                page->incomplete |= !unresolved.empty();
                for (const auto* record : matches) {
                    if (record->image_path.empty()) ++page->unknown_images;
                    else ++page->images[to_utf8(path_key(record->image_path))];
                }
                std::map<std::uint32_t, TreeEntry> by_pid;
                const auto include = [&](const ProcessRecord& record) {
                    return by_pid.try_emplace(record.pid, TreeEntry{record.pid, record.parent_pid, record.name, record.image_path,
                        record.user_sid, record.created_at}).second;
                };
                for (const auto* record : matches) include(*record);
                if (!page->flat && (args.contains("name") || args.contains("image_path") || args.contains("module_path"))) {
                    std::map<std::uint32_t, const ProcessRecord*> context;
                    for (const auto* record : scoped) context.emplace(record->pid, record);
                    for (const auto* record : matches) {
                        std::set<std::uint32_t> visited;
                        auto parent = record->parent_pid;
                        while (parent && visited.insert(*parent).second) {
                            const auto found = context.find(*parent);
                            if (found == context.end()) break;
                            if (include(*found->second)) {
                                auto& ancestor = by_pid.at(found->first);
                                ancestor.name = (ancestor.name.empty() ? "<unreadable>" : ancestor.name) + " (ancestor context)";
                            }
                            parent = found->second->parent_pid;
                        }
                    }
                }
                page->sections.push_back({{}, page->flat ?
                    "pid\tparent_pid\tname\tpath\tuser\tcreated_at\n" : "pid\tparent_pid\tdepth\tname\tuser\n", {},
                    page->flat ? kTsvRowsPerWindow : kTreeRowsPerWindow});
                if (page->flat) {
                    std::vector<const TreeEntry*> ordered;
                    for (const auto& [pid, record] : by_pid) ordered.push_back(&record);
                    std::sort(ordered.begin(), ordered.end(), [](const auto* a, const auto* b) {
                        return a->pid < b->pid;
                    });
                    for (const auto* item : ordered) {
                        const auto& record = *item;
                        page->sections.front().rows.push_back(tsv_row({std::to_string(record.pid),
                            record.parent_pid ? std::to_string(*record.parent_pid) : "-",
                            record.name.empty() ? "<unreadable>" : record.name, path_display(record.image_path),
                            record.user_sid.empty() ? "-" : account_display(record.user_sid),
                            optional_time(record.created_at)}));
                    }
                } else {
                    std::map<std::uint32_t, std::vector<std::uint32_t>> children;
                    for (const auto& [pid, record] : by_pid)
                        if (record.parent_pid && *record.parent_pid != pid) children[*record.parent_pid].push_back(pid);
                    const auto priority = [](std::uint32_t a, std::uint32_t b) {
                        return a < b;
                    };
                    for (auto& [pid, group] : children) std::sort(group.begin(), group.end(), priority);
                    std::set<std::uint32_t> visited;
                    if (args.contains("parent_pid")) append_tree(uint32_argument(args, "parent_pid"),
                        0, by_pid, children, visited, *page);
                    else {
                        std::vector<std::uint32_t> roots;
                        for (const auto& [pid, record] : by_pid)
                            if (!record.parent_pid || !by_pid.contains(*record.parent_pid)) roots.push_back(pid);
                        std::sort(roots.begin(), roots.end(), priority);
                        for (const auto pid : roots) append_tree(pid, 0, by_pid, children, visited, *page);
                        for (const auto& [pid, record] : by_pid) append_tree(pid, 0, by_pid, children, visited, *page);
                    }
                }
                if (!unresolved.empty()) {
                    page->sections.push_back({"Unresolved candidates",
                        "pid\tparent_pid\tname\tpath\tuser\tcreated_at\n", {}});
                    page->sections.back().details = "These known identities could not be classified by all requested filters; they are not confirmed matches.\n";
                    for (const auto* record : unresolved)
                        page->sections.back().rows.push_back(tsv_row({std::to_string(record->pid),
                            record->parent_pid ? std::to_string(*record->parent_pid) : "-", record->name,
                            path_display(record->image_path), record->user_sid.empty() ? "-" : account_display(record->user_sid),
                            optional_time(record->created_at)}));
                }
                if (query.endpoints) {
                    page->sections.push_back({"endpoints",
                        "pid\timage_path\tprotocol\tlocal_address\tlocal_ports\tremote_address\tremote_port\tstate\n", {}});
                    std::vector<std::pair<bool, std::string>> ordered;
                    for (const auto* record : matches)
                        for (const auto& endpoint : group_network_endpoints(record->endpoints)) {
                            auto& counts = page->endpoint_observations[{endpoint.state == "LISTEN" ? "listener" :
                                endpoint.remote_address.empty() ? "no_remote" : "remote", record->pid, endpoint.protocol, endpoint.remote_address, endpoint.remote_port}];
                            counts += endpoint.count;
                            ordered.emplace_back(endpoint.state == "LISTEN", tsv_row({std::to_string(record->pid), path_display(record->image_path),
                                endpoint.protocol, endpoint.local_address, endpoint.local_ports, endpoint.remote_address,
                                std::to_string(endpoint.remote_port), endpoint.state}));
                        }
                    std::stable_sort(ordered.begin(), ordered.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
                    for (auto& row : ordered) page->sections.back().rows.push_back(std::move(row.second));
                }
            }
        }
        if (requested.contains("drivers")) {
            auto found = collect_drivers({invocation.task.interrupt_event, invocation.task.cancel_event});
            page->gap.merge(found.gap);
            page->obtained |= found.data.has_value();
            page->incomplete |= !found.data || !found.data->identities_complete;
            page->sections.push_back({"drivers", "source_path\tdisk_path\ton_disk\tdisk_modified\tloaded_at\tflags\n", {}});
            // 中文审计译文：loaded_at 是 Sysmon 6 保留历史的最新匹配；- 表示未取得匹配时间，
            // 不代表驱动从未加载。Sysmon 用于响应期间核查处置残留与复发，默认没有响应前历史。
            page->sections.back().details = "loaded_at: latest matching Sysmon event 6 in retained history; - means no matching time was obtained, not that the driver was never loaded. Sysmon is used to check for residual activity and recurrence during this response; history before the response is not assumed.\n";
            if (found.data) {
                std::vector<const DriverRecord*> ordered;
                for (const auto& driver : found.data->records) ordered.push_back(&driver);
                std::stable_sort(ordered.begin(), ordered.end(), [](const auto* a, const auto* b) {
                    return (a->on_disk == false) > (b->on_disk == false);
                });
                for (const auto* item : ordered) {
                    const auto& driver = *item;
                    auto& condition = page->conditions[{"drivers", "driver_file_missing"}];
                    condition.unit = "loaded_drivers";
                    if (driver.on_disk) { ++*condition.eligible; condition.matching += !*driver.on_disk; }
                    else ++*condition.unknown;
                    page->sections.back().rows.push_back(tsv_row({path_display(driver.source_path),
                        driver.disk_path ? path_display(*driver.disk_path) : "-",
                        driver.on_disk ? (*driver.on_disk ? "true" : "false") : "-", optional_time(driver.disk_modified),
                        optional_time(driver.loaded_at), driver.on_disk == false ? "driver_file_missing" : "-"}));
                }
            }
        }
        if (requested.contains("neighbors")) {
            auto found = query_neighbors();
            page->gap.merge(found.gap);
            page->obtained |= found.data.has_value();
            page->incomplete |= !found.data;
            page->sections.push_back({"neighbors", "family\taddress\tmac\tstate\n", {}});
            if (found.data) for (const auto& item : *found.data)
                page->sections.back().rows.push_back(tsv_row({item.family, item.address, item.mac, item.state}));
        }
        std::string metadata = std::move(page->snapshot_header) + std::move(page->read_times);
        if (args.contains("pid")) metadata += std::format("PID: {}\n", uint32_argument(args, "pid"));
        if (!metadata.empty()) page->metadata_prefix = fence_host_text(metadata);
        const auto fact_byte_limit = kOutputPreviewBytes - 2048 - page->metadata_prefix.size();
        std::set<std::string> overlarge_sections, comparable_sections;
        for (const auto& section : page->sections) {
            if (section.rows.size() > 1) comparable_sections.insert(section.title.empty() ? "processes" : section.title);
        }
        const auto add = [&](std::string context, std::string text, bool fact = false) {
            page->display.push_back({std::move(context), std::move(text), fact});
        };
        if (!page->identity.empty()) add("field\tvalue\n", std::move(page->identity));
        if (!page->basic_context.empty()) add({}, std::move(page->basic_context));
        for (const auto& section : page->sections)
            page->row_limit = std::min(page->row_limit, section.rows_per_window);
        for (auto& section : page->sections) {
            const auto context = (section.title.empty() ? std::string{} : "### " + section.title + '\n') +
                section.details + section.header;
            const auto first = page->display.size();
            if (section.rows.empty()) add(context, "No entries in this section.\n");
            else for (auto& row : section.rows) add(context, std::move(row), true);
            if (section.rows.size() > 1 && text_page_overflows(std::span<const TextPageItem>(page->display).subspan(first), page->row_limit, fact_byte_limit))
                overlarge_sections.insert(section.title.empty() ? "processes" : section.title);
            section.rows.clear();
        }
        if (!comparable_sections.empty() && text_page_overflows(page->display, page->row_limit, fact_byte_limit)) {
            std::string conditions;
            for (const auto& [key, count] : page->conditions) {
                if (!comparable_sections.contains(key.first)) continue;
                conditions += tsv_row({key.first, key.second,
                    count.eligible ? std::to_string(*count.eligible) : "not_evaluated",
                    count.eligible ? std::to_string(count.matching) :
                        (count.evaluated ? std::to_string(count.matching) : "not_evaluated"),
                    count.unknown ? std::to_string(*count.unknown) : "unknown", count.unit});
            }
            if (!conditions.empty()) append_query_overview(page->overview,
                "Requested-section conditions (conditions can overlap):\nsection\tcondition\teligible\tmatching\tunknown\tunit\n" + conditions, 2048);
            if (comparable_sections.contains("signature")) {
                std::string composition = "Current-file signatures:\nstate\tfile_observations\n";
                for (const auto& [state, count] : page->signatures) composition += tsv_row({state, std::to_string(count)});
                append_query_overview(page->overview, composition, 2048);
            }
            std::optional<std::uint32_t> endpoint_example;
            if (overlarge_sections.contains("endpoints")) {
                append_query_overview(page->overview, "Observed endpoint relationships:\nrow_kind\tpid\tprotocol\tremote_address\tremote_port\tendpoints\n", 2048);
                std::vector<decltype(page->endpoint_observations)::const_iterator> ordered;
                std::size_t total = 0, shown = 0, shown_members = 0;
                for (auto at = page->endpoint_observations.cbegin(); at != page->endpoint_observations.cend(); ++at) {
                    ordered.push_back(at); total += at->second;
                }
                std::sort(ordered.begin(), ordered.end(), [](const auto a, const auto b) {
                    const auto& ak = a->first; const auto& bk = b->first;
                    if ((std::get<0>(ak) == "listener") != (std::get<0>(bk) == "listener"))
                        return std::get<0>(ak) == "listener";
                    return a->second != b->second ? a->second > b->second : ak < bk;
                });
                for (std::size_t step = 0; step < ordered.size(); ++step) {
                    const auto index = step % 2 == 0 ? step / 2 : ordered.size() - 1 - step / 2;
                    const auto at = ordered[index];
                    const auto& [kind, pid, protocol, remote, port] = at->first;
                    if (!append_query_overview(page->overview, tsv_row({kind, std::to_string(pid), protocol, remote,
                            std::to_string(port), std::to_string(at->second)}), 1536)) continue;
                    ++shown; shown_members += at->second;
                    if (!endpoint_example) endpoint_example = pid;
                }
                if (shown < ordered.size()) append_query_overview(page->overview, std::format(
                    "{} other observed endpoint relationships ({} endpoints) are not expanded.\n",
                    ordered.size() - shown, total - shown_members), 1024);
            }
            if (overlarge_sections.contains("processes")) {
                append_query_overview(page->overview, "Confirmed process images:\nimage_path\tprocesses\n", 1536);
                std::vector<decltype(page->images)::const_iterator> ordered;
                for (auto at = page->images.cbegin(); at != page->images.cend(); ++at) ordered.push_back(at);
                std::sort(ordered.begin(), ordered.end(), [](const auto a, const auto b) {
                    return a->second != b->second ? a->second > b->second : a->first < b->first;
                });
                std::size_t shown = 0, members = 0, total = 0;
                for (const auto& [image, count] : page->images) total += count;
                std::string selected_image;
                for (std::size_t step = 0; step < ordered.size(); ++step) {
                    const auto index = step % 2 == 0 ? step / 2 : ordered.size() - 1 - step / 2;
                    const auto at = ordered[index];
                    if (!append_query_overview(page->overview, tsv_row({path_display(at->first), std::to_string(at->second)}), 1536)) continue;
                    ++shown; members += at->second;
                    if (selected_image.empty()) selected_image = at->first;
                }
                if (shown < ordered.size()) append_query_overview(page->overview, std::format(
                    "{} other observed images ({} matching processes) are not expanded.\n",
                    ordered.size() - shown, total - members), 1024);
                if (page->unknown_images) append_query_overview(page->overview, std::format(
                    "Image paths were not obtained for {} matching processes.\n", page->unknown_images), 1024);
                if (!selected_image.empty() && !args.contains("image_path")) {
                    auto narrowed = args;
                    narrowed["image_path"] = path_display(selected_image);
                    append_query_overview(page->overview, "intent\ttool\targuments\n" +
                        tsv_row({"select_subset", "process__query", narrowed.dump()}));
                }
            } else if (endpoint_example && !args.contains("pid")) {
                auto narrowed = args;
                narrowed["pid"] = *endpoint_example;
                narrowed["sections"] = nlohmann::json::array({"endpoints"});
                append_query_overview(page->overview, "intent\ttool\targuments\n" +
                    tsv_row({"evidence_check", "process__query", narrowed.dump()}));
            } else if (args.contains("pid") && requested.size() > 1) {
                auto narrowed = args;
                auto next_section = overlarge_sections.empty() ? *comparable_sections.begin() : *overlarge_sections.begin();
                for (const auto& [key, count] : page->conditions)
                    if (count.matching && comparable_sections.contains(key.first)) { next_section = key.first; break; }
                narrowed["sections"] = nlohmann::json::array({next_section});
                append_query_overview(page->overview, "intent\ttool\targuments\n" +
                    tsv_row({"evidence_check", "process__query", narrowed.dump()}));
            }
        }
        invocation.page = page;
    }
    const auto status = !page->obtained ? ToolStatus::Failed : page->incomplete ? ToolStatus::Limited : ToolStatus::Ok;
    if (status == ToolStatus::Failed) return tool_result(status, page->gap, {});
    auto prefix = page->metadata_prefix;
    const auto overview = std::exchange(page->overview, {});
    if (!overview.empty()) prefix += fence_host_text(overview);
    // The captured set and order stay fixed across receipts; refresh is a
    // dispatch control for new queries, not a reason to re-read a continuation.
    const auto window = take_text_page(page->display, page->position, page->row_limit,
        kOutputPreviewBytes - 2048 - prefix.size());
    auto result = tool_result(status, page->gap, prefix + window.content, continuation);
    result.has_more = window.has_more;
    return result;
}

ToolExecution dump_memory(ToolInvocation& invocation) {
    const auto& args = invocation.arguments;
    const auto size = args.at("size").get<std::uint64_t>();
    if (size > kMemoryDumpLimitBytes)
        return {ToolStatus::Failed, "size exceeds the 512 MiB dump limit", {}, false};
    auto dumped = investigator::dump_memory(uint32_argument(args, "pid"),
        args.at("base").get<std::uint64_t>(), size);
    if (!dumped.data) return tool_result(ToolStatus::Failed, dumped.gap, {});
    return tool_result(dumped.data->bytes_written == size ? ToolStatus::Ok : ToolStatus::Limited, dumped.gap, fence_host_text("field\tvalue\n" +
        tsv_row({"path", dumped.data->path}) +
        tsv_row({"bytes_written", std::to_string(dumped.data->bytes_written)})));
}

// 中文审计译文：process__query
// 从当前快照读取进程：整棵进程树、筛选后的集合，或附带指定明细分节的单个进程。
// pid：仅读取此进程及请求的明细分节。
// parent_pid：仅包含此 PID 下的进程。
// name：仅包含映像名称中含有此文本的进程，不区分大小写。
// image_path：仅包含映像路径等于此路径的进程，不区分大小写。
// module_path：仅包含加载了此精确路径模块的进程。
// sections：明细分节。modules、memory、handles 和 signature 适用于 pid；
// memory 还展示哪些线程的起始地址位于各个区域。endpoints 在有无 pid 时均可使用，
// 并遵循进程筛选条件。
// drivers 和 neighbors 为全机范围，只有明确指定时才返回，不论是否给出 pid。
// 给出 pid 且省略 sections 时，请求全部五个进程级分节。
// 仅指定 drivers 或 neighbors 的调用返回这些分节，不返回进程列表。
// refresh：开始读取进程的新查询时刷新快照；默认 false。
// 仅查询全机分节或继续既有查询时忽略；省略或改变此参数不会重启分页。
// flat：返回表格而非树；默认 false。
const Tool process_query_tool{"process__query", "Read processes from the current snapshot: the whole tree, a filtered set, or one process with named detail sections.",
    R"({"type":"object","properties":{"pid":{"type":"integer","description":"Read only this process, with the requested detail sections."},"parent_pid":{"type":"integer","description":"Only processes under this PID."},"name":{"type":"string","description":"Only processes whose image name contains this text, case-insensitive."},"image_path":{"type":"string","description":"Only processes whose image path equals this path, case-insensitive."},"module_path":{"type":"string","description":"Only processes that loaded a module with this exact path; use it to find who loaded a given DLL."},"sections":{"type":"array","items":{"type":"string","enum":["modules","memory","handles","endpoints","signature","drivers","neighbors"]},"description":"Detail sections. modules, memory, handles and signature apply to pid; memory also shows which threads start in each region. endpoints works with or without pid and follows the process filters; collection rows include pid and image_path. drivers and neighbors are machine-wide and are returned only when named, with or without pid. When pid is given and sections is omitted, all five per-process sections are requested. A call that names only drivers or neighbors returns those sections and no process list."},"refresh":{"type":"boolean","description":"Refresh the snapshot when starting a new query that reads processes; defaults to false. Ignored for machine-only sections and while continuing an existing query; omitting or changing it does not restart pagination."},"flat":{"type":"boolean","description":"Return a table instead of a tree; defaults to false."}},"additionalProperties":false})",
    &query_processes};
// 中文审计译文：process__dump
// 将进程的一段内存写入 dumps/ 中的文件，并返回路径。
// pid：目标进程 ID。
// base：进程地址空间中的起始地址。
// size：要写入的字节数，转储上限为 512 MiB。
const Tool process_dump_tool{"process__dump", "Write a range of a process's memory to a file in dumps/ and return its path.",
    R"({"type":"object","properties":{"pid":{"type":"integer","description":"Target process ID."},"base":{"type":"integer","description":"Start address in the process address space."},"size":{"type":"integer","description":"Number of bytes to write, up to the dump limit of 512 MiB."}},"required":["pid","base","size"],"additionalProperties":false})",
    &dump_memory};

} // namespace investigator
