#include "tools/projection/autoruns.h"

#include "data/file.h"
#include "data/process.h"
#include "data/registry.h"
#include "data/signature.h"
#include "data/wmi.h"
#include "tools/overview.h"
#include "tools/process.h"
#include "tools/autoruns.h"
#include "tools/tools.h"

#include <array>
#include <filesystem>
#include <map>
#include <tuple>

namespace investigator {
namespace {
struct InstallationTime {
    std::optional<UtcTime> earliest;
    void add(std::optional<UtcTime> time) {
        if (time && (!earliest || *time < *earliest)) earliest = time;
    }
    std::string display() const {
        return earliest ? projection_time(*earliest) : "-";
    }
};
// Cache only within this projection; shared keys and target files are read once.
class InstallationTimes {
public:
    void file(InstallationTime& estimate, std::wstring_view path) {
        const auto disk_path = device_path_to_dos(path);
        const auto normalized = disk_path ? std::filesystem::path(*disk_path) : std::filesystem::path{};
        if (!disk_path || path.find(L'%') != std::wstring_view::npos ||
            !normalized.is_absolute() || normalized.filename().empty()) {
            return;
        }
        auto [at, inserted] = files_.try_emplace(fold_case(normalized.wstring()));
        if (inserted) {
            auto entry = query_file_entry(to_utf8(normalized.wstring()));
            if (entry.data && *entry.data) at->second = (**entry.data).modified;
        }
        estimate.add(at->second);
    }
    void key(InstallationTime& estimate, std::string_view path) {
        auto [at, inserted] = keys_.try_emplace(fold_case(to_utf16(path)));
        if (inserted) {
            auto time = query_key_last_write_time(path);
            if (time.data) at->second = *time.data;
        }
        estimate.add(at->second);
    }
private:
    std::map<std::wstring, std::optional<UtcTime>> files_;
    std::map<std::wstring, std::optional<UtcTime>> keys_;
};

std::string signature_display(const std::optional<SignatureInfo>& signature) {
    if (!signature) return "signature unavailable";
    std::string text(signature_state_name(signature->state));
    if ((signature->state == SignatureState::Invalid || signature->state == SignatureState::Unchecked) &&
        !signature->reason.empty())
        text += " (" + signature->reason + ")";
    return text;
}
struct EntryRow {
    std::string key;
    std::string text;
};
struct PathGroup {
    std::vector<std::string> context;
    std::vector<EntryRow> rows;
};
std::wstring parent_directory(std::wstring_view path) {
    const auto normalized = device_path_to_dos(path);
    if (!normalized) return {};
    const auto file = std::filesystem::path(*normalized);
    if (path.find(L'%') != std::wstring_view::npos || !file.is_absolute() || file.filename().empty()) return {};
    return file.parent_path().wstring();
}
}

std::vector<ProjectionSection> project_autoruns(StopEvents stop) {
    if (stop.requested()) return {};
    std::vector<ProjectionSection> sections{
        {"Registry startup points", {}},
        {"Startup folders", {}},
        {"Services", {}},
        {"Scheduled tasks", {}},
        {"WMI subscriptions", {}},
        {"Drivers", {}}};
    constexpr std::array<std::string_view, 4> group_headers{
        "name\tcommand\tsignature\trunning_pid\tinstalled_at",
        "name\tcommand\tsignature\trunning_pid\tinstalled_at",
        "name\tservice_type\tstart_type\timage_path\tactual_targets\tsignature\tstate\tinstalled_at",
        "name\taction\tsignature\tinstalled_at"};
    for (std::size_t index = 0; index < group_headers.size(); ++index) {
        sections[index].header = group_headers[index];
        sections[index].filtered = true;
    }
    sections[5].header = "disk_path\tloaded_at\tsignature";
    // 中文审计译文：
    // 组行显示注册表根。Run、RunOnce、Winlogon 的名称为值名；IFEO 的名称为带 Debugger 的映像子键。
    sections[0].note = "Group lines show the registry root. Run, RunOnce and Winlogon names are value names. IFEO names are image subkeys with Debugger.\n";
    // 中文审计译文：
    // 组行显示共享启动文件夹目录。
    sections[1].note = "Group lines show the shared startup-folder directory.\n";
    // 中文审计译文：
    // image_path 保留配置，actual_targets 可指向 ServiceDll；服务正在运行不证明当前配置导致了执行。
    sections[2].note = "image_path preserves configuration; actual_targets can identify a ServiceDll instead. A running service does not prove its current configuration caused execution.\n";
    // 中文审计译文：
    // 动作按原始顺序展示；每个任务及其全部动作组成一个展示候选。
    sections[3].note = "Actions appear in their original order. Each task and all its actions form one display candidate.\n";
    // 中文审计译文：全部启动分节的 installed_at 使用已取得的来源文件、注册表键及目标文件修改时间的最早值估算安装时间。
    // 注册表时间属于键，不属于单个值；这是已取得的最早关联修改时间，不是记录的安装日期。- 表示未取得时间。
    sections[0].note += "- installed_at in all startup sections estimates installation from the earliest obtained source-file, registry-key and target-file modification time. Registry times belong to keys, not individual values; this is the earliest obtained related modification time, not a recorded installation date. - means no time was obtained.\n";
    sections[5].filtered = true;
    std::array<std::map<std::vector<std::wstring>, PathGroup>, 6> groups;
    const auto group_row = [&](std::size_t index, std::vector<std::wstring> key,
        std::vector<std::string> context, EntryRow row) {
        auto [at, inserted] = groups[index].try_emplace(std::move(key));
        auto& group = at->second;
        if (inserted) group.context = std::move(context);
        group.rows.push_back(std::move(row));
    };
    InstallationTimes installation_times;
    for (const auto& source : kAutorunSources) {
        if (stop.requested()) return {};
        auto entries = collect_autoruns(source.category, true, {}, {}, stop);
        const auto category = source.category == AutorunCategory::StartupFolder ? 1 : 0;
        auto& section = sections[category];
        if (!entries.data) {
            const auto note = "Source " + std::string(source.name) + ": startup entries could not be read.\n";
            if (category == 1) section.note = note;
            else section.note += note;
        }
        else if (!entries.data->identities_complete) section.note += "- Source " + std::string(source.name) + ": some startup entries could not be read.\n";
        if (entries.data) for (const auto& entry : entries.data->records) {
            if (stop.requested()) return {};
            if (entry.command_complete && valid_signed_targets({entry.targets, entry.targets_complete})) {
                continue;
            }
            InstallationTime time;
            if (category == 1) installation_times.file(time, to_utf16(entry.location));
            else {
                const std::string_view value_name = source.category == AutorunCategory::Ifeo ? "Debugger" : std::string_view(entry.name);
                installation_times.key(time, entry.location.substr(0, entry.location.size() - value_name.size() - 1));
            }
            for (const auto& target : entry.targets)
                installation_times.file(time, to_utf16(target.path));
            auto text = tsv_row({autorun_command_display(entry),
                autorun_signature_display(entry), autorun_running_pid_display(entry),
                time.display()});
            if (category == 0) {
                // Run/Winlogon value names can themselves contain backslashes.
                const std::string_view value_name = source.category == AutorunCategory::Ifeo ? "Debugger" : std::string_view(entry.name);
                auto root = entry.location.substr(0, entry.location.size() - value_name.size() - 1);
                std::string_view name = value_name;
                if (source.category == AutorunCategory::Ifeo) {
                    root.resize(root.size() - entry.name.size() - 1);
                    name = entry.name;
                }
                std::vector<std::wstring> identity{fold_case(to_utf16(root))};
                std::vector<std::string> context{tsv_row({root})};
                auto prefix = tsv_row({name.empty() ? "(Default)" : name});
                prefix.back() = '\t';
                group_row(0, std::move(identity), std::move(context), {entry.location, prefix + text});
            } else {
                const auto directory = parent_directory(to_utf16(entry.location));
                auto prefix = tsv_row({directory.empty() ? path_display(entry.location) : entry.name});
                prefix.back() = '\t';
                group_row(1, {fold_case(directory)}, {tsv_row({directory.empty() ? "unknown" : to_utf8(directory)})},
                    {entry.location, prefix + text});
            }
        }
    }
    auto services = collect_services({}, stop);
    if (!services.data) sections[2].note = "Services could not be read.\n";
    else if (!services.data->identities_complete) sections[2].note += "Some services could not be read.\n";
    if (services.data) for (const auto& service : services.data->records) {
        if (stop.requested()) return {};
        if (service.service_type & SERVICE_DRIVER) continue;
        auto targets = service_targets(service);
        verify_autorun_targets(targets, stop);
        const auto path = targets.targets.empty() ? std::wstring{} : to_utf16(targets.targets.front().path);
        if (valid_signed_targets(targets)) {
            continue;
        }
        InstallationTime time;
        installation_times.file(time, path);
        installation_times.key(time, "HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + service.name);
        const auto directory = parent_directory(path);
        auto image_path = service.image_path;
        if (service_configuration_conflict(service))
            image_path = image_path.empty() ? "SCM/registry differ" : image_path + " (SCM/registry differ)";
        const auto account = service.account.starts_with("S-1-") ? account_display(service.account) : service.account;
        group_row(2, {fold_case(to_utf16(service.account)), fold_case(directory)},
            {tsv_row({account.empty() ? "unknown" : account}), tsv_row({directory.empty() ? "unknown" : to_utf8(directory)})}, {service.name,
            tsv_row({service.name, service_type_name(service.service_type),
                service.start_type ? service_start_name(*service.start_type) : "-", image_path, autorun_target_paths_display(targets),
                autorun_targets_signature_display(targets),
                service.running ? "running" : "stopped", time.display()})});
    }
    auto tasks = collect_scheduled_tasks({}, stop);
    auto task_directory = expand_system_variables(L"%SystemRoot%\\System32\\Tasks");
    if (!tasks.data) sections[3].note = "Scheduled tasks could not be read.\n";
    else if (!tasks.data->identities_complete) sections[3].note += "Some scheduled tasks could not be read.\n";
    if (tasks.data) for (const auto& task : tasks.data->records) {
        if (stop.requested()) return {};
        if (task.only_in == "task_cache" && task.actions.empty() && !task.actions_complete) continue;
        std::vector<AutorunTargets> targets;
        // A task is omitted only as a whole: incomplete or non-exec actions prevent signed-file filtering.
        bool only_signed_files = task.actions_complete && !task.actions.empty();
        for (const auto& action : task.actions) {
            if (stop.requested()) return {};
            targets.push_back(task.actions_complete && action.type == "exec" ?
                autorun_targets(action.text) : AutorunTargets{});
            verify_autorun_targets(targets.back(), stop);
            only_signed_files &= valid_signed_targets(targets.back());
        }
        if (only_signed_files) {
            continue;
        }
        InstallationTime time;
        if (task.task_path.starts_with('\\'))
            installation_times.key(time,
                "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree" + task.task_path);
        if (task_directory.data && *task_directory.data && task.task_path.starts_with('\\'))
            installation_times.file(time, **task_directory.data + to_utf16(task.task_path));
        for (const auto& action_targets : targets) for (const auto& target : action_targets.targets) {
            if (stop.requested()) return {};
            installation_times.file(time, to_utf16(target.path));
        }
        const auto separator = task.task_path.find_last_of('\\');
        const bool known_folder = task.task_path.starts_with('\\') && separator != std::string::npos;
        const auto folder = known_folder ? task.task_path.substr(0, separator + 1) : std::string{};
        const auto name = known_folder ? task.task_path.substr(separator + 1) : task.task_path;
        const auto account = task.run_as.starts_with("S-1-") ? account_display(task.run_as) : task.run_as;
        std::string text;
        const auto append_action = [&](const ScheduledTaskAction* action, std::string_view signature) {
            text += tsv_row({scheduled_task_name_display(name, task), scheduled_task_action_display(action, task), signature,
                time.display()});
        };
        if (task.actions.empty()) append_action(nullptr, "-");
        else for (std::size_t index = 0; index < task.actions.size(); ++index)
            append_action(&task.actions[index], task.actions[index].type != "exec" ? "-" :
                autorun_targets_signature_display(targets[index]));
        std::vector<std::string> context;
        if (!account.empty()) context.push_back(tsv_row({account}));
        if (!folder.empty()) context.push_back(tsv_row({folder}));
        group_row(3, {fold_case(to_utf16(task.run_as)), fold_case(to_utf16(folder))},
            std::move(context), {task.task_path, std::move(text)});
    }
    if (stop.requested()) return {};
    auto subscriptions = query_event_subscriptions(stop);
    if (stop.requested()) return {};
    // 中文审计译文：
    // 存在绑定不证明曾触发。每种消费者只使用适用载荷列；已知空字段有别于未读取、null 或不支持的值。
    sections[4].note = "A binding does not prove it fired. Each consumer class has only its applicable payload columns; known empty fields differ from unread, null or unsupported values.\n";
    if (!subscriptions.data) sections[4].note = "WMI subscriptions could not be read.\n";
    else if (!subscriptions.data->identities_complete) sections[4].note += "Some WMI bindings could not be read.\n";
    if (subscriptions.data) {
        if (!subscriptions.data->properties_complete && std::ranges::any_of(subscriptions.data->records, [](const auto& record) {
                return record.trigger_condition.empty() || record.consumer_name.empty();
            })) sections[4].note += "Some WMI filter or consumer properties could not be read.\n";
        const auto field = [](const WmiSubscription& subscription, std::string_view name) {
            const auto at = subscription.consumer_fields.find(std::string(name));
            if (at == subscription.consumer_fields.end()) return std::string("not obtained");
            if (const auto* value = std::get_if<std::string>(&at->second)) return *value;
            return std::string(std::holds_alternative<std::monostate>(at->second) ? "null" : "other type");
        };
        std::vector<const WmiSubscription*> ordered;
        for (const auto& subscription : subscriptions.data->records) ordered.push_back(&subscription);
        // Keep budget selection based on raw facts; display-only annotations and class grouping do not reorder it.
        std::stable_sort(ordered.begin(), ordered.end(), [](const auto* a, const auto* b) {
            return std::tie(a->filter_name, a->trigger_condition, a->consumer_name, a->consumer_class, a->consumer_fields, a->binding_path) <
                std::tie(b->filter_name, b->trigger_condition, b->consumer_name, b->consumer_class, b->consumer_fields, b->binding_path);
        });
        std::map<std::string, std::vector<std::size_t>> class_rows;
        for (const auto* subscription : ordered) {
            if (stop.requested()) return {};
            const auto& record = *subscription;
            const auto name = !record.filter_name_known && record.filter_name.empty() ? "not obtained" : record.filter_name;
            std::string text;
            std::string_view header;
            if (record.consumer_class == "CommandLineEventConsumer") {
                header = "filter_name\ttrigger_condition\tconsumer_name\texecutable_path\tcommand_line_template\tworking_directory\tbinding_path\n";
                text = tsv_row({name, record.trigger_condition, record.consumer_name, field(record, "ExecutablePath"),
                    field(record, "CommandLineTemplate"), field(record, "WorkingDirectory"), record.binding_path});
            } else if (record.consumer_class == "ActiveScriptEventConsumer") {
                header = "filter_name\ttrigger_condition\tconsumer_name\tscripting_engine\tscript_text\tscript_file_name\tbinding_path\n";
                text = tsv_row({name, record.trigger_condition, record.consumer_name, field(record, "ScriptingEngine"),
                    field(record, "ScriptText"), field(record, "ScriptFileName"), record.binding_path});
            } else {
                header = "filter_name\ttrigger_condition\tconsumer_name\tbinding_path\n";
                const std::string limitation = record.consumer_class.empty() ?
                    "consumer class and payload not obtained" : "consumer payload not interpreted";
                const auto binding = record.binding_path.empty() ? limitation : record.binding_path + " (" + limitation + ")";
                text = tsv_row({name, record.trigger_condition, record.consumer_name, binding});
            }
            class_rows[record.consumer_class].push_back(sections[4].rows.size());
            sections[4].rows.push_back({std::move(text), 1,
                {tsv_row({record.consumer_class.empty() ? "not obtained" : record.consumer_class}), std::string(header)}});
        }
        std::size_t display_order = 0;
        for (const auto& [consumer_class, rows] : class_rows) {
            (void)consumer_class;
            for (const auto row : rows) sections[4].rows[row].display_order = display_order++;
        }
    }
    auto drivers = collect_drivers(stop);
    // 中文审计译文：
    // disk_path 相对于共享目录；未解析路径保留在 unknown 下并附括号说明。
    // loaded_at 是 Sysmon 6 保留历史的最新匹配，不是安装时间；- 仅表示未取得匹配时间，
    // 不代表从未加载。Sysmon 用于响应期间核查处置残留与复发，默认没有响应前历史。
    sections[5].note = "disk_path is relative to the shared directory. Unresolved paths remain under unknown with a parenthetical explanation. loaded_at is the latest matching Sysmon event 6 in retained history, not an installation time; - means no matching load time was obtained and does not mean the driver was never loaded. Sysmon is used to check for residual activity and recurrence during this response; history before the response is not assumed.\n";
    if (!drivers.data) sections[5].note = "Loaded drivers could not be read.\n";
    else if (!drivers.data->identities_complete) sections[5].note += "Some loaded drivers could not be read.\n";
    if (drivers.data) for (const auto& driver : drivers.data->records) {
        if (stop.requested()) return {};
        const bool disk_path_known = driver.disk_path && !driver.disk_path->empty();
        const auto name = std::filesystem::path(to_utf16(disk_path_known ? *driver.disk_path : driver.source_path)).filename().wstring();
        if (equals_ignore_case(name, L"dump_dumpfve.sys") ||
            equals_ignore_case(name, L"dump_dumpstorport.sys") ||
            equals_ignore_case(name, L"dump_stornvme.sys")) continue;
        std::string signature_name = driver.on_disk == false ? "-" : "Unchecked";
        if (disk_path_known && driver.on_disk != false) {
            auto signature = verify_file(*driver.disk_path);
            if (signature.data) {
                if (signature.data->state == SignatureState::Valid) {
                    continue;
                }
                signature_name = signature_display(signature.data);
            }
        }
        const auto directory = disk_path_known ? parent_directory(to_utf16(*driver.disk_path)) : std::wstring{};
        std::string disk_path = !directory.empty() ?
            to_utf8(std::filesystem::path(to_utf16(*driver.disk_path)).lexically_normal().filename().wstring()) :
            (disk_path_known ? *driver.disk_path : driver.source_path);
        if (driver.on_disk == false) disk_path += " (file does not exist)";
        else if (!driver.on_disk && disk_path_known) disk_path += " (file state unavailable)";
        if (!disk_path_known) disk_path += " (disk path unresolved; original source path shown)";
        group_row(5, {fold_case(directory)}, {tsv_row({directory.empty() ? "unknown" : to_utf8(directory)})},
            {disk_path_known ? *driver.disk_path : driver.source_path, tsv_row({disk_path,
                driver.loaded_at ? projection_time(*driver.loaded_at) : "-", signature_name})});
    }
    const auto entry_less = [](const auto& a, const auto& b) {
        if (a.key != b.key) return a.key < b.key;
        return a.text < b.text;
    };
    for (std::size_t index = 0; index < groups.size(); ++index) {
        // Capture the fixed source/directory layout, then order candidates by identity independently of group names.
        struct Choice { EntryRow* row; const std::vector<std::string>* context; std::size_t display; };
        std::vector<Choice> choices;
        for (auto& [key, group] : groups[index]) {
            (void)key;
            if (stop.requested()) return {};
            std::sort(group.rows.begin(), group.rows.end(), entry_less);
            for (auto& row : group.rows) choices.push_back({&row, &group.context, choices.size()});
        }
        std::stable_sort(choices.begin(), choices.end(), [&](const auto& a, const auto& b) { return entry_less(*a.row, *b.row); });
        for (auto& choice : choices)
            sections[index].rows.push_back({std::move(choice.row->text), 1, *choice.context, choice.display});
    }
    if (stop.requested()) return {};
    return sections;
}
}
