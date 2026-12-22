#include "tools/autoruns.h"

#include "tools/overview.h"
#include "data/account.h"
#include "data/file.h"
#include "data/process.h"
#include "data/registry.h"
#include "store.h"
#include "win32_internal.h"

#include <taskschd.h>
#include <wrl/client.h>
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <format>
#include <map>
#include <set>
#include <tuple>
#include <utility>

namespace investigator {
namespace {
std::string take_bstr(BSTR value) {
    if (!value) return {};
    const std::string text = to_utf8(std::wstring_view(value, SysStringLen(value)));
    SysFreeString(value);
    return text;
}

bool task_read(HRESULT status, std::string_view field) {
    if (SUCCEEDED(status)) return true;
    log_failure(std::format("Task Scheduler {}", field), hresult_failure(static_cast<std::uint32_t>(status)));
    return false;
}

template<class T> std::string com_text(T* object, HRESULT (STDMETHODCALLTYPE T::*getter)(BSTR*),
                                      std::string_view field) {
    BSTR value = nullptr;
    if (!task_read((object->*getter)(&value), field)) {
        SysFreeString(value);
        return {};
    }
    return take_bstr(value);
}

std::optional<UtcTime> task_date(DATE date) {
    if (date <= 0) return std::nullopt;
    SYSTEMTIME local{}, utc{};
    FILETIME file{};
    if (!VariantTimeToSystemTime(date, &local)) {
        log_failure("VariantTimeToSystemTime for scheduled task last run", std::format("invalid DATE {}", date));
        return std::nullopt;
    }
    if (!TzSpecificLocalTimeToSystemTime(nullptr, &local, &utc)) {
        const auto code = GetLastError();
        log_failure(std::format("TzSpecificLocalTimeToSystemTime for scheduled task DATE {}", date), win32_failure(code));
        return std::nullopt;
    }
    if (!SystemTimeToFileTime(&utc, &file)) {
        const auto code = GetLastError();
        log_failure(std::format("SystemTimeToFileTime for scheduled task DATE {}", date), win32_failure(code));
        return std::nullopt;
    }
    return filetime_to_utc(file);
}

VARIANT item_index(LONG index) {
    VARIANT value{};
    value.vt = VT_I4;
    value.lVal = index;
    return value;
}

bool list_task_folder(ITaskFolder* folder, std::map<std::wstring, ScheduledTaskRecord>& records,
    std::set<std::wstring>& excluded_tasks, Gap& gap, bool& complete, const std::optional<std::string>& task_path, StopEvents stop) {
    const auto stopped = [&] {
        if (!stop.requested()) return false;
        complete = false;
        gap.insert("Some Task Scheduler identities or properties were not read because collection was stopped.");
        return true;
    };
    if (stopped()) return false;
    bool obtained = false;
    Microsoft::WRL::ComPtr<IRegisteredTaskCollection> tasks;
    const auto tasks_status = folder->GetTasks(TASK_ENUM_HIDDEN, &tasks);
    if (SUCCEEDED(tasks_status)) {
        LONG count = 0;
        const auto count_status = tasks->get_Count(&count);
        obtained = SUCCEEDED(count_status);
        if (!obtained) {
            complete = false;
            log_failure("IRegisteredTaskCollection::get_Count", hresult_failure(static_cast<std::uint32_t>(count_status)));
            gap.insert("Some scheduled task counts were not read.");
        }
        else for (LONG i = 1; i <= count; ++i) {
            if (stopped()) return obtained;
            Microsoft::WRL::ComPtr<IRegisteredTask> task;
            const auto item_status = tasks->get_Item(item_index(i), &task);
            if (FAILED(item_status)) {
                complete = false;
                log_failure(std::format("IRegisteredTaskCollection::get_Item index={}", i), hresult_failure(static_cast<std::uint32_t>(item_status)));
                gap.insert("Some scheduled task entries were not read.");
                continue;
            }
            ScheduledTaskRecord record{};
            record.task_path = com_text(task.Get(), &IRegisteredTask::get_Path, "path");
            if (record.task_path.empty()) {
                complete = false;
                gap.insert("A scheduled task identity was not read; the Task Scheduler list is incomplete.");
                continue;
            }
            if (!task_path || equals_ignore_case(to_utf16(record.task_path), to_utf16(*task_path))) {
                Microsoft::WRL::ComPtr<ITaskDefinition> definition;
                if (task_read(task->get_Definition(&definition), "definition")) {
                    Microsoft::WRL::ComPtr<IActionCollection> actions;
                    if (task_read(definition->get_Actions(&actions), "actions")) {
                        LONG actions_count = 0;
                        if (task_read(actions->get_Count(&actions_count), "action count")) {
                            record.actions_complete = true;
                            for (LONG j = 1; j <= actions_count; ++j) {
                                if (stopped()) { record.actions_complete = false; break; }
                                Microsoft::WRL::ComPtr<IAction> action;
                                if (!task_read(actions->get_Item(j, &action), "action")) {
                                    record.actions_complete = false;
                                    continue;
                                }
                                TASK_ACTION_TYPE type{};
                                if (!task_read(action->get_Type(&type), "action type")) {
                                    record.actions_complete = false;
                                    continue;
                                }
                                if (type == TASK_ACTION_EXEC) {
                                    Microsoft::WRL::ComPtr<IExecAction> exec;
                                    if (!task_read(action.As(&exec), "executable action")) {
                                        record.actions_complete = false;
                                        continue;
                                    }
                                    BSTR path = nullptr, arguments = nullptr;
                                    const bool path_read = task_read(exec->get_Path(&path), "action path");
                                    const bool arguments_read = task_read(exec->get_Arguments(&arguments), "action arguments");
                                    record.actions_complete &= path_read && arguments_read;
                                    auto command = take_bstr(path);
                                    if (!command.empty()) command = to_utf8(quote_windows_argument(to_utf16(command)));
                                    auto args = take_bstr(arguments);
                                    record.actions.push_back({"exec", args.empty() ? command : command + " " + args});
                                } else if (type == TASK_ACTION_COM_HANDLER) {
                                    continue;
                                } else if (type == TASK_ACTION_SHOW_MESSAGE) {
                                    Microsoft::WRL::ComPtr<IShowMessageAction> message;
                                    BSTR title = nullptr, body = nullptr;
                                    const bool opened = task_read(action.As(&message), "message action");
                                    const bool title_read = opened && task_read(message->get_Title(&title), "message title");
                                    const bool body_read = opened && task_read(message->get_MessageBody(&body), "message text");
                                    record.actions_complete &= title_read && body_read;
                                    record.actions.push_back({"show_message", "title: " + take_bstr(title) + "; message: " + take_bstr(body)});
                                } else {
                                    record.actions.push_back({type == TASK_ACTION_SEND_EMAIL ? "send_email" :
                                        std::format("unknown:{}", static_cast<int>(type)), {}});
                                    record.actions_complete = false;
                                }
                            }
                            if (actions_count > 0 && record.actions_complete && record.actions.empty()) {
                                excluded_tasks.insert(fold_case(to_utf16(record.task_path)));
                                continue;
                            }
                        }
                    }
                    Microsoft::WRL::ComPtr<IPrincipal> principal;
                    if (task_read(definition->get_Principal(&principal), "principal")) {
                        record.run_as = com_text(principal.Get(), &IPrincipal::get_UserId, "principal user ID");
                        if (record.run_as.empty())
                            record.run_as = com_text(principal.Get(), &IPrincipal::get_GroupId, "principal group ID");
                    }
                    Microsoft::WRL::ComPtr<ITriggerCollection> triggers;
                    if (!stopped() && task_read(definition->get_Triggers(&triggers), "triggers")) {
                        LONG triggers_count = 0;
                        if (task_read(triggers->get_Count(&triggers_count), "trigger count")) for (LONG j = 1; j <= triggers_count; ++j) {
                            if (stopped()) break;
                            Microsoft::WRL::ComPtr<ITrigger> trigger;
                            if (!task_read(triggers->get_Item(j, &trigger), "trigger")) continue;
                            TASK_TRIGGER_TYPE2 type{};
                            const bool type_obtained = task_read(trigger->get_Type(&type), "trigger type");
                            const auto raw_start = com_text(trigger.Get(), &ITrigger::get_StartBoundary, "trigger start boundary");
                            std::string start = "-";
                            if (!raw_start.empty()) {
                                if (const auto time = parse_time(raw_start)) start = format_time_precise(*time);
                                else {
                                    log_failure("parsing scheduled task trigger " + record.task_path, raw_start);
                                }
                            }
                            record.triggers.push_back(std::format("type={} start={}",
                                type_obtained ? std::to_string(static_cast<int>(type)) : "-", start));
                        }
                    }
                }
                VARIANT_BOOL enabled = VARIANT_FALSE;
                if (task_read(task->get_Enabled(&enabled), "enabled")) record.enabled = enabled == VARIANT_TRUE;
                DATE last = 0;
                if (task_read(task->get_LastRunTime(&last), "last run time")) {
                    record.last_run = task_date(last);
                }
                Microsoft::WRL::ComPtr<IRunningTaskCollection> running;
                if (task_read(task->GetInstances(0, &running), "running instances")) {
                    LONG running_count = 0;
                    if (task_read(running->get_Count(&running_count), "running instance count") && running_count > 0) {
                        Microsoft::WRL::ComPtr<IRunningTask> instance;
                        if (task_read(running->get_Item(item_index(1), &instance), "running instance")) {
                            DWORD pid = 0;
                            if (task_read(instance->get_EnginePID(&pid), "running process ID") && pid) record.running_pid = pid;
                        }
                    }
                }
            }
            record.only_in = "task_scheduler";
            if (!record.task_path.empty()) records[fold_case(to_utf16(record.task_path))] = std::move(record);
        }
    } else {
        complete = false;
        log_failure("ITaskFolder::GetTasks TASK_ENUM_HIDDEN", hresult_failure(static_cast<std::uint32_t>(tasks_status)));
        gap.insert("Some scheduled task folders were not enumerated.");
    }
    Microsoft::WRL::ComPtr<ITaskFolderCollection> folders;
    if (stopped()) return obtained;
    const auto folders_status = folder->GetFolders(0, &folders);
    if (FAILED(folders_status)) {
        complete = false;
        log_failure("ITaskFolder::GetFolders", hresult_failure(static_cast<std::uint32_t>(folders_status)));
        gap.insert("Some scheduled task subfolders were not enumerated.");
        return obtained;
    }
    LONG count = 0;
    const auto count_status = folders->get_Count(&count);
    if (FAILED(count_status)) {
        complete = false;
        log_failure("ITaskFolderCollection::get_Count", hresult_failure(static_cast<std::uint32_t>(count_status)));
        gap.insert("Some scheduled task subfolder counts were not read.");
    }
    else for (LONG i = 1; i <= count; ++i) {
        if (stopped()) break;
        Microsoft::WRL::ComPtr<ITaskFolder> child;
        const auto item_status = folders->get_Item(item_index(i), &child);
        if (SUCCEEDED(item_status))
            obtained |= list_task_folder(child.Get(), records, excluded_tasks, gap, complete, task_path, stop);
        else {
            complete = false;
            log_failure(std::format("ITaskFolderCollection::get_Item index={}", i), hresult_failure(static_cast<std::uint32_t>(item_status)));
            gap.insert("Some scheduled task subfolders were not opened.");
        }
    }
    return obtained;
}

bool list_task_cache(std::string path, std::map<std::wstring, ScheduledTaskRecord>& records,
    Gap& gap, bool& complete, StopEvents stop) {
    if (stop.requested()) {
        complete = false;
        gap.insert("Some TaskCache identities were not read because collection was stopped.");
        return false;
    }
    auto root = query_subkeys(path, stop);
    gap.merge(root.gap);
    if (!root.data) { complete = false; return false; }
    if (stop.requested()) {
        complete = false;
        gap.insert("Some TaskCache identities were not read because collection was stopped.");
        return false;
    }
    if (!*root.data) return true;
    complete &= (**root.data).complete;
    auto id = query_value(path, "Id");
    gap.merge(id.gap);
    if (!id.data || (*id.data && !(**id.data).text)) complete = false;
    if (id.data && *id.data && !(**id.data).text && (**id.data).type != REG_SZ &&
        (**id.data).type != REG_EXPAND_SZ && (**id.data).type != REG_MULTI_SZ) {
        log_failure("decoding TaskCache identity " + path, "expected a text Id value");
        gap.insert("TaskCache identity in " + path + " was not interpreted because Id was not text.");
    }
    if (id.data && *id.data && (**id.data).text) {
        const auto task_path = path.substr(std::string("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree").size());
        auto [it, inserted] = records.try_emplace(fold_case(to_utf16(task_path)));
        if (inserted) { it->second.task_path = task_path; it->second.only_in = "task_cache"; }
        else it->second.only_in.reset();
    }
    for (const auto& child : (**root.data).names) {
        if (stop.requested()) {
            complete = false;
            gap.insert("Some TaskCache identities were not read because collection was stopped.");
            break;
        }
        (void)list_task_cache(path + "\\" + child, records, gap, complete, stop);
    }
    return true;
}

} // namespace

std::string service_start_name(std::uint32_t value) {
    switch (value) {
    case SERVICE_BOOT_START: return "boot";
    case SERVICE_SYSTEM_START: return "system";
    case SERVICE_AUTO_START: return "auto";
    case SERVICE_DEMAND_START: return "demand";
    case SERVICE_DISABLED: return "disabled";
    default: return std::format("unknown({})", value);
    }
}

std::string service_type_name(std::uint32_t value) {
    if (value & SERVICE_KERNEL_DRIVER) return "kernel_driver";
    if (value & SERVICE_FILE_SYSTEM_DRIVER) return "file_system_driver";
    if (value & SERVICE_USER_SERVICE) return "user_service";
    if (value & SERVICE_WIN32_OWN_PROCESS) return "win32_own_process";
    if (value & SERVICE_WIN32_SHARE_PROCESS) return "win32_share_process";
    return std::format("unknown(0x{:x})", value);
}

Result<ServiceCollection> collect_services(std::optional<std::string> name, StopEvents stop) {
    Result<ServiceCollection> result;
    std::vector<ServiceRecord> records;
    bool identities_complete = true;
    const auto stopped = [&] {
        if (!stop.requested()) return false;
        identities_complete = false;
        result.gap.insert("Some service identities or properties were not read because collection was stopped.");
        return true;
    };
    if (stopped()) return result;
    using Service = std::unique_ptr<std::remove_pointer_t<SC_HANDLE>,
        decltype([](SC_HANDLE handle) { if (handle) CloseServiceHandle(handle); })>;
    Service manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT));
    if (!manager) {
        const auto code = GetLastError();
        log_failure("OpenSCManagerW for service enumeration", win32_failure(code));
        result.gap.insert(std::format("Services were not read because {}.", win32_failure(code)));
        return result;
    }
    std::vector<std::byte> buffer(256 * 1024);
    DWORD resume = 0;
    for (;;) {
        if (stopped()) break;
        DWORD needed = 0, count = 0;
        const BOOL listed = EnumServicesStatusExW(manager.get(), SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32 | SERVICE_DRIVER, SERVICE_STATE_ALL,
            reinterpret_cast<BYTE*>(buffer.data()), static_cast<DWORD>(buffer.size()),
            &needed, &count, &resume, nullptr);
        const DWORD status = listed ? ERROR_SUCCESS : GetLastError();
        if (!listed && status != ERROR_MORE_DATA) {
            identities_complete = false;
            log_failure(std::format("EnumServicesStatusExW resume={}", resume), win32_failure(status));
            result.gap.insert(std::format("Services were not fully enumerated because {}.", win32_failure(status)));
            if (records.empty()) return result;
            break;
        }
        const auto* services = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
        for (DWORD i = 0; i < count; ++i) {
            if (stopped()) break;
            const auto& entry = services[i];
            const auto service_name = to_utf8(entry.lpServiceName);
            if (name && !equals_ignore_case(to_utf16(service_name), to_utf16(*name))) continue;
            ServiceRecord service{};
            service.name = service_name;
            service.display_name = to_utf8(entry.lpDisplayName ? entry.lpDisplayName : L"");
            service.service_type = entry.ServiceStatusProcess.dwServiceType;
            service.running = entry.ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING;
            if (entry.ServiceStatusProcess.dwProcessId) service.pid = entry.ServiceStatusProcess.dwProcessId;
            Service opened(OpenServiceW(manager.get(), entry.lpServiceName,
                SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS));
            bool scm_config = false;
            // Only the configuration type is comparable to registry Type; the runtime
            // enumeration type remains the public service_type fact.
            std::optional<std::uint32_t> configuration_type;
            if (opened) {
                DWORD size = 0;
                (void)QueryServiceConfigW(opened.get(), nullptr, 0, &size);
                const auto size_code = GetLastError();
                if (size_code == ERROR_INSUFFICIENT_BUFFER) {
                    std::vector<std::byte> configuration(size);
                    if (QueryServiceConfigW(opened.get(),
                            reinterpret_cast<QUERY_SERVICE_CONFIGW*>(configuration.data()), size, &size)) {
                        const auto& config = *reinterpret_cast<QUERY_SERVICE_CONFIGW*>(configuration.data());
                        service.image_path = config.lpBinaryPathName ? to_utf8(config.lpBinaryPathName) : "";
                        service.image_path_known = true;
                        service.start_type = config.dwStartType;
                        configuration_type = config.dwServiceType;
                        service.account = config.lpServiceStartName ? to_utf8(config.lpServiceStartName) : "";
                        scm_config = true;
                    } else {
                        const auto code = GetLastError();
                        log_failure("QueryServiceConfigW " + service.name, win32_failure(code));
                    }
                } else log_failure("QueryServiceConfigW size " + service.name, win32_failure(size_code));
            } else {
                const auto code = GetLastError();
                log_failure("OpenServiceW " + service.name, win32_failure(code));
            }
            const auto registry_path = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + service.name;
            const auto text_value = [&](std::string_view name, std::string_view key = {},
                                        std::optional<std::uint32_t>* type = nullptr) {
                std::optional<std::optional<std::string>> known;
                const auto path = key.empty() ? std::string_view(registry_path) : key;
                auto value = query_value(path, name);
                if (!value.data) return known;
                if (*value.data && type) *type = (**value.data).type;
                if (!*value.data) known.emplace(std::nullopt);
                else if ((**value.data).text) known.emplace((**value.data).text);
                else if ((**value.data).type != REG_SZ && (**value.data).type != REG_EXPAND_SZ &&
                         (**value.data).type != REG_MULTI_SZ) {
                    log_failure("decoding service registry " + std::string(path) + " value " + std::string(name),
                        "expected a text value");
                }
                return known;
            };
            const auto number_value = [&](std::string_view name) {
                std::optional<std::optional<std::uint32_t>> known;
                auto value = query_value(registry_path, name);
                if (!value.data) return known;
                if (!*value.data) known.emplace(std::nullopt);
                else if ((**value.data).type == REG_DWORD && (**value.data).data.size() == sizeof(std::uint32_t)) {
                    std::uint32_t number;
                    std::memcpy(&number, (**value.data).data.data(), sizeof(number));
                    known.emplace(number);
                } else {
                    log_failure("decoding service registry " + registry_path + " value " + std::string(name),
                        "expected a DWORD value");
                }
                return known;
            };
            const auto merge_text = [&](std::string& current, std::string_view name,
                                        std::optional<ServiceTextDifference>& difference) {
                std::optional<std::uint32_t> type;
                const auto raw = text_value(name, {}, &type);
                if (!raw) return;
                if (scm_config && std::optional(current) != *raw) {
                    std::optional<bool> equivalent;
                    if (*raw && !current.empty() && !(**raw).empty()) {
                        if (name == "ImagePath") {
                            if (type == REG_EXPAND_SZ) {
                                const auto expanded = expand_system_variables(to_utf16(**raw));
                                if (expanded.data && *expanded.data) equivalent = current == to_utf8(**expanded.data);
                            } else if (type == REG_SZ) equivalent = current == **raw;
                        } else if (name == "ObjectName") {
                            if (equals_ignore_case(to_utf16(current), to_utf16(**raw))) equivalent = true;
                            else {
                                const auto scm_sid = resolve_account_sid(current);
                                const auto registry_sid = resolve_account_sid(**raw);
                                if (scm_sid && registry_sid) equivalent = *scm_sid == *registry_sid;
                            }
                        }
                    }
                    difference = ServiceTextDifference{current, *raw, equivalent};
                }
                if (!scm_config && *raw) current = **raw;
                if (name == "ImagePath") service.image_path_known = true;
            };
            auto& differences = service.registry_differences;
            merge_text(service.image_path, "ImagePath", differences.image_path);
            if (service.service_type & SERVICE_USERSERVICE_INSTANCE) {
                const auto separator = service.name.find_last_of('_');
                if (separator != std::string::npos && separator > 0 && separator + 1 < service.name.size())
                    service.service_dll = text_value("ServiceDll", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\" +
                        service.name.substr(0, separator) + "\\Parameters");
            } else service.service_dll = text_value("ServiceDll", registry_path + "\\Parameters");
            merge_text(service.account, "ObjectName", differences.account);
            if (const auto start = number_value("Start")) {
                if (scm_config && service.start_type != *start)
                    differences.start_type = ServiceNumberDifference{service.start_type, *start};
                if (!service.start_type) service.start_type = *start;
            }
            if (const auto type = number_value("Type"); type && configuration_type && configuration_type != *type)
                differences.service_type = ServiceNumberDifference{configuration_type, *type};
            if (!service.image_path_known)
                result.gap.insert("Some service commands were not obtained from SCM or the registry; known identities were retained.");
            records.push_back(std::move(service));
        }
        if (stop.requested() || listed) break;
        if (needed > buffer.size()) buffer.resize(needed);
        else buffer.resize(buffer.size() * 2);
    }
    std::sort(records.begin(), records.end(), [](const auto& a, const auto& b) { return a.name < b.name; });
    if (stop.requested() && records.empty()) return result;
    result.data.emplace(ServiceCollection{std::move(records), identities_complete});
    return result;
}

Result<ScheduledTaskCollection> collect_scheduled_tasks(std::optional<std::string> task_path, StopEvents stop) {
    Result<ScheduledTaskCollection> result;
    if (stop.requested()) {
        result.gap.insert("Scheduled tasks were not read because collection was stopped.");
        return result;
    }
    std::map<std::wstring, ScheduledTaskRecord> records;
    // Excluded identities must survive until both sources are merged.
    std::set<std::wstring> excluded_tasks;
    Gap scheduler_gap, cache_gap;
    bool scheduler_obtained = false;
    bool scheduler_complete = true, cache_complete = true;
    Microsoft::WRL::ComPtr<ITaskService> service;
    const auto created = CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(&service));
    if (SUCCEEDED(created)) {
        VARIANT empty{};
        empty.vt = VT_EMPTY;
        const auto connected = service->Connect(empty, empty, empty, empty);
        if (SUCCEEDED(connected)) {
            BSTR root_path = SysAllocString(L"\\");
            Microsoft::WRL::ComPtr<ITaskFolder> root;
            const auto status = service->GetFolder(root_path, &root);
            SysFreeString(root_path);
            if (SUCCEEDED(status)) scheduler_obtained = list_task_folder(root.Get(), records, excluded_tasks, scheduler_gap, scheduler_complete, task_path, stop);
            else {
                log_failure("ITaskService::GetFolder root", hresult_failure(static_cast<std::uint32_t>(status)));
                scheduler_gap.insert("Task Scheduler root folder was not read.");
            }
        } else {
            log_failure("ITaskService::Connect local host", hresult_failure(static_cast<std::uint32_t>(connected)));
            scheduler_gap.insert("Task Scheduler connection failed.");
        }
    } else {
        log_failure("CoCreateInstance CLSID_TaskScheduler", hresult_failure(static_cast<std::uint32_t>(created)));
        scheduler_gap.insert("Task Scheduler service was not available.");
    }
    const bool cache_obtained = list_task_cache("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree",
        records, cache_gap, cache_complete, stop);
    scheduler_complete &= scheduler_obtained;
    cache_complete &= cache_obtained;
    result.gap.merge(scheduler_gap);
    result.gap.merge(cache_gap);
    std::vector<ScheduledTaskRecord> output;
    for (auto& pair : records) {
        if (excluded_tasks.contains(pair.first)) continue;
        if ((pair.second.only_in == "task_scheduler" && !cache_complete) ||
            (pair.second.only_in == "task_cache" && !scheduler_complete)) pair.second.only_in.reset();
        if (!task_path || equals_ignore_case(to_utf16(pair.second.task_path), to_utf16(*task_path)))
            output.push_back(std::move(pair.second));
    }
    if ((scheduler_obtained || cache_obtained) && (!stop.requested() || !output.empty()))
        result.data.emplace(ScheduledTaskCollection{std::move(output), scheduler_complete && cache_complete});
    return result;
}

Result<AutorunCollection> collect_autoruns(AutorunCategory category, bool include_signature,
    std::optional<std::string> name, std::optional<std::string> command, StopEvents stop) {
    Result<AutorunCollection> result;
    std::vector<AutorunEntry> records;
    bool obtained = false, identities_complete = true;
    const auto stopped = [&](bool identities = true) {
        if (!stop.requested()) return false;
        if (identities) identities_complete = false;
        result.gap.insert("Some requested autorun identities or properties were not read because collection was stopped.");
        return true;
    };
    if (stopped()) return result;
    std::vector<std::string> users;
    constexpr std::string_view profile_root = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
    if (category != AutorunCategory::Ifeo) {
        auto profiles = profile_sids(stop);
        if (!profiles.data || !profiles.data->complete)
            result.gap.insert("The user identities needed for startup sources were not fully obtained.");
        if (!profiles.data) identities_complete = false;
        else {
            identities_complete &= profiles.data->complete;
            users = std::move(profiles.data->names);
        }
    }
    const auto matches_name = [&](std::string_view identity) {
        return !name || equals_ignore_case(to_utf16(identity), to_utf16(*name));
    };
    std::vector<std::string> roots;
    const auto append_user_roots = [&](std::string_view suffix) {
        for (const auto& sid : users) {
            if (readable_user_hive(sid, result.gap)) roots.push_back("HKU\\" + sid + std::string(suffix));
            else identities_complete = false;
        }
    };
    if (category == AutorunCategory::RunKey || category == AutorunCategory::RunOnce) {
        const auto suffix = category == AutorunCategory::RunKey ? "\\Run" : "\\RunOnce";
        const std::string base = "\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion";
        roots.push_back("HKLM" + base + suffix);
        roots.push_back(std::string("HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion") + suffix);
        append_user_roots(base + suffix);
    } else if (category == AutorunCategory::Ifeo)
        roots.push_back("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options");
    else if (category == AutorunCategory::Winlogon) {
        roots.push_back("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon");
        append_user_roots("\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon");
    }
    if (stopped()) return result;
    if (category == AutorunCategory::StartupFolder) {
        std::vector<std::string> folders;
        auto machine = expand_system_variables(L"%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup");
        if (machine.data && *machine.data) folders.push_back(to_utf8(**machine.data));
        else {
            identities_complete = false;
            result.gap.insert("The shared startup directory was not located.");
        }
        for (const auto& sid : users) {
            if (stopped()) break;
            auto profile = query_value(std::string(profile_root) + "\\" + sid, "ProfileImagePath");
            if (!profile.data || !*profile.data || !(**profile.data).text ||
                (**profile.data).text->empty() ||
                ((**profile.data).type != REG_SZ && (**profile.data).type != REG_EXPAND_SZ)) {
                identities_complete = false;
                if (profile.data)
                    log_failure("locating startup folder for " + sid, "ProfileImagePath must be nonempty REG_SZ or REG_EXPAND_SZ text");
                result.gap.insert("The startup directory for user " + sid + " was not located.");
                continue;
            }
            auto expanded = expand_system_variables(to_utf16(*(**profile.data).text));
            if (!expanded.data || !*expanded.data) {
                identities_complete = false;
                result.gap.insert("The startup directory for user " + sid + " was not located.");
                continue;
            }
            folders.push_back(to_utf8(**expanded.data) + "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup");
        }
        for (const auto& folder : folders) {
            if (stopped()) break;
            auto entries = list_directory(folder, stop);
            obtained |= entries.data.has_value();
            if (!entries.data) {
                identities_complete = false;
                result.gap.insert("The startup identities in " + folder + " were not obtained.");
                continue;
            }
            if (!*entries.data) continue;
            identities_complete &= (**entries.data).complete;
            if (!(**entries.data).complete) result.gap.insert("The startup identity list in " + folder + " was not fully obtained.");
            for (const auto& item : (**entries.data).entries) {
                if (stopped()) break;
                if (item.attributes && (*item.attributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                const auto filename = item.path.substr(item.path.find_last_of("\\/") + 1);
                if (!matches_name(filename)) continue;
                if (!item.attributes) {
                    records.push_back({filename, item.path, {}, {}, false});
                    continue;
                }
                if (fold_case(std::filesystem::path(to_utf16(item.path)).extension().wstring()) != L".LNK") {
                    records.push_back({filename, item.path, to_utf8(quote_windows_argument(to_utf16(item.path))), {}, true});
                    continue;
                }
                auto target = read_shortcut(item.path);
                if (!target.data || !*target.data) {
                    records.push_back({filename, item.path, {}, {}, false});
                    continue;
                }
                const auto& shortcut = **target.data;
                records.push_back({filename, item.path,
                    to_utf8(quote_windows_argument(to_utf16(shortcut.path))) +
                        (shortcut.arguments && !shortcut.arguments->empty() ? " " + *shortcut.arguments : ""),
                    {}, shortcut.arguments.has_value()});
            }
        }
    } else for (const auto& root : roots) {
        if (stopped()) break;
        std::vector<std::string> names;
        if (category == AutorunCategory::Winlogon) {
            for (const auto* value : {"Shell", "Userinit", "Taskman", "GinaDLL"})
                if (matches_name(value)) names.emplace_back(value);
            if (names.empty()) obtained = true;
        } else {
            auto listed = category == AutorunCategory::RunKey || category == AutorunCategory::RunOnce ?
                query_value_names(root, stop) : query_subkeys(root, stop);
            obtained |= listed.data.has_value();
            if (!listed.data) {
                identities_complete = false;
                result.gap.insert("Startup identities under " + root + " were not obtained.");
                continue;
            }
            if (!*listed.data) continue;
            identities_complete &= (**listed.data).complete;
            if (!(**listed.data).complete) result.gap.insert("Startup identities under " + root + " were not fully obtained.");
            for (auto& value : (**listed.data).names) if (matches_name(value)) names.push_back(std::move(value));
        }
        for (const auto& identity : names) {
            if (stopped()) break;
            const bool child = category == AutorunCategory::Ifeo;
            const auto path = child ? root + "\\" + identity : root;
            const auto value_name = child ? std::string{"Debugger"} : identity;
            auto value = query_value(path, value_name);
            obtained |= value.data.has_value();
            if (value.data && !*value.data) continue;
            const auto source_command = value.data ? (**value.data).text : std::nullopt;
            if (child && source_command && source_command->empty()) continue;
            records.push_back({identity, path + "\\" + (value_name.empty() ? "(Default)" : value_name),
                source_command.value_or(""), {}, source_command.has_value()});
        }
    }
    if (command && !command->empty()) {
        const auto needle = fold_case(to_utf16(*command));
        std::erase_if(records, [&](const auto& record) {
            return record.command_complete && fold_case(to_utf16(record.command)).find(needle) == std::wstring::npos;
        });
    }
    if (!records.empty()) {
        std::map<std::wstring, std::uint32_t> running;
        {
            auto snapshot = read_snapshot();
            if (const auto* current = snapshot.get()) for (const auto& process : current->processes)
                if (!process.image_path.empty())
                    running.try_emplace(fold_case(to_utf16(process.image_path)), process.pid);
        }
        for (auto& record : records) {
            if (stopped(false)) break;
            if (!record.command_complete) continue;
            record.targets_complete = true;
            std::vector<std::string_view> commands;
            const bool list = category == AutorunCategory::Winlogon &&
                (equals_ignore_case(to_utf16(record.name), L"Userinit") ||
                    equals_ignore_case(to_utf16(record.name), L"Shell"));
            if (list) {
                bool quoted = false;
                std::size_t first = 0;
                const std::string_view original = record.command;
                for (std::size_t index = 0; index <= original.size(); ++index) {
                    if (index < original.size() && original[index] == '"') quoted = !quoted;
                    if (index != original.size() && (original[index] != ',' || quoted)) continue;
                    auto item = original.substr(first, index - first);
                    const auto begin = item.find_first_not_of(" \t");
                    if (begin != std::string_view::npos)
                        commands.push_back(item.substr(begin, item.find_last_not_of(" \t") - begin + 1));
                    first = index + 1;
                }
                if (quoted) commands.push_back({}); // An incomplete list member cannot be treated as a signed target.
            } else if (!record.command.empty()) commands.push_back(record.command);
            record.targets_complete &= !commands.empty();
            for (const auto target_command : commands) {
                if (stopped(false)) break;
                auto targets = autorun_targets(target_command);
                if (include_signature) verify_autorun_targets(targets, stop);
                record.targets_complete &= targets.complete;
                for (std::size_t index = 0; index < targets.targets.size(); ++index) {
                    auto& target = targets.targets[index];
                    if (index == 0 && target.kind == AutorunTargetKind::Executable && !target.path.empty()) {
                        if (const auto found = running.find(fold_case(to_utf16(target.path))); found != running.end())
                            target.running_pid = found->second;
                    }
                    record.targets.push_back(std::move(target));
                }
            }
        }
    }
    std::sort(records.begin(), records.end(), [](const auto& a, const auto& b) {
        return std::tie(a.location, a.name) < std::tie(b.location, b.name);
    });
    if ((!stop.requested() && obtained) || !records.empty()) result.data.emplace(AutorunCollection{std::move(records), identities_complete});
    return result;
}

} // namespace investigator
