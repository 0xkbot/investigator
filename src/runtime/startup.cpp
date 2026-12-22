#include "runtime/startup.h"

#include "data/account.h"
#include "data/eventlog.h"
#include "data/file.h"
#include "data/registry.h"
#include "runtime/exec.h"
#include "store.h"
#include "win32_internal.h"

#include <winevt.h>
#include <objbase.h>

#include <filesystem>
#include <format>
#include <iostream>

namespace investigator {

namespace {

// An existing service or mounted hive must never enter the undo set.
struct Acquired {
    bool com_initialized = false;
    bool sysmon_created = false;
    UniqueHandle handle_driver;
    SC_HANDLE handle_driver_service = nullptr;
    std::vector<std::string> hives;
} g_acquired;

bool enable_privileges() {
    HANDLE opened = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &opened)) {
        log_failure("opening process token for privileges", win32_failure(GetLastError()));
        return false;
    }
    UniqueHandle token(opened);
    DWORD needed = 0;
    (void)GetTokenInformation(token.get(), TokenPrivileges, nullptr, 0, &needed);
    std::vector<std::byte> buffer(needed);
    if (!needed || !GetTokenInformation(token.get(), TokenPrivileges, buffer.data(), needed, &needed)) {
        log_failure("listing process privileges", win32_failure(GetLastError()));
        return false;
    }
    auto* current = reinterpret_cast<TOKEN_PRIVILEGES*>(buffer.data());
    for (DWORD i = 0; i < current->PrivilegeCount; ++i) current->Privileges[i].Attributes = SE_PRIVILEGE_ENABLED;
    if (!AdjustTokenPrivileges(token.get(), FALSE, current, 0, nullptr, nullptr)) {
        log_failure("enabling process privileges", win32_failure(GetLastError()));
        return false;
    }
    if (GetLastError() == ERROR_NOT_ALL_ASSIGNED) {
        log_failure("enabling process privileges", win32_failure(ERROR_NOT_ALL_ASSIGNED));
        return false;
    }
    return true;
}

void release_handle_driver() {
    g_acquired.handle_driver.reset();
    if (g_acquired.handle_driver_service) {
        SERVICE_STATUS status{};
        (void)ControlService(g_acquired.handle_driver_service, SERVICE_CONTROL_STOP, &status);
        (void)DeleteService(g_acquired.handle_driver_service);
        CloseServiceHandle(g_acquired.handle_driver_service);
        g_acquired.handle_driver_service = nullptr;
    }
}

void prepare_handle_driver() {
    constexpr auto device_path = LR"(\\.\PROCEXP152)";
    HANDLE raw = CreateFileW(device_path, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    bool loaded = false;
    if (raw == INVALID_HANDLE_VALUE) {
        const auto error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) return;
        SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
        if (!manager) return;
        const auto name = std::format(L"InvestigatorHandles_{}", GetCurrentProcessId());
        const auto path = program_path().parent_path() / L"redist" / L"procexp" / L"procexp64.sys";
        g_acquired.handle_driver_service = CreateServiceW(manager, name.c_str(), name.c_str(),
            SERVICE_START | SERVICE_STOP | DELETE, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
            SERVICE_ERROR_IGNORE, path.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        CloseServiceHandle(manager);
        if (!g_acquired.handle_driver_service) return;
        if (!StartServiceW(g_acquired.handle_driver_service, 0, nullptr)) {
            release_handle_driver();
            return;
        }
        loaded = true;
        raw = CreateFileW(device_path, GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (raw == INVALID_HANDLE_VALUE) {
            release_handle_driver();
            return;
        }
    }
    g_acquired.handle_driver.reset(raw);
    DWORD version = 0x98, received = 0;
    if (!DeviceIoControl(raw, 0x83350008, &version, sizeof(version), &version, sizeof(version),
        &received, nullptr) || received != sizeof(version) || version != 0x98) {
        release_handle_driver();
        return;
    }
    std::cout << "Startup: handle query driver " << (loaded ? "loaded" : "reused") << ".\n" << std::flush;
}

bool delete_created_service(const wchar_t* name) {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) {
        log_failure("opening service manager for cleanup", win32_failure(GetLastError()));
        return false;
    }
    SC_HANDLE service = OpenServiceW(manager, name, SERVICE_STOP | DELETE);
    bool deleted = false;
    if (service) {
        SERVICE_STATUS status{};
        (void)ControlService(service, SERVICE_CONTROL_STOP, &status);
        deleted = DeleteService(service) || GetLastError() == ERROR_SERVICE_MARKED_FOR_DELETE;
        if (!deleted) log_failure(std::format("deleting service {}", to_utf8(name)), win32_failure(GetLastError()));
        CloseServiceHandle(service);
    } else {
        const auto error = GetLastError();
        deleted = error == ERROR_SERVICE_DOES_NOT_EXIST;
        if (!deleted) log_failure(std::format("opening service {} for cleanup", to_utf8(name)), win32_failure(error));
    }
    CloseServiceHandle(manager);
    return deleted;
}

void load_user_hives() {
    auto profiles = query_profiles();
    std::size_t loaded = 0;
    if (profiles.data) for (const auto& profile : *profiles.data) {
        const auto key = registry_key_exists("HKU\\" + profile.sid);
        if (!key.data || *key.data || !profile.profile_path ||
            profile.profile_path->find('%') != std::string::npos) continue;
        const auto file = (std::filesystem::path(to_utf16(*profile.profile_path)) / L"NTUSER.DAT").wstring();
        if (load_hive(to_utf8(file), profile.sid).succeeded) {
            g_acquired.hives.push_back(profile.sid);
            ++loaded;
        }
    }
    std::cout << "Startup: loaded " << loaded << " of " << (profiles.data ? profiles.data->size() : 0)
              << " user hives; starting Everything...\n" << std::flush;
}

bool sysmon_channel_ready(std::string& failure) {
    EVT_HANDLE query = EvtQuery(nullptr, L"Microsoft-Windows-Sysmon/Operational", L"*",
        EvtQueryChannelPath | EvtQueryForwardDirection);
    if (!query) {
        failure = "Sysmon event channel could not be queried: " + win32_failure(GetLastError());
        return false;
    }
    EVT_HANDLE event = nullptr;
    DWORD returned = 0;
    const BOOL obtained = EvtNext(query, 1, &event, 0, 0, &returned);
    const DWORD error = obtained ? ERROR_SUCCESS : GetLastError();
    if (event) EvtClose(event);
    EvtClose(query);
    if (error != ERROR_SUCCESS && error != ERROR_NO_MORE_ITEMS) {
        failure = "Sysmon event channel could not be read: " + win32_failure(error);
        return false;
    }
    return true;
}

bool install_sysmon() {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) {
        const DWORD error = GetLastError();
        log_failure("OpenSCManagerW preparing Sysmon", win32_failure(error));
        return false;
    }
    SC_HANDLE existing = OpenServiceW(manager, L"Sysmon64", SERVICE_QUERY_STATUS);
    if (existing) {
        SERVICE_STATUS_PROCESS status{};
        DWORD needed = 0;
        std::string failure;
        bool ready = false;
        if (!QueryServiceStatusEx(existing, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&status), sizeof(status), &needed)) {
            const DWORD error = GetLastError();
            log_failure("QueryServiceStatusEx Sysmon64", win32_failure(error));
            failure = "Existing Sysmon service status was not read: " + win32_failure(error);
        }
        else if (status.dwCurrentState != SERVICE_RUNNING) {
            failure = "Existing Sysmon service is not running";
            log_failure("checking existing Sysmon service", failure);
        }
        else {
            ready = sysmon_channel_ready(failure);
            if (!ready) log_failure("checking existing Sysmon channel", failure);
        }
        CloseServiceHandle(existing);
        CloseServiceHandle(manager);
        return ready;
    }
    const DWORD lookup_error = GetLastError();
    CloseServiceHandle(manager);
    if (lookup_error != ERROR_SERVICE_DOES_NOT_EXIST) {
        log_failure("OpenServiceW Sysmon64", win32_failure(lookup_error));
        return false;
    }
    const auto folder = program_path().parent_path() / L"redist" / L"sysmon";
    const auto executable = folder / L"Sysmon64.exe";
    const auto config = folder / L"sysmon.xml";
    const auto command = quote_windows_argument(executable.wstring()) + L" -accepteula -i " + quote_windows_argument(config.wstring());
    auto installed = run_harness_child(command, 120);
    if (!installed.data || installed.data->end != HarnessChildEnd::Exited || installed.data->exit_code != 0) {
        if (installed.data)
            log_failure("installing Sysmon", std::format("installer end {}, exit code {}; stdout: {}; stderr: {}",
                installed.data->end == HarnessChildEnd::Exited ? "exited" : "timed_out",
                installed.data->exit_code ? std::to_string(*installed.data->exit_code) : "unavailable",
                to_valid_utf8(installed.data->stdout_bytes), to_valid_utf8(installed.data->stderr_bytes)));
        return false;
    }
    // Only a successful installer establishes ownership; a failed command may have
    // encountered someone else's service, so its failure path cannot delete by name.
    g_acquired.sysmon_created = true;
    std::string failure;
    for (unsigned second = 0; second < kSysmonChannelWaitSeconds; ++second) {
        if (sysmon_channel_ready(failure)) return true;
        Sleep(1000);
    }
    log_failure("waiting for newly installed Sysmon channel", failure);
    if (delete_created_service(L"Sysmon64")) g_acquired.sysmon_created = false;
    return false;
}

} // namespace

HANDLE handle_query_driver() { return g_acquired.handle_driver.get(); }

bool startup_prepare() {
    std::cout << "Startup: creating harness job...\n" << std::flush;
    if (!create_harness_job()) return false;
    std::cout << "Startup: harness job ready; binding system functions...\n" << std::flush;
    if (!bind_system_functions()) return false;
    std::cout << "Startup: system functions ready; enabling token privileges...\n" << std::flush;
    const bool privileges = enable_privileges();
    std::cout << "Startup: token privilege adjustment " << (privileges ? "finished" : "limited")
              << "; initializing COM...\n" << std::flush;
    const HRESULT initialized = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(initialized)) {
        log_failure("initializing startup COM", hresult_failure(initialized));
        return false;
    }
    g_acquired.com_initialized = true;
    const HRESULT secured = CoInitializeSecurity(nullptr, -1, nullptr, nullptr,
        RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
    if (FAILED(secured)) {
        log_failure("initializing process COM security", hresult_failure(secured));
        startup_cleanup();
        return false;
    }
    std::cout << "Startup: COM ready; exporting event channels...\n" << std::flush;
    // Archive retained logs before hive/driver/service preparation introduces host traces.
    auto exported = export_channels();
    std::cout << "Startup: exported " << (exported.data ? exported.data->size() : 0) << " channels ("
              << exported.gap.size() << " coverage gaps).\n" << std::flush;
    prepare_handle_driver();
    std::cout << "Startup: loading offline user hives...\n" << std::flush;
    load_user_hives();
    const auto everything_failure = start_everything();
    std::cout << "Startup: Everything " << (everything_failure ? "limited" : "ready")
              << "; preparing Sysmon...\n" << std::flush;
    const bool sysmon_ready = install_sysmon();
    std::cout << "Startup: Sysmon " << (sysmon_ready ? "ready" : "limited") << ".\n" << std::flush;
    return true;
}

void startup_cleanup() {
    if (g_acquired.sysmon_created) {
        std::cout << "Cleanup: removing this run's Sysmon installation...\n" << std::flush;
        const auto executable = program_path().parent_path() / L"redist" / L"sysmon" / L"Sysmon64.exe";
        auto stopped = run_harness_child(quote_windows_argument(executable.wstring()) + L" -u force", 120);
        if (stopped.data && stopped.data->end == HarnessChildEnd::Exited && stopped.data->exit_code == 0)
            g_acquired.sysmon_created = false;
        else if (delete_created_service(L"Sysmon64")) g_acquired.sysmon_created = false;
        std::cout << "Cleanup: Sysmon removal " << (g_acquired.sysmon_created ? "incomplete" : "finished")
                  << ".\n" << std::flush;
    }
    std::cout << "Cleanup: releasing Everything...\n" << std::flush;
    stop_everything();
    std::cout << "Cleanup: Everything cleanup finished; unloading " << g_acquired.hives.size()
              << " offline user hives...\n" << std::flush;
    std::size_t unloaded = 0;
    for (auto it = g_acquired.hives.rbegin(); it != g_acquired.hives.rend(); ++it) {
        if (unload_hive(*it).succeeded) ++unloaded;
    }
    std::cout << "Cleanup: unloaded " << unloaded << " of " << g_acquired.hives.size() << " user hives.\n" << std::flush;
    g_acquired.hives.clear();
    release_handle_driver();
    if (g_acquired.com_initialized) {
        CoUninitialize();
        g_acquired.com_initialized = false;
        std::cout << "Cleanup: COM released.\n" << std::flush;
    }
}

} // namespace investigator
