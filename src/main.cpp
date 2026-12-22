#include "agent.h"
#include "config.h"
#include "store.h"
#include "win32_internal.h"

#include <shellapi.h>
#include <objbase.h>

#include <filesystem>
#include <iostream>
#include <system_error>

namespace {
BOOL WINAPI ignore_ctrl_c(DWORD event) { return event == CTRL_C_EVENT ? TRUE : FALSE; }
}

int main() {
    // Enabled membership checks the effective elevated token, not merely the account's group listing.
    DWORD administrators_sid[SECURITY_MAX_SID_SIZE / sizeof(DWORD)]{};
    DWORD sid_size = sizeof(administrators_sid);
    BOOL administrator = FALSE;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators_sid, &sid_size) ||
        !CheckTokenMembership(nullptr, administrators_sid, &administrator)) {
        const DWORD error = GetLastError();
        std::cerr << "Investigator could not check administrator rights: "
                  << investigator::win32_failure(error) << '\n';
        return 1;
    }
    if (!administrator) {
        std::filesystem::path executable;
        try {
            executable = investigator::program_path();
        } catch (const std::exception& error) {
            std::cerr << "Investigator could not locate its executable: " << error.what() << '\n';
            return 1;
        }
        std::error_code directory_error;
        const auto directory = std::filesystem::current_path(directory_error);
        if (directory_error) {
            std::cerr << "Investigator could not read its launch directory: "
                      << investigator::win32_failure(directory_error.value()) << '\n';
            return 1;
        }
        const HRESULT initialized = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        if (FAILED(initialized)) {
            std::cerr << "Investigator could not prepare its elevation request: "
                      << investigator::hresult_failure(initialized) << '\n';
            return 1;
        }
        SHELLEXECUTEINFOW launch{};
        launch.cbSize = sizeof(launch);
        launch.fMask = SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
        launch.lpVerb = L"runas";
        launch.lpFile = executable.c_str();
        launch.lpDirectory = directory.c_str();
        launch.nShow = SW_SHOWNORMAL;
        std::cout << "Investigator requires administrator rights; requesting elevation.\n" << std::flush;
        const BOOL launched = ShellExecuteExW(&launch);
        const DWORD error = launched ? ERROR_SUCCESS : GetLastError();
        CoUninitialize();
        if (!launched) {
            if (error == ERROR_CANCELLED) {
                std::cerr << "Investigator elevation was cancelled; investigation was not started.\n";
            } else {
                std::cerr << "Investigator could not restart as administrator: "
                          << investigator::win32_failure(error) << '\n';
            }
            return 1;
        }
        return 0;
    }
    if (!SetConsoleCtrlHandler(ignore_ctrl_c, TRUE)) {
        std::cerr << "Investigator could not install its console control handler.\n";
        return 1;
    }
    if (!investigator::load_config()) return 1;
    try {
        (void)investigator::all_tools();
    } catch (const std::exception& error) {
        std::cerr << "Investigator tool initialization failed: " << error.what() << '\n';
        return 1;
    }
    DWORD mode = 0;
    if (!GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) ||
        !GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode)) {
        std::cerr << "Investigator requires an interactive Windows console.\n";
        return 1;
    }
    // Config/redist paths are executable-relative; artifacts and child processes now share the run CWD.
    if (!investigator::prepare_run_directory()) return 1;
    investigator::run_investigation();
    return 0;
}
