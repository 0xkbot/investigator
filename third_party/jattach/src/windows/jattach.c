/*
 * Copyright The jattach authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Modified for Investigator: lossless Windows arguments, strict bounds, unique pipes,
 * raw response streaming and checked remote-resource cleanup. See SOURCES.md.
 */

#include <stdio.h>
#include <stdlib.h>
#include <windows.h>
#include <sddl.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <io.h>
#include <fcntl.h>
#include <wchar.h>

typedef HMODULE (WINAPI *GetModuleHandle_t)(LPCSTR lpModuleName);
typedef FARPROC (WINAPI *GetProcAddress_t)(HMODULE hModule, LPCSTR lpProcName);
typedef int (__stdcall *JVM_EnqueueOperation_t)(char* cmd, char* arg0, char* arg1, char* arg2, char* pipename);

typedef struct {
    GetModuleHandle_t GetModuleHandleA;
    GetProcAddress_t GetProcAddress;
    char strJvm[32];
    char strEnqueue[32];
    char pipeName[MAX_PATH];
    char args[4][1024];  // JVM has a hard limit for argument length
} CallData;


#pragma check_stack(off)
#pragma runtime_checks("scu", off)

// This code is executed in remote JVM process; be careful with memory it accesses
static DWORD WINAPI remote_thread_entry(LPVOID param) {
    CallData* data = (CallData*)param;

    HMODULE libJvm = data->GetModuleHandleA(data->strJvm);
    if (libJvm == NULL) {
        return 1001;
    }

    JVM_EnqueueOperation_t JVM_EnqueueOperation = (JVM_EnqueueOperation_t)data->GetProcAddress(libJvm, data->strEnqueue + 1);
    if (JVM_EnqueueOperation == NULL) {
        // Try alternative name: _JVM_EnqueueOperation@20
        data->strEnqueue[21] = '@';
        data->strEnqueue[22] = '2';
        data->strEnqueue[23] = '0';
        data->strEnqueue[24] = 0;

        JVM_EnqueueOperation = (JVM_EnqueueOperation_t)data->GetProcAddress(libJvm, data->strEnqueue);
        if (JVM_EnqueueOperation == NULL) {
            return 1002;
        }
    }

    return (DWORD)JVM_EnqueueOperation(data->args[0], data->args[1], data->args[2], data->args[3], data->pipeName);
}

static VOID WINAPI remote_thread_entry_end() {
}

#pragma check_stack
#pragma runtime_checks("scu", restore)


// Allocate executable memory in remote process
static LPTHREAD_START_ROUTINE allocate_code(HANDLE hProcess) {
    SIZE_T codeSize = (SIZE_T)remote_thread_entry_end - (SIZE_T)remote_thread_entry;
    if ((uintptr_t)remote_thread_entry_end <= (uintptr_t)remote_thread_entry || codeSize > 4096) {
        SetLastError(ERROR_INVALID_DATA);
        return NULL;
    }
    LPVOID code = VirtualAllocEx(hProcess, NULL, codeSize, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (code != NULL && !WriteProcessMemory(hProcess, code, remote_thread_entry, codeSize, NULL)) {
        DWORD error = GetLastError();
        VirtualFreeEx(hProcess, code, 0, MEM_RELEASE);
        SetLastError(error);
        return NULL;
    }
    return (LPTHREAD_START_ROUTINE)code;
}

// Allocate memory for CallData in remote process
static LPVOID allocate_data(HANDLE hProcess, char* pipeName, int argc, char** argv) {
    CallData data;
    data.GetModuleHandleA = GetModuleHandleA;
    data.GetProcAddress = GetProcAddress;
    strcpy(data.strJvm, "jvm");
    strcpy(data.strEnqueue, "_JVM_EnqueueOperation");
    strcpy(data.pipeName, pipeName);
    data.args[0][0] = data.args[1][0] = data.args[2][0] = data.args[3][0] = 0;

    int i;
    for (i = 0; i < argc; i++) {
        // Input was checked before creating a pipe or touching the target.
        memcpy(data.args[i], argv[i], strlen(argv[i]) + 1);
    }

    LPVOID remoteData = VirtualAllocEx(hProcess, NULL, sizeof(CallData), MEM_COMMIT, PAGE_READWRITE);
    if (remoteData != NULL && !WriteProcessMemory(hProcess, remoteData, &data, sizeof(data), NULL)) {
        DWORD error = GetLastError();
        VirtualFreeEx(hProcess, remoteData, 0, MEM_RELEASE);
        SetLastError(error);
        return NULL;
    }
    return remoteData;
}

static void print_error(const char* msg, DWORD code) {
    printf("%s (error code = %d)\n", msg, code);
}

// If the process is owned by another user, request SeDebugPrivilege to open it.
// Debug privileges are typically granted to Administrators.
static int enable_debug_privileges() {
    HANDLE hToken;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES, FALSE, &hToken)) {
        if (!ImpersonateSelf(SecurityImpersonation) ||
            !OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES, FALSE, &hToken)) {
            return 0;
        }
    }

    LUID luid;
    if (!LookupPrivilegeValue(NULL, SE_DEBUG_NAME, &luid)) {
        DWORD error = GetLastError();
        CloseHandle(hToken);
        SetLastError(error);
        return 0;
    }

    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    BOOL success = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
    DWORD error = GetLastError();
    CloseHandle(hToken);
    SetLastError(error);
    return success && error != ERROR_NOT_ALL_ASSIGNED ? 1 : 0;
}

// Fail if attaching 64-bit jattach to 32-bit JVM or vice versa
static int check_bitness(HANDLE hProcess) {
#ifdef _WIN64
    BOOL targetWow64 = FALSE;
    if (!IsWow64Process(hProcess, &targetWow64)) {
        print_error("Could not determine target bitness", GetLastError());
        return 0;
    }
    if (targetWow64) {
        printf("Cannot attach 64-bit process to 32-bit JVM\n");
        return 0;
    }
#else
    BOOL thisWow64 = FALSE;
    BOOL targetWow64 = FALSE;
    if (!IsWow64Process(GetCurrentProcess(), &thisWow64) || !IsWow64Process(hProcess, &targetWow64)) {
        print_error("Could not determine target bitness", GetLastError());
        return 0;
    }
    if (thisWow64 != targetWow64) {
        printf("Cannot attach 32-bit process to 64-bit JVM\n");
        return 0;
    }
#endif
    return 1;
}

// The idea of Dynamic Attach on Windows is to inject a thread into remote JVM
// that calls JVM_EnqueueOperation() function exported by HotSpot DLL
static int inject_thread(int pid, char* pipeName, int argc, char** argv) {
    HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, (DWORD)pid);
    if (hProcess == NULL && GetLastError() == ERROR_ACCESS_DENIED) {
        if (!enable_debug_privileges()) {
            print_error("Not enough privileges", GetLastError());
            return 0;
        }
        hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, (DWORD)pid);
    }
    if (hProcess == NULL) {
        print_error("Could not open process", GetLastError());
        return 0;
    }

    if (!check_bitness(hProcess)) {
        CloseHandle(hProcess);
        return 0;
    }

    LPTHREAD_START_ROUTINE code = allocate_code(hProcess);
    LPVOID data = code != NULL ? allocate_data(hProcess, pipeName, argc, argv) : NULL;
    if (data == NULL) {
        DWORD error = GetLastError();
        if (code != NULL) VirtualFreeEx(hProcess, code, 0, MEM_RELEASE);
        print_error("Could not prepare memory in target process", error);
        CloseHandle(hProcess);
        return 0;
    }

    int success = 1;
    HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, code, data, 0, NULL);
    if (hThread == NULL) {
        print_error("Could not create remote thread", GetLastError());
        success = 0;
    } else {
        printf("Connected to remote process\n");
        DWORD exitCode;
        if (WaitForSingleObject(hThread, INFINITE) != WAIT_OBJECT_0) {
            print_error("Could not wait for remote thread; its resources may remain", GetLastError());
            CloseHandle(hThread);
            CloseHandle(hProcess);
            return 0;
        }
        if (!GetExitCodeThread(hThread, &exitCode)) {
            print_error("Could not read remote thread result", GetLastError());
            exitCode = 1;
        }
        if (exitCode != 0) {
            print_error("Attach is not supported by the target process", exitCode);
            success = 0;
        }
        CloseHandle(hThread);
    }

    VirtualFreeEx(hProcess, code, 0, MEM_RELEASE);
    VirtualFreeEx(hProcess, data, 0, MEM_RELEASE);
    CloseHandle(hProcess);

    return success;
}

// JVM response is read from the pipe and mirrored to stdout
static int read_response(HANDLE hPipe, int print_output) {
    if (!ConnectNamedPipe(hPipe, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) {
        print_error("Could not connect response pipe", GetLastError());
        return 1;
    }

    char buf[8192];
    DWORD bytesRead;
    char status[32];
    size_t length = 0;
    do {
        if (length == sizeof(status) - 1) {
            fprintf(stderr, "JVM response code line is too long\n");
            return 1;
        }
        if (!ReadFile(hPipe, status + length, 1, &bytesRead, NULL) || bytesRead != 1) {
            if (print_output && length) {
                printf("JVM response code = ");
                fwrite(status, 1, length, stdout);
            }
            print_error("Error reading response code", GetLastError());
            return 1;
        }
    } while (status[length++] != '\n');
    status[length] = 0;
    if (print_output) {
        if (printf("JVM response code = ") < 0 || fwrite(status, 1, length, stdout) != length) {
            fprintf(stderr, "Could not write JVM response code\n");
            return 1;
        }
    }
    char* end;
    errno = 0;
    long result = strtol(status, &end, 10);
    if (end == status || errno == ERANGE || result < INT_MIN || result > INT_MAX || strcmp(end, "\n") != 0) {
        fprintf(stderr, "JVM returned an invalid response code\n");
        return 1;
    }

    // Mirror JVM response to stdout without newline translation.
    for (;;) {
        if (!ReadFile(hPipe, buf, sizeof(buf), &bytesRead, NULL)) {
            DWORD error = GetLastError();
            if (error == ERROR_BROKEN_PIPE) break;
            print_error("Error reading response", error);
            return 1;
        }
        if (bytesRead == 0) break;
        if (print_output && fwrite(buf, 1, bytesRead, stdout) != bytesRead) {
            fprintf(stderr, "Could not write JVM response\n");
            return 1;
        }
    }
    if (print_output) printf("\n");

    return (int)result;
}

static int valid_arguments(int argc, char** argv) {
    int i;
    const char* commands[] = {"jcmd", "threaddump", "properties", "agentProperties", "datadump",
                            "dumpheap", "inspectheap", "setflag", "printflag", "load"};
    int known = 0;
    for (i = 0; i < (int)(sizeof(commands) / sizeof(commands[0])); ++i)
        if (strcmp(argv[0], commands[i]) == 0) known = 1;
    if (!known) {
        fprintf(stderr, "Unknown jattach command\n");
        return 0;
    }
    if (argc > 4 || (strcmp(argv[0], "jcmd") == 0 &&
        (argc != 2 || argv[1][0] == 0 || strpbrk(argv[1], "\r\n") != NULL))) {
        fprintf(stderr, "Invalid argument count or multiline jcmd command\n");
        return 0;
    }
    for (i = 0; i < argc; ++i) {
        if (strlen(argv[i]) >= sizeof(((CallData*)0)->args[0])) {
            fprintf(stderr, "Attach wire arguments must fit 1023 bytes\n");
            return 0;
        }
    }
    return 1;
}

int jattach(int pid, int argc, char** argv, int print_output) {
    if (argc < 1 || !valid_arguments(argc, argv)) return 1;
    // When attaching as an Administrator, make sure the target process can connect to our pipe,
    // i.e. allow read-write access to everyone. For the complete format description, see
    // https://docs.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-string-format
    SECURITY_ATTRIBUTES sec = {sizeof(SECURITY_ATTRIBUTES), NULL, FALSE};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;GRGW;;;WD)", SDDL_REVISION_1,
                                                        &sec.lpSecurityDescriptor, NULL)) {
        print_error("Could not create pipe security descriptor", GetLastError());
        return 1;
    }

    char pipeName[MAX_PATH];
    sprintf(pipeName, "\\\\.\\pipe\\investigator-jattach-%lu", GetCurrentProcessId());
    HANDLE hPipe = CreateNamedPipeA(pipeName, PIPE_ACCESS_INBOUND, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                   1, 4096, 8192, NMPWAIT_USE_DEFAULT_WAIT, &sec);
    if (hPipe == INVALID_HANDLE_VALUE) {
        print_error("Could not create pipe", GetLastError());
        LocalFree(sec.lpSecurityDescriptor);
        return 1;
    }

    LocalFree(sec.lpSecurityDescriptor);

    if (!inject_thread(pid, pipeName, argc, argv)) {
        CloseHandle(hPipe);
        return 1;
    }

    int result = read_response(hPipe, print_output);
    CloseHandle(hPipe);

    return result;
}

#ifdef JATTACH_VERSION

int wmain(int argc, wchar_t** wide_argv) {
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) {
        printf("jattach " JATTACH_VERSION " built on " __DATE__ "\n"
               "\n"
               "Usage: jattach <pid> <cmd> [args ...]\n"
               "\n"
               "Commands:\n"
               "    load  threaddump   dumpheap  setflag    properties\n"
               "    jcmd  inspectheap  datadump  printflag  agentProperties\n"
               );
        return 1;
    }

    wchar_t* end;
    errno = 0;
    long parsed_pid = wcstol(wide_argv[1], &end, 10);
    if (end == wide_argv[1] || *end != 0 || errno == ERANGE || parsed_pid <= 0 || parsed_pid > INT_MAX) {
        fprintf(stderr, "PID must be a positive signed 32-bit integer\n");
        return 1;
    }

    if (argc > 6) {
        fprintf(stderr, "Too many Attach arguments\n");
        return 1;
    }
    char* argv[4] = {NULL, NULL, NULL, NULL};
    int count = argc - 2;
    int i;
    int result = 1;
    UINT code_page = GetACP();
    DWORD conversion_flags = code_page == CP_UTF8 ? WC_ERR_INVALID_CHARS : WC_NO_BEST_FIT_CHARS;
    for (i = 0; i < count; ++i) {
        int utf8_length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide_argv[i + 2], -1, NULL, 0, NULL, NULL);
        if (utf8_length == 0 || utf8_length > 1024) {
            fprintf(stderr, "Attach argument has invalid Unicode or exceeds 1023 UTF-8 bytes\n");
            goto done;
        }
        BOOL used_default = FALSE;
        BOOL* used_default_pointer = code_page == CP_UTF8 ? NULL : &used_default;
        int length = WideCharToMultiByte(code_page, conversion_flags, wide_argv[i + 2], -1,
                                        NULL, 0, NULL, used_default_pointer);
        if (length == 0 || length > 1024 || used_default) {
            fprintf(stderr, "Attach argument cannot be represented losslessly in the Windows platform code page or exceeds 1023 wire bytes\n");
            goto done;
        }
        argv[i] = (char*)malloc((size_t)length);
        if (argv[i] == NULL) {
            fprintf(stderr, "Could not allocate argument buffer\n");
            goto done;
        }
        used_default = FALSE;
        if (!WideCharToMultiByte(code_page, conversion_flags, wide_argv[i + 2], -1,
                                 argv[i], length, NULL, used_default_pointer) || used_default) {
            fprintf(stderr, "Could not encode Attach argument losslessly in the Windows platform code page\n");
            goto done;
        }
    }
    result = jattach((int)parsed_pid, count, argv, 1);
done:
    for (i = 0; i < count; ++i) free(argv[i]);
    if (fflush(stdout) != 0 || ferror(stdout)) {
        fprintf(stderr, "Client stdout could not be written completely\n");
        result = 1;
    }
    if (fflush(stderr) != 0 || ferror(stderr)) result = 1;
    return result;
}

#endif // JATTACH_VERSION
