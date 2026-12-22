#include "runtime/exec.h"

#include "store.h"
#include "win32_internal.h"

#include <array>
#include <format>
#include <iostream>
#include <limits>
#include <stdexcept>

namespace investigator {

namespace {
struct HarnessProcess {
    std::uint32_t pid;
    UtcTime created_at;
};
struct HarnessProcessEntry {
    UniqueHandle handle;
    HarnessProcess process;
};
struct ExecState {
    HANDLE job = nullptr;
    std::mutex processes_mutex;
    std::vector<HarnessProcessEntry> processes;
};
ExecState g_exec;

Result<HarnessChild> failed_start(std::string_view step, DWORD error) {
    log_failure(std::format("starting harness child: {}", step), win32_failure(error));
    return {std::nullopt, {std::format("The child process was not started because {} failed: {}.", step, win32_failure(error))}};
}

UniqueHandle inheritable_copy(HANDLE source) {
    HANDLE copy = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(), &copy, 0, TRUE,
                         DUPLICATE_SAME_ACCESS)) return {};
    return UniqueHandle(copy);
}

UniqueHandle nul_handle(DWORD access) {
    SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
    HANDLE handle = CreateFileW(L"NUL", access, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                &security, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    return handle == INVALID_HANDLE_VALUE ? UniqueHandle{} : UniqueHandle(handle);
}

bool set_kill_on_close(HANDLE job) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    return SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info, sizeof(info)) != FALSE;
}

UtcTime process_creation_time(HANDLE process) {
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user))
        throw std::runtime_error("GetProcessTimes failed: " + win32_failure(GetLastError()));
    if (const auto time = filetime_to_utc(created)) return *time;
    throw std::runtime_error("GetProcessTimes returned an invalid creation time");
}

struct Pipe {
    UniqueHandle read;
    UniqueHandle write;
};
std::optional<Pipe> make_pipe() {
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, TRUE};
    HANDLE read = nullptr;
    HANDLE write = nullptr;
    if (!CreatePipe(&read, &write, &attributes, 0)) {
        const DWORD error = GetLastError();
        log_failure("CreatePipe capturing harness child output", win32_failure(error));
        return std::nullopt;
    }
    Pipe pipe{UniqueHandle(read), UniqueHandle(write)};
    if (!SetHandleInformation(read, HANDLE_FLAG_INHERIT, 0)) {
        const DWORD error = GetLastError();
        log_failure("SetHandleInformation child output read pipe", win32_failure(error));
        return std::nullopt;
    }
    return pipe;
}

void read_pipe(HANDLE handle, std::string& output, DWORD& error) {
    std::array<char, 65536> buffer{};
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(handle, buffer.data(), static_cast<DWORD>(buffer.size()), &got, nullptr)) {
            const auto code = GetLastError();
            if (code != ERROR_BROKEN_PIPE) error = code;
            return;
        }
        if (!got) return;
        output.append(buffer.data(), got);
    }
}
} // namespace

bool create_harness_job() {
    UniqueHandle job(CreateJobObjectW(nullptr, nullptr));
    if (!job) {
        const auto failure = win32_failure(GetLastError());
        log_failure("creating harness job", failure);
        std::cerr << "creating harness job: " << failure << '\n';
        return false;
    }
    if (!set_kill_on_close(job.get())) {
        const auto failure = win32_failure(GetLastError());
        log_failure("setting harness job limits", failure);
        std::cerr << "setting harness job limits: " << failure << '\n';
        return false;
    }
    g_exec.job = job.release();
    return true;
}

bool is_harness_process(std::uint32_t pid, std::optional<UtcTime> created_at) {
    if (pid == GetCurrentProcessId()) return true;
    {
        std::lock_guard lock(g_exec.processes_mutex);
        std::erase_if(g_exec.processes, [](const HarnessProcessEntry& entry) {
            return WaitForSingleObject(entry.handle.get(), 0) != WAIT_TIMEOUT;
        });
        for (const auto& entry : g_exec.processes)
            if (entry.process.pid == pid && WaitForSingleObject(entry.handle.get(), 0) == WAIT_TIMEOUT &&
                (!created_at || entry.process.created_at == *created_at)) return true;
    }
    if (!pid || !g_exec.job) return false;
    UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!process) return false;
    if (created_at) {
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!GetProcessTimes(process.get(), &created, &exited, &kernel, &user) ||
            filetime_to_utc(created) != created_at) return false;
    }
    BOOL member = FALSE;
    return IsProcessInJob(process.get(), g_exec.job, &member) && member;
}

Result<HarnessChild> start_harness_child(std::wstring command_line, HANDLE stdout_handle,
                                        HANDLE stderr_handle, StopEvents stop) {
    auto input = nul_handle(GENERIC_READ);
    if (!input) return failed_start("preparing standard input", GetLastError());
    auto output = stdout_handle ? inheritable_copy(stdout_handle) : nul_handle(GENERIC_WRITE);
    if (!output) return failed_start("preparing standard output", GetLastError());
    auto error_output = stderr_handle ? inheritable_copy(stderr_handle) : nul_handle(GENERIC_WRITE);
    if (!error_output) return failed_start("preparing standard error", GetLastError());

    // The attribute list borrows this array through DeleteProcThreadAttributeList.
    // Separate inheritable copies avoid changing the caller's handle inheritance flags.
    std::array<HANDLE, 3> inherited{input.get(), output.get(), error_output.get()};
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<std::byte> storage(size);
    auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!InitializeProcThreadAttributeList(attributes, 1, 0, &size))
        return failed_start("initializing the attribute list", GetLastError());
    struct AttributeCleanup {
        LPPROC_THREAD_ATTRIBUTE_LIST list;
        ~AttributeCleanup() { DeleteProcThreadAttributeList(list); }
    } cleanup{attributes};
    if (!UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   inherited.data(), sizeof(inherited), nullptr, nullptr))
        return failed_start("limiting inherited handles", GetLastError());

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = input.get();
    startup.StartupInfo.hStdOutput = output.get();
    startup.StartupInfo.hStdError = error_output.get();
    startup.lpAttributeList = attributes;
    PROCESS_INFORMATION info{};
    if (!CreateProcessW(nullptr, command_line.data(), nullptr, nullptr, TRUE,
                        CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                        nullptr, nullptr, &startup.StartupInfo, &info))
        return failed_start("CreateProcessW", GetLastError());
    UniqueHandle process(info.hProcess);
    UniqueHandle thread(info.hThread);

    // Keep the child suspended until both lifetime scopes own it, so no descendant
    // can escape the harness-wide job or this operation's termination boundary.
    UniqueHandle nested(CreateJobObjectW(nullptr, nullptr));
    if (!nested || !set_kill_on_close(nested.get()) ||
        !AssignProcessToJobObject(g_exec.job, process.get()) ||
        !AssignProcessToJobObject(nested.get(), process.get())) {
        const auto code = GetLastError();
        TerminateProcess(process.get(), 1);
        WaitForSingleObject(process.get(), INFINITE);
        return failed_start("assigning the child to jobs", code);
    }
    HANDLE retained_handle = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), process.get(), GetCurrentProcess(), &retained_handle,
                         SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0)) {
        const auto code = GetLastError();
        TerminateJobObject(nested.get(), 1);
        WaitForSingleObject(process.get(), INFINITE);
        return failed_start("retaining child identity", code);
    }
    UniqueHandle retained(retained_handle);
    try {
        const HarnessProcess identity{info.dwProcessId, process_creation_time(process.get())};
        {
            std::lock_guard lock(g_exec.processes_mutex);
            g_exec.processes.push_back({std::move(retained), identity});
        }
    } catch (const std::exception& error) {
        log_failure(std::format("recording harness child PID {} identity", info.dwProcessId), to_valid_utf8(error.what()));
        TerminateJobObject(nested.get(), 1);
        WaitForSingleObject(process.get(), INFINITE);
        return {std::nullopt, {std::format("The child process was not started because its identity could not be recorded: {}.", error.what())}};
    }
    if (ResumeThread(thread.get()) == static_cast<DWORD>(-1)) {
        const auto code = GetLastError();
        TerminateJobObject(nested.get(), 1);
        WaitForSingleObject(process.get(), INFINITE);
        {
            std::lock_guard lock(g_exec.processes_mutex);
            std::erase_if(g_exec.processes, [pid = info.dwProcessId](const HarnessProcessEntry& entry) {
                return entry.process.pid == pid;
            });
        }
        return failed_start("resuming the child", code);
    }
    return {HarnessChild{std::move(process), std::move(nested), stop}, {}};
}

HarnessChildWait wait_harness_child(const HarnessChild& child,
                                   std::optional<std::uint32_t> timeout_seconds) {
    std::array<HANDLE, 3> handles{};
    DWORD count = 0;
    handles[count++] = child.process.get();
    if (child.stop.cancel) handles[count++] = child.stop.cancel;
    if (child.stop.interrupt) handles[count++] = child.stop.interrupt;
    DWORD timeout = INFINITE;
    if (timeout_seconds) {
        const auto millis = static_cast<std::uint64_t>(*timeout_seconds) * 1000;
        timeout = static_cast<DWORD>(std::min<std::uint64_t>(millis, INFINITE - 1));
    }
    const DWORD waited = WaitForMultipleObjects(count, handles.data(), FALSE, timeout);
    if (waited == WAIT_FAILED) {
        const auto failure = win32_failure(GetLastError());
        log_failure("waiting for harness child", failure);
        TerminateJobObject(child.nested_job.get(), 1);
        WaitForSingleObject(child.process.get(), INFINITE);
        throw std::runtime_error("waiting for harness child failed: " + failure);
    }
    if (waited == WAIT_OBJECT_0) {
        DWORD exit_code = 0;
        if (!GetExitCodeProcess(child.process.get(), &exit_code)) {
            const auto failure = win32_failure(GetLastError());
            log_failure("reading child exit code", failure);
            TerminateJobObject(child.nested_job.get(), 1);
            throw std::runtime_error("reading child exit code failed: " + failure);
        }
        TerminateJobObject(child.nested_job.get(), 1); // end residual descendants
        return {HarnessChildEnd::Exited, exit_code};
    }
    const auto end = waited == WAIT_TIMEOUT ? HarnessChildEnd::TimedOut : HarnessChildEnd::Interrupted;
    TerminateJobObject(child.nested_job.get(), 1);
    WaitForSingleObject(child.process.get(), INFINITE);
    return {end, std::nullopt};
}

Result<HarnessChildRun> run_harness_child(std::wstring command_line,
    std::optional<std::uint32_t> timeout_seconds, StopEvents stop) {
    auto out = make_pipe();
    if (!out) {
        return {std::nullopt, {"The child process output could not be captured because pipe creation failed."}};
    }
    auto err = make_pipe();
    if (!err) {
        return {std::nullopt, {"The child process output could not be captured because pipe creation failed."}};
    }
    auto started = start_harness_child(std::move(command_line), out->write.get(), err->write.get(), stop);
    if (!started.data) return {std::nullopt, std::move(started.gap)};
    // Only the child retains write ends now; keeping a local writer would prevent EOF.
    out->write.reset();
    err->write.reset();
    HarnessChildRun run{};
    DWORD out_error = ERROR_SUCCESS;
    DWORD err_error = ERROR_SUCCESS;
    HarnessChildWait ending;
    std::jthread out_reader;
    std::jthread err_reader;
    try {
        // Each reader exclusively writes its own stream/error. Join before reading them;
        // wait_harness_child kills lingering descendants before joins can wait on EOF.
        out_reader = std::jthread([&] {
            try { read_pipe(out->read.get(), run.stdout_bytes, out_error); }
            catch (...) { out_error = ERROR_NOT_ENOUGH_MEMORY; }
            if (out_error != ERROR_SUCCESS) TerminateJobObject(started.data->nested_job.get(), 1);
        });
        err_reader = std::jthread([&] {
            try { read_pipe(err->read.get(), run.stderr_bytes, err_error); }
            catch (...) { err_error = ERROR_NOT_ENOUGH_MEMORY; }
            if (err_error != ERROR_SUCCESS) TerminateJobObject(started.data->nested_job.get(), 1);
        });
        ending = wait_harness_child(*started.data, timeout_seconds);
        out_reader.join();
        err_reader.join();
    } catch (...) {
        TerminateJobObject(started.data->nested_job.get(), 1);
        WaitForSingleObject(started.data->process.get(), INFINITE);
        if (out_reader.joinable()) out_reader.join();
        if (err_reader.joinable()) err_reader.join();
        throw;
    }
    if (out_error != ERROR_SUCCESS || err_error != ERROR_SUCCESS) {
        if (out_error != ERROR_SUCCESS) log_failure("reading harness child stdout pipe", win32_failure(out_error));
        if (err_error != ERROR_SUCCESS) log_failure("reading harness child stderr pipe", win32_failure(err_error));
        return {std::nullopt, {std::format("The child output could not be read completely: stdout {}, stderr {}.",
            win32_failure(out_error), win32_failure(err_error))}};
    }
    run.end = ending.end;
    run.exit_code = ending.exit_code;
    return {std::move(run), {}};
}

} // namespace investigator
