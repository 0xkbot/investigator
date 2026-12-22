#include "tools/java.h"
#include "tools/overview.h"
#include "store.h"

#include <agent.h>
#include "runtime/exec.h"
#include "win32_internal.h"

#include <filesystem>
#include <format>
#include <limits>
#include <tuple>

namespace investigator {
namespace {
std::atomic<std::uint64_t> next_java_call_id{1};

} // namespace

ToolExecution run_java_jattach(ToolInvocation& invocation) {
    const auto& input = invocation.arguments;
    const auto pid_value = input.at("pid").get<std::uint64_t>();
    const auto timeout_value = input.value("timeout_seconds", std::uint64_t{60});
    const auto command = input.at("command").get<std::string>();
    const auto arguments = input.value("args", std::vector<std::string>{});
    const auto invalid = [](std::string reason) {
        return ToolExecution{ToolStatus::Failed, "invalid arguments: " + std::move(reason), {}, false};
    };
    if (!pid_value || pid_value > static_cast<std::uint64_t>(std::numeric_limits<std::int32_t>::max()))
        return invalid("pid: expected 1 through 2147483647");
    if (!timeout_value || timeout_value > std::numeric_limits<std::uint32_t>::max())
        return invalid("timeout_seconds: expected a positive 32-bit integer");
    if (command == "jcmd") {
        if (arguments.size() != 1 || arguments.front().find_first_not_of(" \t") == std::string::npos)
            return invalid("args: jcmd requires one nonempty diagnostic command");
        if (arguments.front().find_first_of("\r\n") != std::string::npos)
            return invalid("args[0]: jcmd requires a single-line diagnostic command");
    } else if (arguments.size() > 3) return invalid("args: expected at most three arguments");
    const auto code_page = GetACP();
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        if (arguments[index].size() > 1023)
            return invalid(std::format("args[{}]: exceeds 1023 UTF-8 bytes", index));
        if (arguments[index].find('\0') != std::string::npos)
            return invalid(std::format("args[{}]: NUL is not accepted", index));
        if (arguments[index].empty()) continue;
        const auto wide = to_utf16(arguments[index]);
        std::array<char, 1024> encoded{};
        BOOL used_default = FALSE;
        const auto encoded_size = WideCharToMultiByte(code_page,
            code_page == CP_UTF8 ? WC_ERR_INVALID_CHARS : WC_NO_BEST_FIT_CHARS,
            wide.data(), static_cast<int>(wide.size()), encoded.data(), static_cast<int>(encoded.size()),
            nullptr, code_page == CP_UTF8 ? nullptr : &used_default);
        if (!encoded_size) {
            const auto code = GetLastError();
            return invalid(code == ERROR_INSUFFICIENT_BUFFER ?
                std::format("args[{}]: exceeds 1023 bytes in Windows code page {}", index, code_page) :
                std::format("args[{}]: cannot be encoded in Windows code page {}: {}", index, code_page,
                    win32_failure(code)));
        }
        if (used_default)
            return invalid(std::format("args[{}]: cannot be represented losslessly in Windows code page {}",
                index, code_page));
        if (encoded_size > 1023)
            return invalid(std::format("args[{}]: exceeds 1023 bytes in Windows code page {}", index, code_page));
    }
    const auto pid = static_cast<DWORD>(pid_value);
    const auto fail = [](std::string reason) {
        log_failure("JAVA_Jattch", reason);
        return ToolExecution{ToolStatus::Failed, std::move(reason), {}, false};
    };
    UniqueHandle target(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid));
    if (!target) return fail(std::format("Java target pid {} could not be opened: {}", pid,
        win32_failure(GetLastError())));
    const auto state = WaitForSingleObject(target.get(), 0);
    if (state != WAIT_TIMEOUT)
        return fail(state == WAIT_FAILED ? std::format("Java target pid {} could not be inspected: {}", pid,
            win32_failure(GetLastError())) : std::format("Java target pid {} has already exited", pid));
    FILETIME created{}, exited{}, kernel{}, user{};
    std::optional<UtcTime> process_created_at;
    if (GetProcessTimes(target.get(), &created, &exited, &kernel, &user))
        process_created_at = filetime_to_utc(created);
    else log_failure(std::format("reading Java target pid {} creation time", pid), win32_failure(GetLastError()));
    USHORT process_machine = IMAGE_FILE_MACHINE_UNKNOWN, native_machine = IMAGE_FILE_MACHINE_UNKNOWN;
    if (!IsWow64Process2(target.get(), &process_machine, &native_machine))
        return fail(std::format("Java target pid {} architecture could not be read: {}", pid,
            win32_failure(GetLastError())));
    if (native_machine != IMAGE_FILE_MACHINE_AMD64 ||
        (process_machine != IMAGE_FILE_MACHINE_UNKNOWN && process_machine != IMAGE_FILE_MACHINE_I386))
        return fail(std::format("Java target pid {} has unsupported machine types {:#x}/{:#x}",
            pid, process_machine, native_machine));
    const std::string helper = process_machine == IMAGE_FILE_MACHINE_I386 ?
        "redist/java/jattach-x86.exe" : "redist/java/jattach-x64.exe";
    const auto program = program_path().parent_path() / to_utf16(helper);
    std::error_code error;
    if (!std::filesystem::is_regular_file(program, error))
        return fail(error ? std::format("Java client {} could not be located: {}", helper,
            win32_failure(error.value())) : std::format("distribution is missing {}", helper));
    std::wstring command_line = quote_windows_argument(program.wstring()) + L" " +
        std::to_wstring(pid) + L" " + quote_windows_argument(to_utf16(command));
    for (const auto& argument : arguments) command_line += L" " + quote_windows_argument(to_utf16(argument));

    std::string output_path, error_path;
    UniqueHandle output, errors;
    std::optional<UtcTime> started_at, ended_at;
    std::optional<DWORD> exit_code;
    const auto receipt = [&] {
        const auto metadata = [&] {
            return std::string{"field\tvalue\n"} + tsv_row({"pid", std::to_string(pid)}) +
                tsv_row({"process_created_at", process_created_at ? format_time_precise(*process_created_at) : "-"}) +
                tsv_row({"started_at", started_at ? format_time_precise(*started_at) : "-"}) +
                tsv_row({"ended_at", ended_at ? format_time_precise(*ended_at) : "-"}) +
                tsv_row({"exit_code", exit_code ? std::to_string(*exit_code) : "-"});
        };
        const auto reserved = fence_host_text(fence_host_text(metadata())).size() +
            output_path.size() + error_path.size() + 2048;
        const auto budget = reserved < kOutputPreviewBytes ? (kOutputPreviewBytes - reserved) / 2 : 0;
        Result<OutputPreview> out, err;
        if (!output_path.empty()) out = read_output_preview(output_path, budget);
        if (!error_path.empty()) err = read_output_preview(error_path, budget);
        Gap gap;
        gap.merge(out.gap);
        gap.merge(err.gap);
        const bool complete = (output_path.empty() || (out.data && out.data->complete)) &&
            (error_path.empty() || (err.data && err.data->complete));
        auto text = metadata();
        if (!output_path.empty() || !error_path.empty()) text += "\nstream\tpath\tpreview_bytes\ttotal_bytes\n";
        const auto append = [&](std::string_view label, const std::string& path, const Result<OutputPreview>& preview) {
            if (path.empty()) return;
            auto prefix = std::to_string(preview.data ? preview.data->prefix_bytes : 0);
            if (preview.data && preview.data->bytes && *preview.data->bytes > preview.data->prefix_bytes) prefix += " (prefix)";
            text += tsv_row({label, path, prefix,
                preview.data && preview.data->bytes ? std::to_string(*preview.data->bytes) : "-"});
        };
        append("stdout", output_path, out);
        append("stderr", error_path, err);
        if (!output_path.empty()) text += "stdout:\n" + fence_host_text(out.data ? out.data->text : std::string{});
        if (!error_path.empty()) text += "stderr:\n" + fence_host_text(err.data ? err.data->text : std::string{});
        return std::tuple{std::move(text), std::move(gap), complete};
    };
    const auto failed_output = [&](std::string reason) {
        output.reset();
        errors.reset();
        auto [text, gap, complete] = receipt();
        (void)complete;
        if (!gap.empty()) reason += '\n' + gap_details(gap);
        return ToolExecution{ToolStatus::Failed, std::move(reason) + '\n' + text, {}, false};
    };
    std::filesystem::create_directories("artifacts", error);
    if (error) return fail(std::format("Java client output directory could not be created: {}",
        win32_failure(error.value())));
    for (;;) {
        const auto stem = std::format("artifacts/java_{}_{}", invocation.task.info.task_id,
            next_java_call_id.fetch_add(1));
        const auto create_output = [](const std::string& path, UniqueHandle& handle, std::string& acquired) {
            HANDLE raw = CreateFileW(to_utf16(path).c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (raw == INVALID_HANDLE_VALUE) return GetLastError();
            handle.reset(raw);
            acquired = path;
            return DWORD{ERROR_SUCCESS};
        };
        auto code = create_output(stem + ".out", output, output_path);
        if (code == ERROR_FILE_EXISTS || code == ERROR_ALREADY_EXISTS) continue;
        if (code != ERROR_SUCCESS) {
            const auto reason = std::format("Java stdout could not be created: {}", win32_failure(code));
            log_failure("JAVA_Jattch output", reason);
            return failed_output(reason);
        }
        code = create_output(stem + ".err", errors, error_path);
        if (code == ERROR_FILE_EXISTS || code == ERROR_ALREADY_EXISTS) {
            output.reset();
            if (!DeleteFileW(to_utf16(output_path).c_str())) {
                const auto reason = std::format("Unused Java stdout {} could not be removed: {}",
                    output_path, win32_failure(GetLastError()));
                log_failure("JAVA_Jattch output", reason);
                return failed_output(reason);
            }
            output_path.clear();
            continue;
        }
        if (code != ERROR_SUCCESS) {
            const auto reason = std::format("Java stderr could not be created: {}", win32_failure(code));
            log_failure("JAVA_Jattch output", reason);
            return failed_output(reason);
        }
        break;
    }
    started_at = now_utc();
    auto child = start_harness_child(std::move(command_line), output.get(), errors.get(),
        {invocation.task.interrupt_event, invocation.task.cancel_event});
    output.reset();
    errors.reset();
    if (!child.data) {
        ended_at = now_utc();
        return failed_output(gap_details(child.gap));
    }
    const auto ending = wait_harness_child(*child.data, static_cast<std::uint32_t>(timeout_value));
    ended_at = now_utc();
    exit_code = ending.exit_code;
    auto [content, gap, complete] = receipt();
    content += "Attach may create a temporary native thread and executable allocation in the target JVM; "
        "correlate these with this invocation rather than excluding the entire JVM.\n";
    if (ending.end != HarnessChildEnd::Exited) {
        std::string details = ending.end == HarnessChildEnd::TimedOut ?
            std::format("Java client timed out after {} seconds and its process tree was terminated.", timeout_value) :
            "Java client was interrupted or cancelled and its process tree was terminated.";
        details += " The target JVM was not terminated; a submitted operation and target-side temporary "
            "resources may remain active. Its completion or rollback is not confirmed.";
        if (!gap.empty()) details += '\n' + gap_details(gap);
        return {ToolStatus::Limited, std::move(details), std::move(content), false};
    }
    if (!exit_code)
        return {ToolStatus::Limited, "Java client exit code was not obtained.", std::move(content), false};
    // Failed receipts omit content at the agent boundary, so diagnostic output
    // and artifact identities must travel in details for a nonzero client exit.
    if (exit_code != 0) {
        std::string details = std::format("Java client exited with code {}.\n", *exit_code);
        if (!gap.empty()) details += gap_details(gap) + '\n';
        return {ToolStatus::Failed, std::move(details) + content, {}, false};
    }
    return {complete ? ToolStatus::Ok : ToolStatus::Limited, complete ? std::string{} : gap_details(gap), std::move(content), false};
}

// 中文审计译文：JAVA_Jattch
// 通过随包的原生 jattach 客户端向本地 HotSpot JVM 发送 Attach 命令。
// 取得 Java 线程栈、JVM 属性及目标支持的其它诊断信息。命令也可能改变 JVM 状态或加载 agent。
// 不要求已安装 JDK 工具。
// pid：一个正在运行的 JVM 的 PID，必须为正数且可用有符号 32 位整数表示。
// command：顶层 jattach 命令，而非 jcmd 内部的诊断命令。
// 使用 jcmd 配合 args=["help"] 发现目标 JVM 支持的诊断命令。
// load 和 setflag 会改变目标；其它操作也可能影响目标。
// args：顶层命令之后的参数。对于 jcmd，恰好提供一个非空的单行诊断命令，
// 如 ["Thread.print -l"]，并保留 JVM 命令解析器要求的引号。其它命令最多接受三个参数字符串。
// 每个参数必须不超过 1023 个 UTF-8 字节，且能以 Windows 本机代码页无损编码为不超过 1023 字节，
// 并且不得含有 NUL。让目标 JVM 写文件的命令必须使用绝对输出路径；优先使用本次运行的 artifacts 或 dumps 目录。
// timeout_seconds：客户端执行时限，单位秒，必须为正数。
// 结束客户端不能确认已提交给目标 JVM 的操作已停止或回滚。
const Tool java_jattach_tool{"JAVA_Jattch",
    "Send an Attach command to a local HotSpot JVM through the bundled native jattach client. Retrieve Java thread stacks, JVM properties and other diagnostics supported by the target. Commands can also change JVM state or load agents. No installed JDK tools are required.",
    R"({"type":"object","properties":{"pid":{"type":"integer","description":"PID of one running JVM. Obtain it from process__query. Must be positive and fit a signed 32-bit integer; process names and PID 0 are not accepted."},"command":{"type":"string","enum":["jcmd","threaddump","properties","agentProperties","datadump","dumpheap","inspectheap","setflag","printflag","load"],"description":"Top-level jattach command, not the diagnostic command inside jcmd. Use jcmd with args=[\"help\"] to discover diagnostics supported by the target JVM. load and setflag change the target; other operations can also affect it."},"args":{"type":"array","items":{"type":"string"},"default":[],"description":"Arguments following the top-level command. For jcmd, provide exactly one nonempty single-line diagnostic command, such as [\"Thread.print -l\"], retaining any quotes required by the JVM command parser. Other commands accept at most three argument strings. Each argument must fit 1023 UTF-8 bytes, encode losslessly in the Windows native code page within 1023 bytes, and contain no NUL. Commands that write files in the target JVM must use absolute output paths; prefer this run's artifacts or dumps directory."},"timeout_seconds":{"type":"integer","default":60,"description":"Positive client execution time limit in seconds. Ending the client does not confirm that an operation already submitted to the target JVM has stopped or rolled back."}},"required":["pid","command"],"additionalProperties":false})",
    &run_java_jattach};

} // namespace investigator
