#include "tools/tools.h"
#include "tools/overview.h"
#include "store.h"

#include "tools/agent.h"
#include "tools/registry.h"
#include "tools/file.h"
#include "tools/script.h"
#include "tools/process.h"
#include "tools/log.h"
#include "tools/command.h"
#include "tools/autoruns.h"
#include "tools/java.h"
#include "tools/safe360.h"
#include <agent.h>
#include "runtime/exec.h"
#include "win32_internal.h"

#include <array>
#include <filesystem>
#include <fstream>
#include <format>
#include <limits>
#include <stdexcept>
#include <vector>

namespace investigator {
namespace {

void validate(nlohmann::json& value, const nlohmann::json& schema,
              std::string_view path, std::vector<std::string>& errors) {
    const auto type = schema.value("type", std::string{});
    const bool valid = type == "object" ? value.is_object() :
        type == "array" ? value.is_array() :
        type == "string" ? value.is_string() :
        type == "integer" ? (value.is_number_unsigned() ||
            (value.is_number_integer() && value.get<std::int64_t>() >= 0)) :
        type == "number" ? value.is_number() :
        type == "boolean" ? value.is_boolean() :
        type == "null" ? value.is_null() : true;
    if (!valid) {
        errors.push_back(std::format("{}: expected {}", path,
            type == "integer" ? "nonnegative integer" : type));
        return;
    }
    if (schema.contains("enum") && value.is_primitive()) {
        bool found = false;
        for (const auto& choice : schema["enum"]) if (choice == value) found = true;
        if (!found) errors.push_back(std::format("{}: value is outside the allowed choices", path));
    }
    if (value.is_array() && schema.contains("items")) {
        for (std::size_t i = 0; i < value.size(); ++i)
            validate(value[i], schema["items"], std::format("{}[{}]", path, i), errors);
    }
    if (!value.is_object()) return;
    const auto properties = schema.value("properties", nlohmann::json::object());
    const auto required = schema.value("required", nlohmann::json::array());
    for (const auto& field : required) if (field.is_string() && !value.contains(field.get<std::string>()))
        errors.push_back(std::format("{}.{}: required", path, field.get<std::string>()));
    for (auto it = properties.begin(); it != properties.end(); ++it)
        if (!value.contains(it.key()) && it.value().contains("default")) value[it.key()] = it.value()["default"];
    for (auto it = value.begin(); it != value.end(); ++it) {
        if (!properties.contains(it.key())) {
            if (schema.value("additionalProperties", true) == false)
                errors.push_back(std::format("{}.{}: unknown field", path, it.key()));
        } else validate(it.value(), properties[it.key()], std::format("{}.{}", path, it.key()), errors);
    }
}

} // namespace

std::span<const Tool* const> all_tools() {
    static const auto registered = [] {
        const auto entries = std::to_array<const Tool*>({
        &agent_submit_task_tool, &agent_wait_task_tool, &agent_submit_report_tool, &agent_ask_user_tool,
        &agent_submit_disposal_plan_tool, &agent_update_disposal_step_tool,
        &registry_query_tool, &registry_search_tool,
        &file_search_tool, &file_read_tool, &file_signature_tool, &file_preview_tool,
        &script_run_tool,
        &process_query_tool, &process_dump_tool, &log_query_tool,
        &command_query_tool, &autoruns_query_tool, &java_jattach_tool, &safe360_query_tool,
        });
        for (std::size_t i = 0; i < entries.size(); ++i)
            for (std::size_t j = 0; j < i; ++j)
                if (entries[i]->name == entries[j]->name)
                    throw std::logic_error(std::format("duplicate tool name: {}", entries[i]->name));
        return entries;
    }();
    return registered;
}

std::span<const Tool* const> available_tools() {
    static const auto available = [] {
        std::vector<const Tool*> entries;
        for (const auto* tool : all_tools())
            if (tool != &safe360_query_tool || safe360_enabled()) entries.push_back(tool);
        return entries;
    }();
    return available;
}

const Tool* find_tool(std::string_view name) {
    for (const auto* tool : available_tools()) if (tool->name == name) return tool;
    return nullptr;
}

nlohmann::json tool_parameters_schema(const Tool& tool) {
    return nlohmann::json::parse(tool.parameters_schema_json);
}

std::expected<ToolArguments, std::string> parse_tool_arguments(const Tool& tool, std::string_view arguments_json) {
    try {
        auto arguments = nlohmann::json::parse(arguments_json);
        const auto schema = tool_parameters_schema(tool);
        std::vector<std::string> errors;
        validate(arguments, schema, "$", errors);
        if (!errors.empty()) {
            std::string message = "invalid arguments: ";
            for (std::size_t i = 0; i < errors.size(); ++i) {
                if (i) message += "; ";
                message += errors[i];
            }
            return std::unexpected(std::move(message));
        }
        return arguments;
    } catch (const std::exception& error) {
        return std::unexpected(std::format("invalid arguments: $: {}", to_valid_utf8(error.what())));
    }
}

std::uint32_t uint32_argument(const ToolArguments& arguments, std::string_view name,
                             std::optional<std::uint32_t> fallback) {
    const auto value = fallback ? arguments.value(std::string(name), std::uint64_t{*fallback}) :
        arguments.at(std::string(name)).get<std::uint64_t>();
    if (value > std::numeric_limits<std::uint32_t>::max())
        throw std::invalid_argument(std::format("invalid arguments: {}: expected a nonnegative 32-bit integer", name));
    return static_cast<std::uint32_t>(value);
}

Result<OutputPreview> read_output_preview(std::string_view path, std::size_t byte_limit) {
    byte_limit = std::min(byte_limit, kOutputPreviewBytes);
    Result<OutputPreview> result;
    HANDLE raw = CreateFileW(to_utf16(path).c_str(), GENERIC_READ, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        const auto failure = win32_failure(GetLastError());
        log_failure(std::format("opening output {}", path), failure);
        result.gap.insert(std::format("Output {} could not be opened.", path));
        return result;
    }
    UniqueHandle file(raw);
    auto& preview = result.data.emplace();
    LARGE_INTEGER size{};
    if (GetFileSizeEx(file.get(), &size)) preview.bytes = static_cast<std::uint64_t>(size.QuadPart);
    else {
        const auto failure = win32_failure(GetLastError());
        log_failure(std::format("sizing output {}", path), failure);
    }
    // Read ahead by at most one UTF-8 character so a budget boundary can be
    // rounded down without mistaking an incomplete buffer suffix for source bytes.
    std::vector<char> buffer(byte_limit + 3);
    DWORD read = 0;
    const BOOL read_succeeded = ReadFile(file.get(), buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr);
    if (!read_succeeded) {
        const auto failure = win32_failure(GetLastError());
        log_failure(std::format("reading output {}", path), failure);
        result.gap.insert(std::format("Output {} could not be read.", path));
    }
    const std::string_view bytes(buffer.data(), read);
    std::size_t low = 0, high = std::min<std::size_t>(read, byte_limit);
    while (low < high) {
        const auto middle = low + (high - low + 1) / 2;
        const auto prefix = utf8_prefix_size(bytes, middle);
        if (fence_host_text(fence_host_text(to_valid_utf8(bytes.substr(0, prefix)))).size() <= byte_limit)
            low = middle;
        else high = middle - 1;
    }
    preview.prefix_bytes = utf8_prefix_size(bytes, low);
    preview.text = to_valid_utf8(bytes.substr(0, preview.prefix_bytes));
    preview.complete = read_succeeded != FALSE;
    if (read_succeeded && preview.bytes && read < std::min<std::uint64_t>(*preview.bytes, byte_limit)) {
        log_failure(std::format("reading output {}", path),
            std::format("expected {} preview bytes, read {}", std::min<std::uint64_t>(*preview.bytes, byte_limit), read));
        result.gap.insert(std::format("Output {} was only partially read.", path));
        preview.complete = false;
    }
    return result;
}

TextPageWindow take_text_page(std::span<const TextPageItem> items, TextPagePosition& position,
    std::size_t item_limit, std::size_t byte_limit) {
    TextPageWindow window;
    std::string payload, previous_context;
    std::size_t completed = 0;
    while (position.item < items.size()) {
        const auto& item = items[position.item];
        if (item.counts_toward_limit && completed >= item_limit) break;
        const auto context = payload.empty() || previous_context != item.context ? item.context : std::string{};
        const auto tail = std::string_view(item.text).substr(position.byte_offset);
        if (!position.byte_offset && fence_host_text(payload + context + std::string(tail)).size() <= byte_limit) {
            payload += context;
            payload += tail;
            previous_context = item.context;
            ++position.item;
            completed += item.counts_toward_limit ? 1u : 0u;
            continue;
        }
        if (!payload.empty()) break;
        const auto notice = std::format("# text_fragment: item={} byte_offset={} total_bytes={} complete=false\n",
            position.item, position.byte_offset, item.text.size());
        const auto context_block = context.empty() ? std::string{} :
            "# fragment_context:\n" + fence_host_text(context);
        const auto overhead = context_block.size() + notice.size();
        const auto available = byte_limit > overhead ? byte_limit - overhead : 0;
        std::size_t low = 0, high = tail.size();
        while (low < high) {
            const auto middle = low + (high - low + 1) / 2;
            const auto bytes = utf8_prefix_size(tail, middle);
            if (fence_host_text(tail.substr(0, bytes)).size() <= available) low = middle;
            else high = middle - 1;
        }
        const auto bytes = utf8_prefix_size(tail, low);
        if (!bytes && !tail.empty()) throw std::length_error("Query window cannot contain its context and one UTF-8 character.");
        const auto final_notice = std::format("# text_fragment: item={} byte_offset={} total_bytes={} complete={}\n",
            position.item, position.byte_offset, item.text.size(),
            position.byte_offset + bytes == item.text.size() ? "true" : "false");
        window.content = context_block + final_notice + fence_host_text(tail.substr(0, bytes));
        position.byte_offset += bytes;
        if (position.byte_offset == item.text.size()) {
            position.byte_offset = 0;
            ++position.item;
        }
        break;
    }
    if (window.content.empty() && !payload.empty()) window.content = fence_host_text(payload);
    window.has_more = position.item < items.size();
    return window;
}

bool append_query_overview(std::string& text, std::string_view addition, std::size_t reserved_bytes) {
    if (reserved_bytes > kQueryOverviewBytes) return false;
    auto candidate = text + std::string(addition);
    if (fence_host_text(candidate).size() > kQueryOverviewBytes - reserved_bytes) return false;
    text = std::move(candidate);
    return true;
}

bool text_page_overflows(std::span<const TextPageItem> items, std::size_t item_limit,
    std::size_t byte_limit) {
    TextPagePosition position;
    return take_text_page(items, position, item_limit, byte_limit).has_more;
}

std::string gap_details(const Gap& gap) {
    std::string details;
    for (const auto& item : gap) {
        if (!details.empty()) details += '\n';
        details += item;
    }
    return details;
}

namespace {
std::string query_details(const Gap& gap, std::size_t byte_limit) {
    constexpr std::string_view remainder = "Further requested facts were not obtained.";
    std::string details;
    bool omitted = false;
    for (const auto& item : gap) {
        auto candidate = details;
        if (!candidate.empty()) candidate += '\n';
        candidate += item;
        if (fence_host_text(candidate + '\n' + std::string(remainder)).size() > byte_limit) {
            omitted = true;
            continue;
        }
        details = std::move(candidate);
    }
    if (omitted) {
        if (!details.empty()) details += '\n';
        details += remainder;
    }
    return details;
}
}

// The handler decides completeness from typed source outcomes. Formatting must
// not turn an auxiliary diagnostic or normal pagination into a different status.
ToolExecution tool_result(ToolStatus status, const Gap& limitations, std::string content, bool continuation) {
    auto details = status == ToolStatus::Ok || (status != ToolStatus::Failed && continuation) ?
        std::string{} : query_details(limitations, 1536);
    if (status == ToolStatus::Failed) {
        if (details.empty()) details = "Requested source facts were not obtained.";
        content.clear();
    }
    return {status, std::move(details), std::move(content), false};
}

ToolExecution run_external_tool(Task& task, std::string_view path, std::string_view executable,
                                std::uint32_t timeout_seconds) {
    const auto program = program_path().parent_path() / to_utf16(executable);
    std::error_code error;
    if (!std::filesystem::exists(program, error))
        return {ToolStatus::Failed, std::format("distribution is missing {}", executable), {}, false};
    auto run = run_harness_child(quote_windows_argument(program.wstring()) + L" " +
        quote_windows_argument(to_utf16(path_from_display(path))), timeout_seconds,
        {task.interrupt_event, task.cancel_event});
    if (!run.data) return {ToolStatus::Failed, gap_details(run.gap), {}, false};
    bool output_archived = true;
    Gap archive_loss;
    const auto archive_details = [&] {
        auto text = gap_details(archive_loss);
        if (!text.empty()) text += '\n';
        return text;
    };
    // Bound each stream, including the extra data fence used for failure/details receipts.
    const auto preview = [&](std::string_view label, const std::string& raw) {
        const auto text = to_valid_utf8(raw);
        const auto budget = (kOutputPreviewBytes - 4096) / 2;
        std::size_t low = 0, high = text.size();
        while (low < high) {
            const auto middle = low + (high - low + 1) / 2;
            const auto bytes = utf8_prefix_size(text, middle);
            const auto sample = std::string_view(text).substr(0, bytes);
            if (fence_host_text(fence_host_text(sample)).size() <= budget) low = middle;
            else high = middle - 1;
        }
        const auto bytes = utf8_prefix_size(text, low);
        std::string path;
        if (bytes < text.size()) {
            static std::atomic<std::uint64_t> number{1};
            path = std::format("artifacts/external_{}_{}_{}.txt", task.info.task_id,
                number.fetch_add(1), label);
            const auto failed_archive = [&](std::string_view reason) {
                log_failure("saving external " + std::string(label) + " output " + path, reason);
                output_archived = false;
                archive_loss.insert("Full " + std::string(label) + " output was not saved; the displayed prefix was retained.");
                path.clear();
            };
            std::error_code archive_error;
            std::filesystem::create_directories("artifacts", archive_error);
            if (archive_error) failed_archive(archive_error.message());
            else {
                std::ofstream file(path, std::ios::binary);
                file.write(raw.data(), static_cast<std::streamsize>(raw.size()));
                file.close();
                if (!file) failed_archive("The output file could not be completely written and closed.");
            }
        }
        const auto prefix = std::to_string(bytes) + (bytes < text.size() ? " (prefix)" : "");
        return fence_host_text("stream\tfull_output\tpreview_utf8_bytes\ttotal_bytes\n" +
            tsv_row({label, path, prefix, std::to_string(raw.size())})) +
            fence_host_text(std::string_view(text).substr(0, bytes));
    };
    const auto error_output = run.data->stderr_bytes.empty() ? std::string{} : preview("stderr", run.data->stderr_bytes);
    if (run.data->end != HarnessChildEnd::Exited) {
        const auto reason = run.data->end == HarnessChildEnd::TimedOut ?
            std::format("external program timed out after {} seconds; process tree terminated\n", timeout_seconds) :
            std::string{"external program interrupted or cancelled; process tree terminated\n"};
        return {ToolStatus::Failed, reason + archive_details() + error_output, {}, false};
    }
    if (!run.data->exit_code) {
        auto content = run.data->stdout_bytes.empty() ? std::string{} : preview("stdout", run.data->stdout_bytes);
        return {run.data->stdout_bytes.empty() ? ToolStatus::Failed : ToolStatus::Limited,
            "External program exit code was not obtained.\n" + archive_details() + error_output,
            std::move(content), false};
    }
    if (run.data->exit_code != 0)
        return {ToolStatus::Failed, archive_details() + (error_output.empty() ?
            "external program failed without standard error output" : error_output), {}, false};
    auto content = preview("stdout", run.data->stdout_bytes);
    const auto status = output_archived ? ToolStatus::Ok :
        run.data->stdout_bytes.empty() ? ToolStatus::Failed : ToolStatus::Limited;
    return {status, archive_details() + error_output,
        status == ToolStatus::Failed ? std::string{} : std::move(content), false};

}

} // namespace investigator
