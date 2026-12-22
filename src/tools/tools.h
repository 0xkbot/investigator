#pragma once

#include "common.h"

#include <nlohmann/json.hpp>

#include <expected>
#include <functional>
#include <map>
#include <span>

namespace investigator {

struct Task;
class LlmClient;
using ToolArguments = nlohmann::json;

struct ToolInvocation {
    Task& task;
    const ToolArguments& arguments; // Validated, default-filled input; borrowed until execute returns.
    std::shared_ptr<void>& page; // Null on the first call; the creating handler interprets continuation state.
    LlmClient& llm;
    std::string_view tool_call_id; // Borrowed until execute returns.
};

struct Tool {
    std::string_view name;
    std::string_view description;
    std::string_view parameters_schema_json;
    ToolExecution (*execute)(ToolInvocation&);
};

std::span<const Tool* const> all_tools();
// Fixed after product registration is initialized and before task threads start.
std::span<const Tool* const> available_tools();
const Tool* find_tool(std::string_view name);
nlohmann::json tool_parameters_schema(const Tool& tool);
std::expected<ToolArguments, std::string> parse_tool_arguments(const Tool& tool, std::string_view arguments_json);
std::uint32_t uint32_argument(const ToolArguments& arguments, std::string_view name,
                             std::optional<std::uint32_t> fallback = std::nullopt);

inline constexpr std::size_t kOutputPreviewBytes = 64 * 1024; // Query windows and external output previews.
inline constexpr std::uint32_t kPreviewTimeoutSeconds = 60;
inline constexpr std::size_t kQueryOverviewBytes = 8 * 1024;

struct OutputPreview {
    std::optional<std::uint64_t> bytes;
    std::size_t prefix_bytes = 0;
    bool complete = false; // The allocated prefix was read; not a claim that the whole file fits.
    std::string text; // Valid UTF-8 preview; bytes/prefix_bytes still refer to the source file.
};
Result<OutputPreview> read_output_preview(std::string_view path, std::size_t byte_limit);

struct TextPageItem {
    std::string context, text; // Context is re-emitted at a new window or section, outside fragment bytes.
    bool counts_toward_limit = true; // Metadata consumes bytes but not the logical fact limit.
};
struct TextPagePosition { std::size_t item = 0, byte_offset = 0; };
struct TextPageWindow {
    std::string content;
    bool has_more = false;
};
bool append_query_overview(std::string& text, std::string_view addition, std::size_t reserved_bytes = 0);
bool text_page_overflows(std::span<const TextPageItem> items, std::size_t item_limit,
    std::size_t byte_limit = kOutputPreviewBytes - 2048);

TextPageWindow take_text_page(std::span<const TextPageItem> items, TextPagePosition& position,
    std::size_t item_limit, std::size_t byte_limit = kOutputPreviewBytes - 2048);

std::string gap_details(const Gap& gap);
// The caller selects limitations relevant to the requested facts, before formatting.
ToolExecution tool_result(ToolStatus status, const Gap& limitations, std::string content, bool continuation = false);
ToolExecution run_external_tool(Task& task, std::string_view path, std::string_view executable,
                                std::uint32_t timeout_seconds);

} // namespace investigator
