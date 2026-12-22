#pragma once

#include "common.h"

#include <expected>
#include <span>
#include <variant>
#include <winhttp.h>

namespace investigator {

struct ToolCall {
    std::string tool_call_id;
    std::string name;
    std::string arguments_json; // Provider's original text; validation belongs to the tool boundary.
};
struct SystemTurn { std::string content; };
struct UserTurn { std::string content; };
struct AssistantTurn {
    std::string content;
    std::optional<std::string> reasoning; // Absent for missing, null or empty provider reasoning.
    std::vector<ToolCall> tool_calls;
};
struct ToolTurn {
    std::string content;
    std::string tool_call_id;
};
struct HistoryTurn { std::string cumulative_summary; };
using TranscriptTurn = std::variant<SystemTurn, UserTurn, AssistantTurn, ToolTurn, HistoryTurn>;

struct Completion {
    int llm_call_number; // Per-task actual HTTP request number, including summaries and risk checks.
    AssistantTurn reply;
    std::string finish_reason;
    std::uint64_t input_tokens;
};

enum class LlmFailureKind { Retryable, Terminal, ContextLengthExceeded };
struct LlmFailure {
    LlmFailureKind kind;
    std::string reason; // Credential-safe diagnostic; control flow uses kind, never this text.
};

// One task thread owns history, session and call numbering; no concurrent member calls.
class LlmClient {
public:
    // This client does not query task state; the caller renders the request footer.
    explicit LlmClient(TaskId task_id);
    ~LlmClient();
    LlmClient(const LlmClient&) = delete;
    LlmClient& operator=(const LlmClient&) = delete;

    // Takes ownership and records new system/user input; does not make a request.
    void add_message(TranscriptTurn message);
    // Synchronous and not interruptible. Appends only a complete successful reply;
    // footer is request-local and excluded from persistent history and compaction.
    std::expected<Completion, LlmFailure> complete(std::string_view footer = {});
    // One summary or script_risk request without history, tools, compaction,
    // retries or stream display. Records each valid reply once; returns failures unchanged.
    std::expected<Completion, LlmFailure> complete_once(std::string_view purpose,
        std::string_view instruction, std::string_view input);

private:
    // true: replacement committed; false: no smaller replacement; unexpected: failed, history intact.
    std::expected<bool, LlmFailure> compact(bool full);
    TaskId task_id_;
    HINTERNET session_ = nullptr;
    std::vector<TranscriptTurn> transcript_;
    int next_call_number_ = 1;
    std::optional<std::uint64_t> last_input_tokens_;
};

// Agent supplies actual receipts after executing a tool reply. No-tool and one-shot
// replies are recorded by LlmClient itself; callers must not record those twice.
void write_llm_response(TaskId task_id, const Completion& completion,
                        std::span<const ToolTurn> tool_results = {});


} // namespace investigator
