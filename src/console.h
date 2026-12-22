#pragma once

#include "common.h"

namespace investigator {
struct Task;

enum class DisplayKind {
    TaskCreated, TaskEnded, AssistantText, AssistantChunk, AssistantEnd, ToolStart, ToolDone, Progress,
    ChildTask, Notice, Approval, Error, Reasoning, UserMessage, ToolCallPreview, TaskBackground, Question, Plan
};
struct DisplayEvent {
    DisplayKind kind;
    TaskId task_id; // 0 for a global event; payload fields are selected by kind.
    std::string text;
    std::optional<ToolExecution> tool_result; // Required for ToolDone, including its authoritative status.
    std::string approval_reason;
    std::optional<TaskStatus> task_status; // Required for TaskEnded; text is display-only.
    std::string host_summary;             // TaskBackground preview; text holds the full background.
    std::string approval_risk;            // Approval risk assessment or failure explanation.
    std::string tool_reason;              // ToolStart/ToolDone original script reason; empty otherwise.
};

// Startup/shutdown on the main thread; stop only after task threads have exited.
bool start_console();
void stop_console();
// Any thread may enqueue owned data; only the UI thread renders and writes to the terminal.
void post_display(DisplayEvent event);
// Task-thread blocking wait. true/false are explicit decisions; nullopt means stopped.
std::optional<bool> request_script_approval(Task& task, std::string_view script_path,
                             std::string_view content, std::string_view reason,
                             std::string_view risk_assessment = {});

} // namespace investigator
