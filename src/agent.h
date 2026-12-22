#pragma once

#include "common.h"
#include "llm.h"
#include "tools/tools.h"

#include <condition_variable>
#include <map>
#include <expected>
#include <nlohmann/json.hpp>

namespace investigator {

struct UserQuestionOption {
    std::string label;
    std::string description;
};

struct UserQuestion {
    std::string tool_call_id;
    std::string question;
    std::string context;
    std::vector<UserQuestionOption> options;
};

struct UserAnswer {
    std::optional<std::uint32_t> option; // Zero-based; absent for an independent free-form reply.
    std::string text;
    UtcTime accepted_at{}; // Set by post_user_answer, including an explicit defer (no option or text).
};

enum class DisposalStepStatus { Pending, Running, Partial, Completed, Blocked, Skipped };
struct DisposalStep {
    std::string id;                     // 稳定且非空的步骤编号；修改方案保留已有进度、结果或证据的步骤编号
    std::string action;                 // 中文：对象、依据、动作、前置条件与顺序、影响、验证方法及允许的失败处理
    DisposalStepStatus status = DisposalStepStatus::Pending;
    std::string result;                 // 尚无业务结果时为空；更新时保存完整当前结果，保留实际变更并纠正旧结论
    std::vector<std::string> evidence;   // 脚本源文件、输出或其它实际证据引用，追加并去重
    bool operator==(const DisposalStep&) const = default;
};
struct DisposalPlan {
    std::string summary;                // 中文总体目标与约束
    std::vector<DisposalStep> steps;     // 分析员批准的执行顺序
    bool operator==(const DisposalPlan&) const = default;
};
struct DisposalScriptContext {
    std::optional<DisposalPlan> approved_plan;
    bool paused = false;
    bool operator==(const DisposalScriptContext&) const = default;
};
struct DisposalProposal {
    std::string tool_call_id;           // 实际提交调用 ID，用于匹配界面展示与批准；不是方案版本
    DisposalPlan plan;                  // 一份完整待审内容，不进入模型 footer
    std::string reason;                 // 提交或修订依据，操作约束写入 plan
    bool operator==(const DisposalProposal&) const = default;
};

struct TaskInfo {
    TaskId task_id;
    std::optional<TaskId> parent_task_id;
    TaskPhase phase;
    std::string task_description;
    TaskStatus status;
    std::optional<std::string> report;
    std::optional<std::string> end_reason;
    UtcTime started_at;
    std::optional<UtcTime> ended_at;
    std::optional<UserQuestion> question;
    std::optional<DisposalProposal> proposed_plan;
};

struct PendingUserMessage {
    UtcTime accepted_at;
    std::string content;
};

struct Task;
class ReactAgent {
public:
    // Borrows the stable map node for the whole task-thread lifetime.
    explicit ReactAgent(Task& task);
    void run_agent(std::string first_turn);
private:
    Task& task_;
    LlmClient client_;
};

struct Task {
    explicit Task(TaskInfo initial);
    ~Task();
    Task(const Task&) = delete;
    Task& operator=(const Task&) = delete;
    void run(std::function<std::string(TaskId)> first_turn_builder);

    TaskInfo info; // Shared authority, protected by g_agent.mutex; terminal status is not thread exit.
    std::vector<TaskId> pending_child_outcomes; // Direct-child notifications, consumed under g_agent.mutex.
    std::vector<PendingUserMessage> pending_user_messages; // Accepted input, owned here until the task takes it.
    std::optional<UserAnswer> question_answer; // Protected by g_agent.mutex; consumed by the task thread.
    bool enter_disposal = false; // Latest investigation-root report decision; report writes and proposal reads under g_agent.mutex. Not approval.
    bool plan_approval_pending = false; // Wakes a disposal root after approval; protected by g_agent.mutex.
    std::map<std::string, std::shared_ptr<void>> pages; // Task-thread only; handlers own normalized-query continuation data.
    HANDLE interrupt_event = nullptr; // Owned manual-reset event; reset when entering ordinary message wait.
    HANDLE cancel_event = nullptr; // Owned manual-reset event; remains set after cancellation.
    std::thread thread;
    ReactAgent react_agent;
};

struct AgentState {
    std::mutex mutex; // Shared task/plan data; release before waits, file I/O or UI delivery.
    std::mutex task_graph_mutex; // Serializes snapshot + write; never acquire while holding mutex.
    std::condition_variable message_ready;
    std::map<TaskId, Task> tasks; // Stable nodes; destroy only after all workers exit and the UI stops.
    TaskId next_task_id = 1;
    std::atomic<TaskId> front_task_id = 0;
    std::optional<DisposalPlan> disposal_plan;
    bool disposal_paused = false;
    bool cancel_requested = false;
};
extern AgentState g_agent;

TaskId submit_root_task(TaskPhase phase, std::string task_description,
                        std::function<std::string(TaskId)> first_turn_builder);
TaskId submit_child_task(TaskId parent_task_id, std::string task_description,
                         std::function<std::string(TaskId)> first_turn_builder);
std::optional<TaskInfo> get_task(TaskId task_id);
std::vector<TaskInfo> list_tasks();
// Waits for actual thread exit; waiter borrows stop events, interruption returns nullopt.
std::optional<TaskInfo> wait_task_outcome(TaskId task_id, const Task* waiter = nullptr);
bool wait_child_tasks(TaskId task_id, bool interruptible);
// Consumes notifications, leaving each child's final TaskInfo/report available for later reads.
std::vector<TaskInfo> take_child_outcomes(TaskId task_id,
    std::optional<TaskId> child_task_id = std::nullopt);
// True only when this call changes the task to completed.
bool complete_task(TaskId task_id);
// Human completion of the foreground root's submitted report; never approves a pending plan.
// Requires awaiting_user with no question, queued input/outcomes, active children or stop request.
bool finish_review(TaskId task_id);
void fail_task(TaskId task_id, std::string end_reason);
void cancel_task(TaskId task_id, std::string end_reason);
void cancel_run();
bool post_user_message(TaskId task_id, std::string message);
std::vector<PendingUserMessage> take_user_messages(TaskId task_id);
std::vector<PendingUserMessage> wait_user_messages(TaskId task_id,
    std::optional<std::string_view> interrupted_tool_call_id = std::nullopt);
// Called on the task thread; registers, records and cleans up the question without consuming chat messages.
std::optional<UserAnswer> ask_user_question(Task& task, UserQuestion question);
// Accepts only the first answer matching the current question; does not record or deliver chat messages.
bool post_user_answer(TaskId task_id, std::string_view tool_call_id, UserAnswer answer);
void interrupt_task(TaskId task_id);
void write_task_graph();
void to_json(nlohmann::json& json, const DisposalStep& step);
void to_json(nlohmann::json& json, const DisposalPlan& plan);
std::optional<DisposalPlan> get_disposal_plan();
bool disposal_actions_paused();
std::string render_agent_footer(TaskId task_id);
bool approve_disposal_plan(TaskId task_id, const DisposalProposal& displayed);
// Atomically copies the plan, progress and pause state for script review and execution checks.
DisposalScriptContext get_disposal_script_context();

// Generic child background builder; root-only initial material is assembled separately.
std::string build_task_first_turn(TaskId task_id);
void run_investigation();


} // namespace investigator
