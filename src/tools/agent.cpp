#include "tools/agent.h"
#include "tools/overview.h"

#include <agent.h>
#include "config.h"
#include "console.h"
#include "store.h"

#include <format>

namespace investigator {
namespace {

bool stopped(const Task& task) {
    return WaitForSingleObject(task.cancel_event, 0) == WAIT_OBJECT_0 ||
        WaitForSingleObject(task.interrupt_event, 0) == WAIT_OBJECT_0;
}

// Reports and proposals share the child-result boundary. A positive investigation
// report keeps running so its proposal can follow without an analyst round trip.
ToolExecution submit_task_result(Task& task, std::optional<std::string> report,
    std::optional<DisposalProposal> proposal, std::optional<bool> enter_disposal = std::nullopt) {
    const auto id = task.info.task_id;
    if (report && report->find_first_not_of(" \t\r\n") == std::string::npos)
        return {ToolStatus::Failed, "report must be nonblank when supplied", {}, false};
    {
        std::lock_guard lock(g_agent.mutex);
        if (stopped(task) || task.info.status != TaskStatus::Running)
            return {ToolStatus::Failed, "task stopped during result submission", {}, false};
        if (proposal && task.info.phase == TaskPhase::Disposal) g_agent.disposal_paused = true;
    }
    if (!wait_child_tasks(id, true))
        return {ToolStatus::Failed, "task stopped while waiting for child results", {}, false};
    {
        std::lock_guard lock(g_agent.mutex);
        if (stopped(task) || task.info.status != TaskStatus::Running)
            return {ToolStatus::Failed, "task stopped during result submission", {}, false};
        // 中文审计译文：子任务结果已到达；再次提交结果前先阅读这些结果。
        if (!task.pending_child_outcomes.empty())
            return {ToolStatus::Failed, "child results arrived; read them before submitting the result again", {}, false};
        // 中文审计译文：分析员消息已到达；提交结果前先阅读这些消息。
        if (!task.pending_user_messages.empty())
            return {ToolStatus::Failed, "analyst messages arrived; read them before submitting the result", {}, false};
        if (proposal) {
            // 中文审计译文：调查提案须先通过 agent__submit_report 提交 enter_disposal=true 的报告；此处省略 report。
            if (task.info.phase == TaskPhase::Investigation && (report || !task.info.report || !task.enter_disposal))
                return {ToolStatus::Failed, "investigation proposals require a prior agent__submit_report with enter_disposal set to true; omit report here", {}, false};
            if (g_agent.disposal_plan) for (const auto& previous : g_agent.disposal_plan->steps) {
                auto next = std::ranges::find(proposal->plan.steps, previous.id, &DisposalStep::id);
                const bool recorded = previous.status != DisposalStepStatus::Pending ||
                    !previous.result.empty() || !previous.evidence.empty();
                if (next == proposal->plan.steps.end()) {
                    // 中文审计译文：提案须保留已有进度、结果或证据的步骤及其 ID。
                    if (recorded) return {ToolStatus::Failed, "keep steps with recorded progress, results or evidence and their IDs in the proposal", {}, false};
                    continue;
                }
                // 中文审计译文：已完成步骤须逐字保留当前 footer 中的获批动作；仅修订剩余步骤，
                // 或为额外工作使用新 ID。
                if (previous.status == DisposalStepStatus::Completed && previous.action != next->action)
                    return {ToolStatus::Failed, std::format("completed step {} must retain its approved action verbatim from the current footer; revise remaining steps only, or add a new ID for additional work", previous.id), {}, false};
                next->status = previous.status;
                next->result = previous.result;
                next->evidence = previous.evidence;
            }
            task.info.proposed_plan = *proposal;
        }
        if (report) task.info.report = *report;
        if (enter_disposal.has_value()) task.enter_disposal = *enter_disposal;
        if (!task.info.parent_task_id && !enter_disposal.value_or(false)) task.info.status = TaskStatus::AwaitingUser;
    }
    if (report) post_display({DisplayKind::AssistantText, id, *report});
    if (proposal) {
        append_task_record(id, "disposal_plan_proposed", {{"tool_call_id", proposal->tool_call_id},
            {"reason", proposal->reason}, {"plan", proposal->plan}});
        post_display({DisplayKind::Plan, id, proposal->tool_call_id});
    } else if (task.info.parent_task_id) {
        if (!complete_task(id))
            return {ToolStatus::Failed, "task stopped during report submission", {}, false};
        return {ToolStatus::Ok, {}, "status: completed\n", false};
    }
    write_task_graph();
    // 中文审计译文：报告已交付；继续通过 agent__submit_disposal_plan 提交方案供分析员审阅；处置尚未获批。
    if (enter_disposal.value_or(false))
        return {ToolStatus::Ok, {}, "report delivered; continue with agent__submit_disposal_plan for analyst review; disposal is not approved\n", false};
    // 中文审计译文：已交付；分析员的下一条消息是对此报告的回复。
    if (!proposal) return {ToolStatus::Ok, {}, "delivered: the analyst's next message is the reply\n", false};
    // 中文审计译文：investigation_only 时，提案已交付以供讨论；处置已被禁用，不能批准执行。
    // 否则：提案已交付，等待分析员讨论或通过界面明确批准；普通回复不批准方案。
    std::string content = g_config.investigation_only ?
        "proposal delivered for discussion; disposal is disabled by investigation_only and cannot be approved for execution\n" :
        "proposal delivered; waiting for analyst discussion or explicit interface approval; ordinary replies do not approve the plan\n";
    // 中文审计译文：后续分析员讨论会撤回此候选方案。处理反馈后，在准备好审阅时再次提交完整提案。
    // 未解决问题可以继续讨论；不要假定较早提交的方案仍可被批准。
    content += "Later analyst discussion withdraws this candidate. Address the feedback and, when ready for review, submit a complete proposal again. Unresolved points may continue to be discussed; do not assume this earlier submission remains approvable.\n";
    return {ToolStatus::Ok, {}, std::move(content), false};
}

} // namespace

ToolExecution ask_user(ToolInvocation& invocation) {
    UserQuestion question{std::string(invocation.tool_call_id),
        invocation.arguments.at("question").get<std::string>(),
        invocation.arguments.at("context").get<std::string>(), {}};
    const auto nonblank = [](const std::string& text) {
        return text.find_first_not_of(" \t\r\n") != std::string::npos;
    };
    if (!nonblank(question.question) || !nonblank(question.context))
        return {ToolStatus::Failed, "invalid arguments: question and context must be nonblank", {}, false};
    const auto& options = invocation.arguments.at("options");
    if (options.size() < 2 || options.size() > 4)
        return {ToolStatus::Failed, "invalid arguments: options must contain two to four choices", {}, false};
    for (const auto& option : options) {
        auto label = option.at("label").get<std::string>();
        auto description = option.at("description").get<std::string>();
        if (!nonblank(label) || !nonblank(description))
            return {ToolStatus::Failed, "invalid arguments: option labels and descriptions must be nonblank", {}, false};
        if (std::ranges::any_of(question.options, [&](const UserQuestionOption& previous) {
            return previous.label == label;
        })) return {ToolStatus::Failed, "invalid arguments: option labels must be distinct", {}, false};
        question.options.push_back({std::move(label), std::move(description)});
    }
    const auto answer = ask_user_question(invocation.task, question);
    if (!answer) return {ToolStatus::Failed, "task stopped while waiting for the analyst's answer", {}, false};
    // 中文审计译文：answer_kind: deferred 表示分析员暂缓了此决定。
    // 不要实施依赖此决定的动作，也不要重复同一问题。
    if (!answer->option && answer->text.empty())
        return {ToolStatus::Ok, {}, "answer_kind: deferred\nThe analyst deferred this decision. Do not take actions that depend on it or repeat the same question.\n", false};
    std::string content;
    if (answer->option)
        content = "selected_option:\n" + fence_host_text(question.options[*answer->option].label);
    content += "reply:\n" + fence_host_text(answer->text) + "answer_kind: answered\n";
    return {ToolStatus::Ok, {}, std::move(content), false};
}

ToolExecution submit_task(ToolInvocation& invocation) {
    const auto description = invocation.arguments.at("task_description").get<std::string>();
    const auto id = submit_child_task(invocation.task.info.task_id, description, build_task_first_turn);
    if (!id) return {ToolStatus::Failed, "child task could not be created", {}, false};
    return {ToolStatus::Ok, {}, std::format("task_id: {}\n", id), false};
}

ToolExecution wait_task(ToolInvocation& invocation) {
    const auto id = uint32_argument(invocation.arguments, "task_id");
    const auto target = get_task(id);
    if (!target || target->parent_task_id != invocation.task.info.task_id)
        return {ToolStatus::Failed,
            std::format("task {} is not a direct child task of this task", id), {}, false};
    auto finished = wait_task_outcome(id, &invocation.task);
    if (!finished) return {ToolStatus::Failed, "task stopped while waiting for child task", {}, false};
    // This explicit wait delivers the outcome now; consume its queued
    // notification so the same child report is not injected a second time.
    (void)take_child_outcomes(invocation.task.info.task_id, id);
    std::string content = std::format("task {}: {}\n", id,
        finished->status == TaskStatus::Completed ? "completed" :
        finished->status == TaskStatus::Failed ? "failed" : "cancel");
    if (finished->report) content += "report:\n" + fence_host_text(*finished->report);
    if (finished->end_reason) content += "reason: " + *finished->end_reason + '\n';
    return {ToolStatus::Ok, {}, std::move(content), false};
}

ToolExecution submit_report(ToolInvocation& invocation) {
    const bool investigation_root = invocation.task.info.phase == TaskPhase::Investigation && !invocation.task.info.parent_task_id;
    const bool has_decision = invocation.arguments.contains("enter_disposal");
    if (investigation_root && !has_decision)
        return {ToolStatus::Failed, "enter_disposal is required for the investigation root", {}, false};
    if (!investigation_root && has_decision)
        return {ToolStatus::Failed, "enter_disposal applies only to the investigation root; omit it", {}, false};
    const auto enter_disposal = has_decision ?
        std::optional(invocation.arguments.at("enter_disposal").get<bool>()) : std::nullopt;
    return submit_task_result(invocation.task, invocation.arguments.at("report").get<std::string>(), std::nullopt, enter_disposal);
}

ToolExecution submit_disposal_plan(ToolInvocation& invocation) {
    if (invocation.task.info.parent_task_id)
        return {ToolStatus::Failed, "only root tasks submit disposal proposals", {}, false};
    const auto nonblank = [](std::string_view value) { return value.find_first_not_of(" \t\r\n") != std::string_view::npos; };
    DisposalProposal proposal{std::string(invocation.tool_call_id),
        {invocation.arguments.at("summary").get<std::string>(), {}},
        invocation.arguments.at("reason").get<std::string>()};
    if (!nonblank(proposal.plan.summary) || !nonblank(proposal.reason) || invocation.arguments.at("steps").empty())
        return {ToolStatus::Failed, "summary, reason and an ordered nonempty step list are required", {}, false};
    for (const auto& item : invocation.arguments.at("steps")) {
        DisposalStep step{item.at("id").get<std::string>(), item.at("action").get<std::string>()};
        if (!nonblank(step.id) || !nonblank(step.action) || std::ranges::any_of(proposal.plan.steps,
            [&](const DisposalStep& previous) { return previous.id == step.id; }))
            return {ToolStatus::Failed, "step IDs and actions must be nonblank; IDs must be unique", {}, false};
        proposal.plan.steps.push_back(std::move(step));
    }
    std::optional<std::string> report;
    if (invocation.arguments.contains("report")) report = invocation.arguments.at("report").get<std::string>();
    return submit_task_result(invocation.task, std::move(report), std::move(proposal));
}

ToolExecution update_disposal_step(ToolInvocation& invocation) {
    const auto info = get_task(invocation.task.info.task_id);
    if (!info || info->phase != TaskPhase::Disposal || info->parent_task_id)
        return {ToolStatus::Failed, "only the disposal root records business step outcomes", {}, false};
    const auto step_id = invocation.arguments.at("step_id").get<std::string>();
    const auto result = invocation.arguments.contains("result") ?
        std::optional(invocation.arguments.at("result").get<std::string>()) : std::nullopt;
    const auto evidence = invocation.arguments.value("evidence", std::vector<std::string>{});
    if ((result && result->find_first_not_of(" \t\r\n") == std::string::npos) || std::ranges::any_of(evidence,
        [](const std::string& value) { return value.find_first_not_of(" \t\r\n") == std::string::npos; }))
        return {ToolStatus::Failed, "result and supplied evidence references must be nonblank", {}, false};
    const auto& status_name = invocation.arguments.at("status").get_ref<const std::string&>();
    constexpr std::pair<std::string_view, DisposalStepStatus> statuses[]{
        {"pending", DisposalStepStatus::Pending}, {"running", DisposalStepStatus::Running},
        {"partial", DisposalStepStatus::Partial}, {"completed", DisposalStepStatus::Completed},
        {"blocked", DisposalStepStatus::Blocked}, {"skipped", DisposalStepStatus::Skipped}};
    const auto status = std::ranges::find(statuses, status_name, &std::pair<std::string_view, DisposalStepStatus>::first)->second;
    nlohmann::json recorded;
    {
        std::lock_guard lock(g_agent.mutex);
        if (stopped(invocation.task) || invocation.task.info.status != TaskStatus::Running || !g_agent.disposal_plan)
            return {ToolStatus::Failed, "no active approved disposal plan", {}, false};
        auto& steps = g_agent.disposal_plan->steps;
        const auto step = std::ranges::find(steps, step_id, &DisposalStep::id);
        if (step == steps.end()) return {ToolStatus::Failed, "step_id is not in the approved plan", {}, false};
        if (status == DisposalStepStatus::Pending && step->status != DisposalStepStatus::Pending)
            return {ToolStatus::Failed, "a started step cannot be reset to pending", {}, false};
        if (step->status == DisposalStepStatus::Completed && status != DisposalStepStatus::Completed && !result)
            return {ToolStatus::Failed, "correcting a completed status requires an updated business result that preserves actual changes", {}, false};
        auto current_result = result.value_or(step->result);
        auto accumulated_evidence = step->evidence;
        for (const auto& reference : evidence)
            if (std::ranges::find(accumulated_evidence, reference) == accumulated_evidence.end()) accumulated_evidence.push_back(reference);
        if (status != DisposalStepStatus::Pending && status != DisposalStepStatus::Running && current_result.empty())
            return {ToolStatus::Failed, "this business outcome requires a current business result", {}, false};
        if (status == DisposalStepStatus::Completed && accumulated_evidence.empty())
            return {ToolStatus::Failed, "completion requires actual verification evidence in the accumulated step evidence", {}, false};
        recorded = {{"step_id", step_id}, {"status", status_name},
            {"result", current_result}, {"evidence", accumulated_evidence}};
        // Prepare the recorded state before the no-throw commit; a rejected update changes nothing.
        step->result.swap(current_result);
        step->evidence.swap(accumulated_evidence);
        step->status = status;
    }
    append_task_record(info->task_id, "disposal_step", recorded);
    // 中文审计译文：步骤进度已记录；获批动作未改变。
    return {ToolStatus::Ok, {}, "step progress recorded; approved actions are unchanged\n", false};
}

// 中文审计译文：agent__submit_task 在本次调查中启动子 agent；可以等待其结局，
// 或在它结束时自动接收交付。
// 参数 task_description：描述委派给子 agent 的工作及它应产出的报告。
const Tool agent_submit_task_tool{"agent__submit_task",
    "Start a child agent in this investigation. Its outcome can be awaited or delivered automatically when it finishes.",
    R"({"type":"object","properties":{"task_description":{"type":"string","description":"Describe the work delegated to the child agent and the report it should produce."}},"required":["task_description"],"additionalProperties":false})",
    &submit_task};
// 中文审计译文：agent__ask_user 向分析员提出一个问题，等待其选择选项、自由文本回复或两者兼有。
// 所有任务均可使用。
// 参数 question：自包含的问题，指明对象或决定；使用分析员的语言。
// 参数 context：已知事实、不确定之处及决定的后果；不得索取凭据。
// 参数 options：二至四个不同选项；界面另行提供任意自由文本输入和暂缓操作。
// 参数 options[].label：简短选项。
// 参数 options[].description：选择此项对下一步动作意味着什么。
const Tool agent_ask_user_tool{"agent__ask_user",
    "Ask the analyst one question and wait for an option, a free-form reply, or both. Available to all tasks.",
    R"({"type":"object","properties":{"question":{"type":"string","description":"A self-contained question naming the object or decision. Use the analyst's language."},"context":{"type":"string","description":"Known facts, what is uncertain, and the consequence of the decision. Do not request credentials."},"options":{"type":"array","items":{"type":"object","properties":{"label":{"type":"string","description":"A concise choice."},"description":{"type":"string","description":"What choosing it means for the next action."}},"required":["label","description"],"additionalProperties":false},"description":"Two to four distinct choices. The interface separately provides arbitrary free-form input and a defer action."}},"required":["question","context","options"],"additionalProperties":false})",
    &ask_user};
// 中文审计译文：agent__wait_task 等待直接委派的子任务结束，并返回其结局。
// 参数 task_id：直接子任务创建时返回的 ID。
const Tool agent_wait_task_tool{"agent__wait_task", "Wait for a directly delegated child task to finish and return its outcome.",
    R"({"type":"object","properties":{"task_id":{"type":"integer","description":"ID returned for a direct child task."}},"required":["task_id"],"additionalProperties":false})",
    &wait_task};
// 中文审计译文：agent__submit_report 交付本任务的报告；提交等待未结束子任务完成后才生效。
// 参数 report：本次提交的完整报告正文。
// 参数 enter_disposal：仅调查根任务必填；发现的入侵事件需要处置时为 true，否则为 false。
// true 后继续提交方案，不构成执行批准。子任务和处置任务省略。
const Tool agent_submit_report_tool{"agent__submit_report", "Deliver this task's report. Submission waits for unfinished child tasks before taking effect.",
    R"({"type":"object","properties":{"report":{"type":"string","description":"Complete report body for this submission."},"enter_disposal":{"type":"boolean","description":"Required for the investigation root only: true when a discovered intrusion incident requires disposal, false otherwise. True continues to proposal submission, not execution approval. Omit for child and disposal tasks."}},"required":["report"],"additionalProperties":false})",
    &submit_report};

// 中文审计译文：agent__submit_disposal_plan 提交完整处置提案供分析员审阅，可同时附上阶段报告。
// 仅根任务可用；先等待子任务结局，再等待分析员讨论或明确批准。
// 参数 report：仅处置根任务可随附完整阶段报告。调查根任务须省略，先通过 agent__submit_report
// 提交 enter_disposal=true 的报告；仅方案变化时省略。
// 参数 summary：拟议处置目标及约束的完整说明，使用中文。
// 参数 steps：完整且有序的提案。保留已有进度、结果或证据的步骤 ID，
// 并逐字复制当前 footer 中的已完成动作；agent 数据负责保留进度。额外动作须使用新 ID。
// 参数 steps[].id：稳定且唯一的步骤 ID。
// 参数 steps[].action：用中文说明对象、证据、动作、前置条件和顺序、预期影响、复核及允许的失败处理。
// 参数 reason：为何需要此提案或修改；所有实际执行约束放入 summary 和 steps，使用中文。
const Tool agent_submit_disposal_plan_tool{"agent__submit_disposal_plan",
    "Submit a complete disposal proposal for analyst review, optionally together with a stage report. Root tasks only. Waits for child outcomes and then analyst discussion or explicit approval.",
    R"({"type":"object","properties":{"report":{"type":"string","description":"Optional complete stage report for disposal roots only. Investigation roots must omit it and first deliver their report through agent__submit_report with enter_disposal set to true. Omit when only the plan changes."},"summary":{"type":"string","description":"Complete proposed disposal goal and constraints, in Chinese."},"steps":{"type":"array","description":"Complete ordered proposal. Retain IDs of steps with recorded progress, results or evidence and copy completed actions verbatim from the current footer; agent data preserves progress. Additional actions need new IDs.","items":{"type":"object","properties":{"id":{"type":"string","description":"Stable unique step ID."},"action":{"type":"string","description":"In Chinese, state the object, evidence, action, prerequisites and order, expected impact, verification and allowed failure handling."}},"required":["id","action"],"additionalProperties":false}},"reason":{"type":"string","description":"Why this proposal or change is needed. Put all operative constraints in summary and steps. Write in Chinese."}},"required":["summary","steps","reason"],"additionalProperties":false})",
    &submit_disposal_plan};

// 中文审计译文：agent__update_disposal_step 记录处置步骤进度和复核证据，不改变其获批动作。
// 仅处置根任务可用。
// 参数 step_id：获批方案中的 ID。
// 参数 status：当前业务结局；工作或委派前使用 running。pending 只能维持 pending。
// 通过更新 result 纠正误判的 completed 状态；改变状态不授权重复已完成动作。
// 参数 result：可选的完整当前业务结果，省略则保留已记录结果。
// partial、completed、blocked、skipped 均须已有记录结果。纠正 completed 状态时，
// 须提供更新结果，在纠正结论的同时保留实际改动。
// 参数 evidence：可选的新增证据引用，支持实际改动及复核；引用不得为空白，
// 与已有引用共同保留并去重。完成须在累计集合中有复核证据；已保留引用不必重交。
const Tool agent_update_disposal_step_tool{"agent__update_disposal_step",
    "Record a disposal step's progress and verification evidence without changing its approved action. Disposal root task only.",
    R"({"type":"object","properties":{"step_id":{"type":"string","description":"ID in the approved plan."},"status":{"type":"string","enum":["pending","running","partial","completed","blocked","skipped"],"description":"Current business outcome; use running before work or delegation. pending can only remain pending. Correct a mistaken completed status with an updated result; changing status does not authorize repeating completed actions."},"result":{"type":"string","description":"Optional complete current business result; omission retains the recorded result. partial, completed, blocked and skipped require a recorded result. Correcting a completed status requires an updated result that preserves actual changes while correcting conclusions."},"evidence":{"type":"array","items":{"type":"string"},"description":"Optional additional evidence references supporting actual changes and verification. References must be nonblank and are retained with existing references, without duplicates. Completion requires verification evidence in the accumulated set; retained references need not be resubmitted."}},"required":["step_id","status"],"additionalProperties":false})",
    &update_disposal_step};

} // namespace investigator
