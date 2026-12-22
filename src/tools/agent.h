#pragma once

#include "tools/tools.h"

namespace investigator {

// Task-thread entry points; waits use this task's stop events.
// Business lifecycle, approval and result ownership belong to agent.h.
ToolExecution submit_task(ToolInvocation& invocation);
ToolExecution wait_task(ToolInvocation& invocation);
ToolExecution submit_report(ToolInvocation& invocation);
ToolExecution ask_user(ToolInvocation& invocation);
ToolExecution submit_disposal_plan(ToolInvocation& invocation);
ToolExecution update_disposal_step(ToolInvocation& invocation);
extern const Tool agent_submit_task_tool;
extern const Tool agent_wait_task_tool;
extern const Tool agent_submit_report_tool;
extern const Tool agent_ask_user_tool;
extern const Tool agent_submit_disposal_plan_tool;
extern const Tool agent_update_disposal_step_tool;

} // namespace investigator
