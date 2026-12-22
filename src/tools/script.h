#pragma once

#include "tools/tools.h"

namespace investigator {

// May block for analyst approval. Source and output files outlive the invocation;
// all live process waits observe the owning task's stop events.
ToolExecution run_script(ToolInvocation& invocation);
extern const Tool script_run_tool;

} // namespace investigator
