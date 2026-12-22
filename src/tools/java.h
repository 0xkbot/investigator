#pragma once

#include "tools/tools.h"

namespace investigator {

// One client execution per call, no pagination. Stopping the client does not
// establish that an operation already submitted to the target JVM has stopped.
ToolExecution run_java_jattach(ToolInvocation& invocation);
extern const Tool java_jattach_tool;

} // namespace investigator
