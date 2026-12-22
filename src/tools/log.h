#pragma once

#include "tools/tools.h"
#include "data/eventlog.h"

namespace investigator {

// Freezes the query's absolute time range and selected facts on the first call.
// Continuations display that captured set without re-reading the channel.
ToolExecution query_events(ToolInvocation& invocation);
extern const Tool log_query_tool;

} // namespace investigator
