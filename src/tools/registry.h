#pragma once

#include "tools/tools.h"

namespace investigator {

inline constexpr std::size_t kRegistryRowsPerWindow = 200;
// An absent name selects a tree; an explicitly empty name selects the default value.
ToolExecution query_registry(ToolInvocation& invocation);
ToolExecution search_registry(ToolInvocation& invocation);
extern const Tool registry_query_tool;
extern const Tool registry_search_tool;

} // namespace investigator
