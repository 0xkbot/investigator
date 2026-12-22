#pragma once
#include "tools/overview.h"
namespace investigator {
// Builds process and execution candidate sections for the root's shared rendering; stopping returns empty.
std::vector<ProjectionSection> project_processes(StopEvents stop = {});
}
