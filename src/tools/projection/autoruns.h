#pragma once
#include "tools/overview.h"
namespace investigator {
// Builds persistence candidate sections without changing source configurations; stopping returns empty.
std::vector<ProjectionSection> project_autoruns(StopEvents stop = {});
}
