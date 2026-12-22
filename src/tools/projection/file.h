#pragma once
#include "tools/overview.h"
namespace investigator {
inline constexpr std::size_t kActivityDetailLimit = 10; // Candidate count for combining directory branches without a software root.
inline constexpr std::size_t kFileProjectionScanLimit = 100000; // Bounds each landing-scan/statistics traversal, not display expansion or tool queries.
inline constexpr std::size_t kFileProjectionInitialChangesPerDirectory = 5;
inline constexpr std::size_t kFileProjectionInitialFilesPerSoftware = 15;
// Builds file candidate sections for the root's shared rendering; stopping discards partial material.
std::vector<ProjectionSection> project_files(StopEvents stop = {});
}
