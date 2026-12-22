#pragma once

#include "common.h"

namespace investigator {

inline constexpr std::uint32_t kSysmonChannelWaitSeconds = 30;
// Borrowed device handle; valid from completed preparation until all tasks have ended.
HANDLE handle_query_driver();
// Acquires resources in the documented order; fatal failure cleans up acquired resources.
bool startup_prepare();
// Main thread only, after joining all tasks. Releases only resources acquired by this run.
// Safe to call after partial preparation or its own successful earlier cleanup.
void startup_cleanup();

} // namespace investigator
