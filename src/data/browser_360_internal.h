#pragma once

#include "common.h"
#include "runtime/exec.h"
#include <filesystem>

namespace investigator {

// Private to browser collection: only the disposable copy may be modified.
// user_sid selects the owning user's loaded hive, never the collector's HKCU.
// Failure/stopping may leave this copy partly decrypted; its owner must discard it.
bool decrypt_360_history(const std::filesystem::path& copy, std::string_view source,
    std::string_view user_sid, Gap& gap, StopEvents stop);

} // namespace investigator
