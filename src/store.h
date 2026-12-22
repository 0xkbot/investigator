#pragma once

#include "common.h"

#include <nlohmann/json.hpp>

namespace investigator {

// Startup thread only, before workers: creates the run directory and changes process CWD once.
bool prepare_run_directory();
// Thread-safe append; owns only the time/event/data envelope, not business serialization.
// A failed write logs once and does not roll back the caller's accepted state.
void append_task_record(TaskId task_id, std::string_view event, const nlohmann::json& data);
// Same-directory temporary plus atomic replace; caller serializes concurrent writes to one path.
bool write_json_file(std::string_view relative_path, const nlohmann::json& document);
// Thread-safe, single-line diagnostic. Failure to log is discarded without recursion.
void log_failure(std::string_view context, std::string_view failure);

} // namespace investigator
