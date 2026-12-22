#pragma once

#include "tools/tools.h"
#include "data/file.h"
#include "runtime/exec.h"
#include <tuple>

namespace investigator {

struct ExecutionRecord {
    std::string source;
    std::string name;
    std::optional<std::string> path;
    std::optional<UtcTime> last_run;
    std::optional<std::string> user_sid;
    std::string evidence_key; // Source identity; Prefetch evidence path is not the executed image path.
    std::optional<UtcTime> earliest_run{}; // Prefetch only; earliest retained timestamp.
    std::optional<std::uint32_t> run_count{}; // Prefetch only; native counter, not retained timestamp count.
};
struct ExecutionSourceCoverage {
    std::string source;
    bool obtained = false, complete = false;
};
Result<std::vector<ExecutionRecord>> collect_execution_history(std::optional<UtcTime> since = std::nullopt,
    StopEvents stop = {}, std::vector<ExecutionSourceCoverage>* coverage = nullptr, bool* complete = nullptr);

inline constexpr std::size_t kFileRowsPerWindow = 400;
inline constexpr std::size_t kHistoryRowsPerWindow = 200;
inline constexpr std::size_t kSwitchRowsPerWindow = 200;
inline constexpr std::size_t kSignatureBatchLimit = 100;

// File IDs are unique only within their volume and journal instance.
using UsnFileIdentity = std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>;

// Same-argument continuations use the captured set; offset starts a new live source window.
ToolExecution search_files(ToolInvocation& invocation);
// Reads one explicit source byte range; has_more only continues its display.
ToolExecution read_file(ToolInvocation& invocation);
ToolExecution preview_file(ToolInvocation& invocation);
ToolExecution verify_signatures(ToolInvocation& invocation);
extern const Tool file_search_tool;
extern const Tool file_read_tool;
extern const Tool file_preview_tool;
extern const Tool file_signature_tool;

} // namespace investigator
