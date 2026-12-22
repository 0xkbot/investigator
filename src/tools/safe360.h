#pragma once

#include "data/security_360.h"
#include "tools/tools.h"
#include <filesystem>
#include <span>
#include <variant>

namespace investigator {

struct SecurityProduct;

// Called once before task threads start; registration is read-only during the run.
void initialize_safe360(std::span<const SecurityProduct> security_products);
// Registration only: never probes installation, files or protection state.
bool safe360_enabled();

struct Safe360ProtectionEvidence {
    std::filesystem::path source;
    Safe360DefenseRecord record;
};
struct Safe360DefenseDetection {
    UtcTime time; // Source record time, not a scan start or reconstructed first occurrence.
    std::string target, threat, action;
    std::uint32_t occurrences;
};
struct Safe360AttackObservation {
    std::filesystem::path source;
    std::variant<Safe360DetectionRecord, Safe360DefenseDetection> detection;
    std::vector<Safe360ProtectionEvidence> protection;
};
struct Safe360AttackResult {
    std::vector<Safe360AttackObservation> observations;
    bool complete = true; // Acquisition, target selection and association, not display pagination.
};

// target is a validated complete Windows path or MD5. Disabled calls do not access sources.
// No data means no usable primary source; a checked empty attack set still has data.
Result<Safe360AttackResult> collect_safe360_attacks(std::optional<UtcTime> since, UtcTime until,
    std::optional<std::string_view> target = std::nullopt, StopEvents stop = {});
ToolExecution query_safe360(ToolInvocation& invocation);
extern const Tool safe360_query_tool;

} // namespace investigator
