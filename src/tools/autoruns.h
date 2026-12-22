#pragma once

#include "tools/tools.h"
#include "data/signature.h"
#include "runtime/exec.h"
#include <array>

namespace investigator {
enum class AutorunCategory { RunKey, RunOnce, StartupFolder, Ifeo, Winlogon };
struct AutorunSource {
    std::string_view name;
    AutorunCategory category;
};
inline constexpr std::array kAutorunSources{
    AutorunSource{"run_key", AutorunCategory::RunKey},
    AutorunSource{"run_once", AutorunCategory::RunOnce},
    AutorunSource{"startup_folder", AutorunCategory::StartupFolder},
    AutorunSource{"ifeo", AutorunCategory::Ifeo},
    AutorunSource{"winlogon", AutorunCategory::Winlogon}};
enum class AutorunTargetKind { Executable, Script, Unresolved };
struct AutorunTarget {
    std::string path;
    std::optional<SignatureInfo> signature;
    std::optional<std::uint32_t> running_pid;
    AutorunTargetKind kind = AutorunTargetKind::Unresolved;
};
struct AutorunTargets {
    // Primary carrier first, followed by distinct explicit EXE/DLL references for file checks.
    std::vector<AutorunTarget> targets;
    bool complete = false;
};
struct AutorunEntry {
    std::string name;
    std::string location;
    std::string command;
    std::vector<AutorunTarget> targets;
    bool command_complete = true;
    bool targets_complete = false; // Payload semantics were resolved; does not mean every target is trusted.
};
struct AutorunCollection {
    std::vector<AutorunEntry> records;
    bool identities_complete = true;
};
AutorunTargets autorun_targets(std::string_view command);
void verify_autorun_targets(AutorunTargets& targets, StopEvents stop = {});
bool valid_signed_targets(const AutorunTargets& targets);
Result<AutorunCollection> collect_autoruns(AutorunCategory category, bool include_signature,
    std::optional<std::string> name = std::nullopt, std::optional<std::string> command = std::nullopt, StopEvents stop = {});

struct ServiceTextDifference {
    std::optional<std::string> scm;
    std::optional<std::string> registry;
    std::optional<bool> equivalent; // true/false require known equivalence/conflict; absent means not established.
};
struct ServiceNumberDifference {
    std::optional<std::uint32_t> scm;
    std::optional<std::uint32_t> registry;
};
struct ServiceRegistryDifferences {
    std::optional<ServiceTextDifference> image_path;
    std::optional<ServiceTextDifference> account;
    std::optional<ServiceNumberDifference> start_type;
    std::optional<ServiceNumberDifference> service_type;
};
std::string service_start_name(std::uint32_t value);
std::string service_type_name(std::uint32_t value);

struct ServiceRecord {
    std::string name;
    std::string display_name;
    std::string image_path;
    std::optional<std::uint32_t> start_type; // Missing when neither SCM configuration nor registry Start was obtained.
    std::uint32_t service_type;             // Original type bits returned by SCM enumeration.
    std::string account;
    bool running;
    std::optional<std::uint32_t> pid;
    ServiceRegistryDifferences registry_differences;
    bool image_path_known = false;
    // SCM user-service instances read the template's Parameters; other services read their own.
    // Outer absence: unread/undecodable or template name unavailable; inner absence: confirmed missing; text may be empty.
    std::optional<std::optional<std::string>> service_dll;
};
struct ServiceCollection {
    std::vector<ServiceRecord> records;
    bool identities_complete = true;
};
Result<ServiceCollection> collect_services(std::optional<std::string> name = std::nullopt, StopEvents stop = {});
AutorunTargets service_targets(const ServiceRecord& service);
bool service_configuration_conflict(const ServiceRecord& service);

struct ScheduledTaskAction {
    std::string type;
    std::string text;
};
struct ScheduledTaskRecord {
    std::string task_path;
    std::vector<ScheduledTaskAction> actions;
    std::vector<std::string> triggers;
    std::string run_as; // Principal UserId, or GroupId when UserId is empty; empty when neither was obtained.
    std::optional<bool> enabled;
    std::optional<UtcTime> last_run;
    std::optional<std::uint32_t> running_pid;
    std::optional<std::string> only_in; // Asserted only when the opposite identity list was fully obtained.
    bool actions_complete = false;
};
struct ScheduledTaskCollection {
    std::vector<ScheduledTaskRecord> records;
    bool identities_complete = true;
};
// Excludes known COM handler actions and tasks confirmed to contain only those actions.
Result<ScheduledTaskCollection> collect_scheduled_tasks(std::optional<std::string> task_path = std::nullopt, StopEvents stop = {});

inline constexpr std::size_t kAutorunsRowsPerWindow = 200; // Parent entries; a task's actions count together.
struct WmiSubscription;
// Presentation only: append incomplete-read/source descriptions in parentheses.
// Filtering and target parsing must continue to use the unmodified source text.
std::string autorun_command_display(const AutorunEntry& entry);
std::string autorun_signature_display(const AutorunEntry& entry);
std::string autorun_targets_signature_display(const AutorunTargets& targets);
std::string autorun_target_paths_display(const AutorunTargets& targets);
std::string autorun_running_pid_display(const AutorunEntry& entry);
std::string scheduled_task_name_display(std::string_view name, const ScheduledTaskRecord& task);
std::string scheduled_task_action_display(const ScheduledTaskAction* action, const ScheduledTaskRecord& task);
ToolExecution query_autoruns(ToolInvocation& invocation);
extern const Tool autoruns_query_tool;
}
