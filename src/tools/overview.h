#pragma once

#include "common.h"
#include "runtime/exec.h"
#include "data/account.h"
#include "data/registry.h"
#include "tools/overview_frequency.h"
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <set>
#include <nlohmann/json.hpp>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace investigator {
enum class SignatureState;
std::pair<std::optional<UtcTime>, UtcTime> query_time_range(const nlohmann::json& arguments);
// Local seconds; annotate the historical UTC offset only for an ambiguous local time.
std::string projection_time(UtcTime time);
std::string tsv_row(std::initializer_list<std::string_view> cells);
std::string account_display(std::string_view sid);
std::optional<std::string> account_sid(std::string_view display);
struct PathAlias {
    std::string variable;
    std::wstring directory;
};
std::vector<PathAlias> collect_path_aliases();
std::string path_display(std::string_view path, std::span<const PathAlias> aliases = {});
std::string path_from_display(std::string_view path);
bool run_artifact_path(std::string_view path);
std::string_view signature_state_name(SignatureState state);
std::string fence_host_text(std::string_view text);

inline constexpr unsigned kProjectionContextPercent = 20;
inline constexpr unsigned kProjectionBytesPerToken = 3;
inline constexpr std::array<std::string_view, 11> kExecutableExtensions{
    ".exe", ".dll", ".scr", ".cpl", ".sys", ".com",
    ".bat", ".cmd", ".ps1", ".vbs", ".hta"};
inline constexpr std::array<std::string_view, 16> kExecutionNames{
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "schtasks.exe",
    "reg.exe", "net.exe", "net1.exe", "wmic.exe", "sc.exe"};
// Spaces around -enc constrain the match to a separate argument.
inline constexpr std::array<std::string_view, 11> kCommandFeatures{
    "powershell", "mshta", "rundll32", "regsvr32", " -enc ", "frombase64string",
    "invoke-webrequest", "certutil", "bitsadmin", "-windowstyle hidden", "/c start"};
unsigned command_feature_count(std::string_view command);

// Enumerates valid SID names in ProfileList without acquiring unused profile properties.
// Source enumeration and delivery completeness remain in RegistryNames; borrows stop until return.
Result<RegistryNames> profile_sids(StopEvents stop = {});
// Checks HKU identity scope before child-key absence can establish an empty source.
// Unmounted or unreadable roots append the affected user scope and return false; never loads hives.
bool readable_user_hive(std::string_view sid, Gap& scope);
// Normalized registered install roots, deduplicated and longest first; no extra software records.
std::vector<std::wstring> collect_installation_directories(StopEvents stop = {});

enum class LandingDirectoryKind { Temp, RoamingAppData, Public, ProgramData, Downloads };
struct LandingDirectory {
    // Normalized absolute directory from landing_directories.
    std::wstring path;
    LandingDirectoryKind kind;
};
// Borrows profiles only for this call; constructs candidates without probing the filesystem.
std::vector<LandingDirectory> landing_directories(std::span<const ProfileRecord> profiles, bool* complete = nullptr);
// Normalizes the input with device_path_to_dos; candidates come from landing_directories.
// RoamingAppData and ProgramData match direct children only; other categories include descendants.
// Returns the first matching category in the documented priority order.
std::optional<LandingDirectoryKind> landing_directory_kind(std::wstring_view path,
    std::span<const LandingDirectory> directories);

struct FrequencyHour {
    UtcTime start{}, end{};
    std::uint64_t records = 0;
};
struct FrequencyInterval {
    FrequencyHour peak;
    UtcTime start{}, end{};
    std::optional<double> expected_count, score;
};
// Actual absolute boundaries of the local hour containing time; no facts are read.
FrequencyHour frequency_hour(UtcTime time);
// One independent series, ordered by unique start times. Covered missing hours count as zero.
// Missing source bounds or incomplete input permits only the strongest unscored observation.
// Results are strongest first; cancellation returns empty and the caller discards the first turn.
std::vector<FrequencyInterval> frequency_intervals(std::span<const FrequencyHour> hours,
    std::optional<UtcTime> since, UtcTime until, bool complete, StopEvents stop = {});
// Series are in stable source identity order; candidates are ordered by frequency_intervals.
// Returns round-robin series/candidate indices, or empty on cancellation.
std::vector<std::pair<std::size_t, std::size_t>> frequency_selection_order(
    std::span<const std::vector<FrequencyInterval>> series, StopEvents stop = {});
// roots are normalized registered directories, longest first; the returned view borrows their storage.
std::wstring_view installed_for_path(std::string_view path, std::span<const std::wstring> roots);
// One synchronous business operation owns an instance; borrowed stop handles outlive all uses.
// Reuses only this operation's directory facts; do not share the instance across threads.
class SoftwareDirectoryResolver {
public:
    explicit SoftwareDirectoryResolver(StopEvents stop = {});
    // installation is installed_for_path's result for this path, or empty. Empty means not inferred.
    // Registered/common roots precede bounded layout checks; inference never implies registration/trust.
    std::string resolve(std::string_view path, std::wstring_view installation);
private:
    StopEvents stop_;
    DevicePathMappings mappings_;
    std::optional<std::vector<std::wstring>> profile_roots_;
    std::map<std::wstring, std::optional<std::uint32_t>> attributes_;
    std::set<std::wstring> listed_;
    std::size_t work_ = 0;
    std::optional<std::uint32_t> attributes(const std::wstring& path);
    bool file(const std::wstring& path);
    bool directory(const std::wstring& path);
    std::vector<std::wstring> children(const std::wstring& path);
};
struct ProjectionRow {
    std::string text; // One indivisible budget choice; may contain multiple encoded fact rows.
    std::size_t count = 1; // Facts represented, not the number of text lines or groups.
    std::vector<std::string> group{}; // Outer-to-inner context text encoded by the caller; shared scalars contain only values.
    std::size_t display_order = 0; // Presentation order; equal values keep input order.
    std::string details{}; // Associated sample rows, immediately after text; selected together, without extra count.
    std::optional<std::size_t> selection_order{}; // Within-direction choice order; absent preserves section/row order.
    bool expansion = false; // Eligible beyond the business initial count; considered after initial candidates.
};
struct ProjectionSection {
    std::string title;
    std::vector<ProjectionRow> rows;
    std::string note{};
    bool filtered = false; // Keep a leading count note even when every candidate fits.
    std::string header{}; // Actual fact columns, emitted once before the section's first visible member.
    std::string details_header{}; // Separate schema for details; no header when no sample is selected.
};
struct ProjectionGroup {
    std::string title; // Fixed direction heading supplied by agent, never host-derived.
    std::vector<ProjectionSection> sections; // Empty only when this direction's material is unavailable.
};
// Borrows groups until return; initial then expansion candidates use direction/section soft shares and shared remainder.
// display_order controls the final grouped layout. Stopping returns an empty string;
// insufficient room for coverage alone throws length_error.
std::string render_projection(std::span<const ProjectionGroup> groups, StopEvents stop = {});
}
