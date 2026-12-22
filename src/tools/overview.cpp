#include "tools/overview.h"

#include "config.h"
#include "data/signature.h"
#include "store.h"
#include "tools/tools.h"

#include <sddl.h>

#include <algorithm>
#include <charconv>
#include <format>
#include <unordered_map>
#include <filesystem>
#include <iterator>
#include <map>
#include <limits>
#include <numeric>
#include <set>
#include <stdexcept>
#include <utility>

namespace investigator {
namespace {
struct AccountDisplayState {
    std::unordered_map<std::string, std::uint32_t> unresolved_number_by_sid;
    std::vector<std::string> unresolved_sid_by_number;
};
std::atomic<std::shared_ptr<const AccountDisplayState>> g_display;

std::string replace_sid_segments(std::string_view path, bool display) {
    std::string output;
    for (std::size_t i = 0; i < path.size();) {
        if (!display && path[i] == '<') {
            const auto end = path.find('>', i + 1);
            if (end != std::string_view::npos &&
                (end + 1 == path.size() || path[end + 1] == '\\' || path[end + 1] == '/')) {
                if (auto sid = account_sid(path.substr(i + 1, end - i - 1))) {
                    output += *sid;
                    i = end + 1;
                    continue;
                }
            }
        }
        const auto end = path.find_first_of("\\/", i);
        const auto segment = path.substr(i, end == std::string_view::npos ? end : end - i);
        PSID sid = nullptr;
        const bool sid_segment = display && segment.starts_with("S-1-") &&
            ConvertStringSidToSidW(to_utf16(segment).c_str(), &sid);
        const std::unique_ptr<void, decltype(&LocalFree)> sid_owner(sid, &LocalFree);
        if (sid_segment) {
            const auto account = account_display(segment);
            output += account.starts_with('<') ? account : "<" + account + ">";
        }
        else output.append(segment);
        if (end == std::string_view::npos) break;
        output += path[end];
        i = end + 1;
    }
    return output;
}

constexpr std::array<std::wstring_view, 13> directory_variables{
    L"TEMP", L"APPDATA", L"LOCALAPPDATA", L"USERPROFILE", L"PUBLIC", L"PROGRAMDATA",
    L"ProgramFiles", L"ProgramFiles(x86)", L"CommonProgramFiles", L"CommonProgramFiles(x86)",
    L"SystemRoot", L"SystemDrive", L"TMP"};
std::optional<std::wstring> directory_variable(std::wstring_view name) {
    const std::wstring key(name);
    const auto size = GetEnvironmentVariableW(key.c_str(), nullptr, 0);
    if (!size) return std::nullopt;
    std::wstring value(size, L'\0');
    const auto copied = GetEnvironmentVariableW(key.c_str(), value.data(), size);
    if (!copied || copied >= size) return std::nullopt;
    value.resize(copied);
    if (value.find_first_of(L"%;\r\n") != std::wstring::npos) return std::nullopt;
    std::replace(value.begin(), value.end(), L'/', L'\\');
    if (!((value.size() >= 2 && value[1] == L':') || value.starts_with(L"\\\\"))) return std::nullopt;
    if (value.size() > 2 && value[1] == L':' && value[2] != L'\\') return std::nullopt;
    while (value.size() > 2 && value.back() == L'\\') value.pop_back();
    return value;
}


std::string row_text(std::string_view text) {
    auto output = std::string(text);
    if (!output.ends_with('\n')) output += '\n';
    return output;
}
std::string row_prefix(const ProjectionSection& section, const ProjectionRow& row,
    std::optional<std::span<const std::string>> previous_group) {
    // Compare with the previous visible row: skipped candidates must not hide required context.
    std::size_t shared = 0;
    if (previous_group) {
        while (shared < previous_group->size() && shared < row.group.size() &&
            (*previous_group)[shared] == row.group[shared]) ++shared;
        if (shared == previous_group->size() && shared == row.group.size()) return {};
    }
    std::string prefix = previous_group ? "\n" : "";
    for (std::size_t level = shared; level < row.group.size(); ++level) {
        prefix += row.group[level];
        if (!row.group[level].ends_with('\n')) prefix += '\n';
    }
    if (!previous_group && !section.header.empty()) prefix += section.header + '\n';
    return prefix;
}
std::string row_details(const ProjectionSection& section, const ProjectionRow& row, bool first) {
    if (row.details.empty()) return {};
    return (first && !section.details_header.empty() ? "\n" + section.details_header + '\n' : std::string{}) +
        row_text(row.details);
}
bool frequency_stronger(const FrequencyInterval& a, const FrequencyInterval& b) {
    if (a.score.has_value() != b.score.has_value()) return a.score.has_value();
    // A learned zero baseline is stronger than a finite tail clipped by numeric underflow.
    const bool a_zero = a.expected_count && *a.expected_count == 0;
    const bool b_zero = b.expected_count && *b.expected_count == 0;
    if (a_zero != b_zero) return a_zero;
    if (a.score != b.score) return a.score > b.score;
    if (a.peak.records != b.peak.records) return a.peak.records > b.peak.records;
    return a.peak.start > b.peak.start;
}
}

std::string tsv_row(std::initializer_list<std::string_view> cells) {
    std::string row;
    bool first = true;
    for (const auto cell : cells) {
        if (!first) row += '\t';
        first = false;
        if (cell.empty()) row += '-';
        for (const char ch : cell) {
            switch (ch) {
            case '\\': row += "\\\\"; break;
            case '\t': row += "\\t"; break;
            case '\r': row += "\\r"; break;
            case '\n': row += "\\n"; break;
            default: row += ch; break;
            }
        }
    }
    return row + '\n';
}

std::pair<std::optional<UtcTime>, UtcTime> query_time_range(const nlohmann::json& arguments) {
    const auto parse = [&](const char* name) {
        const auto value = parse_time(arguments.at(name).get<std::string>());
        if (!value) throw std::invalid_argument(std::string{name} +
            ": expected ISO 8601 time with up to 7 fractional digits; ambiguous host-local times require an explicit offset");
        return *value;
    };
    const auto until = arguments.contains("until") ? parse("until") : now_utc();
    std::optional<UtcTime> since;
    if (arguments.contains("since")) since = parse("since");
    if (arguments.contains("within_hours")) {
        const auto hours = uint32_argument(arguments, "within_hours", 0u);
        const auto maximum = std::chrono::duration_cast<std::chrono::hours>(UtcTicks::max()).count();
        if (static_cast<std::uint64_t>(hours) > static_cast<std::uint64_t>(maximum))
            throw std::invalid_argument("within_hours: interval exceeds the supported time range");
        const auto interval = std::chrono::duration_cast<UtcTicks>(std::chrono::hours{hours});
        if (until.time_since_epoch() < UtcTicks::min() + interval)
            throw std::invalid_argument("within_hours: lower bound exceeds the supported time range");
        const auto relative = until - interval;
        since = since ? std::max(*since, relative) : relative;
    }
    if (since && *since > until)
        throw std::invalid_argument("since: lower bound is later than the exclusive upper bound");
    return {since, until};
}

std::string projection_time(UtcTime time) {
    const auto* zone = std::chrono::current_zone();
    const auto local = std::chrono::zoned_time{zone, std::chrono::floor<std::chrono::seconds>(time)};
    auto text = std::format("{:%Y-%m-%dT%H:%M:%S}", local);
    if (zone->get_info(local.get_local_time()).result == std::chrono::local_info::ambiguous)
        text += std::format(" (UTC{:%Ez})", local);
    return text;
}

std::string account_display(std::string_view sid) {
    if (auto resolved = resolve_sid_name(sid)) return *resolved;
    const auto key = std::string(sid);
    // Publish both forward and reverse maps together; a losing writer retries
    // against the winner so concurrent tasks never assign two numbers to one SID.
    for (auto old = g_display.load();;) {
        if (old) if (const auto found = old->unresolved_number_by_sid.find(key);
            found != old->unresolved_number_by_sid.end())
            return std::format("<unresolved account {}>", found->second);
        auto next = old ? std::make_shared<AccountDisplayState>(*old) :
            std::make_shared<AccountDisplayState>();
        const auto number = static_cast<std::uint32_t>(next->unresolved_sid_by_number.size() + 1);
        next->unresolved_number_by_sid.emplace(key, number);
        next->unresolved_sid_by_number.push_back(key);
        std::shared_ptr<const AccountDisplayState> replacement = next;
        if (g_display.compare_exchange_weak(old, replacement))
            return std::format("<unresolved account {}>", number);
    }
}

std::optional<std::string> account_sid(std::string_view display) {
    constexpr std::string_view prefix = "unresolved account ";
    if (display.starts_with('<') && display.ends_with('>')) display = display.substr(1, display.size() - 2);
    if (display.starts_with(prefix)) {
        const auto number_text = display.substr(prefix.size());
        std::uint32_t number = 0;
        const auto [end, error] = std::from_chars(number_text.data(), number_text.data() + number_text.size(), number);
        if (error != std::errc{} || end != number_text.data() + number_text.size() || number == 0) return std::nullopt;
        const auto snapshot = g_display.load();
        if (!snapshot || number > snapshot->unresolved_sid_by_number.size()) return std::nullopt;
        return snapshot->unresolved_sid_by_number[number - 1];
    }
    return resolve_account_sid(display);
}

std::vector<PathAlias> collect_path_aliases() {
    std::vector<PathAlias> aliases;
    for (const auto name : directory_variables)
        if (auto value = directory_variable(name))
            aliases.push_back({"%" + to_utf8(name) + "%", std::move(*value)});
    std::stable_sort(aliases.begin(), aliases.end(), [](const auto& a, const auto& b) {
        return a.directory.size() > b.directory.size();
    });
    return aliases;
}

std::string path_display(std::string_view path, std::span<const PathAlias> aliases) {
    const auto wide = to_utf16(path);
    for (const auto& alias : aliases) {
        if (!equals_ignore_case(wide, alias.directory) && !path_under(wide, alias.directory, false)) continue;
        const auto shortened = alias.variable + to_utf8(std::wstring_view(wide).substr(alias.directory.size()));
        if (shortened.size() < path.size()) return replace_sid_segments(shortened, true);
    }
    return replace_sid_segments(path, true);
}
std::string path_from_display(std::string_view path) {
    auto restored = replace_sid_segments(path, false);
    if (!restored.starts_with('%')) return restored;
    const auto end = restored.find('%', 1);
    if (end == std::string::npos || (end + 1 < restored.size() && restored[end + 1] != '\\' && restored[end + 1] != '/'))
        return restored;
    const auto name = to_utf16(std::string_view(restored).substr(1, end - 1));
    for (const auto candidate : directory_variables) {
        if (!equals_ignore_case(name, candidate)) continue;
        if (auto value = directory_variable(candidate)) return to_utf8(*value) + restored.substr(end + 1);
        break;
    }
    return restored;
}

bool run_artifact_path(std::string_view path) {
    if (path.empty()) return false;
    std::error_code error;
    const auto absolute = std::filesystem::absolute(std::filesystem::path(to_utf16(path)), error);
    if (error) return false;
    const auto root = std::filesystem::current_path(error);
    if (error) return false;
    const auto normalized = absolute.lexically_normal().wstring();
    for (const auto* directory : {L"artifacts", L"dumps", L"logs", L"scripts", L"evtx"}) {
        const auto target = (root / directory).lexically_normal().wstring();
        if (equals_ignore_case(normalized, target) || path_under(normalized, target, false)) return true;
    }
    return false;
}

std::string_view signature_state_name(SignatureState state) {
    switch (state) {
    case SignatureState::Valid: return "Valid";
    case SignatureState::Invalid: return "Invalid";
    case SignatureState::Unsigned: return "Unsigned";
    case SignatureState::Unchecked: return "Unchecked";
    }
    return "Unchecked";
}

std::string fence_host_text(std::string_view value) {
    std::size_t longest = 0, current = 0;
    for (char ch : value) {
        current = ch == '`' ? current + 1 : 0;
        longest = std::max(longest, current);
    }
    const std::string fence(std::max<std::size_t>(3, longest + 1), '`');
    return fence + "text\n" + std::string(value) + (value.ends_with('\n') ? "" : "\n") + fence + "\n";
}

unsigned command_feature_count(std::string_view command) {
    const auto folded = fold_case(to_utf16(command));
    unsigned count = 0;
    for (const auto feature : kCommandFeatures)
        count += folded.find(fold_case(to_utf16(feature))) != std::wstring::npos;
    return count;
}

Result<RegistryNames> profile_sids(StopEvents stop) {
    Result<RegistryNames> result;
    auto listed = query_subkeys("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", stop);
    result.gap = std::move(listed.gap);
    if (!listed.data) return result;
    auto& ids = result.data.emplace();
    if (!*listed.data) return result;
    ids.complete = (**listed.data).complete;
    for (auto& name : (**listed.data).names) {
        if (stop.requested()) {
            ids.complete = false;
            result.gap.insert("Some user profile SID identities were not delivered because collection was stopped.");
            break;
        }
        PSID parsed = nullptr;
        if (!ConvertStringSidToSidW(to_utf16(name).c_str(), &parsed)) continue;
        LocalFree(parsed);
        ids.names.push_back(std::move(name));
    }
    return result;
}

bool readable_user_hive(std::string_view sid, Gap& scope) {
    const auto root = "HKU\\" + std::string(sid);
    const auto mounted = registry_key_exists(root);
    if (mounted.data && *mounted.data) return true;
    scope.insert(root + (mounted.data ? " is not mounted; this user's registry source was not assessed." :
        " was not readable; this user's registry source was not assessed."));
    return false;
}

FrequencyHour frequency_hour(UtcTime time) {
    const auto* zone = std::chrono::current_zone();
    const auto info = zone->get_info(time);
    const auto local = std::chrono::floor<std::chrono::hours>(zone->to_local(time));
    const auto start = std::chrono::sys_seconds{local.time_since_epoch() - info.offset};
    return {std::chrono::time_point_cast<UtcTicks>(std::max(start, info.begin)),
        std::chrono::time_point_cast<UtcTicks>(std::min(start + std::chrono::hours{1}, info.end)), 0};
}

std::vector<FrequencyInterval> frequency_intervals(std::span<const FrequencyHour> hours,
    std::optional<UtcTime> since, UtcTime until, bool complete, StopEvents stop) {
    if (stop.requested()) return {};
    const auto* zone = std::chrono::current_zone();
    std::vector<frequency::Day> days;
    if (complete && since && *since < until) {
        const auto first = std::chrono::floor<std::chrono::days>(zone->to_local(*since));
        const auto last = std::chrono::floor<std::chrono::days>(zone->to_local(until));
        for (auto date = first; date <= last; date += std::chrono::days{1}) {
            if (stop.requested()) return {};
            frequency::Day day;
            day.date = date.time_since_epoch().count();
            day.weekday = std::chrono::weekday{date}.c_encoding();
            for (unsigned h = 0; h < 24; ++h) {
                const auto local = date + std::chrono::hours{h};
                const auto next = local + std::chrono::hours{1};
                const auto start = std::chrono::time_point_cast<UtcTicks>(
                    zone->to_sys(local, std::chrono::choose::earliest));
                const auto end = std::chrono::time_point_cast<UtcTicks>(
                    zone->to_sys(next, std::chrono::choose::earliest));
                if (zone->get_info(local).result != std::chrono::local_info::unique ||
                    end - start != std::chrono::hours{1}) day.regular = false;
                if (start >= *since && end <= until && end - start == std::chrono::hours{1})
                    day.complete_hours |= 1u << h;
            }
            days.push_back(day);
        }
        for (const auto& hour : hours) {
            if (stop.requested()) return {};
            const auto local = zone->to_local(hour.start);
            const auto date = std::chrono::floor<std::chrono::days>(local);
            const auto index = date.time_since_epoch().count() - days.front().date;
            if (index < 0 || static_cast<std::size_t>(index) >= days.size()) continue;
            const auto h = static_cast<unsigned>(std::chrono::duration_cast<std::chrono::hours>(local - date).count());
            days[static_cast<std::size_t>(index)].counts[h] += hour.records;
        }
    }
    const auto assessments = frequency::assess(days, [&] { return stop.requested(); });
    if (stop.requested()) return {};
    std::map<std::pair<std::int64_t, unsigned>, const frequency::Assessment*> evaluated;
    for (const auto& assessment : assessments)
        evaluated.emplace(std::pair{days[assessment.day].date, assessment.hour}, &assessment);
    std::vector<FrequencyInterval> intervals;
    std::optional<FrequencyInterval> unknown;
    for (const auto& hour : hours) {
        if (stop.requested()) return {};
        if (hour.records == 0) continue;
        const auto local = zone->to_local(hour.start);
        const auto date = std::chrono::floor<std::chrono::days>(local);
        const auto h = static_cast<unsigned>(std::chrono::duration_cast<std::chrono::hours>(local - date).count());
        const auto at = evaluated.find({date.time_since_epoch().count(), h});
        const auto* assessment = at == evaluated.end() ? nullptr : at->second;
        FrequencyInterval current{hour, hour.start, std::min(hour.end, until), {}, {}};
        if (since) current.start = std::max(current.start, *since);
        if (assessment) {
            current.expected_count = assessment->expected_count;
            current.score = assessment->score;
        }
        if (!current.expected_count || !current.score) {
            current.expected_count.reset(); current.score.reset();
            if (!unknown || frequency_stronger(current, *unknown)) unknown = current;
        } else if (*current.score > 0) {
            if (!intervals.empty() && intervals.back().end == current.start) {
                auto& interval = intervals.back();
                interval.end = current.end;
                if (frequency_stronger(current, interval)) {
                    interval.peak = current.peak;
                    interval.expected_count = current.expected_count;
                    interval.score = current.score;
                }
            } else intervals.push_back(std::move(current));
        }
    }
    if (unknown) intervals.push_back(std::move(*unknown));
    std::stable_sort(intervals.begin(), intervals.end(), frequency_stronger);
    if (stop.requested()) return {};
    return intervals;
}

std::vector<std::pair<std::size_t, std::size_t>> frequency_selection_order(
    std::span<const std::vector<FrequencyInterval>> series, StopEvents stop) {
    std::vector<std::size_t> queues;
    for (std::size_t i = 0; i < series.size(); ++i) {
        if (stop.requested()) return {};
        if (!series[i].empty()) queues.push_back(i);
    }
    std::stable_sort(queues.begin(), queues.end(), [&](auto a, auto b) {
        return frequency_stronger(series[a].front(), series[b].front());
    });
    std::vector<std::pair<std::size_t, std::size_t>> order;
    for (std::size_t round = 0;; ++round) {
        bool added = false;
        for (const auto i : queues) {
            if (stop.requested()) return {};
            if (round < series[i].size()) {
                order.emplace_back(i, round);
                added = true;
            }
        }
        if (!added) break;
    }
    return order;
}

std::vector<LandingDirectory> landing_directories(std::span<const ProfileRecord> profiles, bool* complete) {
    std::vector<LandingDirectory> directories;
    bool located = true;
    if (complete) *complete = false;
    constexpr std::array kinds{LandingDirectoryKind::Temp, LandingDirectoryKind::RoamingAppData,
        LandingDirectoryKind::Public, LandingDirectoryKind::ProgramData, LandingDirectoryKind::Downloads};
    constexpr std::array variables{
        std::pair{L"%TEMP%", LandingDirectoryKind::Temp},
        std::pair{L"%APPDATA%", LandingDirectoryKind::RoamingAppData},
        std::pair{L"%PUBLIC%", LandingDirectoryKind::Public},
        std::pair{L"%PROGRAMDATA%", LandingDirectoryKind::ProgramData}};
    std::map<LandingDirectoryKind, std::set<std::wstring>> candidates;
    const auto add = [&](LandingDirectoryKind kind, std::wstring_view path) {
        if (path.find(L'%') != std::wstring_view::npos) return;
        auto normalized = device_path_to_dos(path);
        if (!normalized) return;
        auto directory = std::filesystem::path(*normalized);
        while (directory != directory.root_path() && directory.filename().empty()) directory = directory.parent_path();
        candidates[kind].insert(directory.wstring());
    };
    for (const auto& [variable, kind] : variables) {
        auto expanded = expand_system_variables(variable);
        if (expanded.data && *expanded.data) add(kind, **expanded.data);
    }
    for (const auto& profile : profiles) {
        if (!profile.profile_path) {
            located = false;
            continue;
        }
        const auto root = to_utf16(*profile.profile_path);
        if (!device_path_to_dos(root) || root.find(L'%') != std::wstring::npos) {
            located = false;
            continue;
        }
        add(LandingDirectoryKind::Temp, root + L"\\AppData\\Local\\Temp");
        add(LandingDirectoryKind::RoamingAppData, root + L"\\AppData\\Roaming");
        add(LandingDirectoryKind::Downloads, root + L"\\Downloads");
    }
    for (const auto kind : kinds) if (candidates[kind].empty()) {
        located = false;
    }
    std::set<std::wstring> seen;
    for (const auto kind : kinds)
        for (const auto& path : candidates[kind])
            if (seen.insert(fold_case(path)).second) directories.push_back({path, kind});
    if (complete) *complete = located;
    return directories;
}

std::optional<LandingDirectoryKind> landing_directory_kind(std::wstring_view path,
    std::span<const LandingDirectory> directories) {
    const auto normalized = device_path_to_dos(path);
    if (!normalized) return std::nullopt;
    for (const auto& directory : directories) {
        const bool direct_only = directory.kind == LandingDirectoryKind::RoamingAppData ||
            directory.kind == LandingDirectoryKind::ProgramData;
        if (path_under(*normalized, directory.path, direct_only)) return directory.kind;
    }
    return std::nullopt;
}

std::string render_projection(std::span<const ProjectionGroup> groups, StopEvents stop) {
    if (stop.requested()) return {};
    const auto budget = static_cast<std::uint64_t>(g_config.llm.working_context_tokens) *
        kProjectionContextPercent * kProjectionBytesPerToken / 100;
    std::vector<const ProjectionSection*> sections;
    std::vector<std::size_t> group_starts;
    group_starts.reserve(groups.size() + 1);
    for (const auto& group : groups) {
        group_starts.push_back(sections.size());
        for (const auto& section : group.sections) sections.push_back(&section);
    }
    group_starts.push_back(sections.size());
    const auto group_heading = [&](std::size_t index) {
        auto text = std::format("{}## {}\n", index ? "\n" : "", groups[index].title);
        // 中文审计译文：初始材料不可用；不表示该方向没有发现。
        if (groups[index].sections.empty()) text += "\nInitial material unavailable.\n";
        return text;
    };
    struct SectionOutput {
        std::size_t total = 0, shown = 0, rows = 0, facts_bytes = 0, fence_overhead = 0;
        std::map<std::pair<std::size_t, std::size_t>, const ProjectionRow*> selected;
        bool has_details = false;
    };
    std::vector<SectionOutput> rendered(sections.size());
    for (std::size_t index = 0; index < sections.size(); ++index) {
        const auto& section = *sections[index];
        auto& state = rendered[index];
        state.total = std::accumulate(section.rows.begin(), section.rows.end(), std::size_t{},
            [](std::size_t count, const ProjectionRow& row) { return count + row.count; });
    }
    const auto labels = [&](std::size_t index, std::size_t shown, std::size_t rows) {
        const auto& section = *sections[index];
        const auto& state = rendered[index];
        std::string prefix = "\n### " + section.title + "\n\n";
        if (!section.rows.empty() && (section.filtered || rows < section.rows.size())) {
            if (rows < section.rows.size())
                prefix += std::format("{} of {} entries shown; {} not shown due to display budget.\n",
                    shown, state.total, state.total - shown);
            else
                prefix += std::format("{} {}, all shown.\n", state.total, state.total == 1 ? "entry" : "entries");
        }
        prefix += section.note;
        if (!prefix.ends_with('\n')) prefix += '\n';
        return prefix;
    };
    std::string output;
    // Try the exact full layout first; selection is unnecessary when all facts fit.
    bool full = true;
    for (std::size_t group = 0; group < groups.size(); ++group) {
        if (stop.requested()) return {};
        output += group_heading(group);
        if (output.size() > budget) { full = false; break; }
        for (std::size_t index = group_starts[group]; index < group_starts[group + 1]; ++index) {
            const auto& section = *sections[index];
            output += labels(index, rendered[index].total, section.rows.size());
            if (output.size() > budget) { full = false; break; }
            std::string facts;
            const auto append_fact = [&](std::string_view value, bool line = false) {
                const auto newline = line && !value.ends_with('\n');
                const auto available = budget - output.size() - facts.size();
                if (value.size() > available || (newline && value.size() == available)) return false;
                facts += value;
                if (newline) facts += '\n';
                return true;
            };
            bool has_details = false;
            std::optional<std::span<const std::string>> previous_group;
            std::vector<const ProjectionRow*> ordered;
            ordered.reserve(section.rows.size());
            for (const auto& row : section.rows) ordered.push_back(&row);
            std::stable_sort(ordered.begin(), ordered.end(), [](const auto* a, const auto* b) {
                return a->display_order < b->display_order;
            });
            for (const auto* row : ordered) {
                if (stop.requested()) return {};
                if (!append_fact(row_prefix(section, *row, previous_group)) || !append_fact(row->text, true)) {
                    full = false;
                    break;
                }
                if (!row->details.empty()) {
                    if ((!has_details && !section.details_header.empty() &&
                            (!append_fact("\n") || !append_fact(section.details_header) || !append_fact("\n"))) ||
                        !append_fact(row->details, true)) {
                        full = false;
                        break;
                    }
                }
                has_details |= !row->details.empty();
                previous_group = std::span<const std::string>(row->group);
            }
            if (!full) break;
            if (!facts.empty()) output += fence_host_text(facts);
            if (output.size() > budget) { full = false; break; }
        }
        if (!full) break;
    }
    if (full) return output;
    output.clear();

    std::size_t used = 0;
    for (std::size_t group = 0; group < groups.size(); ++group) used += group_heading(group).size();
    for (std::size_t index = 0; index < sections.size(); ++index) used += labels(index, 0, 0).size();
    if (used > budget) throw std::length_error(std::format(
        "Projection byte budget {} cannot contain minimal coverage information ({} bytes).", budget, used));

    // Preserve each direction's own choice order; ranks from different directions are not comparable.
    std::vector<std::vector<std::pair<std::size_t, std::size_t>>> selections(groups.size());
    for (std::size_t group = 0; group < groups.size(); ++group) {
        auto& selection = selections[group];
        for (std::size_t index = group_starts[group]; index < group_starts[group + 1]; ++index)
            for (std::size_t ordinal = 0; ordinal < sections[index]->rows.size(); ++ordinal)
                selection.emplace_back(index, ordinal);
        std::stable_sort(selection.begin(), selection.end(), [&](const auto& a, const auto& b) {
            return sections[a.first]->rows[a.second].selection_order.value_or(std::numeric_limits<std::size_t>::max()) <
                sections[b.first]->rows[b.second].selection_order.value_or(std::numeric_limits<std::size_t>::max());
        });
    }
    const auto section_size = [&](std::size_t index) {
        const auto& state = rendered[index];
        return labels(index, state.shown, state.rows).size() + state.facts_bytes + state.fence_overhead;
    };
    const auto select = [&](std::size_t index, std::size_t ordinal, std::size_t limit) {
        const auto& section = *sections[index];
        auto& state = rendered[index];
        const auto& row = section.rows[ordinal];
        const auto key = std::pair{row.display_order, ordinal};
        const auto next = state.selected.lower_bound(key);
        if (next != state.selected.end() && next->first == key) return;
        std::optional<std::span<const std::string>> previous;
        if (next != state.selected.begin()) previous.emplace(std::prev(next)->second->group);
        auto addition = row_prefix(section, row, previous) + row_text(row.text);
        addition += row_details(section, row, !state.has_details);
        const auto old_next_prefix = next == state.selected.end() ? std::string{} :
            row_prefix(section, *next->second, previous);
        const auto new_next_prefix = next == state.selected.end() ? std::string{} :
            row_prefix(section, *next->second, std::span<const std::string>(row.group));
        // Only the successor's shared context changes. Moving the first sample header
        // to an earlier owner preserves its size and the already reserved fence overhead.
        const auto facts_bytes = state.facts_bytes + addition.size() + new_next_prefix.size() - old_next_prefix.size();
        const auto fence_overhead = std::max({state.fence_overhead,
            fence_host_text(addition).size() - addition.size(),
            new_next_prefix.empty() ? std::size_t{} :
                fence_host_text(new_next_prefix).size() - new_next_prefix.size()});
        // Any context removed from the successor moves to the inserted row, so its
        // backtick runs and those of earlier samples remain in the selected facts.
        const auto old_size = section_size(index);
        const auto new_size = labels(index, state.shown + row.count, state.rows + 1).size() + facts_bytes + fence_overhead;
        if (new_size > limit || new_size > budget - used + old_size) return;
        used = used - old_size + new_size;
        state.selected.emplace_hint(next, key, &row);
        state.facts_bytes = facts_bytes;
        state.fence_overhead = fence_overhead;
        state.shown += row.count;
        ++state.rows;
        state.has_details |= !row.details.empty();
    };
    // Each stage first protects byte shares for active directions and their active sections.
    // A second scan releases every unused share before the next stage may use the remainder.
    for (const bool expansion : {false, true}) {
        std::vector<std::size_t> active_sections(groups.size());
        std::size_t active_groups = 0;
        for (std::size_t group = 0; group < groups.size(); ++group) {
            if (stop.requested()) return {};
            for (std::size_t index = group_starts[group]; index < group_starts[group + 1]; ++index)
                active_sections[group] += std::ranges::any_of(sections[index]->rows,
                    [&](const auto& row) { return row.expansion == expansion; });
            active_groups += active_sections[group] != 0;
        }
        if (!active_groups) continue;
        const auto direction_share = (budget - used) / active_groups;
        std::vector<std::size_t> limits(sections.size());
        for (std::size_t group = 0; group < groups.size(); ++group) {
            if (!active_sections[group]) continue;
            const auto share = direction_share / active_sections[group];
            for (std::size_t index = group_starts[group]; index < group_starts[group + 1]; ++index)
                limits[index] = section_size(index) + share;
        }
        for (const bool shared : {false, true}) {
            std::vector<std::size_t> positions(groups.size());
            for (;;) {
                bool visited = false;
                for (std::size_t group = 0; group < groups.size(); ++group) {
                    if (stop.requested()) return {};
                    const auto& selection = selections[group];
                    auto& position = positions[group];
                    while (position < selection.size()) {
                        const auto [index, ordinal] = selection[position];
                        if (sections[index]->rows[ordinal].expansion == expansion) break;
                        ++position;
                    }
                    if (position == selection.size()) continue;
                    visited = true;
                    const auto [index, ordinal] = selection[position++];
                    select(index, ordinal, shared ? std::numeric_limits<std::size_t>::max() : limits[index]);
                }
                if (!visited) break;
            }
        }
    }
    // Rebuild in presentation order only after budget choices are final; details share their owner's choice.
    for (std::size_t group = 0; group < groups.size(); ++group) {
        if (stop.requested()) return {};
        output += group_heading(group);
        for (std::size_t index = group_starts[group]; index < group_starts[group + 1]; ++index) {
            const auto& state = rendered[index];
            output += labels(index, state.shown, state.rows);
            std::string facts;
            bool has_details = false;
            facts.reserve(state.facts_bytes);
            std::optional<std::span<const std::string>> previous;
            for (const auto& entry : state.selected) {
                if (stop.requested()) return {};
                const auto& row = *entry.second;
                facts += row_prefix(*sections[index], row, previous);
                facts += row_text(row.text);
                facts += row_details(*sections[index], row, !has_details);
                has_details |= !row.details.empty();
                previous = std::span<const std::string>(row.group);
            }
            if (!facts.empty()) output += fence_host_text(facts);
        }
    }
    if (output.size() != used || output.size() > budget)
        throw std::logic_error("Projection rendering violated its byte budget accounting.");
    return output;
}
}
