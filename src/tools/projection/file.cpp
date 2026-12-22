#include "tools/projection/file.h"

#include "data/account.h"
#include "data/file.h"
#include "data/signature.h"
#include "tools/overview.h"
#include "tools/file.h"
#include "tools/tools.h"
#include "store.h"

#include <filesystem>
#include <winioctl.h>
#include <format>
#include <map>
#include <set>
#include <tuple>

namespace investigator {
namespace {
constexpr std::size_t kFileChangeInitialDirectories = 20;

bool executable(std::string_view path) {
    const auto extension = fold_case(std::filesystem::path(to_utf16(path)).extension().wstring());
    for (auto value : kExecutableExtensions) if (extension == fold_case(to_utf16(value))) return true;
    return false;
}

bool download_payload(std::string_view path) {
    path = path.substr(0, path.find_first_of("?#"));
    if (executable(path)) return true;
    constexpr std::array extensions{L".msi", L".msix", L".msixbundle", L".appx", L".appxbundle",
        L".zip", L".7z", L".rar", L".tar", L".gz", L".bz2", L".xz", L".iso", L".img", L".cab",
        L".jar", L".lnk", L".vbe", L".jse", L".wsf", L".wsh", L".chm", L".psm1"};
    const auto extension = std::filesystem::path(to_utf16(path)).extension().wstring();
    return std::ranges::any_of(extensions, [&](auto candidate) { return equals_ignore_case(extension, candidate); });
}

std::string download_target_state(std::string_view path) {
    if (path.empty()) return "unknown";
    auto file = query_file_entry(path);
    if (!file.data) return "unknown";
    if (!*file.data) return "missing";
    auto signature = verify_file(path);
    return std::format("present ({})", signature.data ? signature_state_name(signature.data->state) : "Unchecked");
}

std::string parent_path(std::string_view path) {
    return to_utf8(std::filesystem::path(to_utf16(path)).parent_path().wstring());
}
std::string file_name(std::string_view path) {
    return to_utf8(std::filesystem::path(to_utf16(path)).filename().wstring());
}
std::wstring path_key(std::string_view path) { return fold_case(to_utf16(path)); }
std::string group_relative_path(std::string_view path, std::string_view directory) {
    const auto file = std::filesystem::path(to_utf16(path)).lexically_normal();
    const auto root = std::filesystem::path(to_utf16(directory)).lexically_normal();
    if (!file.is_absolute() || !root.is_absolute()) return std::string(path);
    const auto full = file.wstring();
    auto prefix = root.wstring();
    while (!prefix.empty() && (prefix.back() == L'\\' || prefix.back() == L'/')) prefix.pop_back();
    if (!path_under(full, prefix, false)) return std::string(path);
    return to_utf8(std::wstring_view(full).substr(prefix.size() + 1));
}
std::string directory_display(std::string_view path, std::span<const PathAlias> aliases) {
    auto value = path_display(path, aliases);
    if (!value.ends_with('\\')) value += '\\';
    return value;
}

void append_executions(ProjectionSection& section, std::span<const ExecutionRecord> history,
    std::span<const std::wstring> execution_roots, std::span<const PathAlias> aliases, StopEvents stop) {
    struct ExecutionGroup {
        std::string name;
        std::optional<std::string> path;
        std::optional<UtcTime> run_at;
        std::set<std::string> sources;
        std::optional<std::uint64_t> run_count;
    };
    std::map<std::pair<std::string, std::wstring>, ExecutionGroup> executions;
    for (const auto& entry : history) {
        if (stop.requested()) return;
        if (entry.path && path_in_windows(*entry.path)) continue;
        const auto name = std::filesystem::path(to_utf16(entry.path.value_or(entry.name))).filename().wstring();
        const bool named_tool = std::ranges::any_of(kExecutionNames, [&](auto candidate) {
            return equals_ignore_case(name, to_utf16(candidate));
        });
        const bool user_path = entry.path && std::ranges::any_of(execution_roots, [&](const auto& root) {
            return path_under(to_utf16(*entry.path), root, false);
        });
        const bool unresolved = entry.path && starts_with_ignore_case(to_utf16(*entry.path), L"\\Device\\");
        if (name.empty() || (!named_tool && !user_path && !unresolved && (entry.path || !executable(entry.name)))) continue;
        const bool located = entry.path && !unresolved;
        // Prefetch folds names without claiming a shared path; other unresolved traces retain source identity.
        const auto key = std::pair{entry.user_sid.value_or(""),
            fold_case(entry.source == "prefetch" ? L"prefetch\t" + name :
                to_utf16(located ? *entry.path : entry.source + "\t" + entry.evidence_key))};
        const auto time = entry.source == "prefetch" ? entry.earliest_run : entry.last_run;
        auto [at, inserted] = executions.try_emplace(key,
            ExecutionGroup{to_utf8(name), entry.path, time, {}, entry.run_count});
        auto& group = at->second;
        if (!inserted && entry.source == "prefetch") {
            if (group.run_count && entry.run_count) *group.run_count += *entry.run_count;
            else group.run_count.reset();
        }
        group.sources.insert(entry.source);
        if (time && (!group.run_at || (entry.source == "prefetch" ? *time < *group.run_at : *time > *group.run_at)))
            group.run_at = time;
    }
    if (std::ranges::any_of(executions, [](const auto& entry) { return !entry.second.run_at; }))
        // 中文审计译文：无时间戳的痕迹，其年代未知。
        section.note += "- Traces without a timestamp have unknown age.\n";
    std::map<std::pair<std::string, std::string>, std::map<std::wstring, std::vector<ExecutionGroup>>> execution_rows;
    for (auto& [key, group] : executions) {
        if (stop.requested()) return;
        const auto directory = group.path && !starts_with_ignore_case(to_utf16(*group.path), L"\\Device\\") ?
            path_key(parent_path(*group.path)) : std::wstring{};
        std::string sources;
        for (const auto source : {"prefetch", "bam", "userassist"})
            if (group.sources.contains(source)) { if (!sources.empty()) sources += ','; sources += source; }
        execution_rows[{key.first, sources}][directory].push_back(std::move(group));
    }
    std::vector<std::pair<std::optional<UtcTime>, ProjectionRow>> choices;
    for (auto& [identity, directories] : execution_rows) {
        if (stop.requested()) return;
        for (auto& [directory, groups] : directories) {
            if (stop.requested()) return;
            const auto display_directory = directory.empty() ? std::string{} :
                directory_display(parent_path(*groups.front().path), aliases);
            std::sort(groups.begin(), groups.end(), [](const auto& a, const auto& b) {
                if (a.run_at != b.run_at) return a.run_at > b.run_at;
                return std::tie(a.name, a.path) < std::tie(b.name, b.path);
            });
            for (const auto& group : groups) {
                if (stop.requested()) return;
                const bool prefetch = group.sources.contains("prefetch");
                const auto name = prefetch ? group.name + " x" +
                    (group.run_count ? std::to_string(*group.run_count) : "?") : group.name;
                auto text = tsv_row({group.run_at ? projection_time(*group.run_at) : "-", name});
                std::vector<std::string> context{
                    tsv_row({identity.first.empty() ? "unknown" : account_display(identity.first)}),
                    tsv_row({identity.second})};
                if (!directory.empty()) context.push_back(tsv_row({display_directory}));
                choices.push_back({group.run_at, {std::move(text), 1, std::move(context), choices.size()}});
            }
        }
    }
    std::stable_sort(choices.begin(), choices.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    for (auto& choice : choices) section.rows.push_back(std::move(choice.second));
}

void append_file_changes(ProjectionSection& section, std::span<const UsnFileChange> changes,
    std::span<const ExecutionRecord> history, std::span<const BrowserDownload> downloads,
    std::span<const PathAlias> aliases, StopEvents stop) {
    struct ParentPath { std::string path; bool historical; };
    std::map<UsnFileIdentity, ParentPath> parents;
    std::map<UsnFileIdentity, std::map<std::uint64_t, const UsnEvent*>> files;
    for (const auto& chain : changes) {
        if (stop.requested()) return;
        const auto latest = std::ranges::max_element(chain.events, {}, &UsnEvent::usn);
        if (latest != chain.events.end() && chain.last_parent_path && !chain.last_parent_path->empty()) {
            const auto [at, inserted] = parents.try_emplace(UsnFileIdentity{chain.volume_serial, chain.journal_id,
                latest->parent_file_id}, ParentPath{*chain.last_parent_path, chain.parent_path_historical});
            if (!inserted && at->second.historical && !chain.parent_path_historical)
                at->second = {*chain.last_parent_path, false};
        }
        for (const auto& event : chain.events) {
            if (stop.requested()) return;
            if (!event.is_directory) files[{chain.volume_serial, chain.journal_id, chain.file_id}].try_emplace(event.usn, &event);
        }
    }
    const auto resolved_path = [&](const UsnFileIdentity& identity, const UsnEvent& event) {
        const auto found = parents.find({std::get<0>(identity), std::get<1>(identity), event.parent_file_id});
        if (found == parents.end() || event.file_name.empty()) return std::string{};
        auto path = found->second.path;
        if (!path.ends_with('\\')) path += '\\';
        return path + event.file_name;
    };
    struct FileActivity {
        UsnFileIdentity identity;
        std::string path, events;
        std::optional<UtcTime> last;
        bool linked;
    };
    struct Directory {
        std::string path;
        std::size_t changed_files = 0;
        std::map<std::wstring, std::size_t> types;
        std::vector<FileActivity> leads;
    };
    std::set<std::wstring> linked_paths;
    for (const auto& item : history) if (item.path) linked_paths.insert(path_key(*item.path));
    for (const auto& item : downloads)
        if (item.target_path) linked_paths.insert(path_key(*item.target_path));
    std::map<std::wstring, Directory> directories;
    std::map<std::wstring, bool> valid_signatures;
    for (const auto& [identity, records] : files) {
        if (stop.requested()) return;
        if (!std::ranges::any_of(records, [](const auto& entry) { return (entry.second->reason_mask & ~USN_REASON_CLOSE) != 0; })) continue;
        const UsnEvent* anchor = nullptr;
        std::string path;
        for (auto it = records.rbegin(); it != records.rend(); ++it) {
            if (stop.requested()) return;
            path = resolved_path(identity, *it->second);
            if (!path.empty()) { anchor = it->second; break; }
        }
        if (!anchor) continue;
        const auto directory = parent_path(path);
        auto& group = directories[path_key(directory)];
        if (group.path.empty()) group.path = directory;
        ++group.changed_files;
        // Overall changed-file distributions are independent of lead selection and signature filtering.
        const auto extension = fold_case(std::filesystem::path(to_utf16(path)).extension().wstring());
        ++group.types[extension];
        if (!std::ranges::any_of(records,
            [](const auto& entry) { return executable(entry.second->file_name); })) continue;
        bool linked = false;
        for (const auto& [usn, event] : records) {
            if (stop.requested()) return;
            const auto known = resolved_path(identity, *event);
            if (!known.empty() && linked_paths.contains(path_key(known))) linked = true;
        }
        const auto display_path = [&](const UsnEvent& event) {
            const auto known = resolved_path(identity, event);
            return known.empty() ? event.file_name : path_display(group_relative_path(known, directory), aliases);
        };
        struct Event {
            std::uint64_t usn;
            unsigned order;
            std::optional<UtcTime> time;
            std::string text;
        };
        std::vector<Event> events;
        const auto add = [&](const UsnEvent& event, unsigned order, std::string text) {
            events.push_back({event.usn, order, event.timestamp, std::move(text)});
        };
        const auto move = [&](const UsnEvent* old, const UsnEvent* next) {
            const auto from = old ? resolved_path(identity, *old) : std::string{};
            const auto to = next ? resolved_path(identity, *next) : std::string{};
            if (!from.empty() && !to.empty()) {
                if (path_key(from) == path_key(to)) return;
                const bool same_directory = path_key(parent_path(from)) == path_key(parent_path(to));
                const auto verb = same_directory ? "renamed from " : "moved from ";
                add(*next, 1, std::string(verb) + display_path(*old) + " to " + display_path(*next));
            } else if (!from.empty()) add(next ? *next : *old, 1, "moved from " + display_path(*old));
            else if (!to.empty()) add(*next, 1, "moved to " + display_path(*next));
        };
        const UsnEvent* pending_old = nullptr;
        std::uint32_t accumulated_reasons = 0;
        std::optional<std::tuple<std::uint32_t, std::uint64_t, std::string>> previous_rename;
        for (const auto& [usn, event] : records) {
            if (stop.requested()) return;
            const auto fresh = event->reason_mask & ~accumulated_reasons;
            // USN reasons accumulate until CLOSE; repeated bits are not new physical operations.
            accumulated_reasons |= event->reason_mask;
            if ((fresh & USN_REASON_FILE_CREATE) && !event->file_name.empty())
                add(*event, 0, "created " + display_path(*event));
            auto rename = event->reason_mask & (USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME);
            if (rename == (USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME)) {
                const auto fresh_rename = fresh & rename;
                if (fresh_rename == USN_REASON_RENAME_NEW_NAME && pending_old) rename = USN_REASON_RENAME_NEW_NAME;
                else if (fresh_rename == USN_REASON_RENAME_OLD_NAME) rename = USN_REASON_RENAME_OLD_NAME;
                else if (!fresh_rename) rename = 0;
            }
            const auto endpoint = std::tuple{rename, event->parent_file_id, event->file_name};
            if (rename && (!previous_rename || *previous_rename != endpoint)) {
                previous_rename = endpoint;
                if (rename == USN_REASON_RENAME_OLD_NAME) {
                    if (pending_old) move(pending_old, nullptr);
                    pending_old = event;
                } else if (rename == USN_REASON_RENAME_NEW_NAME) {
                    move(pending_old, event);
                    pending_old = nullptr;
                } else {
                    if (pending_old) move(pending_old, nullptr);
                    pending_old = nullptr;
                    if (!event->file_name.empty()) add(*event, 1, "path changed at " + display_path(*event));
                }
            }
            if ((fresh & USN_REASON_FILE_DELETE) && !event->file_name.empty())
                add(*event, 2, "deleted " + display_path(*event));
            if (event->reason_mask & USN_REASON_CLOSE) accumulated_reasons = 0;
        }
        if (pending_old) move(pending_old, nullptr);
        if (events.empty()) continue;
        const auto parent = parents.find({std::get<0>(identity), std::get<1>(identity), anchor->parent_file_id});
        // A historical name must not inherit the signature of today's possibly unrelated file at that path.
        if (anchor == records.rbegin()->second && !parent->second.historical) {
            const auto [at, inserted] = valid_signatures.try_emplace(path_key(path), false);
            if (inserted) {
                auto file = query_file_entry(path);
                if (file.data && *file.data && (**file.data).attributes &&
                    !(*(**file.data).attributes & FILE_ATTRIBUTE_DIRECTORY)) {
                    auto signature = verify_file(path);
                    at->second = signature.data && signature.data->state == SignatureState::Valid;
                }
            }
            if (at->second) continue;
        }
        std::sort(events.begin(), events.end(), [](const auto& a, const auto& b) {
            return std::tie(a.usn, a.order) < std::tie(b.usn, b.order);
        });
        std::string text;
        auto last = events.front().time;
        for (const auto& event : events) {
            if (stop.requested()) return;
            if (!text.empty()) text += " -> ";
            text += (event.time ? projection_time(*event.time) : "-") + " " + event.text;
            last = std::max(last, event.time);
        }
        group.leads.push_back({identity, std::move(path), std::move(text), last, linked});
    }
    const auto lead_before = [](const FileActivity& a, const FileActivity& b) {
        if (a.linked != b.linked) return a.linked > b.linked;
        if (a.last != b.last) return a.last > b.last;
        const auto a_path = path_key(a.path), b_path = path_key(b.path);
        return a_path != b_path ? a_path < b_path : a.identity < b.identity;
    };
    std::vector<Directory*> directory_choices;
    for (auto& [key, directory] : directories) {
        if (stop.requested()) return;
        auto& items = directory.leads;
        if (items.empty()) continue;
        std::sort(items.begin(), items.end(), lead_before);
        directory_choices.push_back(&directory);
    }
    std::sort(directory_choices.begin(), directory_choices.end(), [&lead_before](const auto* a, const auto* b) {
        return lead_before(a->leads.front(), b->leads.front());
    });
    // 中文审计译文：目录分布包括所有已采集的变化文件，包含仅更新数据的文件。
    // 明细变化链必须至少有一个名称命中可执行后缀；初始按 {} 个目录、每目录 {} 个文件选材，共享展示预算可使数量减少或增加。
    section.note += std::format("- Directory distributions include captured changed files, including data-only updates. Detailed chains require at least one name with an executable extension. Initial selection uses {} directories and {} files per directory; shared display budget may reduce or expand these counts.\n",
        kFileChangeInitialDirectories, kFileProjectionInitialChangesPerDirectory);
    struct Choice {
        Directory* directory;
        std::size_t directory_order, ordinal;
        ProjectionRow row;
    };
    std::vector<Choice> choices;
    for (std::size_t rank = 0; rank < directory_choices.size(); ++rank) {
        if (stop.requested()) return;
        auto& directory = *directory_choices[rank];
        std::string distribution;
        for (const auto& [extension, count] : directory.types) {
            if (!distribution.empty()) distribution += ", ";
            distribution += std::format("{}: {}", extension.empty() ? "no extension" : to_utf8(extension), count);
        }
        const auto context = std::vector<std::string>{tsv_row({std::format(
            "{}（{} changed files; {}）", directory_display(directory.path, aliases), directory.changed_files, distribution)})};
        for (std::size_t i = 0; i < directory.leads.size(); ++i) {
            if (stop.requested()) return;
            auto& item = directory.leads[i];
            // Release each full source chain after encoding, rather than retaining a second copy of every chain.
            const auto events = std::move(item.events);
            ProjectionRow row{tsv_row({file_name(item.path), events}), 1, context};
            row.expansion = rank >= kFileChangeInitialDirectories || i >= kFileProjectionInitialChangesPerDirectory;
            choices.push_back({&directory, rank, i, std::move(row)});
        }
    }
    std::sort(choices.begin(), choices.end(), [](const auto& a, const auto& b) {
        const auto a_path = path_key(a.directory->path), b_path = path_key(b.directory->path);
        return a_path != b_path ? a_path < b_path : a.ordinal < b.ordinal;
    });
    for (std::size_t i = 0; i < choices.size(); ++i) choices[i].row.display_order = i;
    std::sort(choices.begin(), choices.end(), [&](const auto& a, const auto& b) {
        if (a.row.expansion != b.row.expansion) return a.row.expansion < b.row.expansion;
        if (!a.row.expansion) return lead_before(a.directory->leads[a.ordinal], b.directory->leads[b.ordinal]);
        const auto a_round = a.directory_order < kFileChangeInitialDirectories ?
            a.ordinal - kFileProjectionInitialChangesPerDirectory : a.ordinal;
        const auto b_round = b.directory_order < kFileChangeInitialDirectories ?
            b.ordinal - kFileProjectionInitialChangesPerDirectory : b.ordinal;
        return std::tie(a_round, a.directory_order) < std::tie(b_round, b.directory_order);
    });
    section.rows.reserve(choices.size());
    for (auto& choice : choices) section.rows.push_back(std::move(choice.row));
}

struct RecentFile {
    std::string path;
    std::optional<std::uint64_t> size;
    std::optional<UtcTime> modified;
    SignatureState signature;
    bool installed;
    std::string directory{};
};

struct DirectoryDistribution {
    std::size_t files = 0;
    std::map<std::wstring, std::size_t> types;
    bool complete = false;
};

std::map<std::wstring, DirectoryDistribution> directory_distributions(std::span<const std::string> paths, StopEvents stop) {
    std::map<std::wstring, DirectoryDistribution> distributions;
    std::map<std::wstring, std::wstring> parents;
    std::vector<std::string> pending;
    for (auto at = paths.rbegin(); at != paths.rend(); ++at) {
        if (stop.requested()) return distributions;
        distributions.try_emplace(path_key(*at));
        pending.push_back(*at);
    }
    std::set<std::wstring> scanned;
    std::size_t inspected = 0;
    while (!pending.empty() && inspected < kFileProjectionScanLimit) {
        if (stop.requested()) return distributions;
        auto path = std::move(pending.back());
        pending.pop_back();
        const auto key = path_key(path);
        if (!scanned.insert(key).second) continue;
        auto& distribution = distributions.at(key);
        auto listed = list_directory(path, stop, kFileProjectionScanLimit - inspected);
        if (!listed.data || !*listed.data) continue;
        distribution.complete = (**listed.data).complete;
        for (const auto& file : (**listed.data).entries) {
            if (stop.requested()) return distributions;
            ++inspected;
            if (!file.attributes) { distribution.complete = false; continue; }
            if (*file.attributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (!(*file.attributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                    const auto child = path_key(file.path);
                    distributions.try_emplace(child);
                    parents.try_emplace(child, key);
                    pending.push_back(file.path);
                }
                continue;
            }
            ++distribution.files;
            ++distribution.types[fold_case(std::filesystem::path(to_utf16(file.path)).extension().wstring())];
        }
    }
    if (!pending.empty()) log_failure("collecting folder distributions",
        std::format("object collection limit {} reached", kFileProjectionScanLimit));
    std::vector<std::wstring> deepest;
    for (const auto& [path, distribution] : distributions) deepest.push_back(path);
    std::sort(deepest.begin(), deepest.end(), [](const auto& a, const auto& b) { return a.size() > b.size(); });
    // Propagate child counts and completeness once, after all direct directory contents are known.
    for (const auto& path : deepest) {
        if (stop.requested()) return distributions;
        const auto parent = parents.find(path);
        if (parent == parents.end()) continue;
        const auto& child = distributions.at(path);
        auto& target = distributions.at(parent->second);
        target.files += child.files;
        for (const auto& [extension, count] : child.types) target.types[extension] += count;
        target.complete &= child.complete;
    }
    return distributions;
}

void append_recent_files(ProjectionSection& section, const std::vector<RecentFile>& recent,
    std::span<const LandingDirectory> roots, std::span<const PathAlias> aliases, StopEvents stop) {
    const auto rank = [](const RecentFile& item) {
        return std::pair{item.signature == SignatureState::Invalid || item.signature == SignatureState::Unsigned ? 0 : 1, item.installed};
    };
    const auto ordered = [&](const RecentFile* a, const RecentFile* b) {
        if (rank(*a) != rank(*b)) return rank(*a) < rank(*b);
        if (a->modified != b->modified) return a->modified > b->modified;
        return path_key(a->path) < path_key(b->path);
    };
    struct Directory {
        std::string path;
        std::vector<const RecentFile*> items;
        const RecentFile* best = nullptr;
        std::optional<UtcTime> last;
    };
    std::map<std::wstring, Directory> directories;
    const auto append = [&](const std::string& path, const std::vector<const RecentFile*>& members) {
        auto& directory = directories[path_key(path)];
        directory.path = path;
        for (const auto* item : members) {
            if (stop.requested()) return;
            if (!directory.best || ordered(item, directory.best)) directory.best = item;
            directory.last = std::max(directory.last, item->modified);
        }
        directory.items.insert(directory.items.end(), members.begin(), members.end());
    };
    std::map<std::wstring, std::vector<const RecentFile*>> unassigned;
    for (const auto& file : recent) {
        if (stop.requested()) return;
        if (!file.directory.empty()) {
            append(file.directory, {&file});
            continue;
        }
        auto root = parent_path(file.path);
        std::size_t length = 0;
        for (const auto& directory : roots)
            if (directory.path.size() > length && path_under(to_utf16(file.path), directory.path, false)) {
                root = to_utf8(directory.path); length = directory.path.size();
            }
        unassigned[path_key(root)].push_back(&file);
    }
    for (const auto& [root, members] : unassigned) {
        if (stop.requested()) return;
        std::set<const RecentFile*> consumed;
        std::map<std::wstring, std::vector<const RecentFile*>> ancestors;
        for (const auto* file : members) {
            if (stop.requested()) return;
            auto directory = path_key(parent_path(file->path));
            for (;;) {
                if (stop.requested()) return;
                ancestors[directory].push_back(file);
                if (directory == root) break;
                const auto parent = path_key(parent_path(to_utf8(directory)));
                if (parent.empty() || parent == directory || !path_under(directory, root, false)) break;
                directory = parent;
            }
        }
        std::vector<std::wstring> deepest;
        for (const auto& [directory, items] : ancestors) deepest.push_back(directory);
        std::sort(deepest.begin(), deepest.end(), [](const auto& a, const auto& b) {
            if (a.size() != b.size()) return a.size() > b.size();
            return a < b;
        });
        for (const auto& directory : deepest) {
            if (stop.requested()) return;
            std::vector<const RecentFile*> unclaimed;
            for (const auto* file : ancestors.at(directory)) if (!consumed.contains(file)) unclaimed.push_back(file);
            if (unclaimed.size() <= kActivityDetailLimit) continue;
            consumed.insert(unclaimed.begin(), unclaimed.end());
            append(to_utf8(directory), unclaimed);
        }
        for (const auto* file : members)
            if (!consumed.contains(file)) append(parent_path(file->path), {file});
    }
    std::vector<Directory*> ordered_directories;
    for (auto& [key, directory] : directories) ordered_directories.push_back(&directory);
    std::sort(ordered_directories.begin(), ordered_directories.end(), [&](const auto* a, const auto* b) {
        if (rank(*a->best) != rank(*b->best)) return rank(*a->best) < rank(*b->best);
        if (a->last != b->last) return a->last > b->last;
        return path_key(a->path) < path_key(b->path);
    });
    std::vector<std::string> paths;
    for (const auto* directory : ordered_directories) paths.push_back(directory->path);
    const auto distributions = directory_distributions(paths, stop);
    if (stop.requested()) return;
    struct Choice {
        const RecentFile* file;
        std::size_t directory_order, ordinal;
        ProjectionRow row;
    };
    std::vector<Choice> choices;
    choices.reserve(recent.size());
    for (std::size_t directory_order = 0; directory_order < ordered_directories.size(); ++directory_order) {
        auto* directory = ordered_directories[directory_order];
        if (stop.requested()) return;
        std::sort(directory->items.begin(), directory->items.end(), ordered);
        std::vector<const RecentFile*> selected;
        std::set<const RecentFile*> chosen;
        // Within each signature/registration rank, cover extensions, then distinct forms, then retain all remaining files.
        for (std::size_t begin = 0; begin < directory->items.size();) {
            std::size_t end = begin + 1;
            while (end < directory->items.size() && rank(*directory->items[end]) == rank(*directory->items[begin])) ++end;
            std::set<std::wstring> extensions;
            std::set<std::tuple<std::wstring, std::optional<std::uint64_t>, SignatureState>> forms;
            for (unsigned pass = 0; pass < 3; ++pass) {
                for (auto i = begin; i < end; ++i) {
                    if (stop.requested()) return;
                    const auto* item = directory->items[i];
                    if (chosen.contains(item)) continue;
                    const auto name = fold_case(to_utf16(file_name(item->path)));
                    const auto extension = fold_case(std::filesystem::path(name).extension().wstring());
                    const auto form = std::tuple{name, item->size, item->signature};
                    if (pass == 0 && extensions.contains(extension)) continue;
                    if (pass == 1 && forms.contains(form)) continue;
                    extensions.insert(extension);
                    forms.insert(form);
                    chosen.insert(item);
                    selected.push_back(item);
                }
            }
            begin = end;
        }
        const auto& distribution = distributions.at(path_key(directory->path));
        std::string types;
        for (const auto& [extension, count] : distribution.types) {
            if (!types.empty()) types += ", ";
            types += std::format("{}: {}", extension.empty() ? "no extension" : to_utf8(extension), count);
        }
        const auto group = std::vector<std::string>{tsv_row({std::format(
            "{}（{} files; {} matching files; {}{}）",
            directory_display(directory->path, aliases), distribution.files, directory->items.size(),
            types.empty() ? "none" : types, distribution.complete ? "" : "; partial statistics")})};
        for (std::size_t i = 0; i < selected.size(); ++i) {
            if (stop.requested()) return;
            const auto* file = selected[i];
            ProjectionRow row{tsv_row({group_relative_path(file->path, directory->path),
                file->size ? std::to_string(*file->size) : "-", file->modified ? projection_time(*file->modified) : "-", signature_state_name(file->signature)}), 1, group};
            row.expansion = i >= kFileProjectionInitialFilesPerSoftware;
            choices.push_back({file, directory_order, i, std::move(row)});
        }
    }
    std::sort(choices.begin(), choices.end(), [&](const auto& a, const auto& b) {
        if (a.directory_order != b.directory_order) return a.directory_order < b.directory_order;
        return ordered(a.file, b.file);
    });
    for (std::size_t i = 0; i < choices.size(); ++i) choices[i].row.display_order = i;
    std::sort(choices.begin(), choices.end(), [](const auto& a, const auto& b) {
        if (a.row.expansion != b.row.expansion) return a.row.expansion < b.row.expansion;
        return std::tie(a.ordinal, a.directory_order) < std::tie(b.ordinal, b.directory_order);
    });
    section.rows.reserve(choices.size());
    for (auto& choice : choices) section.rows.push_back(std::move(choice.row));
    // 中文审计译文：每个软件目录初始选材 {} 个匹配文件，共享展示预算可使数量减少或增加；目录分布按类型描述所有已采集文件。
    section.note += std::format("- Initial selection uses {} matching files per software directory; shared display budget may reduce or expand this count. Directory distributions describe captured files by type.\n",
        kFileProjectionInitialFilesPerSoftware);
}

struct LandingScanResult {
    std::vector<RecentFile> records;
    bool complete = true;
};

LandingScanResult scan_landing_files(std::span<const std::wstring> directories,
    std::span<const LandingDirectory> roots,
    std::span<const std::wstring> software, StopEvents stop) {
    LandingScanResult result;
    SoftwareDirectoryResolver software_directories(stop);
    std::set<std::wstring> seen_paths;
    std::set<std::wstring> visited_directories;
    // Normalize overlapping roots for one visit each; an earlier failed visit must remain a coverage loss.
    DevicePathMappings mappings;
    const auto directory_key = [&](std::wstring_view path) {
        auto directory = std::filesystem::path(device_path_to_dos(path, &mappings).value_or(std::wstring(path)));
        while (!directory.empty() && directory != directory.root_path() && directory.filename().empty())
            directory = directory.parent_path();
        return fold_case(directory.wstring());
    };
    std::size_t inspected = 0;
    bool collection_limit_reached = false;
    for (std::size_t root = 0; root < directories.size(); ++root) {
        const auto& directory = directories[root];
        if (stop.requested()) return result;
        const auto root_key = directory_key(directory);
        if (visited_directories.contains(root_key)) continue;
        if (inspected >= kFileProjectionScanLimit) {
            visited_directories.insert(root_key);
            result.complete = false;
            collection_limit_reached = true;
            continue;
        }
        std::vector<std::filesystem::path> pending{directory};
        while (!pending.empty() && inspected < kFileProjectionScanLimit) {
            if (stop.requested()) return result;
            auto current = std::move(pending.back());
            pending.pop_back();
            if (!visited_directories.insert(directory_key(current.wstring())).second) continue;
            std::error_code error;
            std::filesystem::directory_iterator iterator(current, error), end;
            if (error) {
                if (error != std::errc::no_such_file_or_directory && error != std::errc::not_a_directory) {
                    result.complete = false;
                    log_failure("opening landing directory " + to_utf8(current.wstring()), win32_failure(error.value()));
                }
                continue;
            }
            while (iterator != end && inspected < kFileProjectionScanLimit) {
                if (stop.requested()) return result;
                const auto entry = *iterator;
                ++inspected;
                const auto status = entry.symlink_status(error);
                if (error) {
                    if (error != std::errc::no_such_file_or_directory) {
                        result.complete = false;
                        log_failure("reading landing entry status " + to_utf8(entry.path().wstring()), win32_failure(error.value()));
                    }
                    error.clear();
                } else if (status.type() == std::filesystem::file_type::unknown || status.type() == std::filesystem::file_type::none) {
                    result.complete = false;
                } else if (std::filesystem::is_directory(status)) {
                    const auto attributes = GetFileAttributesW(entry.path().c_str());
                    if (attributes == INVALID_FILE_ATTRIBUTES) {
                        result.complete = false;
                        const auto code = GetLastError();
                        log_failure("GetFileAttributesW " + to_utf8(entry.path().wstring()), win32_failure(code));
                    }
                    else if (!(attributes & FILE_ATTRIBUTE_REPARSE_POINT)) pending.push_back(entry.path());
                }
                if (std::filesystem::is_regular_file(status)) {
                    const auto path = to_utf8(entry.path().wstring());
                    if (landing_directory_kind(entry.path().wstring(), roots) && executable(path) &&
                        seen_paths.insert(fold_case(to_utf16(path))).second) {
                        auto file = query_file_entry(path);
                        const FileEntry* metadata = file.data && *file.data ? &**file.data : nullptr;
                        auto signature = verify_file(path);
                        if (!signature.data || signature.data->state != SignatureState::Valid) {
                            const auto installation = installed_for_path(path, software);
                            result.records.push_back({path, metadata ? metadata->size : std::nullopt,
                                metadata ? metadata->modified : std::nullopt,
                                signature.data ? signature.data->state : SignatureState::Unchecked,
                                !installation.empty(), software_directories.resolve(path, installation)});
                        }
                    }
                }
                iterator.increment(error);
                if (error) {
                    result.complete = false;
                    log_failure("enumerating landing directory " + to_utf8(current.wstring()), win32_failure(error.value()));
                    break;
                }
            }
            if (iterator != end && inspected >= kFileProjectionScanLimit) {
                result.complete = false;
                collection_limit_reached = true;
            }
        }
        if (inspected >= kFileProjectionScanLimit && std::ranges::any_of(pending, [&](const auto& path) {
                return !visited_directories.contains(directory_key(path.wstring()));
            })) {
            result.complete = false;
            collection_limit_reached = true;
        }
    }
    if (collection_limit_reached) log_failure("scanning landing paths",
        std::format("object collection limit {} reached", kFileProjectionScanLimit));
    return result;
}
}

std::vector<ProjectionSection> project_files(StopEvents stop) {
    if (stop.requested()) return {};
    std::vector<ProjectionSection> sections{
        {"Recent executions", {}},
        {"Recent downloads", {}},
        {"Recent file changes", {}},
        {"Suspicious paths", {}}};
    // 中文审计译文：
    // 已知路径只在各原始用户身份内归并；未解析的非 Prefetch 痕迹按来源分别保留。
    // run_at 为保留的 Prefetch 运行时间最早值，其它来源为该用户和目标的最新痕迹时间。
    // Prefetch 名称合并，原生 RunCount 总和记作 xN；x? 表示有计数未取得。
    // 同名不证明同路径，最早保留时间未必是首次执行；未记录用户的痕迹分别保留。
    sections[0].note = "Known paths merge only within each original user identity; unresolved non-Prefetch traces remain source-specific. run_at is the earliest retained Prefetch run or the latest trace time for that user and target in other sources. Prefetch names are folded with native RunCount totals as xN; x? means a count was unavailable. A shared name does not establish one path, and the earliest retained time is not necessarily the first execution. Traces without a recorded user remain separate.\n";
    // 中文审计译文：
    // 目标缺失不证明曾被删除或下载成功；current_state 描述当前文件，不是历史内容。
    sections[1].note = "A missing target does not prove deletion or a successful download. current_state describes the present file, not historical contents.\n";
    // 中文审计译文：
    // 成员路径相对于共享目录。
    sections[3].note = "Member paths are relative to the shared directory.\n";
    sections[2].header = "file\tevents";
    sections[3].header = "path\tsize\tmodified\tsignature";
    for (auto& section : sections) section.filtered = true;
    sections[0].header = "run_at\tname";
    const auto aliases = collect_path_aliases();
    sections[1].header = "started_at\turl\ttarget_path\tcurrent_state";
    const auto installations = collect_installation_directories(stop);
    if (stop.requested()) return {};
    bool history_complete = false;
    auto history = collect_execution_history(std::nullopt, stop, nullptr, &history_complete);
    bool profiles_complete = false;
    auto profiles = query_profiles(stop, &profiles_complete);
    bool candidates_complete = false;
    auto candidates = landing_directories(profiles.data ?
        std::span<const ProfileRecord>(*profiles.data) : std::span<const ProfileRecord>{}, &candidates_complete);
    std::vector<std::wstring> execution_roots;
    std::vector<std::wstring> directories;
    bool unchecked_directories = false;
    for (const auto& candidate : candidates) {
        if (stop.requested()) return {};
        execution_roots.push_back(candidate.path);
        std::error_code error;
        const auto status = std::filesystem::status(candidate.path, error);
        if (error == std::errc::no_such_file_or_directory || error == std::errc::not_a_directory) continue;
        if (error) {
            unchecked_directories = true;
            log_failure("checking landing directory " + to_utf8(candidate.path), win32_failure(error.value()));
        }
        else if (std::filesystem::is_directory(status)) directories.push_back(candidate.path);
    }
    if (profiles.data) for (const auto& profile : *profiles.data)
        if (profile.profile_path) execution_roots.push_back(to_utf16(*profile.profile_path));
    if (!history.data) sections[0].note = "Execution history could not be read.\n";
    else {
        if (!history_complete) sections[0].note += "Some execution sources could not be read.\n";
        append_executions(sections[0], *history.data, execution_roots, aliases, stop);
    }
    bool downloads_complete = false;
    auto downloads = query_browser_downloads(stop, &downloads_complete);
    if (!downloads.data) sections[1].note = "Download history could not be read.\n";
    else if (!downloads_complete) sections[1].note += "Some download sources could not be read.\n";
    std::vector<const BrowserDownload*> payload_downloads;
    if (downloads.data) for (const auto& item : *downloads.data) {
        if (stop.requested()) return {};
        if ((item.target_path && download_payload(*item.target_path)) || download_payload(item.url)) payload_downloads.push_back(&item);
    }
    std::sort(payload_downloads.begin(), payload_downloads.end(), [](const auto* a, const auto* b) {
        if (std::tie(a->user_sid, a->browser) != std::tie(b->user_sid, b->browser))
            return std::tie(a->user_sid, a->browser) < std::tie(b->user_sid, b->browser);
        if (a->started_at != b->started_at) return a->started_at > b->started_at;
        return std::tie(a->target_path, a->url) < std::tie(b->target_path, b->url);
    });
    std::vector<std::pair<std::optional<UtcTime>, ProjectionRow>> download_choices;
    for (const auto* record : payload_downloads) {
        if (stop.requested()) return {};
        const auto& item = *record;
        auto text = tsv_row({item.started_at ? projection_time(*item.started_at) : "-", item.url,
            item.target_path ? path_display(*item.target_path, aliases) : "-",
            item.target_path ? download_target_state(*item.target_path) : "unknown"});
        download_choices.push_back({item.started_at, {std::move(text), 1, {
            tsv_row({item.user_sid.empty() ? "unknown" : account_display(item.user_sid)}),
            tsv_row({item.browser})}, download_choices.size()}});
    }
    std::stable_sort(download_choices.begin(), download_choices.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    for (auto& choice : download_choices) sections[1].rows.push_back(std::move(choice.second));
    if (downloads.data) {
        if (std::ranges::any_of(payload_downloads, [](const auto* item) { return !item->started_at; }))
            // 中文审计译文：无时间戳的记录，其年代未知。
            sections[1].note += "- Records without a timestamp have unknown age.\n";
    }
    const bool landing_scope_partial = !profiles_complete || !candidates_complete || unchecked_directories;
    std::vector<UsnChangeQuery> usn_queries;
    for (const auto& directory : directories) {
        if (stop.requested()) return {};
        usn_queries.push_back({to_utf8(directory), true, std::nullopt, std::nullopt});
    }
    std::vector<UsnQueryCoverage> usn_coverage;
    auto changes = query_usn_changes_batch(usn_queries, stop, &usn_coverage);
    if (!changes.data) sections[2].note = "File-change history could not be read.\n";
    else if (landing_scope_partial || std::ranges::any_of(usn_coverage, [](const auto& coverage) {
            return !coverage.obtained || !coverage.journal_complete || !coverage.directories_complete;
        })) sections[2].note += "Some landing locations or file-change history could not be read.\n";
    if (changes.data) {
        // 中文审计译文：路径使用已采集的父目录映射；时间戳描述记录下来的痕迹。
        sections[2].note += "- Paths use captured parent mappings; timestamps describe recorded traces.\n";
        append_file_changes(sections[2], *changes.data,
            history.data ? std::span<const ExecutionRecord>(*history.data) : std::span<const ExecutionRecord>{},
            downloads.data ? std::span<const BrowserDownload>(*downloads.data) : std::span<const BrowserDownload>{}, aliases, stop);
    }
    auto scanned = scan_landing_files(directories, candidates, installations, stop);
    if (landing_scope_partial || !scanned.complete)
        sections[3].note += "Some landing locations could not be scanned.\n";
    auto recent = std::move(scanned.records);
    append_recent_files(sections[3], recent, candidates, aliases, stop);
    if (stop.requested()) return {};
    // Collection dependencies use downloads early; final presentation remains executions/changes/files/downloads.
    std::rotate(sections.begin() + 1, sections.begin() + 2, sections.end());
    return sections;
}
}
