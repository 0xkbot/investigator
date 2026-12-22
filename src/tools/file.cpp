#include "tools/file.h"
#include "tools/overview.h"

#include <agent.h>
#include "data/file.h"
#include "data/registry.h"
#include "data/signature.h"
#include "store.h"

#include <filesystem>
#include <format>
#include <tuple>
#include <cstring>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <utility>

namespace investigator {

Result<std::vector<ExecutionRecord>> collect_execution_history(std::optional<UtcTime> since, StopEvents stop,
    std::vector<ExecutionSourceCoverage>* coverage, bool* complete) {
    if (complete) *complete = false;
    Result<std::vector<ExecutionRecord>> result;
    std::vector<ExecutionRecord> records;
    bool prefetch_complete = false;
    ExecutionValueCoverage registry_coverage;
    auto prefetch = query_prefetch(stop, &prefetch_complete);
    auto values = query_execution_values(stop, &registry_coverage);
    if (coverage) *coverage = {{"prefetch", prefetch.data.has_value(), prefetch_complete},
        {"bam", registry_coverage.bam_obtained, registry_coverage.bam_complete},
        {"userassist", registry_coverage.userassist_obtained, registry_coverage.userassist_complete}};
    const bool all_sources_complete = prefetch.data && prefetch_complete && registry_coverage.bam_obtained &&
        registry_coverage.bam_complete && registry_coverage.userassist_obtained && registry_coverage.userassist_complete && !stop.requested();
    if (complete) *complete = all_sources_complete;
    if (!prefetch.data || !prefetch_complete) result.gap.insert("The Prefetch identity source was not fully obtained.");
    if (!registry_coverage.bam_obtained || !registry_coverage.bam_complete) result.gap.insert("The BAM identity source was not fully obtained.");
    if (!registry_coverage.userassist_obtained || !registry_coverage.userassist_complete) result.gap.insert("The UserAssist identity source was not fully obtained.");
    if (prefetch.data) for (const auto& item : *prefetch.data) {
        if (since && item.last_run && *item.last_run < *since) continue;
        records.push_back({"prefetch", item.image_name, std::nullopt, item.last_run,
            std::nullopt, item.path, item.earliest_run, item.run_count});
    }
    if (values.data) for (const auto& item : *values.data) {
        if (since && item.last_run && *item.last_run < *since) continue;
        records.push_back({item.source, item.name, item.path, item.last_run,
            item.user_sid.empty() ? std::nullopt : std::optional(item.user_sid), item.source_key});
    }
    std::sort(records.begin(), records.end(), [](const auto& a, const auto& b) {
        if (a.last_run != b.last_run) return a.last_run > b.last_run;
        return std::tie(a.source, a.evidence_key) < std::tie(b.source, b.evidence_key);
    });
    if (prefetch.data || values.data) result.data.emplace(std::move(records));
    return result;
}


namespace {

template<class Row>
struct SearchSection {
    std::vector<Row> rows;
    bool obtained = false, complete = false;
};

struct ReadPage {
    ToolStatus status;
    Gap gap;
    std::vector<TextPageItem> display;
    TextPagePosition position;
};
struct SignaturePage {
    Gap gap;
    std::vector<TextPageItem> display;
    TextPagePosition position;
    bool incomplete = false;
};
struct SearchPage {
    Gap gap;
    std::string source_next, overview;
    std::vector<TextPageItem> display;
    TextPagePosition position;
    bool obtained = false, complete = true;
    std::size_t row_limit = kFileRowsPerWindow;
};

std::string artifact(std::string_view path) {
    return run_artifact_path(path) ? "run_artifact" : "-";
}

std::string when(const std::optional<UtcTime>& time) {
    return time ? format_time(*time) : "-";
}

std::string file_hex_dump(std::span<const std::byte> bytes, std::uint64_t offset) {
    std::string output;
    for (std::size_t start = 0; start < bytes.size(); start += 16) {
        output += std::format("{:016x}  ", offset + start);
        for (std::size_t index = 0; index < 16; ++index) {
            if (start + index < bytes.size()) output += std::format("{:02x} ", std::to_integer<unsigned>(bytes[start + index]));
            else output += "   ";
        }
        output += " |";
        for (std::size_t index = start; index < std::min(bytes.size(), start + 16); ++index) {
            const auto value = std::to_integer<unsigned char>(bytes[index]);
            output += value >= 0x20 && value <= 0x7e ? static_cast<char>(value) : '.';
        }
        output += "|\n";
    }
    return output;
}

bool full_path(std::string_view query) {
    return (query.size() >= 3 && query[1] == ':' && (query[2] == '\\' || query[2] == '/')) ||
        query.starts_with("\\\\");
}

bool literal_path(std::string_view query) {
    const auto body = query.starts_with("\\\\?\\") ? query.substr(4) : query;
    return full_path(query) && body.find_first_of("*?\"<>|") == std::string_view::npos;
}

struct FileScope {
    enum class Kind { All, File, Directory, Name, Wildcard, Extensions, Expression };
    Kind kind = Kind::Expression;
    std::wstring key;
    std::string path;
    std::set<std::wstring> extensions;

    explicit FileScope(std::string_view query) {
        if (query == "*") { kind = Kind::All; return; }
        if (literal_path(query)) {
            kind = query.ends_with('\\') || query.ends_with('/') ? Kind::Directory : Kind::File;
            if (auto normalized = device_path_to_dos(to_utf16(query))) {
                path = to_utf8(*normalized);
                key = fold_case(*normalized);
                while (key.size() > 3 && key.back() == L'\\') key.pop_back();
                if (kind == Kind::Directory && !key.ends_with(L'\\')) key += L'\\';
            }
            return;
        }
        if (starts_with_ignore_case(to_utf16(query), L"ext:")) {
            const auto body = query.substr(4);
            if (body.empty() || body.front() == ';' || body.back() == ';' ||
                body.find(";;") != std::string_view::npos ||
                body.find_first_of(" \t\r\n\\/:|&!()\"'<>*?") != std::string_view::npos) return;
            kind = Kind::Extensions;
            for (std::size_t first = 0; first < body.size();) {
                auto end = body.find(';', first);
                auto extension = fold_case(to_utf16(body.substr(first, end == std::string_view::npos ? end : end - first)));
                if (!extension.starts_with(L'.')) extension.insert(extension.begin(), L'.');
                extensions.insert(std::move(extension));
                if (end == std::string_view::npos) break;
                first = end + 1;
            }
            return;
        }
        if (query.empty() || full_path(query) || query.find_first_of(" \t\r\n\\/:|&!()\"'<>") != std::string_view::npos) return;
        key = fold_case(to_utf16(query));
        kind = query.find_first_of("*?") == std::string_view::npos ? Kind::Name : Kind::Wildcard;
    }

    bool literal() const { return kind == Kind::File || kind == Kind::Directory; }
    std::optional<bool> matches(std::string_view candidate_path, std::string_view name) const {
        if (kind == Kind::All) return true;
        if (literal()) {
            const auto normalized = candidate_path.empty() ? std::nullopt : device_path_to_dos(to_utf16(candidate_path));
            if (!normalized || key.empty()) return std::nullopt;
            auto actual = fold_case(*normalized);
            while (actual.size() > 3 && actual.back() == L'\\') actual.pop_back();
            return kind == Kind::Directory ? actual.starts_with(key) : actual == key;
        }
        std::wstring filename;
        if (!name.empty()) filename = fold_case(to_utf16(name));
        else if (!candidate_path.empty()) {
            const auto normalized = device_path_to_dos(to_utf16(candidate_path));
            if (normalized) filename = fold_case(std::filesystem::path(*normalized).filename().wstring());
        }
        if (filename.empty()) return std::nullopt;
        if (kind == Kind::Extensions)
            return extensions.contains(fold_case(std::filesystem::path(filename).extension().wstring()));
        if (kind == Kind::Name) return filename.find(key) != std::wstring::npos;
        if (kind != Kind::Wildcard) return std::nullopt;
        std::size_t text = 0, pattern = 0, star = std::wstring::npos, backtrack = 0;
        while (text < filename.size()) {
            if (pattern < key.size() && (key[pattern] == L'?' || key[pattern] == filename[text])) {
                ++text; ++pattern;
            } else if (pattern < key.size() && key[pattern] == L'*') {
                star = pattern++; backtrack = text;
            } else if (star != std::wstring::npos) {
                pattern = star + 1; text = ++backtrack;
            } else return false;
        }
        while (pattern < key.size() && key[pattern] == L'*') ++pattern;
        return pattern == key.size();
    }
};

struct SearchDistribution {
    struct Cohort {
        std::size_t records = 0, unknown_path = 0, unknown_time = 0;
        std::optional<UtcTime> first, last;
        std::map<UtcTime, std::size_t> hours;
    };
    struct LinkedPath {
        std::string path;
        std::map<std::string, std::size_t> sources;
        std::optional<UtcTime> latest;
        bool current_observed = false;
        std::size_t members() const {
            std::size_t total = 0;
            for (const auto& [source, count] : sources) { (void)source; total += count; }
            return total;
        }
    };
    std::map<std::tuple<std::string, std::string, bool>, Cohort> cohorts;
    std::map<std::wstring, LinkedPath> paths;
    void observe(std::string_view section, std::string_view path, std::optional<UtcTime> time, std::string_view source, bool confirmed = true) {
        auto& cohort = cohorts[{std::string(section), std::string(source), confirmed}];
        ++cohort.records;
        const auto normalized = path.empty() ? std::nullopt : device_path_to_dos(to_utf16(path));
        cohort.unknown_path += !normalized;
        cohort.unknown_time += !time;
        if (time) {
            if (!cohort.first || *time < *cohort.first) cohort.first = time;
            if (!cohort.last || *time > *cohort.last) cohort.last = time;
            ++cohort.hours[std::chrono::floor<std::chrono::hours>(*time)];
        }
        if (confirmed && normalized) {
            auto& linked = paths[fold_case(*normalized)];
            if (linked.path.empty()) linked.path = to_utf8(*normalized);
            ++linked.sources[section == "downloads" ? "download" : std::string(source)];
            if (time && (!linked.latest || *time > *linked.latest)) linked.latest = time;
        }
    }
    void append(std::string& overview) const {
        if (cohorts.empty()) return;
        append_query_overview(overview, "\nHistory cohorts (times describe source observations, not execution totals):\nsection\tsource\tmatch\tobserved_records\tunknown_path\tunknown_time\tfirst_observed\tlast_observed\tpeak_known_time_hour\tpeak_known_time_records\tpeak_share_of_cohort\n", 1024);
        for (const auto& [key, value] : cohorts) {
            auto peak = value.hours.end();
            for (auto at = value.hours.begin(); at != value.hours.end(); ++at)
                if (peak == value.hours.end() || at->second > peak->second) peak = at;
            append_query_overview(overview, tsv_row({std::get<0>(key), std::get<1>(key), std::get<2>(key) ? "confirmed" : "unresolved",
                std::to_string(value.records), std::to_string(value.unknown_path), std::to_string(value.unknown_time),
                when(value.first), when(value.last), peak == value.hours.end() ? "-" : format_time(peak->first),
                peak == value.hours.end() ? "-" : std::to_string(peak->second),
                peak == value.hours.end() ? "-" : std::format("{:.2f}%", 100.0 * static_cast<double>(peak->second) / static_cast<double>(value.records))}), 1024);
        }
    }
};

void append_streams(std::string_view path, SearchSection<std::string>& section, Gap& gap, StopEvents stop) {
    if (stop.requested()) { section.complete = false; return; }
    bool complete = false;
    auto found = list_alternate_streams(path, &complete);
    section.complete &= complete;
    gap.merge(found.gap);
    if (!found.data) { section.complete = false; return; }
    section.obtained = true;
    if (!*found.data) return;
    for (const auto& stream : **found.data) {
        if (stop.requested()) { section.complete = false; break; }
        section.rows.push_back(tsv_row({path_display(path), stream.name, std::to_string(stream.size),
            run_artifact_path(path) ? "run_artifact" : "-"}));
    }
}

bool file_priority_before(const FileEntry& a, const FileEntry& b) {
    const bool aa = run_artifact_path(a.path), ba = run_artifact_path(b.path);
    if (aa != ba) return !aa;
    if (a.modified != b.modified) return a.modified > b.modified;
    return fold_case(to_utf16(a.path)) < fold_case(to_utf16(b.path));
}

struct MatchNode {
    std::optional<std::size_t> priority;
    std::filesystem::path path;
    std::vector<std::size_t> files;
    std::vector<std::size_t> directories;
    std::map<std::wstring, MatchNode> children;
};

void render_match_node(const MatchNode& input, std::span<const FileEntry> entries,
                       std::size_t depth, std::vector<TextPageItem>& rows) {
    const MatchNode* node = &input;
    while (node->directories.empty() && node->files.empty() && node->children.size() == 1)
        node = &node->children.begin()->second;
    const auto label = depth == 0 ? to_utf8(node->path.wstring()) :
        to_utf8(node->path.lexically_relative(input.path.parent_path()).wstring());
    const auto directory = path_display(label) + (label.ends_with('\\') ? "" : "\\");
    const auto parent = depth == 0 ? std::string{"-"} : path_display(to_utf8(input.path.parent_path().wstring()));
    if (node->directories.empty()) rows.push_back({{}, tsv_row({"navigation", std::to_string(depth), parent, directory,
        "-", "-", "-", "-", "-"}), false});
    else for (auto at : node->directories) {
        const auto& file = entries[at];
        rows.push_back({{}, tsv_row({"directory", std::to_string(depth), parent, directory, file.size ? std::to_string(*file.size) : "-",
            when(file.created), when(file.modified), file.attributes ? std::format("0x{:x}", *file.attributes) : "-", artifact(file.path)})});
    }
    struct Member { const MatchNode* child; std::size_t file; };
    std::vector<Member> members;
    for (const auto& [name, child] : node->children) { (void)name; members.push_back({&child, *child.priority}); }
    for (const auto at : node->files) members.push_back({nullptr, at});
    std::sort(members.begin(), members.end(), [&](const auto& a, const auto& b) {
        return file_priority_before(entries[a.file], entries[b.file]);
    });
    for (const auto& member : members) {
        if (member.child) { render_match_node(*member.child, entries, depth + 1, rows); continue; }
        const auto& file = entries[member.file];
        rows.push_back({{}, tsv_row({file.attributes ? "file" : "unknown", std::to_string(depth + 1), path_display(to_utf8(node->path.wstring())),
            to_utf8(std::filesystem::path(to_utf16(file.path)).filename().wstring()), file.size ? std::to_string(*file.size) : "-",
            when(file.created), when(file.modified), file.attributes ? std::format("0x{:x}", *file.attributes) : "-", artifact(file.path)})});
    }
}

std::vector<TextPageItem> render_file_matches(std::span<const FileEntry> entries) {
    std::map<std::wstring, MatchNode> roots;
    for (std::size_t at = 0; at < entries.size(); ++at) {
        const auto path = std::filesystem::path(to_utf16(entries[at].path)).lexically_normal();
        auto& root = roots[path.root_path().wstring()];
        root.path = path.root_path();
        auto* node = &root;
        const auto prioritize = [&](MatchNode& current) {
            if (!current.priority || file_priority_before(entries[at], entries[*current.priority])) current.priority = at;
        };
        prioritize(*node);
        const auto parent = entries[at].attributes.value_or(0) & FILE_ATTRIBUTE_DIRECTORY ? path : path.parent_path();
        for (const auto& part : parent.lexically_relative(path.root_path())) if (part != L"." && !part.empty()) {
            auto& child = node->children[part.wstring()];
            child.path = node->path / part;
            node = &child;
            prioritize(*node);
        }
        (entries[at].attributes.value_or(0) & FILE_ATTRIBUTE_DIRECTORY ? node->directories : node->files).push_back(at);
    }
    std::vector<TextPageItem> rows;
    for (const auto& [key, root] : roots) {
        (void)key;
        render_match_node(root, entries, 0, rows);
    }
    return rows;
}

std::string usn_reason_names(std::uint32_t reason) {
    struct Name { std::uint32_t mask; std::string_view name; };
    constexpr Name names[] = {
        {0x1u, "DATA_OVERWRITE"}, {0x2u, "DATA_EXTEND"}, {0x4u, "DATA_TRUNCATION"},
        {0x10u, "NAMED_DATA_OVERWRITE"}, {0x20u, "NAMED_DATA_EXTEND"}, {0x40u, "NAMED_DATA_TRUNCATION"},
        {0x100u, "FILE_CREATE"}, {0x200u, "FILE_DELETE"}, {0x400u, "EA_CHANGE"},
        {0x800u, "SECURITY_CHANGE"}, {0x1000u, "RENAME_OLD_NAME"}, {0x2000u, "RENAME_NEW_NAME"},
        {0x4000u, "INDEXABLE_CHANGE"}, {0x8000u, "BASIC_INFO_CHANGE"}, {0x10000u, "HARD_LINK_CHANGE"},
        {0x20000u, "COMPRESSION_CHANGE"}, {0x40000u, "ENCRYPTION_CHANGE"}, {0x80000u, "OBJECT_ID_CHANGE"},
        {0x100000u, "REPARSE_POINT_CHANGE"}, {0x200000u, "STREAM_CHANGE"},
        {0x400000u, "TRANSACTED_CHANGE"}, {0x800000u, "INTEGRITY_CHANGE"}, {0x80000000u, "CLOSE"}};
    std::string text;
    auto unknown = reason;
    for (const auto& entry : names) if (reason & entry.mask) {
        if (!text.empty()) text += ',';
        text += entry.name;
        unknown &= ~entry.mask;
    }
    if (unknown || text.empty()) {
        if (!text.empty()) text += ',';
        text += std::format("0x{:08x}", unknown);
    }
    return text;
}

struct UsnRef {
    const UsnFileChange* chain;
    const UsnEvent* event;
    bool artifact;
    UsnFileIdentity identity() const { return {chain->volume_serial, chain->journal_id, chain->file_id}; }
};

bool usn_artifact(const UsnFileChange& chain) {
    if (chain.current_path) return run_artifact_path(*chain.current_path);
    const auto latest = std::ranges::max_element(chain.events, {}, &UsnEvent::usn);
    return !chain.parent_path_historical && chain.last_parent_path && latest != chain.events.end() &&
        run_artifact_path(*chain.last_parent_path + "\\" + latest->file_name);
}

std::string usn_record_text(const UsnRef& ref) {
    const auto& chain = *ref.chain;
    std::string flags = ref.artifact ? "run_artifact" : "";
    if (chain.parent_path_historical) { if (!flags.empty()) flags += ','; flags += "historical_parent_path"; }
    return tsv_row({std::to_string(chain.volume_serial), std::to_string(chain.journal_id), std::to_string(chain.file_id),
        chain.current_path ? path_display(*chain.current_path) : "-",
        chain.last_parent_path ? path_display(*chain.last_parent_path) : "-", ref.event->timestamp ? format_time_precise(*ref.event->timestamp) : "-",
        std::to_string(ref.event->usn), ref.event->file_name, std::to_string(ref.event->parent_file_id),
        usn_reason_names(ref.event->reason_mask), std::format("0x{:08x}", ref.event->reason_mask),
        ref.event->is_directory ? "true" : "false", flags.empty() ? "-" : flags});
}

std::vector<std::string> render_usn_changes(std::span<const UsnFileChange> changes) {
    std::vector<UsnRef> refs;
    std::map<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>, std::size_t> seen;
    const auto path_coverage = [](const UsnFileChange& chain) {
        return (chain.current_path ? 4u : 0u) + (chain.last_parent_path ? chain.parent_path_historical ? 1u : 2u : 0u);
    };
    for (const auto& chain : changes) {
        const bool artifact = usn_artifact(chain);
        for (const auto& event : chain.events) {
            const auto [at, inserted] = seen.try_emplace(
                std::tuple{chain.volume_serial, chain.journal_id, event.usn}, refs.size());
            if (inserted) refs.push_back({&chain, &event, artifact});
            else if (path_coverage(chain) > path_coverage(*refs[at->second].chain)) refs[at->second] = {&chain, &event, artifact};
        }
    }
    std::map<UsnFileIdentity, std::vector<UsnRef>> files;
    for (const auto& ref : refs) files[ref.identity()].push_back(ref);
    std::vector<std::vector<UsnRef>> ordered;
    for (auto& [identity, events] : files) {
        (void)identity;
        std::sort(events.begin(), events.end(), [](const auto& a, const auto& b) {
            return std::tie(a.event->timestamp, a.event->usn) < std::tie(b.event->timestamp, b.event->usn);
        });
        ordered.push_back(std::move(events));
    }
    std::sort(ordered.begin(), ordered.end(), [](const auto& a, const auto& b) {
        if (a.back().event->timestamp != b.back().event->timestamp)
            return a.back().event->timestamp > b.back().event->timestamp;
        return a.front().identity() < b.front().identity();
    });
    std::vector<std::string> rows;
    for (const auto& events : ordered) for (const auto& ref : events)
        rows.push_back(usn_record_text(ref));
    return rows;
}

} // namespace

ToolExecution search_files(ToolInvocation& invocation) {
    const bool continuation = invocation.page != nullptr;
    auto page = std::static_pointer_cast<SearchPage>(invocation.page);
    if (!page) {
        page = std::make_shared<SearchPage>();
        const auto& args = invocation.arguments;
        const auto query = path_from_display(args.at("query").get<std::string>());
        const FileScope file_scope(query);
        const auto limit = uint32_argument(args, "limit", 200u);
        const auto offset = uint32_argument(args, "offset", 0u);
        const bool executions = args.value("include_executions", false);
        const bool downloads = args.value("include_downloads", false);
        const bool usn = args.value("include_usn", false);
        const bool recursive_usn = args.value("usn_recursive", false) && file_scope.kind == FileScope::Kind::Directory;
        const bool streams = args.value("include_streams", false);
        const StopEvents stop{invocation.task.interrupt_event, invocation.task.cancel_event};
        SearchSection<TextPageItem> files;
        std::optional<SearchSection<std::string>> usn_records, execution_records, download_records, alternate_streams;
        std::optional<SearchSection<std::string>> unresolved_executions, unresolved_downloads;
        if (usn && file_scope.literal()) usn_records.emplace();
        if (executions) { execution_records.emplace(); unresolved_executions.emplace(); }
        if (downloads) { download_records.emplace(); unresolved_downloads.emplace(); }
        if (streams) { alternate_streams.emplace(); alternate_streams->complete = true; }
        if (limit == 0 || limit > 100000)
            return {ToolStatus::Failed, "invalid arguments: limit: expected 1 through 100000", {}, false};
        if (static_cast<std::uint64_t>(offset) + limit + 1 > std::numeric_limits<std::uint32_t>::max())
            return {ToolStatus::Failed, "invalid arguments: offset: offset + limit + 1 exceeds the source result range", {}, false};
        if ((executions || downloads) && file_scope.kind == FileScope::Kind::Expression)
            return {ToolStatus::Failed, "invalid arguments: query: expected one literal path, filename substring/wildcard, or extension list for history queries", {}, false};
        if (file_scope.literal() && file_scope.path.empty())
            return {ToolStatus::Failed, "invalid arguments: query: the absolute path could not be normalized", {}, false};
        std::optional<UtcTime> since;
        UtcTime until{};
        if (executions || downloads || usn_records) {
            std::tie(since, until) = query_time_range(args);
        }
        const auto matching = file_scope.literal() ? (file_scope.kind == FileScope::Kind::Directory ? "directory prefix" : "exact file path") :
            executions || downloads ? (file_scope.kind == FileScope::Kind::Extensions ? "extension" :
                file_scope.kind == FileScope::Kind::All ? "all" : file_scope.kind == FileScope::Kind::Wildcard ? "wildcard filename" : "filename contains") : "Everything expression";
        SearchDistribution distribution;
        std::vector<FileEntry> entries;
        bool truncated = false;
        std::map<std::uint32_t, std::pair<std::size_t, std::set<UsnFileIdentity>>> reasons;
        if (file_scope.kind == FileScope::Kind::Directory) {
            auto listed = list_directory(file_scope.path, stop);
            page->gap.merge(listed.gap);
            files.obtained = listed.data.has_value();
            files.complete = listed.data && (!*listed.data || (**listed.data).complete);
            if (listed.data && *listed.data) {
                auto& all = (**listed.data).entries;
                std::sort(all.begin(), all.end(), [](const auto& a, const auto& b) {
                    const bool ad = (a.attributes.value_or(0) & FILE_ATTRIBUTE_DIRECTORY) != 0;
                    const bool bd = (b.attributes.value_or(0) & FILE_ATTRIBUTE_DIRECTORY) != 0;
                    if (ad != bd) return ad;
                    return fold_case(to_utf16(a.path)) < fold_case(to_utf16(b.path));
                });
                const auto start = std::min<std::size_t>(offset, all.size());
                const auto end = std::min(all.size(), start + limit);
                truncated = end < all.size();
                for (auto at = start; at < end; ++at) entries.push_back(std::move(all[at]));
            }
        } else if (file_scope.kind == FileScope::Kind::File) {
            if (offset) { files.obtained = true; files.complete = true; }
            else {
                auto entry = query_file_entry(file_scope.path);
                page->gap.merge(entry.gap);
                files.obtained = entry.data.has_value();
                files.complete = entry.data.has_value();
                if (entry.data && *entry.data) entries.push_back(std::move(**entry.data));
            }
        } else {
            std::optional<std::string_view> scope_volume;
            const auto path_query = std::string_view(query);
            // A simple absolute-path pattern cannot select another volume. Expressions are not inferred.
            if (path_query.size() >= 3 && path_query[1] == ':' &&
                (path_query[2] == '\\' || path_query[2] == '/') &&
                path_query.find_first_of(" \t\r\n|&!()\"<>") == std::string_view::npos)
                scope_volume = path_query.substr(0, 2);
            auto searched = investigator::search_files(query, limit, offset, stop, scope_volume);
            page->gap.merge(searched.gap);
            files.obtained = searched.data.has_value();
            files.complete = searched.data && searched.data->complete;
            if (searched.data) {
                truncated = searched.data->truncated;
                for (auto& file : searched.data->entries) {
                    const auto name = to_utf8(std::filesystem::path(to_utf16(file.path)).filename().wstring());
                    if (executions || downloads) {
                        const auto matched = file_scope.matches(file.path, name);
                        if (!matched || !*matched) continue;
                    }
                    entries.push_back(std::move(file));
                }
            }
        }
        std::string scope = tsv_row({file_scope.literal() ? path_display(file_scope.path) : query});
        scope += std::format("Matching: {}. Current files use an ordered source window.\n", matching);
        if (usn_records) scope += recursive_usn ?
            "USN scope follows directory identities linked by current paths or retained parent edges; full chains do not establish event-time or simultaneous ancestry.\n" :
            "USN scope follows direct parent identity; full chains can include moves outside the root.\n";
        if (truncated) page->source_next = std::format("next_file_offset: {}\n", static_cast<std::uint64_t>(offset) + limit);
        if (executions || downloads || usn_records) scope += std::format(
            "History time range: [{}, {}); current files are not filtered by this range.\n",
            since ? format_time_precise(*since) : "all retained history", format_time_precise(until));
        for (const auto& file : entries) {
            if (!streams) continue;
            if (!file.attributes) {
                alternate_streams->complete = false;
                page->gap.insert("Alternate streams were not read for some selected entries because their file type was unavailable.");
            } else if (!(*file.attributes & FILE_ATTRIBUTE_DIRECTORY)) append_streams(file.path, *alternate_streams, page->gap, stop);
        }
        files.rows = render_file_matches(entries);
        if (usn_records && !stop.requested()) {
            const std::array queries{UsnChangeQuery{file_scope.path, recursive_usn, since, until - UtcTicks{1}}};
            std::vector<UsnQueryCoverage> coverage;
            auto changes = query_usn_changes_batch(queries, stop, &coverage);
            const auto usn_coverage = coverage.empty() ? UsnQueryCoverage{} : coverage.front();
            page->gap.merge(changes.gap);
            usn_records->obtained = usn_coverage.obtained;
            usn_records->complete = usn_coverage.journal_complete && usn_coverage.directories_complete &&
                (!since || (usn_coverage.earliest_available && *usn_coverage.earliest_available <= *since));
            if (since && usn_coverage.obtained && !usn_coverage.earliest_available)
                page->gap.insert("USN coverage of the requested start could not be established.");
            if (changes.data) {
                usn_records->rows = render_usn_changes(*changes.data);
                std::set<std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>> observed;
                for (const auto& chain : *changes.data) {
                    for (const auto& event : chain.events) {
                        if (!event.timestamp) {
                            usn_records->complete = false;
                            page->gap.insert("Some selected USN event times were not obtained; their identities and changes were retained.");
                        }
                        if (!observed.emplace(chain.volume_serial, chain.journal_id, event.usn).second) continue;
                        for (unsigned bit = 0; bit < 32; ++bit) if (event.reason_mask & (std::uint32_t{1} << bit)) {
                            auto& reason = reasons[std::uint32_t{1} << bit];
                            ++reason.first;
                            reason.second.emplace(chain.volume_serial, chain.journal_id, chain.file_id);
                        }
                    }
                }
            }
        }
        if (executions && !stop.requested()) {
            std::vector<ExecutionSourceCoverage> execution_coverage;
            auto history = collect_execution_history(since, stop, &execution_coverage);
            execution_records->complete = std::ranges::all_of(execution_coverage, [](const auto& source) { return source.obtained && source.complete; });
            if (!execution_records->complete) page->gap.merge(history.gap);
            const bool obtained = std::ranges::any_of(execution_coverage, [](const auto& source) { return source.obtained; });
            execution_records->obtained = obtained;
            unresolved_executions->obtained = obtained;
            if (history.data) std::sort(history.data->begin(), history.data->end(), [](const auto& a, const auto& b) {
                const bool aa = a.path && run_artifact_path(*a.path), ba = b.path && run_artifact_path(*b.path);
                if (aa != ba) return !aa;
                if (a.last_run != b.last_run) return a.last_run > b.last_run;
                return std::tie(a.path, a.source, a.evidence_key) < std::tie(b.path, b.source, b.evidence_key);
            });
            if (history.data) for (const auto& item : *history.data) {
                if (stop.requested()) break;
                if (item.last_run && ((since && *item.last_run < *since) || *item.last_run >= until)) continue;
                const auto matched = file_scope.matches(item.path.value_or(""), item.name);
                if (matched && !*matched) continue;
                const bool confirmed = matched.has_value() && item.last_run.has_value();
                auto& selected = confirmed ? execution_records : unresolved_executions;
                selected->rows.push_back(tsv_row({when(item.last_run),
                    item.source, item.user_sid ? account_display(*item.user_sid) : "-", item.name,
                    item.path ? path_display(*item.path) : "-", path_display(item.evidence_key),
                    item.path && run_artifact_path(*item.path) ? "run_artifact" : "-"}));
                distribution.observe("executions", item.path.value_or(""), item.last_run, item.source, confirmed);
                execution_records->complete &= confirmed;
                if (!confirmed) page->gap.insert("Some execution identities were retained as unresolved candidates because their target paths, names or last-run timestamps could not determine the requested scope.");
            }
        }
        if (downloads && !stop.requested()) {
            bool download_complete = false;
            auto browser = query_browser_downloads(stop, &download_complete);
            download_records->complete = download_complete;
            if (!download_complete) page->gap.merge(browser.gap);
            download_records->obtained = browser.data.has_value();
            unresolved_downloads->obtained = browser.data.has_value();
            if (browser.data) std::sort(browser.data->begin(), browser.data->end(), [](const auto& a, const auto& b) {
                const bool aa = a.target_path && run_artifact_path(*a.target_path), ba = b.target_path && run_artifact_path(*b.target_path);
                if (aa != ba) return !aa;
                if (a.started_at != b.started_at) return a.started_at > b.started_at;
                return std::tie(a.target_path, a.browser, a.url) < std::tie(b.target_path, b.browser, b.url);
            });
            if (browser.data) for (const auto& item : *browser.data) {
                if (stop.requested()) break;
                if (item.started_at && ((since && *item.started_at < *since) || *item.started_at >= until)) continue;
                const auto name = item.target_path ? to_utf8(std::filesystem::path(to_utf16(*item.target_path)).filename().wstring()) : std::string{};
                const auto matched = file_scope.matches(item.target_path.value_or(""), name);
                if (matched && !*matched) continue;
                const bool confirmed = matched.has_value() && item.started_at.has_value();
                auto& selected = confirmed ? download_records : unresolved_downloads;
                selected->rows.push_back(tsv_row({when(item.started_at),
                    item.browser, item.url, item.target_path ? path_display(*item.target_path) : "-", item.target_source,
                    item.target_path && run_artifact_path(*item.target_path) ? "run_artifact" : "-"}));
                distribution.observe("downloads", item.target_path.value_or(""), item.started_at, item.browser, confirmed);
                download_records->complete &= confirmed;
                if (!confirmed) page->gap.insert("Some download identities were retained as unresolved candidates because their target paths or timestamps could not determine the requested scope.");
            }
        }
        if (stop.requested()) {
            page->complete = false;
            page->gap.insert("File search stopped before all requested source records were obtained; observed distributions do not cover the unread scope.");
        }
        if (alternate_streams) {
            alternate_streams->obtained |= files.obtained && std::ranges::all_of(entries, [](const auto& file) {
                return file.attributes && (*file.attributes & FILE_ATTRIBUTE_DIRECTORY);
            });
            alternate_streams->complete &= files.complete && !stop.requested();
        }
        page->complete &= files.complete;
        for (const auto* section : {&execution_records, &download_records, &alternate_streams})
            if (*section) page->complete &= (*section)->obtained && (*section)->complete;
        if (usn_records) page->complete &= usn_records->obtained && usn_records->complete;
        page->display.push_back({"Scope:\n", std::move(scope), false});
        page->obtained = files.obtained;
        for (auto& row : files.rows) {
            row.context = "Current files:\ntype\tdepth\tparent\tname\tsize\tcreated\tmodified\tattributes\tflags\n";
            page->display.push_back(std::move(row));
        }
        if (usn_records) {
            page->row_limit = std::min<std::size_t>(page->row_limit, kSwitchRowsPerWindow);
            page->obtained |= usn_records->obtained;
            for (auto& row : usn_records->rows)
                page->display.push_back({"USN changes:\nvolume_serial\tjournal_id\tfile_id\tpath\tlast_parent_path\ttime\tusn\tfile_name\tparent_file_id\treason\treason_mask\tis_directory\tflags\n",
                    std::move(row)});
        }
        const auto append = [&](auto& section, std::string_view context, std::size_t rows_per_window) {
            if (!section) return;
            page->obtained |= section->obtained;
            page->row_limit = std::min(page->row_limit, rows_per_window);
            for (auto& row : section->rows) page->display.push_back({std::string(context), std::move(row)});
        };
        append(execution_records, "Execution records:\ntime\tsource\tuser\tname\tpath\tevidence\tflags\n", kHistoryRowsPerWindow);
        append(unresolved_executions, "Unresolved execution candidates (scope not determined):\ntime\tsource\tuser\tname\tpath\tevidence\tflags\n", kHistoryRowsPerWindow);
        append(download_records, "Downloads:\ntime\tbrowser\turl\ttarget_path\ttarget_source\tflags\n", kHistoryRowsPerWindow);
        append(unresolved_downloads, "Unresolved download candidates (scope not determined):\ntime\tbrowser\turl\ttarget_path\ttarget_source\tflags\n", kHistoryRowsPerWindow);
        append(alternate_streams, "Alternate streams:\npath\tstream\tsize\tflags\n", kSwitchRowsPerWindow);
        const auto fact_items = std::ranges::count_if(page->display, [](const auto& item) { return item.counts_toward_limit; });
        const auto fact_budget = kOutputPreviewBytes - 2048 - page->source_next.size();
        if (fact_items > 1 && text_page_overflows(page->display, page->row_limit, fact_budget)) {
            distribution.append(page->overview);
            if (!reasons.empty()) {
                append_query_overview(page->overview, "\nUSN reason bits (multi-label counts overlap):\nreason\tobserved_records\tfiles\n", 1024);
                std::size_t omitted = 0, omitted_observations = 0;
                std::set<UsnFileIdentity> omitted_files;
                for (const auto& [reason, values] : reasons) {
                    if (!append_query_overview(page->overview, tsv_row({usn_reason_names(reason), std::to_string(values.first), std::to_string(values.second.size())}), 1024)) {
                        ++omitted; omitted_observations += values.first;
                        omitted_files.insert(values.second.begin(), values.second.end());
                    }
                }
                if (omitted) append_query_overview(page->overview, std::format(
                    "{} further reason categories cover {} overlapping record observations and {} files.\n",
                    omitted, omitted_observations, omitted_files.size()), 512);
            }
            for (const auto& entry : entries) if (const auto path = device_path_to_dos(to_utf16(entry.path))) {
                const auto found = distribution.paths.find(fold_case(*path));
                if (found != distribution.paths.end()) found->second.current_observed = true;
            }
            std::vector<const SearchDistribution::LinkedPath*> links;
            for (const auto& [key, linked] : distribution.paths) {
                (void)key;
                if (linked.sources.size() > 1) links.push_back(&linked);
            }
            std::sort(links.begin(), links.end(), [](const auto* a, const auto* b) {
                if (a->sources.size() != b->sources.size()) return a->sources.size() > b->sources.size();
                if (a->members() != b->members()) return a->members() > b->members();
                if (a->latest != b->latest) return a->latest > b->latest;
                return a->path < b->path;
            });
            if (!links.empty()) {
                append_query_overview(page->overview, "\nConfirmed same_literal_path observations (path equality does not establish one file entity):\npath\tprefetch_records\tbam_records\tuserassist_records\tdownload_records\tcurrent_file_observed_in_source_window\n", 1024);
                std::size_t shown = 0, other_records = 0;
                for (const auto* linked : links) {
                    const auto members = [&](std::string_view source) { const auto at = linked->sources.find(std::string(source)); return at == linked->sources.end() ? 0 : at->second; };
                    if (append_query_overview(page->overview, tsv_row({path_display(linked->path), std::to_string(members("prefetch")),
                        std::to_string(members("bam")), std::to_string(members("userassist")), std::to_string(members("download")), linked->current_observed ? "true" : "false"}), 1024)) ++shown;
                    else other_records += linked->members();
                }
                if (shown < links.size()) append_query_overview(page->overview, std::format(
                    "{} further path relations contain {} source records.\n", links.size() - shown, other_records), 512);
            }
            const SearchDistribution::LinkedPath* lead = links.empty() ? nullptr : links.front();
            if (!lead) for (const auto& [key, linked] : distribution.paths) {
                (void)key;
                if (!lead || linked.members() > lead->members() || (linked.members() == lead->members() && linked.path < lead->path)) lead = &linked;
            }
            if (lead) {
                const auto name = to_utf8(std::filesystem::path(to_utf16(lead->path)).filename().wstring());
                const auto in_scope = file_scope.matches(lead->path, name);
                if (in_scope && *in_scope && file_scope.kind != FileScope::Kind::File) {
                    auto call = args; call["query"] = path_display(lead->path); call.erase("within_hours");
                    if (since) call["since"] = format_time_argument(*since); else call.erase("since");
                    call["until"] = format_time_argument(until); call["offset"] = 0;
                    append_query_overview(page->overview, "\nNext query (history scope subset; current files are queried again from offset 0):\nintent\ttool\targuments\n" +
                        tsv_row({"select_subset", "file__search", call.dump()}));
                }
            }
        }
        invocation.page = page;
    }
    const auto status = !page->obtained ? ToolStatus::Failed : page->complete ? ToolStatus::Ok : ToolStatus::Limited;
    if (status == ToolStatus::Failed) return tool_result(status, page->gap, {});
    auto prefix = std::exchange(page->source_next, {});
    if (!page->overview.empty()) { prefix += fence_host_text(page->overview); page->overview.clear(); }
    const auto window = take_text_page(page->display, page->position, page->row_limit,
        kOutputPreviewBytes - 2048 - prefix.size());
    auto result = tool_result(status, page->gap, prefix + window.content, continuation);
    result.has_more = window.has_more;
    return result;
}

ToolExecution read_file(ToolInvocation& invocation) {
    const bool continuation = invocation.page != nullptr;
    auto page = std::static_pointer_cast<ReadPage>(invocation.page);
    if (!page) {
        auto executed = [&]() -> ToolExecution {
            const auto& args = invocation.arguments;
            const auto offset = args.at("byte_offset").get<std::uint64_t>();
            const auto count = args.at("byte_count").get<std::uint64_t>();
            const auto encoding = args.at("encoding").get<std::string>();
            if (offset > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
                return {ToolStatus::Failed, "invalid arguments: byte_offset: expected 0 through 9223372036854775807", {}, false};
            if (count == 0 || count > kFileReadMaxBytes)
                return {ToolStatus::Failed, "invalid arguments: byte_count: expected 1 through 1024", {}, false};
            if (encoding == "unicode" && offset % 2 != 0)
                return {ToolStatus::Failed, "invalid arguments: byte_offset: unicode requires an even byte offset", {}, false};
            const auto path = path_from_display(args.at("path").get<std::string>());
            if (path.empty() || path.find('\0') != std::string::npos)
                return {ToolStatus::Failed, "invalid arguments: path: expected a nonempty file path without NUL characters", {}, false};
            auto read = read_file_range(path, offset, static_cast<std::uint32_t>(count));
            if (!read.data) return tool_result(ToolStatus::Failed, read.gap, {});
            if (!*read.data)
                return {ToolStatus::Failed, "The file or a parent directory does not exist.", {}, false};
            const auto& range = **read.data;
            const auto& bytes = range.bytes;
            std::string output;
            std::string decode_error;
            std::string_view actual_encoding = encoding;
            if (encoding != "hex" && !bytes.empty()) {
                if (encoding == "utf-8") {
                    const std::string_view text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
                    try {
                        (void)to_utf16(text); // Validate strictly before exposing the original UTF-8.
                        output.assign(text);
                    } catch (const std::invalid_argument&) {
                        decode_error = "The requested range is not complete valid UTF-8.";
                    }
                } else if (bytes.size() % 2 != 0) {
                    decode_error = "The requested range has an incomplete UTF-16LE code unit.";
                } else {
                    std::wstring text(bytes.size() / sizeof(wchar_t), L'\0');
                    std::memcpy(text.data(), bytes.data(), bytes.size());
                    const int length = static_cast<int>(text.size());
                    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), length,
                                             nullptr, 0, nullptr, nullptr)) {
                        const DWORD error = GetLastError();
                        if (error == ERROR_NO_UNICODE_TRANSLATION)
                            decode_error = "The requested range is not complete valid UTF-16LE.";
                        else throw std::runtime_error("UTF-16LE conversion failed: " + win32_failure(error));
                    } else output = to_utf8(text);
                }
            }
            if (!decode_error.empty()) {
                log_failure(std::format("decoding file {} at byte {} for {} bytes as {}", path, offset, bytes.size(), encoding), decode_error);
                actual_encoding = "hex";
            }
            if (actual_encoding == "hex") output = file_hex_dump(bytes, offset);
            const auto next = offset + bytes.size();
            auto content = fence_host_text(tsv_row({path_display(path)}) +
                "file_size\tbyte_offset\tnext_byte_offset\tencoding\tflags\n" +
                tsv_row({std::to_string(range.file_size), std::to_string(offset),
                    std::to_string(next), actual_encoding, run_artifact_path(path) ? "run_artifact" : "-"}));
            content += fence_host_text(output);
            const auto expected = offset >= range.file_size ? std::uint64_t{0} : std::min(count, range.file_size - offset);
            return tool_result(bytes.size() == expected ? ToolStatus::Ok : ToolStatus::Limited, read.gap, std::move(content));
        }();
        page = std::make_shared<ReadPage>();
        page->status = executed.status;
        if (!executed.details.empty()) page->gap.insert(std::move(executed.details));
        if (!executed.content.empty()) page->display.push_back({{}, std::move(executed.content)});
        invocation.page = page;
    }
    if (page->status == ToolStatus::Failed) return tool_result(page->status, page->gap, {});
    const auto window = take_text_page(page->display, page->position, 1);
    auto result = tool_result(page->status, page->gap, window.content,
        continuation);
    result.has_more = window.has_more;
    return result;
}

ToolExecution preview_file(ToolInvocation& invocation) {
    return run_external_tool(invocation.task, invocation.arguments.at("path").get<std::string>(),
        "redist\\preview.exe", kPreviewTimeoutSeconds);
}

ToolExecution verify_signatures(ToolInvocation& invocation) {
    const bool continuation = invocation.page != nullptr;
    auto page = std::static_pointer_cast<SignaturePage>(invocation.page);
    if (!page) {
        const auto& paths = invocation.arguments.at("paths");
        if (paths.size() > kSignatureBatchLimit)
            return {ToolStatus::Failed, "paths: maximum 100 files per call", {}, false};
        page = std::make_shared<SignaturePage>();
        for (const auto& item : paths) {
            if (WaitForSingleObject(invocation.task.interrupt_event, 0) == WAIT_OBJECT_0 ||
                WaitForSingleObject(invocation.task.cancel_event, 0) == WAIT_OBJECT_0) {
                page->incomplete = true;
                page->gap.insert("Further file signatures were not checked because collection was interrupted or cancelled.");
                break;
            }
            const auto path = path_from_display(item.get<std::string>());
            auto checked = verify_file(path);
            if (!checked.data) { page->gap.merge(checked.gap); page->incomplete = true; continue; }
            page->incomplete |= checked.data->state == SignatureState::Unchecked;
            auto state = std::string(signature_state_name(checked.data->state));
            if (!checked.data->reason.empty()) state += " (" + checked.data->reason + ")";
            page->display.push_back({"path\tstate\tsigner\tflags\n", tsv_row({path_display(path),
                state, checked.data->signer, run_artifact_path(path) ? "run_artifact" : "-"})});
        }
        invocation.page = page;
    }
    const bool obtained = !page->display.empty() || invocation.arguments.at("paths").empty();
    const auto status = !obtained ? ToolStatus::Failed : page->incomplete ? ToolStatus::Limited : ToolStatus::Ok;
    if (status == ToolStatus::Failed) return tool_result(status, page->gap, {});
    const auto window = take_text_page(page->display, page->position, kSignatureBatchLimit);
    auto result = tool_result(status, page->gap,
        invocation.arguments.at("paths").empty() ? "No file paths were requested.\n" : window.content,
        continuation);
    result.has_more = window.has_more;
    return result;
}

// 中文审计译文：file__search
// 搜索文件；可选分节在请求范围内查询执行、下载和 USN 来源。
// query：未请求执行/下载分节时，接受 Everything 查询文本。请求任一历史分节时，
// 只能使用 *、一个完整文件路径、一个以斜杠或反斜杠结尾的目录路径、一个文件名子串或通配文件名，
// 或 ext: 后跟以分号分隔的扩展名。拒绝其它表达式；历史匹配按所接受的路径/名称/扩展名范围筛选。
// limit：当前来源窗口中的最大匹配条目数；默认 200。使用 next_file_offset 查询后续匹配。
// 所选分节共享展示字节预算，并以相同参数续窗。
// offset：跳过指定数量的当前文件/目录匹配项；不影响历史分节。来源窗口为实时查询，调用之间可能变化。
// within_hours：执行、下载和 USN 分节相对于实际生效 until 向前回溯的小时数。
// 与 since 同时给出时采用较晚的下界；两者均省略时查询全部保留历史。不筛选当前文件。
// include_executions：同时查询窗口内的 Prefetch、BAM 和 UserAssist 记录，并按支持的查询范围筛选，
// 包括文件已不存在的记录；默认 false。
// include_downloads：同时查询窗口内的浏览器下载记录，并按支持的查询范围筛选目标路径，
// 包括目标已删除的记录；默认 false。
// include_usn：同时报告窗口内查询路径的 USN 变化；模式查询时忽略；默认 false。
// usn_recursive：包含通过当前子目录和保留的 USN 父级关系关联的目录身份；
// 仅影响目录路径上的 include_usn。这不会重建事件发生时的路径。
// include_streams：同时列出匹配文件的备用数据流；默认 false。
// since：执行、下载和 USN 分节的包含式时间下界（ISO 8601；无时区偏移时按主机本地时间解释）。
// 与 within_hours 同时给出时采用较晚的下界。不筛选当前文件。
// until：执行、下载和 USN 分节的排除式时间上界（ISO 8601，小数秒最多 7 位；无时区偏移时按主机本地时间解释）。
// 默认为首次调用时间。不筛选当前文件。
const Tool file_search_tool{"file__search", "Search files; optional sections query execution, download and USN sources for the requested scope.",
    R"({"type":"object","properties":{"query":{"type":"string","description":"Without execution/download sections, Everything query text is accepted. With either history section, use only *, one full file path, one directory path ending in slash or backslash, one filename substring or wildcard name, or ext: followed by semicolon-separated extensions. Other expressions are rejected; history matches are filtered by the accepted path/name/extension scope."},"limit":{"type":"integer","description":"Maximum matched entries in this source window; defaults to 200. Use next_file_offset to query later matches. Selected sections share the display byte budget and continue with the same arguments."},"offset":{"type":"integer","default":0,"description":"Skip this many current file/directory matches; does not affect history sections. Source windows are live queries and can change between calls."},"within_hours":{"type":"integer","description":"Hours before the effective until for execution, download and USN sections. With since, the later lower bound applies; omit both for all retained history. Does not filter current files."},"include_executions":{"type":"boolean","description":"Also query Prefetch, BAM and UserAssist records within the window and filter them by the supported query scope, including records whose files no longer exist; defaults to false."},"include_downloads":{"type":"boolean","description":"Also query browser download records within the window and filter their target paths by the supported query scope, including deleted targets; defaults to false."},"include_usn":{"type":"boolean","description":"Also report USN changes for the queried path within the window; ignored for pattern queries; defaults to false."},"usn_recursive":{"type":"boolean","default":false,"description":"Include directory identities linked by current subdirectories and retained USN parent relationships; only affects include_usn on a directory path. This does not reconstruct event-time paths."},"include_streams":{"type":"boolean","description":"Also list alternate data streams of the matched files; defaults to false."},"since":{"type":"string","description":"Inclusive lower time bound for execution, download and USN sections (ISO 8601; no offset means host-local). With within_hours, the later lower bound applies. Does not filter current files."},"until":{"type":"string","description":"Exclusive upper time bound for execution, download and USN sections (ISO 8601, up to 7 fractional digits; no offset means host-local). Defaults to the first call time. Does not filter current files."}},"required":["query"],"additionalProperties":false})",
    &search_files};
// 中文审计译文：file__read
// 将文件的某个字节范围读取为十六进制或解码后的文本。
// path：文件路径；也接受显式备用数据流路径。
// byte_offset：从零开始的字节偏移，最大为 9223372036854775807；使用 unicode 时偏移必须为偶数。
// byte_count：读取的来源字节数，范围为 1 至 1024。无法按请求解码的范围以 hex 返回。
// encoding：hex 展示原始字节；utf-8 按 UTF-8 解码；unicode 按 UTF-16LE 解码。
// 文本严格解码，并将 BOM 作为内容保留；解码失败时将全部原始字节以 hex 返回。
const Tool file_read_tool{"file__read", "Read a file byte range as hexadecimal or decoded text.",
    R"({"type":"object","properties":{"path":{"type":"string","description":"File path; an explicit alternate data stream path is also accepted."},"byte_offset":{"type":"integer","default":0,"description":"Zero-based byte offset, at most 9223372036854775807. With unicode, the offset must be even."},"byte_count":{"type":"integer","default":1024,"description":"Number of source bytes to read, from 1 through 1024. Ranges that cannot be decoded as requested are returned as hex."},"encoding":{"type":"string","enum":["hex","utf-8","unicode"],"default":"utf-8","description":"hex renders original bytes; utf-8 decodes UTF-8; unicode decodes UTF-16LE. Text decoding is strict and preserves a BOM as content; decoding failure returns all original bytes as hex."}},"required":["path"],"additionalProperties":false})",
    &read_file};
// 中文审计译文：file__preview
// 静态预览 PE 文件，生成 Markdown 样本摘要。
// path：要预览的 PE 文件路径。
const Tool file_preview_tool{"file__preview", "Statically preview a PE file as a Markdown sample summary.",
    R"({"type":"object","properties":{"path":{"type":"string","description":"PE file path to preview."}},"required":["path"],"additionalProperties":false})",
    &preview_file};
// 中文审计译文：file__signature
// 验证文件的 Authenticode 签名。
// paths：要验证的文件路径；每次调用的批量上限为 100 个路径。
const Tool file_signature_tool{"file__signature", "Verify the Authenticode signature of files.",
    R"({"type":"object","properties":{"paths":{"type":"array","items":{"type":"string"},"description":"File paths to verify, up to the batch limit of 100 paths per call."}},"required":["paths"],"additionalProperties":false})",
    &verify_signatures};

} // namespace investigator
