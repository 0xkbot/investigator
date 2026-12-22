#include "tools/command_internal.h"

#include "data/account.h"
#include "data/eventlog.h"
#include "store.h"

#include <wincrypt.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <format>
#include <map>
#include <stdexcept>
#include <system_error>
#include <tuple>

namespace investigator {
namespace {
std::optional<std::string> field(const EventRecord& event, std::string_view name) {
    if (!event.event_data_complete) return std::nullopt;
    const std::string* found = nullptr;
    for (const auto& item : event.fields) if (item.name && *item.name == name) {
        if (found) return std::nullopt;
        found = &item.value;
    }
    return found ? std::optional(*found) : std::nullopt;
}

std::optional<std::uint32_t> number_field(const EventRecord& event, std::string_view name) {
    const auto text = field(event, name);
    if (!text || text->empty()) return std::nullopt;
    std::uint32_t value = 0;
    const auto [end, error] = std::from_chars(text->data(), text->data() + text->size(), value);
    if (error != std::errc{} || end != text->data() + text->size()) return std::nullopt;
    return value;
}

std::vector<std::pair<std::string, std::string>> command_event_context(const EventRecord& event, bool keep_payload = false) {
    std::vector<std::pair<std::string, std::string>> context;
    std::map<std::string, std::size_t> names;
    for (const auto& item : event.fields) if (item.name) ++names[*item.name];
    unsigned unnamed = 0;
    for (const auto& item : event.fields) {
        const auto name = item.name.value_or(std::string{});
        const bool unique = item.name && names[name] == 1 && event.event_data_complete;
        if (unique && !keep_payload && event.event_id == 4688 &&
            (name == "CommandLine" || name == "NewProcessId" || name == "SubjectUserSid")) continue;
        if (unique && !keep_payload && event.event_id == 4104 &&
            (name == "ScriptBlockText" || name == "ScriptBlockId" ||
                name == "MessageNumber" || name == "MessageTotal")) continue;
        context.emplace_back(item.name ? "EventData/" + nlohmann::json(*item.name).dump() : std::format("EventData#{}", ++unnamed), item.value);
    }
    if (!event.event_data_complete) context.emplace_back("System/EventDataComplete", "false");
    context.emplace_back("System/Level", std::to_string(event.level));
    if (event.event_id == 4688 && event.user_sid)
        context.emplace_back("System/Security/@UserID", *event.user_sid);
    if (event.keywords) context.emplace_back("System/Keywords", *event.keywords);
    return context;
}

} // namespace

CommandDigests::CommandDigests() {
    if (!CryptAcquireContextW(&provider_, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
        throw std::runtime_error("command comparison could not create a SHA-256 provider");
}
CommandDigests::~CommandDigests() { if (provider_) CryptReleaseContext(provider_, 0); }

std::string CommandDigests::digest(std::string_view text) const {
    struct Hash {
        HCRYPTHASH hash = 0;
        ~Hash() { if (hash) CryptDestroyHash(hash); }
    } state;
    if (!CryptCreateHash(provider_, CALG_SHA_256, 0, 0, &state.hash))
        throw std::runtime_error("command comparison could not create SHA-256");
    while (!text.empty()) {
        const auto count = static_cast<DWORD>(std::min<std::size_t>(text.size(), MAXDWORD));
        if (!CryptHashData(state.hash, reinterpret_cast<const BYTE*>(text.data()), count, 0))
            throw std::runtime_error("command comparison could not hash text");
        text.remove_prefix(count);
    }
    std::array<BYTE, 32> bytes{};
    DWORD size = static_cast<DWORD>(bytes.size());
    if (!CryptGetHashParam(state.hash, HP_HASHVAL, bytes.data(), &size, 0) || size != bytes.size())
        throw std::runtime_error("command comparison could not obtain SHA-256");
    constexpr std::string_view hex = "0123456789ABCDEF";
    std::string result;
    for (const auto byte : bytes) { result += hex[byte >> 4]; result += hex[byte & 15]; }
    return result;
}

namespace {
CommandRecord creation_record(const EventRecord& event) {
    const auto command = field(event, "CommandLine");
    const bool recorded = command && !command->empty();
    return {"4688", event.time_created, recorded ? *command : field(event, "NewProcessName").value_or(""),
        field(event, "SubjectUserSid"), {event.record_id}, {}, {}, {}, recorded, true,
        command_event_context(event), field(event, "NewProcessId"),
        event.event_data_complete && std::ranges::count_if(event.fields, [](const auto& item) { return item.name == "CommandLine"; }) <= 1};
}

// The same fragment validation serves normal full-text queries and compact first-turn observations.
class ScriptBlocks {
    struct Part { std::string text, digest; };
    struct Block {
        CommandRecord record{"4104", {}, {}, {}, {}, {}, {}, {}};
        std::uint32_t total = 0;
        std::map<std::uint32_t, Part> parts;
        std::optional<CommandTextSummary> summary;
        bool discarded = false;
    };
    std::map<std::string, Block> blocks_;
    Gap& gap_;
    bool& complete_;
    const std::function<CommandTextSummary(const CommandRecord&)>* summarize_;
    std::optional<CommandDigests> digests_;
    std::size_t pending_bytes_ = 0;
    static constexpr std::size_t max_pending_bytes = 64 * 1024 * 1024;

    void incomplete(Block& block, const std::string& id, std::string_view reason) {
        const bool first = block.record.script_block_complete;
        block.record.script_block_complete = false;
        block.record.text_complete = false;
        complete_ = false;
        // The system log retains the object; one coverage statement avoids an error per fragment/block.
        if (first) log_failure("reassembling PowerShell block " + id, reason);
        if (summarize_) gap_.insert("Some PowerShell script blocks were not completely reconstructed; their available identities were retained.");
        else gap_.insert("PowerShell script block " + id + " was not completely reconstructed: " + std::string(reason) + ".");
    }
    void prepare(Block& block) {
        if (!summarize_ || block.summary) return;
        for (const auto& [number, part] : block.parts) {
            (void)number;
            block.record.text += part.text;
        }
        block.summary = (*summarize_)(block.record);
        std::string{}.swap(block.record.text);
        for (auto& [number, part] : block.parts) {
            (void)number;
            pending_bytes_ -= part.text.size();
            std::string{}.swap(part.text);
        }
    }
public:
    ScriptBlocks(Gap& gap, bool& complete,
        const std::function<CommandTextSummary(const CommandRecord&)>* summarize = nullptr)
        : gap_(gap), complete_(complete), summarize_(summarize) {
        if (summarize_) digests_.emplace();
    }

    void add(const EventRecord& event) {
        const auto id = field(event, "ScriptBlockId");
        if (!id || id->empty()) {
            complete_ = false;
            log_failure(std::format("reassembling PowerShell record {}", event.record_id), "ScriptBlockId is missing or empty");
            gap_.insert("Some PowerShell events could not be reassembled because ScriptBlockId was missing or empty.");
            return;
        }
        auto [at, inserted] = blocks_.try_emplace(*id);
        auto& block = at->second;
        auto context = command_event_context(event);
        if (inserted) {
            block.record.time = event.time_created;
            block.record.user = event.user_sid;
            block.record.event_context = std::move(context);
            block.record.script_block_id = *id;
        } else if (block.record.user != event.user_sid || block.record.event_context != context)
            incomplete(block, *id, "inconsistent account or source context");
        if (!block.record.time || event.time_created > *block.record.time) block.record.time = event.time_created;
        block.record.record_ids.push_back(event.record_id);
        if (!event.event_data_complete) incomplete(block, *id, "script event payload was only partly read");
        const auto total = number_field(event, "MessageTotal"), number = number_field(event, "MessageNumber");
        if (!total || !number || !*total || !*number || *number > *total ||
            (block.total && block.total != *total)) incomplete(block, *id, "invalid or inconsistent fragment metadata");
        if (total && *total) block.total = std::max(block.total, *total);
        const auto text = field(event, "ScriptBlockText");
        if (!text) incomplete(block, *id, "ScriptBlockText is missing");
        const auto text_view = text ? std::string_view(*text) : std::string_view{};
        const auto digest = digests_ ? digests_->digest(text_view) : std::string{};
        const auto [part, added] = block.parts.try_emplace(number.value_or(0));
        if (!added) {
            if (summarize_ ? part->second.digest != digest : part->second.text != text_view)
                incomplete(block, *id, "conflicting fragment copies");
            return;
        }
        part->second.digest = digest;
        if (summarize_ && (block.summary || block.discarded ||
            text_view.size() > max_pending_bytes - pending_bytes_)) {
            block.discarded = true;
            incomplete(block, *id, "fragment text exceeds the compact reassembly working-memory limit");
            gap_.insert("Some unfinished PowerShell text exceeded the 64 MiB working-memory limit; script frequency baselines are unavailable.");
        } else {
            part->second.text = text_view;
            pending_bytes_ += part->second.text.size();
        }
        if (summarize_ && block.record.script_block_complete && block.total &&
            block.parts.size() == block.total && !block.parts.contains(0)) prepare(block);
    }
    template<class Visit>
    void finish(Visit visit, StopEvents stop = {}) {
        for (auto& [id, block] : blocks_) {
            if (stop.requested()) { complete_ = false; return; }
            const auto present = std::ranges::count_if(block.parts, [&](const auto& item) {
                return item.first > 0 && item.first <= block.total;
            });
            if (!block.total || static_cast<std::size_t>(present) != block.total) {
                incomplete(block, id, "some declared fragments were not obtained");
                if (!summarize_ && block.total) {
                    std::uint32_t first_missing = 1;
                    for (const auto& [number, part] : block.parts) {
                        (void)part;
                        if (number == first_missing) ++first_missing;
                        else if (number > first_missing) break;
                    }
                    gap_.insert(std::format("PowerShell script block {} is missing {} of {} declared fragments; the first missing fragment is {}.",
                        id, block.total - static_cast<std::size_t>(present), block.total, first_missing));
                }
            }
            if (summarize_) prepare(block);
            else for (const auto& [number, part] : block.parts) { (void)number; block.record.text += part.text; }
            std::sort(block.record.record_ids.begin(), block.record.record_ids.end());
            if (block.summary && !block.record.script_block_complete) {
                block.summary->library_class.clear();
                block.summary->library_hash.clear();
            }
            visit(std::move(block.record), block.summary ? std::move(*block.summary) : CommandTextSummary{});
        }
    }
};
}

Result<CommandHistory> collect_command_history(std::optional<UtcTime> since,
    std::optional<std::string> script_block_id, std::span<const std::string> sources, StopEvents stop, std::optional<UtcTime> until) {
    Result<CommandHistory> result;
    CommandHistory history;
    if (script_block_id) until.reset();
    else if (!until) until = now_utc();
    const auto requested = [&](std::string_view source) {
        return script_block_id ? source == "4104" : sources.empty() || std::ranges::find(sources, source) != sources.end();
    };
    for (const auto source : {"psreadline", "4688", "4104"}) if (requested(source)) {
        auto& coverage = history.sources.emplace_back();
        coverage.source = source;
        if (coverage.source == "4104") coverage.reconstruction_complete = false;
        if (coverage.source == "psreadline") coverage.profile_scope_complete = false;
    }
    bool obtained = false;
    for (auto& coverage : history.sources) {
        if (stop.requested()) break;
        if (coverage.source == "psreadline") {
            bool profiles_complete = false;
            auto profiles = query_profiles(stop, &profiles_complete);
            coverage.profile_scope_complete = profiles_complete;
            coverage.collection_complete = profiles_complete;
            if (!profiles.data || !profiles_complete)
                result.gap.insert("Some user history source directories were not located.");
            coverage.obtained = profiles.data && profiles.data->empty();
            if (profiles.data) for (const auto& profile : *profiles.data) {
                if (stop.requested()) break;
                if (!profile.profile_path) {
                    coverage.collection_complete = false;
                    result.gap.insert("Some known user profiles had no located PSReadLine source directory.");
                    continue;
                }
                const auto path = std::filesystem::path(to_utf16(*profile.profile_path)) /
                    L"AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt";
                std::error_code error;
                const bool exists = std::filesystem::exists(path, error);
                if (error) {
                    coverage.collection_complete = false;
                    log_failure("checking PSReadLine history " + to_utf8(path.wstring()), win32_failure(error.value()));
                    result.gap.insert("Some PSReadLine history paths could not be checked.");
                    continue;
                }
                if (!exists) { coverage.obtained = true; continue; }
                const auto modified = std::filesystem::last_write_time(path, error);
                std::optional<UtcTime> time;
                if (error)
                    log_failure("reading PSReadLine history modification time " + to_utf8(path.wstring()), win32_failure(error.value()));
                else time = std::chrono::time_point_cast<UtcTicks>(
                    std::chrono::clock_cast<std::chrono::system_clock>(modified));
                if (time && ((since && *time < *since) || (until && *time >= *until))) { coverage.obtained = true; continue; }
                errno = 0;
                std::ifstream input(path, std::ios::binary);
                if (!input) {
                    coverage.collection_complete = false;
                    const auto code = errno;
                    log_failure("opening PSReadLine history " + to_utf8(path.wstring()),
                        std::format("stream open failed, errno={} ({})", code, std::generic_category().message(code)));
                    result.gap.insert("Some PSReadLine history files were not read.");
                    continue;
                }
                coverage.obtained = true;
                std::string line;
                std::uint32_t number = 0;
                while (!stop.requested() && std::getline(input, line)) {
                    ++number;
                    if (!line.empty() && line.back() == '\r') line.pop_back();
                    history.records.push_back({"psreadline", time, to_valid_utf8(line), profile.sid,
                        {}, std::nullopt, to_utf8(path.wstring()), number});
                }
                if (input.bad()) {
                    coverage.collection_complete = false;
                    const auto code = errno;
                    log_failure("reading PSReadLine history " + to_utf8(path.wstring()),
                        std::format("stream read failed, errno={} ({})", code, std::generic_category().message(code)));
                    result.gap.insert("Some PSReadLine histories were only partially read.");
                }
            }
            if (stop.requested()) coverage.collection_complete = false;
        } else if (coverage.source == "4688") {
            auto created = scan_events({"Security", "*[System[(EventID=4688)]]", std::nullopt,
                since, until, kEventQueryMax}, [&](const EventRecord& event) {
                    history.records.push_back(creation_record(event));
                    return !stop.requested();
                }, stop);
            result.gap.merge(created.gap);
            coverage.obtained = created.data.has_value();
            coverage.collection_complete = created.data && created.data->exhausted && created.data->records_complete && !stop.requested();
        } else {
            const auto script_xpath = script_block_id ?
                "*[System[(EventID=4104)] and EventData[Data[@Name='ScriptBlockId']='" + *script_block_id + "']]" :
                std::string("*[System[(EventID=4104)]]");
            coverage.reconstruction_complete = true;
            ScriptBlocks blocks(result.gap, coverage.reconstruction_complete);
            auto scripts = scan_events({"Microsoft-Windows-PowerShell/Operational", script_xpath, std::nullopt,
                script_block_id ? std::nullopt : since, until, kEventQueryMax}, [&](const EventRecord& event) {
                    const auto id = field(event, "ScriptBlockId");
                    blocks.add(event);
                    if (!id || id->empty()) {
                        CommandRecord record{"4104", event.time_created, {}, event.user_sid, {event.record_id}};
                        record.script_block_complete = false;
                        record.text_complete = false;
                        record.event_context = command_event_context(event, true);
                        const EventField* fragment = nullptr;
                        std::size_t fragment_fields = 0;
                        for (const auto& item : event.fields) if (item.name == "ScriptBlockText") { fragment = &item; ++fragment_fields; }
                        if (fragment_fields == 1) record.text = fragment->value;
                        history.records.push_back(std::move(record));
                    }
                    return !stop.requested();
                }, stop);
            result.gap.merge(scripts.gap);
            coverage.obtained = scripts.data.has_value();
            coverage.collection_complete = scripts.data && scripts.data->exhausted && scripts.data->records_complete && !stop.requested();
            blocks.finish([&](CommandRecord&& record, CommandTextSummary&&) {
                history.records.push_back(std::move(record));
            }, stop);
        }
        obtained |= coverage.obtained;
    }
    std::sort(history.records.begin(), history.records.end(), [](const auto& a, const auto& b) {
        if (a.time != b.time) return a.time > b.time;
        const auto rank = [](std::string_view source) { return source == "psreadline" ? 0 : source == "4688" ? 1 : 2; };
        if (rank(a.source) != rank(b.source)) return rank(a.source) < rank(b.source);
        return std::tie(a.record_ids, a.history_path, a.history_line) <
            std::tie(b.record_ids, b.history_path, b.history_line);
    });
    if (stop.requested()) result.gap.insert("Command collection stopped before completion.");
    if (obtained) result.data.emplace(std::move(history));
    return result;
}

Result<CommandActivityScan> scan_command_activity(std::string_view source, UtcTime until,
    const std::function<CommandTextSummary(const CommandRecord&)>& summarize,
    const std::function<void(CommandObservation&&)>& visit, StopEvents stop) {
    Result<CommandActivityScan> result;
    if (stop.requested()) {
        result.gap.insert("Command activity enumeration was stopped before opening its source.");
        return result;
    }
    CommandActivityScan state;
    const bool scripts = source == "4104";
    if (!scripts && source != "4688") throw std::invalid_argument("unsupported command activity source");
    const std::string channel = scripts ? "Microsoft-Windows-PowerShell/Operational" : "Security";
    auto metadata = query_event_channel(channel);
    result.gap.merge(metadata.gap);
    if (metadata.data) state.first_seen = *metadata.data;
    state.frequency_complete = state.first_seen.has_value();
    ScriptBlocks blocks(result.gap, state.frequency_complete, &summarize);
    const auto deliver = [&](CommandRecord&& record, CommandTextSummary&& text) {
        visit(CommandObservation{std::move(record), std::move(text)});
    };
    auto scanned = scan_events({channel,
        scripts ? "*[System[(EventID=4104)]]" : "*[System[(EventID=4688)]]", {}, std::nullopt, until,
        kEventQueryMax, EventQueryOrder::OldestFirst}, [&](const EventRecord& event) {
        if (state.first_seen && event.time_created < *state.first_seen) state.first_seen = event.time_created;
        if (scripts) blocks.add(event);
        else {
            auto record = creation_record(event);
            auto text = summarize(record);
            std::string{}.swap(record.text);
            deliver(std::move(record), std::move(text));
        }
        return !stop.requested();
    }, stop);
    result.gap.merge(scanned.gap);
    state.frequency_complete &= scanned.data && scanned.data->exhausted && scanned.data->records_complete && !stop.requested();
    if (scripts) blocks.finish(deliver, stop);
    if (scanned.data) result.data.emplace(std::move(state));
    return result;
}

} // namespace investigator
