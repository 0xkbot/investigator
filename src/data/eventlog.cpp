#include "data/eventlog.h"
#include "store.h"
#include "win32_internal.h"

#include <winevt.h>
#include <msxml6.h>
#include <wrl/client.h>

#include <array>
#include <charconv>
#include <filesystem>
#include <format>
#include <type_traits>

namespace investigator {
namespace {

using Microsoft::WRL::ComPtr;
using EventHandle = std::unique_ptr<std::remove_pointer_t<EVT_HANDLE>,
    decltype([](EVT_HANDLE handle) { if (handle) EvtClose(handle); })>;

// Native XPath comparisons lose sub-millisecond precision. Use whole-second UTC candidate
// bounds here; read_events applies the exact range after parsing each original timestamp.
std::string format_event_boundary(std::chrono::sys_seconds time) {
    return std::format("{:%Y-%m-%dT%H:%M:%SZ}", time);
}

std::string bstr_text(BSTR value) {
    if (!value) return {};
    std::string text = to_utf8(std::wstring_view(value, SysStringLen(value)));
    SysFreeString(value);
    return text;
}

ComPtr<IXMLDOMNode> select_node(IXMLDOMNode* parent, const wchar_t* expression, bool* complete = nullptr) {
    ComPtr<IXMLDOMNode> node;
    if (!parent) { if (complete) *complete = false; return node; }
    BSTR query = SysAllocString(expression);
    if (query) {
        if (FAILED(parent->selectSingleNode(query, node.GetAddressOf())) && complete) *complete = false;
        SysFreeString(query);
    } else if (complete) *complete = false;
    return node;
}

std::optional<std::string> attribute(IXMLDOMNode* node, const wchar_t* name, bool* complete = nullptr) {
    const auto failed = [&]() -> std::optional<std::string> { if (complete) *complete = false; return std::nullopt; };
    if (!node) return failed();
    ComPtr<IXMLDOMNamedNodeMap> attributes;
    if (FAILED(node->get_attributes(attributes.GetAddressOf())) || !attributes) return failed();
    BSTR key = SysAllocString(name);
    if (!key) return failed();
    ComPtr<IXMLDOMNode> item;
    const auto status = attributes->getNamedItem(key, item.GetAddressOf());
    SysFreeString(key);
    if (FAILED(status)) return failed();
    if (!item) return std::nullopt;
    BSTR value = nullptr;
    if (FAILED(item->get_text(&value))) { SysFreeString(value); return failed(); }
    return bstr_text(value);
}

std::optional<std::string> node_text(IXMLDOMNode* parent, const wchar_t* expression) {
    auto node = select_node(parent, expression);
    if (!node) return std::nullopt;
    BSTR value = nullptr;
    if (FAILED(node->get_text(&value))) return std::nullopt;
    return bstr_text(value);
}

std::optional<EventRecord> parse_event(std::wstring_view xml, std::string_view channel, Gap& gap) {
    const auto add_gap = [&](std::string_view reason) {
        gap.insert(std::format("Event channel {}: {}", channel, reason));
    };
    ComPtr<IXMLDOMDocument2> document;
    const HRESULT created = CoCreateInstance(__uuidof(DOMDocument60), nullptr, CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(document.GetAddressOf()));
    if (FAILED(created)) {
        log_failure(std::format("CoCreateInstance DOMDocument60 channel {}", channel),
            hresult_failure(static_cast<std::uint32_t>(created)));
        add_gap("Event XML could not be parsed because the XML parser was unavailable.");
        return std::nullopt;
    }
    (void)document->put_async(VARIANT_FALSE);
    (void)document->put_validateOnParse(VARIANT_FALSE);
    (void)document->put_resolveExternals(VARIANT_FALSE);
    BSTR source = SysAllocStringLen(xml.data(), static_cast<UINT>(xml.size()));
    if (!source) {
        log_failure(std::format("allocating event XML channel {}", channel), "XML source allocation failed");
        add_gap("Some events were not delivered because their XML source could not be allocated.");
        return std::nullopt;
    }
    VARIANT_BOOL loaded = VARIANT_FALSE;
    const HRESULT loaded_status = document->loadXML(source, &loaded);
    SysFreeString(source);
    if (FAILED(loaded_status) || loaded != VARIANT_TRUE) {
        log_failure(std::format("IXMLDOMDocument::loadXML channel {}", channel),
            FAILED(loaded_status) ? hresult_failure(static_cast<std::uint32_t>(loaded_status)) : "malformed event XML");
        add_gap("Some events were not delivered because their XML was malformed.");
        return std::nullopt;
    }
    ComPtr<IXMLDOMNode> root;
    (void)document->QueryInterface(IID_PPV_ARGS(root.GetAddressOf()));
    auto system = select_node(root.Get(), L"//*[local-name()='System']");
    if (!system) {
        log_failure(std::format("parsing event XML channel {}", channel), "System element was absent");
        add_gap("Some events were not delivered because their System element was absent.");
        return std::nullopt;
    }
    auto provider = select_node(system.Get(), L"*[local-name()='Provider']");
    auto time_node = select_node(system.Get(), L"*[local-name()='TimeCreated']");
    const auto provider_name = attribute(provider.Get(), L"Name");
    const auto when_text = attribute(time_node.Get(), L"SystemTime");
    const auto id_text = node_text(system.Get(), L"*[local-name()='EventID']");
    const auto record_text = node_text(system.Get(), L"*[local-name()='EventRecordID']");
    const auto level_text = node_text(system.Get(), L"*[local-name()='Level']");
    if (!provider_name || !when_text || !id_text || !record_text || !level_text) {
        log_failure(std::format("parsing event XML channel {}", channel), "required System fields were absent");
        add_gap("Some events were not delivered because required System fields were absent.");
        return std::nullopt;
    }
    EventRecord record{};
    record.channel = channel;
    record.provider = *provider_name;
    try {
        const auto parsed_time = when_text->ends_with('Z') ? parse_time(*when_text) : std::nullopt;
        if (!parsed_time) throw std::invalid_argument("invalid event time");
        record.time_created = *parsed_time;
        record.event_id = static_cast<std::uint32_t>(std::stoul(*id_text));
        record.record_id = std::stoull(*record_text);
        record.level = static_cast<std::uint8_t>(std::stoul(*level_text));
    } catch (...) {
        log_failure(std::format("parsing event XML channel {} record {}", channel, *record_text),
            std::format("invalid System fields: time={}, event_id={}, level={}", *when_text, *id_text, *level_text));
        add_gap("Some events were not delivered because required System fields were invalid.");
        return std::nullopt;
    }
    auto security = select_node(system.Get(), L"*[local-name()='Security']");
    record.user_sid = attribute(security.Get(), L"UserID");
    record.keywords = node_text(system.Get(), L"*[local-name()='Keywords']");
    if (const auto version = node_text(system.Get(), L"*[local-name()='Version']")) {
        unsigned value = 0;
        const auto [end, error] = std::from_chars(version->data(), version->data() + version->size(), value);
        if (error == std::errc{} && end == version->data() + version->size() && value <= 255)
            record.version = static_cast<std::uint8_t>(value);
        else {
            log_failure(std::format("parsing event XML channel {} record {}", channel, record.record_id),
                "invalid System/Version: " + *version);
        }
    }
    // Preserve payload order and the difference between absent/empty Name attributes.
    // Payload loss keeps this event identity; consumers decide whether they need that payload.
    auto event_data = select_node(root.Get(), L"//*[local-name()='EventData']", &record.event_data_complete);
    if (event_data) {
        ComPtr<IXMLDOMNodeList> children;
        if (FAILED(event_data->get_childNodes(children.GetAddressOf())) || !children) record.event_data_complete = false;
        long count = 0;
        if (children && FAILED(children->get_length(&count))) record.event_data_complete = false;
        for (long i = 0; i < count; ++i) {
            ComPtr<IXMLDOMNode> child;
            if (FAILED(children->get_item(i, child.GetAddressOf())) || !child) { record.event_data_complete = false; continue; }
            BSTR local = nullptr;
            if (FAILED(child->get_baseName(&local))) { SysFreeString(local); record.event_data_complete = false; continue; }
            const auto local_name = bstr_text(local);
            if (local_name != "Data") continue;
            bool name_complete = true;
            auto name = attribute(child.Get(), L"Name", &name_complete);
            if (!name_complete) { record.event_data_complete = false; continue; }
            BSTR value = nullptr;
            if (FAILED(child->get_text(&value))) { SysFreeString(value); record.event_data_complete = false; continue; }
            record.fields.push_back({std::move(name), bstr_text(value)});
        }
    }
    auto user_data = select_node(root.Get(), L"//*[local-name()='UserData']", &record.user_data_complete);
    if (user_data) {
        BSTR fragment = nullptr;
        if (SUCCEEDED(user_data->get_xml(&fragment))) record.user_data_xml = bstr_text(fragment);
        else { SysFreeString(fragment); record.user_data_complete = false; }
    }
    if (!record.event_data_complete) log_failure(std::format("reading EventData channel {} record {}", channel, record.record_id), "EventData was not completely read");
    if (!record.user_data_complete) log_failure(std::format("reading UserData channel {} record {}", channel, record.record_id), "UserData was not completely read");
    return record;
}

std::optional<EventRecord> render_event(EVT_HANDLE event, std::string_view channel, Gap& gap) {
    const auto add_gap = [&](std::string_view reason) {
        gap.insert(std::format("Event channel {}: {}", channel, reason));
    };
    DWORD needed = 0, properties = 0;
    if (!EvtRender(nullptr, event, EvtRenderEventXml, 0, nullptr, &needed, &properties) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        const DWORD error = GetLastError();
        log_failure(std::format("EvtRender XML size channel {}", channel), win32_failure(error));
        add_gap("Some events were not delivered because their XML could not be rendered.");
        return std::nullopt;
    }
    if (needed > kEventXmlMaxBytes) {
        log_failure(std::format("EvtRender XML channel {}", channel),
            std::format("event XML requires {} bytes, limit {}", needed, kEventXmlMaxBytes));
        add_gap("Some events were not delivered because their XML exceeded the per-event size limit.");
        return std::nullopt;
    }
    std::vector<wchar_t> buffer((needed + sizeof(wchar_t) - 1) / sizeof(wchar_t));
    if (!EvtRender(nullptr, event, EvtRenderEventXml, needed, buffer.data(), &needed, &properties)) {
        const DWORD error = GetLastError();
        log_failure(std::format("EvtRender XML channel {}", channel), win32_failure(error));
        add_gap("Some events were not delivered because their XML could not be rendered.");
        return std::nullopt;
    }
    if (needed < sizeof(wchar_t) || needed > buffer.size() * sizeof(wchar_t) ||
        needed % sizeof(wchar_t) != 0 ||
        buffer[needed / sizeof(wchar_t) - 1] != L'\0') {
        log_failure(std::format("EvtRender XML channel {}", channel),
            std::format("invalid XML buffer length {} for {} wchar_t capacity", needed, buffer.size()));
        add_gap("Some events were not delivered because their XML length was invalid.");
        return std::nullopt;
    }
    return parse_event(std::wstring_view(buffer.data(), needed / sizeof(wchar_t) - 1), channel, gap);
}

std::wstring xml_escape(std::wstring_view value, bool attribute) {
    std::wstring escaped;
    for (const wchar_t ch : value) {
        if (ch == L'&') escaped += L"&amp;";
        else if (ch == L'<') escaped += L"&lt;";
        else if (ch == L'>') escaped += L"&gt;";
        else if (attribute && ch == L'"') escaped += L"&quot;";
        else escaped += ch;
    }
    return escaped;
}

std::vector<std::wstring> channel_names(Gap& gap) {
    EventHandle enumeration(EvtOpenChannelEnum(nullptr, 0));
    if (!enumeration) {
        const DWORD error = GetLastError();
        log_failure("EvtOpenChannelEnum", win32_failure(error));
        gap.insert("Event channels were not enumerated because their list could not be opened.");
        return {};
    }
    std::vector<std::wstring> names;
    for (;;) {
        DWORD needed = 0;
        if (EvtNextChannelPath(enumeration.get(), 0, nullptr, &needed)) continue;
        const DWORD error = GetLastError();
        if (error == ERROR_NO_MORE_ITEMS) break;
        if (error != ERROR_INSUFFICIENT_BUFFER) {
            log_failure("EvtNextChannelPath sizing", win32_failure(error));
            gap.insert("Some event channels were not enumerated because the channel list could not be read.");
            break;
        }
        std::wstring name(needed, L'\0');
        if (!EvtNextChannelPath(enumeration.get(), needed, name.data(), &needed)) {
            const DWORD next_error = GetLastError();
            log_failure("EvtNextChannelPath", win32_failure(next_error));
            gap.insert("Some event channels were not enumerated because their names could not be read.");
            continue;
        }
        name.resize(wcslen(name.c_str()));
        names.push_back(std::move(name));
    }
    std::sort(names.begin(), names.end());
    return names;
}

} // namespace

namespace {
Result<EventScanResult> read_events(const EventQuery& query, std::optional<std::size_t> limit,
    const std::function<bool(EventRecord&&)>& visit, StopEvents stop) {
    Result<EventScanResult> result;
    if (stop.requested()) {
        result.gap.insert("Event enumeration was stopped before opening its source.");
        return result;
    }
    std::wstring xpath = query.record_id ? std::format(L"*[System[EventRecordID={}]]", *query.record_id)
        : to_utf16(query.xpath.empty() ? "*" : query.xpath);
    if (!query.record_id && (query.start || query.end)) {
        xpath += L"[System[TimeCreated[";
        if (query.start) xpath += std::format(L"@SystemTime>='{}'", to_utf16(format_event_boundary(std::chrono::floor<std::chrono::seconds>(*query.start))));
        if (query.start && query.end) xpath += L" and ";
        if (query.end) xpath += std::format(L"@SystemTime<'{}'", to_utf16(format_event_boundary(std::chrono::ceil<std::chrono::seconds>(*query.end))));
        xpath += L"]]]";
    }
    const auto structured = std::format(L"<QueryList><Query Id=\"0\"><Select Path=\"{}\">{}</Select></Query></QueryList>",
        xml_escape(to_utf16(query.channel), true), xml_escape(xpath, false));
    EventHandle query_handle(EvtQuery(nullptr, nullptr, structured.c_str(),
        EvtQueryChannelPath | (query.order == EventQueryOrder::OldestFirst ?
            EvtQueryForwardDirection : EvtQueryReverseDirection)));
    if (!query_handle) {
        const DWORD error = GetLastError();
        std::string detail;
        if (error == ERROR_EVT_INVALID_QUERY) {
            DWORD needed = 0;
            if (EvtGetExtendedStatus(0, nullptr, &needed) == ERROR_INSUFFICIENT_BUFFER &&
                needed && needed <= 65536) {
                std::wstring extended(needed, L'\0');
                if (EvtGetExtendedStatus(needed, extended.data(), &needed) == ERROR_SUCCESS) {
                    extended.resize(wcslen(extended.c_str()));
                    detail = to_utf8(extended);
                }
            }
        }
        log_failure(std::format("EvtQuery channel={} XPath={}", query.channel, to_utf8(xpath)),
            win32_failure(error) + (detail.empty() ? "" : ": " + detail));
        auto reason = std::format("Events from channel {} were not read because the channel query could not be opened.", query.channel);
        if (error == ERROR_EVT_INVALID_QUERY) {
            reason += " Use the Windows Event Log XPath subset; contains() and starts-with() are unsupported.";
            if (!detail.empty()) reason += " Query error: " + detail;
        }
        result.gap.emplace(std::move(reason));
        return result;
    }
    if (query.record_id) limit = 1;
    result.data.emplace();
    std::size_t records = 0;
    const auto stopped = [&]() {
        if (!stop.requested()) return false;
        result.gap.insert(std::format("Event enumeration from channel {} stopped before completion.", query.channel));
        return true;
    };
    bool more = false;
    for (;;) {
        if (stopped()) break;
        std::array<EVT_HANDLE, kEventBatchSize> batch{};
        DWORD returned = 0;
        if (!EvtNext(query_handle.get(), static_cast<DWORD>(batch.size()), batch.data(), 250, 0, &returned)) {
            const DWORD error = GetLastError();
            if (error == ERROR_TIMEOUT) continue;
            if (error == ERROR_NO_MORE_ITEMS) result.data->exhausted = true;
            else {
                log_failure(std::format("EvtNext channel={} XPath={}", query.channel, to_utf8(xpath)), win32_failure(error));
                result.gap.insert(std::format("Some events from channel {} were not read because the query stopped early.", query.channel));
                if (!records) result.data.reset();
            }
            break;
        }
        // Own the entire batch before calling the reader, including on early stop or exception.
        std::array<EventHandle, kEventBatchSize> handles;
        for (DWORD i = 0; i < returned; ++i) handles[i].reset(batch[i]);
        for (DWORD i = 0; i < returned; ++i) {
            if (stopped()) return result;
            auto parsed = render_event(handles[i].get(), query.channel, result.gap);
            if (!parsed) { result.data->records_complete = false; continue; }
            if (!query.record_id && ((query.start && parsed->time_created < *query.start) ||
                (query.end && parsed->time_created >= *query.end))) continue;
            // Only a further valid event inside the exact range establishes truncation.
            if (limit && records >= *limit) { more = true; break; }
            ++records;
            if (!visit(std::move(*parsed))) return result;
        }
        if (more) break;
    }
    if (more) {
        log_failure(std::format("collecting events channel={} XPath={}", query.channel, to_utf8(xpath)),
            std::format("query collection limit {} reached", *limit));
        result.gap.insert(std::format("Events from channel {} beyond the query limit were not delivered.", query.channel));
    }
    return result;
}
}

Result<EventQueryResult> query_events(const EventQuery& query, StopEvents stop) {
    std::vector<EventRecord> records;
    auto scanned = read_events(query, std::min(query.limit, kEventQueryMax), [&](EventRecord&& event) {
        records.push_back(std::move(event));
        return true;
    }, stop);
    Result<EventQueryResult> result;
    result.gap = std::move(scanned.gap);
    if (scanned.data) result.data.emplace(EventQueryResult{std::move(records), scanned.data->exhausted, scanned.data->records_complete});
    return result;
}

Result<EventScanResult> scan_events(const EventQuery& query,
    const std::function<bool(const EventRecord&)>& visit, StopEvents stop) {
    return read_events(query, std::nullopt, [&](EventRecord&& event) { return visit(event); }, stop);
}

Result<std::optional<UtcTime>> query_event_channel(std::string_view channel) {
    Result<std::optional<UtcTime>> result;
    const auto name = to_utf16(channel);
    std::optional<UtcTime> oldest_record;
    EventHandle forward(EvtQuery(nullptr, name.c_str(), L"*", EvtQueryChannelPath | EvtQueryForwardDirection));
    if (forward) {
        EVT_HANDLE first = nullptr;
        DWORD returned = 0;
        if (EvtNext(forward.get(), 1, &first, 0, 0, &returned) && returned) {
            EventHandle event(first);
            // History coverage needs TimeCreated only; malformed unrelated payload/XML
            // must not prevent determining the oldest retained source timestamp.
            EventHandle context(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem));
            DWORD needed = 0, properties = 0;
            bool obtained = false;
            if (context && !EvtRender(context.get(), event.get(), EvtRenderEventValues, 0, nullptr,
                &needed, &properties) && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                std::vector<EVT_VARIANT> values((needed + sizeof(EVT_VARIANT) - 1) / sizeof(EVT_VARIANT));
                if (EvtRender(context.get(), event.get(), EvtRenderEventValues,
                    static_cast<DWORD>(values.size() * sizeof(EVT_VARIANT)), values.data(), &needed, &properties) &&
                    properties > EvtSystemTimeCreated &&
                    (values[EvtSystemTimeCreated].Type & EVT_VARIANT_TYPE_MASK) == EvtVarTypeFileTime) {
                    const auto ticks = values[EvtSystemTimeCreated].FileTimeVal;
                    oldest_record = filetime_to_utc(FILETIME{static_cast<DWORD>(ticks), static_cast<DWORD>(ticks >> 32)});
                    obtained = oldest_record.has_value();
                }
            }
            if (!obtained) {
                const auto error = GetLastError();
                log_failure("reading oldest event TimeCreated " + std::string(channel),
                    error ? win32_failure(error) : "TimeCreated was absent or invalid");
                result.gap.insert("Oldest retained event time for channel " + std::string(channel) + " was not obtained.");
                return result;
            }
        } else {
            const DWORD error = GetLastError();
            if (error != ERROR_NO_MORE_ITEMS) {
                log_failure("EvtNext oldest event " + std::string(channel), win32_failure(error));
                result.gap.insert(std::format("Oldest event time for channel {} was not read.", channel));
                return result;
            }
        }
    } else {
        const DWORD error = GetLastError();
        log_failure("EvtQuery oldest event " + std::string(channel), win32_failure(error));
        result.gap.insert(std::format("Oldest event time for channel {} was not read.", channel));
        return result;
    }
    result.data.emplace(oldest_record);
    return result;
}

Result<std::vector<std::string>> export_channels() {
    Result<std::vector<std::string>> result;
    std::vector<std::string> paths;
    auto names = channel_names(result.gap);
    std::error_code error;
    std::filesystem::create_directories("evtx", error);
    if (error) {
        log_failure("creating evtx export directory", error.message());
        result.gap.insert("Event channel copies were not exported because the output directory could not be created.");
        return result;
    }
    for (const auto& name : names) {
        EventHandle probe(EvtQuery(nullptr, name.c_str(), L"*", EvtQueryChannelPath | EvtQueryForwardDirection));
        if (!probe) {
            const DWORD failure_code = GetLastError();
            log_failure("EvtQuery export probe " + to_utf8(name), win32_failure(failure_code));
            result.gap.insert(std::format("Channel {} was not checked for export because its query could not be opened.", to_utf8(name)));
            continue;
        }
        EVT_HANDLE first = nullptr;
        DWORD returned = 0;
        if (!EvtNext(probe.get(), 1, &first, INFINITE, 0, &returned)) {
            const DWORD failure_code = GetLastError();
            if (failure_code != ERROR_NO_MORE_ITEMS) {
                log_failure("EvtNext export probe " + to_utf8(name), win32_failure(failure_code));
                result.gap.insert(std::format("Channel {} was not checked for export because its first event could not be read.", to_utf8(name)));
            }
            continue;
        }
        EventHandle first_event(first);
        auto file = name;
        for (auto& ch : file) if (ch == L'\\' || ch == L'/' || ch == L':' || ch == L'*' ||
            ch == L'?' || ch == L'"' || ch == L'<' || ch == L'>' || ch == L'|') ch = L'_';
        const auto relative = std::wstring(L"evtx\\") + file + L".evtx";
        std::filesystem::remove(relative, error);
        const auto target = std::filesystem::absolute(relative, error);
        if (error) {
            log_failure("resolving event export target " + to_utf8(relative), error.message());
            result.gap.insert(std::format("Channel {} was not exported because its target path could not be resolved.", to_utf8(name)));
            continue;
        }
        if (!EvtExportLog(nullptr, name.c_str(), L"*", target.c_str(),
            EvtExportLogChannelPath)) {
            const DWORD failure_code = GetLastError();
            log_failure(std::format("EvtExportLog channel={} target={}", to_utf8(name), to_utf8(target.wstring())), win32_failure(failure_code));
            result.gap.insert(std::format("Channel {} was not exported; no startup copy is available for this channel.", to_utf8(name)));
            continue;
        }
        paths.push_back(to_utf8(relative));
    }
    result.data.emplace(std::move(paths));
    return result;
}

} // namespace investigator
