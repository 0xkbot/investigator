#include "data/wmi.h"
#include "store.h"

#include <wbemidl.h>
#include <wrl/client.h>
#include <cstring>

#include <format>
#include <algorithm>
#include <array>
#include <map>
#include <tuple>

namespace investigator {
namespace {

using Microsoft::WRL::ComPtr;

struct Bstr {
    BSTR value;
    explicit Bstr(std::wstring_view text) : value(SysAllocStringLen(text.data(), static_cast<UINT>(text.size()))) {}
    ~Bstr() { SysFreeString(value); }
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
    operator BSTR() const { return value; }
};

std::string text(BSTR value) { return value ? to_utf8(std::wstring_view(value, SysStringLen(value))) : std::string{}; }

ComValue convert(const VARIANT& value, CIMTYPE type, HRESULT& array_failure) {
    if (value.vt == VT_EMPTY || value.vt == VT_NULL) return {};
    if (value.vt & VT_ARRAY) {
        if (!value.parray) return {};
        const VARTYPE member = static_cast<VARTYPE>(value.vt & VT_TYPEMASK);
        LONG first = 0, last = -1;
        HRESULT status = SafeArrayGetLBound(value.parray, 1, &first);
        if (SUCCEEDED(status)) status = SafeArrayGetUBound(value.parray, 1, &last);
        if (FAILED(status)) {
            array_failure = status;
            return {};
        }
        if (member == VT_BSTR) {
            std::vector<std::string> strings;
            for (LONG i = first; i <= last; ++i) {
                BSTR item = nullptr;
                status = SafeArrayGetElement(value.parray, &i, &item);
                if (SUCCEEDED(status)) {
                    strings.push_back(text(item));
                    SysFreeString(item);
                } else if (SUCCEEDED(array_failure)) array_failure = status;
            }
            return strings;
        }
        if (last < first) return std::vector<std::byte>{};
        const UINT element_size = SafeArrayGetElemsize(value.parray);
        if (element_size && static_cast<std::uint64_t>(last - first + 1) * element_size <= 16 * 1024 * 1024) {
            std::vector<std::byte> bytes(static_cast<std::size_t>(last - first + 1) * element_size);
            void* source = nullptr;
            status = SafeArrayAccessData(value.parray, &source);
            if (SUCCEEDED(status)) {
                std::memcpy(bytes.data(), source, bytes.size());
                SafeArrayUnaccessData(value.parray);
                return bytes;
            }
            array_failure = status;
        }
        return {};
    }
    if (type == CIM_DATETIME || type == CIM_REFERENCE || value.vt == VT_BSTR) return text(value.bstrVal);
    switch (value.vt) {
    case VT_BOOL: return value.boolVal == VARIANT_TRUE;
    case VT_I1: return static_cast<std::int64_t>(value.cVal);
    case VT_I2: return static_cast<std::int64_t>(value.iVal);
    case VT_I4: return static_cast<std::int64_t>(value.lVal);
    case VT_I8: return static_cast<std::int64_t>(value.llVal);
    case VT_UI1: return static_cast<std::uint64_t>(value.bVal);
    case VT_UI2: return static_cast<std::uint64_t>(value.uiVal);
    case VT_UI4: return static_cast<std::uint64_t>(value.ulVal);
    case VT_UI8: return static_cast<std::uint64_t>(value.ullVal);
    case VT_R4: return static_cast<double>(value.fltVal);
    case VT_R8: return value.dblVal;
    default: return {};
    }
}

std::optional<std::string> property(const WmiInstance& instance, std::string_view name) {
    const auto found = instance.properties.find(std::string(name));
    if (found == instance.properties.end()) return std::nullopt;
    if (const auto* value = std::get_if<std::string>(&found->second)) return *value;
    return std::nullopt;
}

std::wstring relative_reference(std::string_view value) {
    // A namespace separator is outside quoted key values. Colons and escaped quotes
    // inside a binding's object key belong to the identity, not the namespace prefix.
    auto separator = std::string_view::npos;
    bool quoted = false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (quoted && value[i] == '\\' && i + 1 < value.size()) { ++i; continue; }
        if (value[i] == '"') quoted = !quoted;
        else if (!quoted && value[i] == ':') { separator = i; break; }
    }
    return fold_case(to_utf16(separator == std::string_view::npos ? value : value.substr(separator + 1)));
}

} // namespace

Result<WmiQueryResult> query_instances(std::string_view wmi_namespace, std::string_view wql, StopEvents stop) {
    Result<WmiQueryResult> result;
    const auto add_gap = [&](std::string_view reason) {
        result.gap.insert(std::format("WMI query {} in {}: {}", wql, wmi_namespace, reason));
    };
    const auto stopped = [&] {
        if (!stop.requested()) return false;
        if (result.data) result.data->identities_complete = false;
        add_gap("Instance enumeration stopped before completion; available records were retained.");
        return true;
    };
    if (stopped()) return result;
    ComPtr<IWbemLocator> locator;
    HRESULT status = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(locator.GetAddressOf()));
    if (FAILED(status)) {
        log_failure("CoCreateInstance(CLSID_WbemLocator)", hresult_failure(static_cast<std::uint32_t>(status)));
        add_gap(std::format("Instances were not read because the WMI locator was unavailable: {}.", hresult_failure(static_cast<std::uint32_t>(status))));
        return result;
    }
    if (stopped()) return result;
    ComPtr<IWbemServices> service;
    Bstr space(to_utf16(wmi_namespace));
    status = locator->ConnectServer(space, nullptr, nullptr, nullptr, 0, nullptr, nullptr,
        service.GetAddressOf());
    if (FAILED(status)) {
        log_failure(std::format("IWbemLocator::ConnectServer namespace {}", wmi_namespace), hresult_failure(static_cast<std::uint32_t>(status)));
        add_gap(std::format("Instances were not read because the namespace connection failed: {}.", hresult_failure(static_cast<std::uint32_t>(status))));
        return result;
    }
    if (stopped()) return result;
    status = CoSetProxyBlanket(service.Get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
        RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    if (FAILED(status)) {
        log_failure(std::format("CoSetProxyBlanket namespace {}", wmi_namespace), hresult_failure(static_cast<std::uint32_t>(status)));
        add_gap(std::format("Instances were not read because proxy authentication failed: {}.", hresult_failure(static_cast<std::uint32_t>(status))));
        return result;
    }
    if (stopped()) return result;
    ComPtr<IEnumWbemClassObject> enumerator;
    Bstr language(L"WQL"), query(to_utf16(wql));
    status = service->ExecQuery(language, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY | WBEM_FLAG_ENSURE_LOCATABLE,
        nullptr, enumerator.GetAddressOf());
    if (FAILED(status)) {
        log_failure(std::format("IWbemServices::ExecQuery namespace {} WQL {}", wmi_namespace, wql), hresult_failure(static_cast<std::uint32_t>(status)));
        add_gap(std::format("Instances were not read because the query failed: {}.", hresult_failure(static_cast<std::uint32_t>(status))));
        return result;
    }
    auto& collection = result.data.emplace();
    collection.identities_complete = false;
    auto& instances = collection.records;
    bool lost_identities = false;
    // Short Next waits keep cancellation responsive; the deadline resets per object,
    // so polling does not accidentally reduce the documented per-object wait budget.
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{kWmiQueryTimeoutMs};
    for (;;) {
        if (stopped()) break;
        ComPtr<IWbemClassObject> object;
        ULONG count = 0;
        status = enumerator->Next(250, 1, object.GetAddressOf(), &count);
        if (stopped()) break;
        if (status == WBEM_S_FALSE && count == 0) { collection.identities_complete = !lost_identities; break; }
        if (status == WBEM_S_TIMEDOUT && count == 0 && std::chrono::steady_clock::now() < deadline) continue;
        if ((status == WBEM_S_TIMEDOUT && count == 0) || FAILED(status)) {
            log_failure(std::format("IEnumWbemClassObject::Next namespace {} WQL {}", wmi_namespace, wql), hresult_failure(static_cast<std::uint32_t>(status)));
            add_gap(status == WBEM_S_TIMEDOUT ? "Instances were not read because enumeration timed out." :
                std::format("Instances were not read because enumeration failed: {}.", hresult_failure(static_cast<std::uint32_t>(status))));
            break;
        }
        if (!count) {
            add_gap("Instance enumeration returned no object without confirming the end of the source.");
            break;
        }
        WmiInstance instance;
        for (const auto* key : {L"__RELPATH", L"__CLASS"}) {
            VARIANT value;
            VariantInit(&value);
            Bstr name(key);
            if (SUCCEEDED(object->Get(name, 0, &value, nullptr, nullptr)) && value.vt == VT_BSTR) {
                if (std::wstring_view(key) == L"__RELPATH") instance.path = text(value.bstrVal);
                else instance.class_name = text(value.bstrVal);
            }
            VariantClear(&value);
        }
        if (instance.path.empty() || instance.class_name.empty()) {
            lost_identities = true;
            log_failure(std::format("reading WMI identity namespace {} WQL {}", wmi_namespace, wql),
                "__RELPATH or __CLASS was absent or not a string");
            add_gap("WMI instances were not delivered because their identity fields were absent.");
            deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{kWmiQueryTimeoutMs};
            continue;
        }
        status = object->BeginEnumeration(WBEM_FLAG_NONSYSTEM_ONLY);
        if (FAILED(status)) {
            log_failure(std::format("IWbemClassObject::BeginEnumeration namespace {} WQL {}", wmi_namespace, wql), hresult_failure(static_cast<std::uint32_t>(status)));
            add_gap(std::format("Properties of instance {} were not read because they could not be enumerated: {}.", instance.path, hresult_failure(static_cast<std::uint32_t>(status))));
            instances.push_back(std::move(instance));
            deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{kWmiQueryTimeoutMs};
            continue;
        }
        for (;;) {
            if (stopped()) break;
            BSTR name = nullptr;
            VARIANT value;
            VariantInit(&value);
            CIMTYPE type = 0;
            status = object->Next(0, &name, &value, &type, nullptr);
            if (status == WBEM_S_NO_MORE_DATA) break;
            if (FAILED(status)) {
                VariantClear(&value); SysFreeString(name);
                log_failure(std::format("IWbemClassObject::Next namespace {} WQL {}", wmi_namespace, wql), hresult_failure(static_cast<std::uint32_t>(status)));
                add_gap(std::format("Some properties of instance {} were not read because enumeration failed: {}.", instance.path, hresult_failure(static_cast<std::uint32_t>(status))));
                break;
            }
            HRESULT array_failure = S_OK;
            auto converted = convert(value, type, array_failure);
            const auto property_name = text(name);
            const bool obtained = !std::holds_alternative<std::monostate>(converted) || value.vt == VT_NULL || value.vt == VT_EMPTY;
            if (obtained) instance.properties.emplace(property_name, std::move(converted));
            if (FAILED(array_failure)) {
                log_failure(std::format("SafeArray read WMI namespace {} WQL {} instance {} property {}",
                    wmi_namespace, wql, instance.path, property_name),
                    hresult_failure(static_cast<std::uint32_t>(array_failure)));
                if (obtained) {
                    instance.incomplete_properties.insert(property_name);
                    add_gap(std::format("Property {} of instance {} was only partly read; available array members were retained.", property_name, instance.path));
                } else add_gap(std::format("Property {} of instance {} was not delivered because its array could not be read.", property_name, instance.path));
            } else if (!obtained && value.vt != VT_NULL && value.vt != VT_EMPTY) {
                log_failure(std::format("converting WMI namespace {} WQL {} property {}", wmi_namespace, wql, text(name)),
                    std::format("unsupported or malformed VARIANT type {}, CIM type {}", value.vt, type));
                add_gap(std::format("Property {} of instance {} was not delivered because its value type was unsupported or malformed.", text(name), instance.path));
            }
            VariantClear(&value);
            SysFreeString(name);
        }
        (void)object->EndEnumeration();
        instances.push_back(std::move(instance));
        deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{kWmiQueryTimeoutMs};
    }
    std::sort(instances.begin(), instances.end(), [](const auto& a, const auto& b) {
        return fold_case(to_utf16(a.path)) < fold_case(to_utf16(b.path));
    });
    return result;
}

Result<WmiSubscriptionCollection> query_event_subscriptions(StopEvents stop) {
    Result<WmiSubscriptionCollection> result;
    auto bindings = query_instances("root\\subscription", "SELECT Filter,Consumer FROM __FilterToConsumerBinding", stop);
    if (!bindings.data || !bindings.data->identities_complete) result.gap.merge(bindings.gap);
    if (!bindings.data) return result;
    auto& collection = result.data.emplace();
    collection.identities_complete = bindings.data->identities_complete;
    if (bindings.data->records.empty()) return result;
    auto filters = query_instances("root\\subscription", "SELECT Name,Query FROM __EventFilter", stop);
    auto consumers = query_instances("root\\subscription", "SELECT * FROM __EventConsumer", stop);
    std::map<std::wstring, const WmiInstance*> filters_by_ref, consumers_by_ref;
    if (filters.data) for (const auto& item : filters.data->records) {
        if (stop.requested()) break;
        filters_by_ref.try_emplace(relative_reference(item.path), &item);
    }
    if (consumers.data) for (const auto& item : consumers.data->records) {
        if (stop.requested()) break;
        consumers_by_ref.try_emplace(relative_reference(item.path), &item);
    }
    for (const auto& binding : bindings.data->records) {
        if (stop.requested()) {
            collection.identities_complete = false;
            result.gap.insert("Some WMI subscription identities were not delivered because collection was stopped.");
            break;
        }
        const auto filter_ref = property(binding, "Filter");
        const auto consumer_ref = property(binding, "Consumer");
        const auto filter_it = filter_ref ? filters_by_ref.find(relative_reference(*filter_ref)) : filters_by_ref.end();
        const auto consumer_it = consumer_ref ? consumers_by_ref.find(relative_reference(*consumer_ref)) : consumers_by_ref.end();
        const WmiInstance* filter = filter_it == filters_by_ref.end() ? nullptr : filter_it->second;
        const WmiInstance* consumer = consumer_it == consumers_by_ref.end() ? nullptr : consumer_it->second;
        const auto filter_name = filter ? property(*filter, "Name") : std::nullopt;
        const auto trigger_condition = filter ? property(*filter, "Query") : std::nullopt;
        const auto consumer_name = consumer ? property(*consumer, "Name") : std::nullopt;
        const bool command_consumer = consumer && consumer->class_name == "CommandLineEventConsumer";
        const bool script_consumer = consumer && consumer->class_name == "ActiveScriptEventConsumer";
        const auto present_text = [&](std::string_view field) {
            const auto value = consumer ? property(*consumer, field) : std::nullopt;
            return value && !value->empty();
        };
        const auto known_text = [&](std::string_view field) {
            if (!consumer || consumer->incomplete_properties.contains(std::string(field))) return false;
            const auto at = consumer->properties.find(std::string(field));
            return at != consumer->properties.end() &&
                (std::holds_alternative<std::monostate>(at->second) || std::holds_alternative<std::string>(at->second));
        };
        // A nonempty alternative establishes the main payload even if its sibling is
        // unread. An empty payload is known only when both alternatives are known empty.
        const auto payload_known = [&](std::string_view first, std::string_view second) {
            return present_text(first) || present_text(second) || (known_text(first) && known_text(second));
        };
        const bool payload_complete = consumer && (command_consumer ?
            payload_known("ExecutablePath", "CommandLineTemplate") : script_consumer ?
            payload_known("ScriptText", "ScriptFileName") : true);
        const auto payload_fields = command_consumer ?
            std::array<std::string_view, 3>{"ExecutablePath", "CommandLineTemplate", "WorkingDirectory"} :
            std::array<std::string_view, 3>{"ScriptingEngine", "ScriptText", "ScriptFileName"};
        const bool payload_fields_complete = consumer && (!(command_consumer || script_consumer) || std::ranges::all_of(payload_fields, [&](auto field) {
            const auto at = consumer->properties.find(std::string(field));
            return at != consumer->properties.end() && !consumer->incomplete_properties.contains(std::string(field)) &&
                (std::holds_alternative<std::monostate>(at->second) || std::holds_alternative<std::string>(at->second));
        }));
        if (filter_ref && !filter) {
            if (!filters.data) result.gap.merge(filters.gap);
            else if (!filters.data->identities_complete) result.gap.insert(
                "Some referenced WMI filters were not obtained because their source identity enumeration was incomplete.");
        }
        if (consumer_ref && !consumer) {
            if (!consumers.data) result.gap.merge(consumers.gap);
            else if (!consumers.data->identities_complete) result.gap.insert(
                "Some referenced WMI consumers were not obtained because their source identity enumeration was incomplete.");
        }
        if (!filter_ref || !consumer_ref || !filter_name || !trigger_condition || !consumer_name ||
            !payload_complete || !payload_fields_complete) {
            collection.properties_complete = false;
            if (result.gap.insert("Some WMI subscription references, filter conditions or consumer payloads were not obtained; their binding identities were retained.").second)
                log_failure("pairing WMI subscription " + binding.path,
                    "A required reference, filter name/query or consumer name/payload was unavailable.");
        }
        WmiSubscription record{};
        record.filter_name = filter_name.value_or("");
        record.trigger_condition = trigger_condition.value_or("");
        record.consumer_name = consumer_name.value_or("");
        record.consumer_class = consumer ? consumer->class_name : "";
        record.binding_path = binding.path;
        record.filter_name_known = filter_name.has_value();
        record.payload_complete = payload_complete;
        if (consumer && (command_consumer || script_consumer)) for (const auto field : payload_fields) {
            const auto at = consumer->properties.find(std::string(field));
            if (at != consumer->properties.end()) record.consumer_fields.emplace(at->first, at->second);
        }
        collection.records.push_back(std::move(record));
    }
    std::sort(collection.records.begin(), collection.records.end(), [](const auto& a, const auto& b) {
        return std::tie(a.filter_name, a.binding_path) < std::tie(b.filter_name, b.binding_path);
    });
    return result;
}

} // namespace investigator
