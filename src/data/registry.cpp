#include "data/registry.h"

#include "store.h"
#include "win32_internal.h"

#include <sddl.h>

#include <deque>
#include <filesystem>
#include <format>
#include <memory>
#include <cstring>
#include <type_traits>

namespace investigator {
namespace {

using Key = std::unique_ptr<std::remove_pointer_t<HKEY>,
    decltype([](HKEY key) { if (key) RegCloseKey(key); })>;

bool user_hive_sid(std::string_view name) {
    if (name.ends_with("_Classes")) return false;
    const auto text = to_utf16(name);
    if (text.size() < 2 || !equals_ignore_case(std::wstring_view(text).substr(0, 2), L"S-")) return false;
    PSID parsed = nullptr;
    if (!ConvertStringSidToSidW(text.c_str(), &parsed)) return false;
    LocalFree(parsed);
    return true;
}

struct RootPath { HKEY root; std::wstring tail; };
std::optional<RootPath> parse_path(std::string_view path) {
    auto wide = to_utf16(path);
    const auto slash = wide.find(L'\\');
    const auto prefix = wide.substr(0, slash);
    HKEY root = nullptr;
    if (equals_ignore_case(prefix, L"HKLM") || equals_ignore_case(prefix, L"HKEY_LOCAL_MACHINE")) root = HKEY_LOCAL_MACHINE;
    else if (equals_ignore_case(prefix, L"HKU") || equals_ignore_case(prefix, L"HKEY_USERS")) root = HKEY_USERS;
    else if (equals_ignore_case(prefix, L"HKCU") || equals_ignore_case(prefix, L"HKEY_CURRENT_USER")) root = HKEY_CURRENT_USER;
    else if (equals_ignore_case(prefix, L"HKCR") || equals_ignore_case(prefix, L"HKEY_CLASSES_ROOT")) root = HKEY_CLASSES_ROOT;
    else if (equals_ignore_case(prefix, L"HKCC") || equals_ignore_case(prefix, L"HKEY_CURRENT_CONFIG")) root = HKEY_CURRENT_CONFIG;
    if (!root) return std::nullopt;
    return RootPath{root, slash == std::wstring::npos ? L"" : wide.substr(slash + 1)};
}

LONG open_key(std::string_view path, REGSAM access, Key& key) {
    const auto parsed = parse_path(path);
    if (!parsed) return ERROR_INVALID_PARAMETER;
    HKEY handle = nullptr;
    const LONG status = RegOpenKeyExW(parsed->root, parsed->tail.c_str(), 0, access, &handle);
    if (status == ERROR_SUCCESS) key.reset(handle);
    return status;
}

bool missing(LONG status) { return status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND; }

Result<std::optional<RegistryValue>> read_value(HKEY key, std::wstring_view name, std::string_view path) {
    Result<std::optional<RegistryValue>> result;
    const auto display_name = name.empty() ? std::string{"(Default)"} : to_utf8(name);
    std::wstring terminated(name);
    DWORD type = 0, size = 0;
    LONG status = RegQueryValueExW(key, terminated.c_str(), nullptr, &type, nullptr, &size);
    if (missing(status)) { result.data.emplace(std::nullopt); return result; }
    if (status != ERROR_SUCCESS) {
        log_failure(std::format("RegQueryValueExW sizing {} value {}", path, to_utf8(name)), win32_failure(status));
        result.gap.insert(std::format("Registry value {} in {} was not read because {}.",
            display_name, path, win32_failure(status)));
        return result;
    }
    std::vector<std::byte> bytes(size);
    for (;;) {
        DWORD actual = static_cast<DWORD>(bytes.size());
        status = RegQueryValueExW(key, terminated.c_str(), nullptr, &type,
            reinterpret_cast<BYTE*>(bytes.data()), &actual);
        if (status == ERROR_MORE_DATA) { bytes.resize(actual > bytes.size() ? actual : bytes.size() * 2 + 1); continue; }
        if (missing(status)) { result.data.emplace(std::nullopt); return result; }
        if (status != ERROR_SUCCESS) {
            log_failure(std::format("RegQueryValueExW {} value {}", path, to_utf8(name)), win32_failure(status));
            result.gap.insert(std::format("Registry value {} in {} was not read because {}.",
                display_name, path, win32_failure(status)));
            return result;
        }
        bytes.resize(actual);
        break;
    }
    // Raw bytes are the source fact. Optional text decoding must not turn a readable
    // binary value (including malformed string data) into a missing registry identity.
    RegistryValue value{to_utf8(name), type, std::move(bytes), std::nullopt};
    if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ) {
        if (value.data.size() % sizeof(wchar_t) != 0) {
            log_failure(std::format("decoding registry {} value {}", path, value.name),
                std::format("type {} has {} bytes; incomplete UTF-16 code unit", type, value.data.size()));
        } else {
            std::wstring wide(value.data.size() / sizeof(wchar_t), L'\0');
            if (!wide.empty()) std::memcpy(wide.data(), value.data.data(), value.data.size());
            if (!wide.empty() && wide.back() == L'\0') wide.pop_back();
            if (type == REG_MULTI_SZ) {
                if (!wide.empty() && wide.back() == L'\0') wide.pop_back();
                for (auto& ch : wide) if (ch == L'\0') ch = L'\n';
            }
            value.text = to_utf8(wide);
        }
    }
    result.data.emplace(std::move(value));
    return result;
}

std::vector<std::wstring> enum_names(HKEY key, bool values, std::string_view path, Gap& gap,
    bool* complete = nullptr, StopEvents stop = {}) {
    std::vector<std::wstring> names;
    std::wstring buffer(256, L'\0');
    for (DWORD i = 0;;) {
        if (stop.requested()) {
            if (complete) *complete = false;
            gap.insert(std::format("Registry {} {} names were not fully enumerated because collection was stopped.", path, values ? "value" : "subkey"));
            break;
        }
        DWORD length = static_cast<DWORD>(buffer.size());
        LONG status = values ? RegEnumValueW(key, i, buffer.data(), &length, nullptr, nullptr, nullptr, nullptr)
                             : RegEnumKeyExW(key, i, buffer.data(), &length, nullptr, nullptr, nullptr, nullptr);
        if (status == ERROR_MORE_DATA) {
            buffer.resize(buffer.size() * 2);
            continue;
        }
        if (status == ERROR_NO_MORE_ITEMS) break;
        if (status != ERROR_SUCCESS) {
            if (complete) *complete = false;
            log_failure(std::format("{} {} index {}", values ? "RegEnumValueW" : "RegEnumKeyExW", path, i), win32_failure(status));
            gap.insert(std::format("Some registry {} {} names were not enumerated because {}.", path,
                values ? "value" : "subkey", win32_failure(status)));
            break;
        }
        names.emplace_back(buffer.data(), length);
        ++i;
    }
    std::sort(names.begin(), names.end(), [](const auto& a, const auto& b) { return fold_case(a) < fold_case(b); });
    return names;
}

Result<std::optional<RegistryNames>> query_names(std::string_view key_path, bool values, StopEvents stop) {
    Result<std::optional<RegistryNames>> result;
    if (stop.requested()) {
        result.gap.insert("Registry names in " + std::string(key_path) + " were not read because collection was stopped.");
        return result;
    }
    Key key;
    const LONG status = open_key(key_path, values ? KEY_QUERY_VALUE : KEY_ENUMERATE_SUB_KEYS, key);
    if (missing(status)) { result.data.emplace(std::nullopt); return result; }
    const auto kind = values ? "value" : "subkey";
    if (status != ERROR_SUCCESS) {
        log_failure(std::format("RegOpenKeyExW {} for {} names", key_path, kind), win32_failure(status));
        result.gap.insert(std::format("Registry {} names in {} were not enumerated because the key could not be opened.", kind, key_path));
        return result;
    }
    RegistryNames record;
    for (const auto& name : enum_names(key.get(), values, key_path, result.gap, &record.complete, stop))
        record.names.push_back(to_utf8(name));
    result.data.emplace(std::move(record));
    return result;
}

std::wstring rot13(std::wstring name) {
    for (auto& c : name) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(L'A' + (c - L'A' + 13) % 26);
        else if (c >= L'a' && c <= L'z') c = static_cast<wchar_t>(L'a' + (c - L'a' + 13) % 26);
    }
    return name;
}

} // namespace

Result<bool> registry_key_exists(std::string_view key_path) {
    Result<bool> result;
    Key key;
    const LONG status = open_key(key_path, KEY_QUERY_VALUE, key);
    if (status == ERROR_SUCCESS || missing(status)) {
        result.data = status == ERROR_SUCCESS;
        return result;
    }
    log_failure("RegOpenKeyExW existence " + std::string(key_path), win32_failure(status));
    result.gap.insert(std::format("Registry key {} existence was not checked because the key could not be opened.", key_path));
    return result;
}

Result<std::optional<RegistryValue>> query_value(std::string_view key_path, std::string_view value_name) {
    Result<std::optional<RegistryValue>> result;
    Key key;
    const LONG status = open_key(key_path, KEY_QUERY_VALUE, key);
    if (missing(status)) { result.data.emplace(std::nullopt); return result; }
    if (status != ERROR_SUCCESS) {
        log_failure(std::format("RegOpenKeyExW {} for value {}", key_path, value_name), win32_failure(status));
        result.gap.insert(std::format("Registry value {} in {} was not read because the key could not be opened.",
            value_name.empty() ? std::string_view{"(Default)"} : value_name, key_path));
        return result;
    }
    return read_value(key.get(), to_utf16(value_name), key_path);
}

Result<std::optional<RegistryNames>> query_subkeys(std::string_view key_path, StopEvents stop) { return query_names(key_path, false, stop); }

Result<std::optional<RegistryNames>> query_value_names(std::string_view key_path, StopEvents stop) { return query_names(key_path, true, stop); }

Result<std::optional<UtcTime>> query_key_last_write_time(std::string_view key_path) {
    Result<std::optional<UtcTime>> result;
    Key key;
    const LONG status = open_key(key_path, KEY_QUERY_VALUE, key);
    if (missing(status)) { result.data.emplace(std::nullopt); return result; }
    if (status != ERROR_SUCCESS) {
        log_failure(std::format("RegOpenKeyExW last-write time {}", key_path), win32_failure(status));
        result.gap.insert(std::format("Registry {} last-write time was not read because the key could not be opened.", key_path));
        return result;
    }
    FILETIME last_write{};
    const LONG info = RegQueryInfoKeyW(key.get(), nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, nullptr, nullptr, &last_write);
    if (info != ERROR_SUCCESS) {
        log_failure(std::format("RegQueryInfoKeyW last-write time {}", key_path), win32_failure(info));
        result.gap.insert(std::format("Registry {} last-write time was not read because {}.", key_path, win32_failure(info)));
        return result;
    }
    result.data.emplace(filetime_to_utc(last_write));
    return result;
}

Result<std::optional<RegistryKey>> query_key(std::string_view key_path, StopEvents stop, bool include_subkeys) {
    Result<std::optional<RegistryKey>> result;
    if (stop.requested()) {
        result.gap.insert("Registry key " + std::string(key_path) + " was not read because collection was stopped.");
        return result;
    }
    Key key;
    const LONG status = open_key(key_path, KEY_QUERY_VALUE | (include_subkeys ? KEY_ENUMERATE_SUB_KEYS : 0), key);
    if (missing(status)) { result.data.emplace(std::nullopt); return result; }
    if (status != ERROR_SUCCESS) {
        log_failure(std::format("RegOpenKeyExW {}", key_path), win32_failure(status));
        result.gap.insert(std::format("Registry {} was not read because {}.", key_path, win32_failure(status)));
        return result;
    }
    RegistryKey record;
    FILETIME last_write{};
    const LONG info = RegQueryInfoKeyW(key.get(), nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, nullptr, nullptr, &last_write);
    if (info == ERROR_SUCCESS) record.last_write_time = filetime_to_utc(last_write);
    else {
        log_failure(std::format("RegQueryInfoKeyW last-write time {}", key_path), win32_failure(info));
    }
    // Value identity is already known from name enumeration. A failed
    // payload read retains that identity; only confirmed absence omits the value.
    for (const auto& name : enum_names(key.get(), true, key_path, result.gap, &record.complete, stop)) {
        if (stop.requested()) {
            record.complete = false;
            result.gap.insert("Registry values in " + std::string(key_path) + " were not fully read because collection was stopped.");
            break;
        }
        auto value = read_value(key.get(), name, key_path);
        result.gap.merge(value.gap);
        if (value.data && *value.data) record.values.push_back(std::move(**value.data));
        else if (!value.data) record.values.push_back({to_utf8(name), std::nullopt, {}, std::nullopt, false});
    }
    if (include_subkeys) for (const auto& name : enum_names(key.get(), false, key_path, result.gap, &record.complete, stop)) record.subkeys.push_back(to_utf8(name));
    result.data.emplace(std::move(record));
    return result;
}

Result<std::optional<RegistrySearchResult>> search_tree(std::string_view root_path, std::string_view needle, StopEvents stop) {
    Result<std::optional<RegistrySearchResult>> result;
    if (stop.requested()) {
        result.gap.insert("Registry subtree " + std::string(root_path) + " was not searched because collection was stopped.");
        return result;
    }
    Key root;
    const LONG opened = open_key(root_path, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS, root);
    if (missing(opened)) { result.data.emplace(std::nullopt); return result; }
    if (opened != ERROR_SUCCESS) {
        log_failure(std::format("RegOpenKeyExW search root {}", root_path), win32_failure(opened));
        result.gap.insert(std::format("Registry {} was not read because {}.", root_path, win32_failure(opened)));
        return result;
    }
    const auto target = fold_case(to_utf16(needle));
    std::deque<std::string> pending{std::string(root_path)};
    RegistrySearchResult found;
    while (!pending.empty()) {
        if (stop.requested()) {
            found.complete = false;
            result.gap.insert("Registry subtree " + std::string(root_path) + " was not fully searched because collection was stopped.");
            break;
        }
        auto path = std::move(pending.front()); pending.pop_front();
        Key key;
        const LONG status = open_key(path, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS, key);
        if (status != ERROR_SUCCESS) {
            found.complete = false;
            log_failure(std::format("RegOpenKeyExW search key {}", path), win32_failure(status));
            result.gap.insert(std::format("Registry {} was not read because {}.", path, win32_failure(status)));
            continue;
        }
        for (const auto& name : enum_names(key.get(), false, path, result.gap, &found.complete, stop)) {
            if (stop.requested()) { found.complete = false; break; }
            const auto child = path + "\\" + to_utf8(name);
            if (fold_case(name).find(target) != std::wstring::npos)
                found.hits.push_back({child, std::nullopt});
            pending.push_back(child);
        }
        for (const auto& name : enum_names(key.get(), true, path, result.gap, &found.complete, stop)) {
            if (stop.requested()) { found.complete = false; break; }
            if (fold_case(name).find(target) != std::wstring::npos)
                found.hits.push_back({path, to_utf8(name)});
        }
    }
    std::sort(found.hits.begin(), found.hits.end(), [](const auto& a, const auto& b) {
        const auto left = fold_case(to_utf16(a.key_path)), right = fold_case(to_utf16(b.key_path));
        if (left != right) return left < right;
        if (a.value_name.has_value() != b.value_name.has_value()) return !a.value_name;
        return fold_case(to_utf16(a.value_name.value_or(""))) < fold_case(to_utf16(b.value_name.value_or("")));
    });
    result.data.emplace(std::move(found));
    return result;
}

Result<void> load_hive(std::string_view hive_file, std::string_view mount_id) {
    const auto file = to_utf16(hive_file), mount = to_utf16(mount_id);
    const LONG status = RegLoadKeyW(HKEY_USERS, mount.c_str(), file.c_str());
    if (status == ERROR_SUCCESS) return {true, {}};
    Gap gap;
    gap.insert(std::format("Hive {} was not loaded because {}.", mount_id, win32_failure(status)));
    return {false, std::move(gap)};
}
Result<void> unload_hive(std::string_view mount_id) {
    const auto mount = to_utf16(mount_id);
    const LONG status = RegUnLoadKeyW(HKEY_USERS, mount.c_str());
    if (status == ERROR_SUCCESS) return {true, {}};
    log_failure(std::format("RegUnLoadKeyW HKU\\{}", mount_id), win32_failure(status));
    Gap gap;
    gap.insert(std::format("Hive {} was not unloaded because {}.", mount_id, win32_failure(status)));
    return {false, std::move(gap)};
}

Result<std::vector<ExecutionValue>> query_execution_values(StopEvents stop, ExecutionValueCoverage* coverage) {
    Result<std::vector<ExecutionValue>> result;
    ExecutionValueCoverage state;
    if (coverage) *coverage = state;
    std::vector<ExecutionValue> records;
    bool collecting_bam = true;
    DevicePathMappings mappings;
    const auto stopped = [&] {
        if (!stop.requested()) return false;
        if (collecting_bam) state.bam_complete = false;
        else state.userassist_complete = false;
        result.gap.insert("Some BAM and UserAssist records were not read because execution-trace collection was stopped.");
        if (coverage) *coverage = state;
        if (!records.empty()) result.data.emplace(std::move(records));
        return true;
    };
    if (stopped()) return result;
    constexpr std::string_view bam = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings";
    auto bam_root = query_subkeys(bam, stop);
    result.gap.merge(bam_root.gap);
    state.bam_obtained = bam_root.data.has_value();
    state.bam_complete = bam_root.data && (!*bam_root.data || (**bam_root.data).complete);
    if (bam_root.data && *bam_root.data) {
        for (const auto& sid : (*bam_root.data)->names) {
            if (stopped()) return result;
            const auto path = std::string(bam) + "\\" + sid;
            auto key = query_value_names(path, stop);
            result.gap.merge(key.gap);
            if (!key.data || (*key.data && !(**key.data).complete)) state.bam_complete = false;
            if (!key.data || !*key.data) continue;
            for (const auto& value_name : (*key.data)->names) {
                if (stopped()) return result;
                if (equals_ignore_case(to_utf16(value_name), L"Version") ||
                    equals_ignore_case(to_utf16(value_name), L"SequenceNumber")) continue;
                auto read = query_value(path, value_name);
                std::optional<std::string> image_path;
                if (auto dos = device_path_to_dos(to_utf16(value_name), &mappings)) image_path = to_utf8(*dos);
                else if (value_name.starts_with("\\") ||
                    (value_name.size() >= 3 && value_name[1] == ':' && value_name[2] == '\\')) image_path = value_name;
                const auto image_name = image_path ? to_utf8(std::filesystem::path(to_utf16(*image_path)).filename().wstring()) : value_name;
                // The enumerated name establishes this trace identity independently
                // of whether the optional binary timestamp can still be decoded.
                ExecutionValue item{"bam", image_name, std::move(image_path), std::nullopt, sid,
                    path + "\\" + value_name};
                if (read.data && *read.data) {
                    const auto& value = **read.data;
                    const auto ticks = value.type == REG_BINARY ? read_binary<std::uint64_t>(value.data, 0) : std::nullopt;
                    if (ticks) item.last_run = filetime_to_utc(FILETIME{static_cast<DWORD>(*ticks), static_cast<DWORD>(*ticks >> 32)});
                    if (!item.last_run) log_failure("decoding BAM " + item.source_key, "timestamp was not obtained from the binary value");
                }
                records.push_back(std::move(item));
            }
        }
    }
    collecting_bam = false;
    if (coverage) *coverage = state;
    if (stopped()) return result;
    auto users = query_subkeys("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", stop);
    result.gap.merge(users.gap);
    state.userassist_obtained = users.data.has_value();
    state.userassist_complete = users.data && (!*users.data || (**users.data).complete);
    if (users.data && *users.data) {
        for (const auto& sid : (*users.data)->names) {
            if (stopped()) return result;
            if (!user_hive_sid(sid)) continue;
            auto mounted = registry_key_exists("HKU\\" + sid);
            if (!mounted.data || !*mounted.data) {
                state.userassist_complete = false;
                result.gap.insert("UserAssist source for " + sid + " was not obtained because its user hive was unavailable.");
                continue;
            }
            const auto base = "HKU\\" + sid + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist";
            auto groups = query_subkeys(base, stop);
            result.gap.merge(groups.gap);
            if (!groups.data || (*groups.data && !(**groups.data).complete)) state.userassist_complete = false;
            if (!groups.data || !*groups.data) continue;
            for (const auto& group : (*groups.data)->names) {
                if (stopped()) return result;
                const auto path = base + "\\" + group + "\\Count";
                auto entries = query_value_names(path, stop);
                result.gap.merge(entries.gap);
                if (!entries.data || (*entries.data && !(**entries.data).complete)) state.userassist_complete = false;
                if (!entries.data || !*entries.data) continue;
                for (const auto& value_name : (*entries.data)->names) {
                    if (stopped()) return result;
                    auto read = query_value(path, value_name);
                    const auto name = to_utf8(rot13(to_utf16(value_name)));
                    ExecutionValue item{"userassist", name, std::nullopt, std::nullopt,
                        sid, path + "\\" + value_name};
                    if (const auto normalized = device_path_to_dos(to_utf16(name));
                        normalized && std::filesystem::path(*normalized).is_absolute()) {
                        item.path = to_utf8(*normalized);
                        item.name = to_utf8(std::filesystem::path(*normalized).filename().wstring());
                    }
                    if (read.data && *read.data) {
                        const auto& value = **read.data;
                        if (value.type == REG_BINARY) {
                            if (const auto ticks = read_binary<std::uint64_t>(value.data, 60))
                                item.last_run = filetime_to_utc(FILETIME{static_cast<DWORD>(*ticks), static_cast<DWORD>(*ticks >> 32)});
                        }
                        if (value.type != REG_BINARY || value.data.size() < 68)
                            log_failure("decoding UserAssist " + item.source_key, "binary timestamp layout was not obtained");
                    }
                    records.push_back(std::move(item));
                }
            }
        }
    }
    if (coverage) *coverage = state;
    if (state.bam_obtained || state.userassist_obtained) result.data.emplace(std::move(records));
    return result;
}

} // namespace investigator
