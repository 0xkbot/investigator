#include "common.h"
#include "win32_internal.h"

#include <format>
#include <stdexcept>
#include <system_error>

namespace investigator {

UtcTime now_utc() {
    return std::chrono::time_point_cast<UtcTicks>(std::chrono::system_clock::now());
}

const char* task_status_name(TaskStatus status) {
    switch (status) {
    case TaskStatus::Running: return "running";
    case TaskStatus::AwaitingUser: return "awaiting_user";
    case TaskStatus::Completed: return "completed";
    case TaskStatus::Failed: return "failed";
    case TaskStatus::Cancel: return "cancel";
    }
    return "unknown";
}

std::optional<UtcTime> filetime_to_utc(FILETIME value) {
    ULARGE_INTEGER ticks{};
    ticks.LowPart = value.dwLowDateTime;
    ticks.HighPart = value.dwHighDateTime;
    if (!ticks.QuadPart || ticks.QuadPart > static_cast<std::uint64_t>(INT64_MAX)) return std::nullopt;
    const auto time = std::chrono::file_clock::time_point{
        std::chrono::duration_cast<std::chrono::file_clock::duration>(UtcTicks{static_cast<std::int64_t>(ticks.QuadPart)})};
    return std::chrono::time_point_cast<UtcTicks>(std::chrono::clock_cast<std::chrono::system_clock>(time));
}

const std::filesystem::path& program_path() {
    static const std::filesystem::path path = [] {
        std::wstring buffer(MAX_PATH, L'\0');
        for (;;) {
            const DWORD length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
            if (!length) throw std::system_error(static_cast<int>(GetLastError()),
                std::system_category(), "GetModuleFileNameW");
            if (length < buffer.size()) {
                buffer.resize(length);
                return std::filesystem::path(buffer);
            }
            buffer.resize(buffer.size() * 2);
        }
    }();
    return path;
}

std::wstring quote_windows_argument(std::wstring_view value) {
    std::wstring quoted(1, L'"');
    std::size_t slashes = 0;
    for (const wchar_t ch : value) {
        if (ch == L'\\') { ++slashes; continue; }
        if (ch == L'"') {
            quoted.append(slashes * 2 + 1, L'\\');
            quoted.push_back(ch);
        } else {
            quoted.append(slashes, L'\\');
            quoted.push_back(ch);
        }
        slashes = 0;
    }
    quoted.append(slashes * 2, L'\\');
    quoted.push_back(L'"');
    return quoted;
}

std::string format_time(UtcTime time) {
    return std::format("{:%Y-%m-%dT%H:%M:%S}",
        std::chrono::zoned_time{std::chrono::current_zone(), std::chrono::floor<std::chrono::seconds>(time)});
}

std::string format_time_precise(UtcTime time) {
    return std::format("{:%Y-%m-%dT%H:%M:%S}", std::chrono::zoned_time{std::chrono::current_zone(), time});
}

std::string format_time_argument(UtcTime time) {
    const auto* zone = std::chrono::current_zone();
    const auto local = std::chrono::zoned_time{zone, time};
    auto text = std::format("{:%Y-%m-%dT%H:%M:%S}", local);
    if (zone->get_info(local.get_local_time()).result == std::chrono::local_info::ambiguous)
        text += std::format("{:%Ez}", local);
    return text;
}

std::string format_time_compact(UtcTime time) {
    return std::format("{:%Y%m%dT%H%M%S}",
        std::chrono::zoned_time{std::chrono::current_zone(), std::chrono::floor<std::chrono::seconds>(time)});
}

std::string format_time_directory(UtcTime time) {
    return std::format("{:%Y-%m-%d-%H-%M}",
        std::chrono::zoned_time{std::chrono::current_zone(), std::chrono::floor<std::chrono::minutes>(time)});
}

std::optional<UtcTime> parse_time(std::string_view text) {
    if (text.size() < 19 || text.size() > 33 || text[4] != '-' || text[7] != '-' || text[10] != 'T' ||
        text[13] != ':' || text[16] != ':') return std::nullopt;
    const auto field = [&](std::size_t at, std::size_t size) -> std::optional<unsigned> {
        unsigned value = 0;
        for (const auto ch : text.substr(at, size)) {
            if (ch < '0' || ch > '9') return std::nullopt;
            value = value * 10 + static_cast<unsigned>(ch - '0');
        }
        return value;
    };
    const auto year = field(0, 4), month = field(5, 2), day = field(8, 2);
    const auto hour = field(11, 2), minute = field(14, 2), second = field(17, 2);
    if (!year || !month || !day || !hour || !minute || !second ||
        *hour > 23 || *minute > 59 || *second > 59) return std::nullopt;
    const std::chrono::year_month_day date{std::chrono::year{static_cast<int>(*year)},
        std::chrono::month{*month}, std::chrono::day{*day}};
    if (!date.ok()) return std::nullopt;
    UtcTime time{std::chrono::sys_days{date} + std::chrono::hours{*hour} +
        std::chrono::minutes{*minute} + std::chrono::seconds{*second}};
    std::size_t at = 19;
    if (at < text.size() && text[at] == '.') {
        const auto first = ++at;
        while (at < text.size() && text[at] >= '0' && text[at] <= '9') ++at;
        const auto digits = at - first;
        if (!digits || digits > 7) return std::nullopt;
        auto fraction = *field(first, digits);
        for (auto i = digits; i < 7; ++i) fraction *= 10;
        time += UtcTicks{fraction};
    }
    if (at == text.size()) {
        // Interpret a zone-less clock reading only after parsing it; never guess across a DST transition.
        try {
            return std::chrono::current_zone()->to_sys(std::chrono::local_time<UtcTicks>{time.time_since_epoch()});
        } catch (const std::chrono::ambiguous_local_time&) {
            return std::nullopt;
        } catch (const std::chrono::nonexistent_local_time&) {
            return std::nullopt;
        }
    }
    const auto suffix = text.substr(at);
    if (suffix == "Z") return time;
    if (suffix.size() != 6 || (suffix[0] != '+' && suffix[0] != '-') || suffix[3] != ':') return std::nullopt;
    const auto offset_hour = field(at + 1, 2), offset_minute = field(at + 4, 2);
    if (!offset_hour || !offset_minute || *offset_hour > 23 || *offset_minute > 59) return std::nullopt;
    const auto offset = std::chrono::hours{*offset_hour} + std::chrono::minutes{*offset_minute};
    return suffix[0] == '+' ? time - offset : time + offset;
}

void HandleCloser::operator()(void* handle) const noexcept {
    if (handle) CloseHandle(handle);
}

namespace {
std::wstring upper_wide(std::wstring_view text) {
    if (text.empty()) return {};
    const int length = static_cast<int>(text.size());
    const int needed = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, text.data(), length,
                                     nullptr, 0, nullptr, nullptr, 0);
    if (!needed) throw std::runtime_error("LCMapStringEx failed");
    std::wstring result(static_cast<std::size_t>(needed), L'\0');
    if (!LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, text.data(), length,
                       result.data(), needed, nullptr, nullptr, 0))
        throw std::runtime_error("LCMapStringEx failed");
    return result;
}

std::wstring wide_from_utf8(std::string_view text, DWORD flags) {
    if (text.empty()) return {};
    const int length = static_cast<int>(text.size());
    const int needed = MultiByteToWideChar(CP_UTF8, flags, text.data(), length, nullptr, 0);
    if (!needed) {
        if (GetLastError() == ERROR_NO_UNICODE_TRANSLATION)
            throw std::invalid_argument("invalid UTF-8 input");
        throw std::runtime_error("MultiByteToWideChar failed");
    }
    std::wstring result(static_cast<std::size_t>(needed), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, flags, text.data(), length, result.data(), needed))
        throw std::runtime_error("MultiByteToWideChar failed");
    return result;
}
} // namespace

std::string to_utf8(std::wstring_view text) {
    if (text.empty()) return {};
    std::wstring valid;
    valid.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        const auto ch = static_cast<std::uint16_t>(text[i]);
        if (ch < 0xD800 || ch > 0xDFFF) {
            valid.push_back(text[i]);
            continue;
        }
        if (ch <= 0xDBFF && i + 1 < text.size()) {
            const auto next = static_cast<std::uint16_t>(text[i + 1]);
            if (next >= 0xDC00 && next <= 0xDFFF) {
                valid.append(text.substr(i, 2));
                ++i;
                continue;
            }
        }
        // Invalid host names remain visible evidence instead of disappearing during conversion.
        valid += std::format(L"\\u{:04X}", ch);
    }
    const int length = static_cast<int>(valid.size());
    const int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, valid.data(), length,
                                            nullptr, 0, nullptr, nullptr);
    if (!needed) throw std::runtime_error("WideCharToMultiByte failed");
    std::string result(static_cast<std::size_t>(needed), '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, valid.data(), length,
                             result.data(), needed, nullptr, nullptr))
        throw std::runtime_error("WideCharToMultiByte failed");
    return result;
}

std::wstring to_utf16(std::string_view text) {
    return wide_from_utf8(text, MB_ERR_INVALID_CHARS);
}

std::string to_valid_utf8(std::string_view bytes) {
    return to_utf8(wide_from_utf8(bytes, 0));
}

std::size_t utf8_prefix_size(std::string_view text, std::size_t max_bytes) {
    auto end = std::min(text.size(), max_bytes);
    while (end && end < text.size() &&
        (static_cast<unsigned char>(text[end]) & 0xc0) == 0x80) --end;
    return end;
}

bool equals_ignore_case(std::wstring_view left, std::wstring_view right) {
    if (left.empty() || right.empty()) return left.empty() && right.empty();
    return CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(),
                                static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}
bool starts_with_ignore_case(std::wstring_view text, std::wstring_view prefix) {
    return text.size() >= prefix.size() && equals_ignore_case(text.substr(0, prefix.size()), prefix);
}
std::wstring fold_case(std::wstring_view text) { return upper_wide(text); }

} // namespace investigator
