#include "data/security_360.h"

#include "store.h"

#include <array>
#include <charconv>
#include <format>
#include <limits>
#include <span>

namespace investigator {
namespace {

using Bytes = std::span<const std::byte>;

void failed(Result<void>& result, const std::filesystem::path& path,
            std::string_view reason, std::string_view location = {}, bool diagnostic = true) {
    result.succeeded = false;
    const auto source = to_utf8(path.wstring());
    if (diagnostic) log_failure("reading 360 log " + source,
        location.empty() ? std::string(reason) : std::format("{} ({})", reason, location));
    result.gap.insert(std::format("360 log {} was not completely obtained because {}.", source, reason));
}

bool ordinary_source_error(DWORD error) {
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ||
        error == ERROR_ACCESS_DENIED || error == ERROR_SHARING_VIOLATION || error == ERROR_LOCK_VIOLATION;
}

bool stopped(Result<void>& result, const std::filesystem::path& path, StopEvents stop) {
    if (!stop.requested()) return false;
    result.succeeded = false;
    result.gap.insert(std::format("360 log {} was not completely obtained because collection was stopped.",
        to_utf8(path.wstring())));
    return true;
}

std::optional<std::vector<std::byte>> capture_file(const std::filesystem::path& path,
                                                 Result<void>& result, StopEvents stop) {
    if (stopped(result, path, stop)) return std::nullopt;
    const auto raw = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        const auto error = GetLastError();
        failed(result, path, "the source file could not be opened: " + win32_failure(error), {},
            !ordinary_source_error(error));
        return std::nullopt;
    }
    UniqueHandle file(raw);
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file.get(), &size)) {
        const auto error = GetLastError();
        failed(result, path, "the source file size could not be read: " + win32_failure(error), {},
            !ordinary_source_error(error));
        return std::nullopt;
    }
    if (size.QuadPart < 0 || static_cast<std::uint64_t>(size.QuadPart) >
            std::numeric_limits<std::size_t>::max()) {
        failed(result, path, "the source file size was not representable");
        return std::nullopt;
    }
    std::vector<std::byte> bytes(static_cast<std::size_t>(size.QuadPart));
    std::size_t at = 0;
    while (at < bytes.size()) {
        if (stopped(result, path, stop)) { bytes.resize(at); return bytes; }
        const auto requested = static_cast<DWORD>(std::min<std::size_t>(64 * 1024, bytes.size() - at));
        DWORD read = 0;
        if (!ReadFile(file.get(), bytes.data() + at, requested, &read, nullptr)) {
            const auto error = GetLastError();
            failed(result, path, "the captured byte range could not be fully read: " + win32_failure(error), {},
                !ordinary_source_error(error));
            bytes.resize(at);
            return bytes;
        }
        at += read;
        if (stopped(result, path, stop)) { bytes.resize(at); return bytes; }
        if (!read) {
            failed(result, path, "the source ended before its captured length");
            bytes.resize(at);
            return bytes;
        }
    }
    return bytes;
}

std::uint16_t word(Bytes bytes, std::size_t at) {
    return static_cast<std::uint16_t>(std::to_integer<unsigned>(bytes[at]) |
        (std::to_integer<unsigned>(bytes[at + 1]) << 8));
}

std::uint32_t dword(Bytes bytes, std::size_t at) {
    return static_cast<std::uint32_t>(word(bytes, at)) |
        (static_cast<std::uint32_t>(word(bytes, at + 2)) << 16);
}

std::optional<std::string> utf16_text(Bytes bytes) {
    if (bytes.size() % 2) return std::nullopt;
    std::wstring text;
    text.reserve(bytes.size() / 2);
    for (std::size_t at = 0; at < bytes.size(); at += 2) {
        const auto ch = word(bytes, at);
        if (ch >= 0xd800 && ch <= 0xdbff) {
            if (bytes.size() - at < 4) return std::nullopt;
            const auto low = word(bytes, at + 2);
            if (low < 0xdc00 || low > 0xdfff) return std::nullopt;
            text.push_back(static_cast<wchar_t>(ch));
            text.push_back(static_cast<wchar_t>(low));
            at += 2;
        } else {
            if (ch >= 0xdc00 && ch <= 0xdfff) return std::nullopt;
            text.push_back(static_cast<wchar_t>(ch));
        }
    }
    return to_utf8(text);
}

std::string_view trimmed(std::string_view text) {
    const auto first = text.find_first_not_of(" \t\r");
    if (first == std::string_view::npos) return {};
    const auto last = text.find_last_not_of(" \t\r");
    return text.substr(first, last - first + 1);
}

bool separator(std::string_view text) {
    return !text.empty() && std::ranges::all_of(text, [](char ch) { return ch == '-' || ch == '='; });
}

std::optional<std::uint64_t> decimal(std::string_view text) {
    std::uint64_t number = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), number);
    if (text.empty() || error != std::errc{} || end != text.data() + text.size()) return std::nullopt;
    return number;
}

bool numeric_group(std::string_view text) {
    for (;;) {
        const auto end = text.find(',');
        auto field = text.substr(0, end);
        if (field.starts_with('-')) field.remove_prefix(1);
        if (field.empty() || !std::ranges::all_of(field, [](char ch) { return ch >= '0' && ch <= '9'; }))
            return false;
        if (end == std::string_view::npos) return true;
        text.remove_prefix(end + 1);
    }
}

std::optional<UtcTime> scan_start_time(std::string_view text) {
    if (text.size() < 17 || text.size() > 19 || text[4] != '-') return std::nullopt;
    const auto month_end = text.find('-', 5);
    if (month_end != 6 && month_end != 7) return std::nullopt;
    const auto date_end = text.find(' ', month_end + 1);
    if ((date_end != month_end + 2 && date_end != month_end + 3) || text.size() != date_end + 9)
        return std::nullopt;
    const auto month = decimal(text.substr(5, month_end - 5));
    const auto day = decimal(text.substr(month_end + 1, date_end - month_end - 1));
    if (!month || !day || *month < 1 || *month > 12 || *day < 1 || *day > 31) return std::nullopt;
    return parse_time(std::format("{}-{:02}-{:02}T{}", text.substr(0, 4), *month, *day, text.substr(date_end + 1)));
}

bool md5_text(std::string_view text) {
    return text.size() == 32 && std::ranges::all_of(text, [](char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
    });
}

std::optional<Safe360DetectionRecord> detection_line(std::string_view line, UtcTime time) {
    const auto ert = line.rfind(" ERT=");
    if (ert == std::string_view::npos) return std::nullopt;
    auto object = trimmed(line.substr(0, ert));
    const auto numbers = object.find_last_of(' ');
    if (numbers == std::string_view::npos || !numeric_group(object.substr(numbers + 1))) return std::nullopt;
    object = trimmed(object.substr(0, numbers));
    if (object.empty()) return std::nullopt;

    Safe360DetectionRecord record{time, {}, {}, {}, {}, {}};
    const auto hash = object.find_last_of(' ');
    if (hash == std::string_view::npos || !md5_text(object.substr(hash + 1))) return std::nullopt;
    record.md5 = object.substr(hash + 1);
    object = trimmed(object.substr(0, hash));
    if (object.empty()) return std::nullopt;
    record.target = object;

    auto suffix = line.substr(ert + 5);
    const auto metadata_end = suffix.find(' ');
    if (metadata_end == std::string_view::npos || metadata_end == 0) return std::nullopt;
    suffix = trimmed(suffix.substr(metadata_end));
    std::array<std::string_view, 4> groups;
    std::size_t count = 0;
    while (!suffix.empty()) {
        if (count == groups.size() || suffix.front() != '[') return std::nullopt;
        const auto end = suffix.find(']');
        if (end == std::string_view::npos || suffix.substr(1, end - 1).find('[') != std::string_view::npos)
            return std::nullopt;
        groups[count++] = suffix.substr(1, end - 1);
        suffix = trimmed(suffix.substr(end + 1));
    }
    if (count < 2 || groups[1].empty()) return std::nullopt;
    record.threat = groups[1];
    if (count >= 3) record.action = groups[2];
    if (count == 4) record.result = groups[3];
    return record;
}

} // namespace

Result<void> read_safe360_defense(const std::filesystem::path& path,
    const std::function<void(const Safe360DefenseRecord&)>& visit, StopEvents stop) {
    Result<void> result{true, {}};
    const auto captured = capture_file(path, result, stop);
    if (!captured || stopped(result, path, stop)) return result;
    const Bytes bytes(*captured);
    if (bytes.size() < 100) { failed(result, path, "the file header was truncated"); return result; }
    if (dword(bytes, 0) != 2) { failed(result, path, "the file format version was unsupported"); return result; }
    std::size_t at = 100;
    while (at < bytes.size()) {
        if (stopped(result, path, stop)) return result;
        const auto location = std::format("record byte offset {}", at);
        if (bytes.size() - at < 4) { failed(result, path, "a record length was truncated", location); return result; }
        const auto length = dword(bytes, at);
        at += 4;
        if (length < 30 || length > bytes.size() - at) {
            failed(result, path, "a record did not fit inside the captured byte range", location);
            return result;
        }
        const auto body = bytes.subspan(at, length);
        if (body.front() != std::byte{'b'} || body.back() != std::byte{'e'}) {
            failed(result, path, "a record boundary marker was invalid", location);
            return result;
        }
        at += length;

        std::size_t cursor = 13;
        std::array<Bytes, 3> texts;
        std::optional<std::string> action;
        for (std::size_t index = 0; index < texts.size(); ++index) {
            if (body.size() - cursor < 9) {
                failed(result, path, "a text length did not fit inside its record", location);
                return result;
            }
            const auto count = dword(body, cursor);
            cursor += 4;
            if (count % 2 || count > body.size() - cursor - 5) {
                failed(result, path, "a UTF-16 text range was invalid", location);
                return result;
            }
            texts[index] = body.subspan(cursor, count);
            cursor += count;
            if (index == 0) {
                action = utf16_text(texts[0]);
                if (!action || *action == "先赔模式") break;
            }
        }
        if (!action) {
            failed(result, path, "some records contained invalid UTF-16 text", location);
            continue;
        }
        if (*action == "先赔模式") continue; // The outer boundary is valid; do not read its remaining fields.
        if (body.size() - cursor != 5) {
            failed(result, path, "the record trailer did not follow its three text fields", location);
            return result;
        }
        auto operation = utf16_text(texts[1]), detail = utf16_text(texts[2]);
        if (!operation || !detail) {
            failed(result, path, "some records contained invalid UTF-16 text", location);
            continue;
        }
        const UtcTime time{std::chrono::duration_cast<UtcTicks>(
            std::chrono::seconds{static_cast<std::int64_t>(dword(body, 1))})};
        if (stopped(result, path, stop)) return result;
        visit({time, std::move(*action), std::move(*operation), std::move(*detail), dword(body, cursor)});
    }
    return result;
}

Result<void> read_safe360_scan_log(const std::filesystem::path& path,
    const std::function<void(const Safe360DetectionRecord&)>& visit, StopEvents stop) {
    Result<void> result{true, {}};
    const auto captured = capture_file(path, result, stop);
    if (!captured || stopped(result, path, stop)) return result;
    const Bytes bytes(*captured);
    if (bytes.size() < 2 || word(bytes, 0) != 0xfeff) {
        failed(result, path, "the text did not have the supported UTF-16LE BOM");
        return result;
    }
    if (bytes.size() % 2) failed(result, path, "the captured text ended with an incomplete UTF-16 code unit");
    const auto usable = bytes.size() - bytes.size() % 2;
    bool banner = false, legacy = false, in_results = false;
    std::optional<std::string> start_text;
    std::optional<std::uint64_t> expected;
    std::uint64_t rows = 0;
    std::size_t line_number = 0;
    for (std::size_t at = 2; at < usable;) {
        if (stopped(result, path, stop)) return result;
        const auto begin = at;
        while (at < usable && word(bytes, at) != '\n') at += 2;
        auto end = at;
        if (end > begin && word(bytes, end - 2) == '\r') end -= 2;
        if (at < usable) at += 2;
        const auto location = std::format("line {}", ++line_number);
        const auto decoded = utf16_text(bytes.subspan(begin, end - begin));
        if (!decoded) { failed(result, path, "some text lines contained invalid UTF-16", location); continue; }
        const auto line = trimmed(*decoded);
        if (line.empty()) continue;
        if (!banner) {
            if (line != "360木马查杀扫描日志" && line != "扫描日志") {
                failed(result, path, "the scan text layout was unsupported", location);
                return result;
            }
            banner = true;
            legacy = line == "扫描日志";
            continue;
        }
        if (!in_results) {
            constexpr std::string_view ascii_time = "开始时间:", wide_time = "开始时间：";
            if (line.starts_with(ascii_time) || line.starts_with(wide_time)) {
                auto text = std::string(trimmed(line.substr(line.starts_with(ascii_time) ? ascii_time.size() : wide_time.size())));
                if (start_text && *start_text != text) {
                    failed(result, path, "the scan start time was invalid or conflicting", location);
                    return result;
                }
                start_text = std::move(text);
            } else if (line == (legacy ? "处理危险项" : "扫描结果")) {
                in_results = true;
            }
            continue;
        }
        if (separator(line)) continue;
        if (!legacy && line == "未发现安全威胁") {
            if (rows || (expected && *expected != 0))
                failed(result, path, "the no-threat result conflicted with the scan result rows or count", location);
            return result;
        }
        constexpr std::string_view dangerous = "危险文件：";
        if (!legacy && line.starts_with(dangerous) && line.ends_with("个")) {
            const auto number = decimal(line.substr(dangerous.size(), line.size() - dangerous.size() - std::string_view("个").size()));
            if (!number || (expected && *expected != *number))
                failed(result, path, "the scan result count was invalid or conflicting", location);
            else expected = *number;
            continue;
        }
        ++rows;
        if (legacy) {
            failed(result, path, "the nonempty legacy scan result layout was unsupported", location);
            continue;
        }
        if (!start_text) continue; // No fabricated per-object time.
        const auto started = scan_start_time(*start_text);
        if (!started) {
            failed(result, path, "the scan start time was invalid or conflicting", location);
            return result;
        }
        const auto record = detection_line(line, *started);
        if (!record) { failed(result, path, "some scan result rows could not be decoded", location); continue; }
        if (stopped(result, path, stop)) return result;
        visit(*record);
    }
    if (!banner || !start_text || !in_results)
        failed(result, path, "the scan header, start time or result section was not obtained");
    if (!legacy && in_results && (!expected || *expected != rows))
        failed(result, path, "the scan result count did not confirm the obtained result rows");
    return result;
}

} // namespace investigator
