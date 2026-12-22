#include "data/file.h"

#include "data/account.h"
#include "data/browser_360_internal.h"
#include "runtime/exec.h"
#include "store.h"
#include "win32_internal.h"

#include <shobjidl.h>
#include <shlwapi.h>
#include <wininet.h>
#include <winioctl.h>
#include "sqlite/sqlite3.h"
#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
#include <format>
#include <map>
#include <deque>
#include <unordered_map>
#include <cstring>
#include <cwchar>
#include <set>
#include <cerrno>
#include <system_error>

namespace investigator {
namespace {

struct FileState {
    std::optional<HarnessChild> everything_child;
    std::set<std::wstring> skipped_volumes;
} g_file;

using FindHandle = std::unique_ptr<void,
    decltype([](void* handle) { if (handle && handle != INVALID_HANDLE_VALUE) FindClose(handle); })>;

FileEntry entry(std::wstring_view path, const WIN32_FIND_DATAW& source) {
    return {to_utf8(path), (static_cast<std::uint64_t>(source.nFileSizeHigh) << 32) | source.nFileSizeLow,
        source.dwFileAttributes, filetime_to_utc(source.ftCreationTime), filetime_to_utc(source.ftLastWriteTime)};
}

} // namespace

Result<std::optional<FileEntry>> query_file_entry(std::string_view path) {
    Result<std::optional<FileEntry>> result;
    const auto wide = to_utf16(path);
    WIN32_FILE_ATTRIBUTE_DATA found{};
    if (!GetFileAttributesExW(wide.c_str(), GetFileExInfoStandard, &found)) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) result.data.emplace(std::nullopt);
        else {
            log_failure(std::format("GetFileAttributesExW path {}", path), win32_failure(error));
            result.gap.insert(std::format("File metadata for {} was not read because {}.", path, win32_failure(error)));
        }
        return result;
    }
    result.data.emplace(FileEntry{std::string(path),
        (static_cast<std::uint64_t>(found.nFileSizeHigh) << 32) | found.nFileSizeLow,
        found.dwFileAttributes, filetime_to_utc(found.ftCreationTime), filetime_to_utc(found.ftLastWriteTime)});
    return result;
}

Result<std::optional<FileReadRange>> read_file_range(std::string_view path, std::uint64_t byte_offset, std::uint32_t byte_count) {
    Result<std::optional<FileReadRange>> result;
    const auto absolute = std::filesystem::absolute(to_utf16(path)).lexically_normal();
    // OPEN_REPARSE_POINT applies only to the final component; check ancestors as well.
    for (auto parent = absolute.parent_path(); !parent.empty();) {
        const auto attributes = GetFileAttributesW(parent.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            const DWORD error = GetLastError();
            if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)
                result.data.emplace(std::nullopt);
            else {
                log_failure(std::format("GetFileAttributesW parent {} for file range {}",
                    to_utf8(parent.wstring()), path), win32_failure(error));
                result.gap.insert(std::format("File range for {} was not read because a parent directory could not be checked: {}.",
                    path, win32_failure(error)));
            }
            return result;
        }
        if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            result.gap.insert(std::format("File range for {} was not read because the path contains a reparse point.", path));
            return result;
        }
        const auto next = parent.parent_path();
        if (next == parent) break;
        parent = next;
    }
    HANDLE raw = CreateFileW(absolute.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)
            result.data.emplace(std::nullopt);
        else {
            log_failure(std::format("CreateFileW(file range) path {}", path), win32_failure(error));
            result.gap.insert(std::format("File range for {} was not read because the file could not be opened: {}.",
                path, win32_failure(error)));
        }
        return result;
    }
    UniqueHandle handle(raw);
    if (GetFileType(handle.get()) != FILE_TYPE_DISK) {
        result.gap.insert(std::format("File range for {} was not read because the path is not a regular file.", path));
        return result;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(handle.get(), &info)) {
        const DWORD error = GetLastError();
        log_failure(std::format("GetFileInformationByHandle(file range) path {}", path), win32_failure(error));
        result.gap.insert(std::format("File range for {} was not read because file information was unavailable: {}.",
            path, win32_failure(error)));
        return result;
    }
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) {
        result.gap.insert(std::format("File range for {} was not read because the path is a directory or reparse point.", path));
        return result;
    }
    FileReadRange range{(static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow, {}};
    if (byte_offset >= range.file_size) {
        result.data.emplace(std::move(range));
        return result;
    }
    LARGE_INTEGER offset{};
    offset.QuadPart = static_cast<LONGLONG>(byte_offset);
    if (!SetFilePointerEx(handle.get(), offset, nullptr, FILE_BEGIN)) {
        const DWORD error = GetLastError();
        log_failure(std::format("SetFilePointerEx path {} byte {}", path, byte_offset), win32_failure(error));
        result.gap.insert(std::format("File range for {} at byte {} was not read because seeking failed: {}.",
            path, byte_offset, win32_failure(error)));
        return result;
    }
    const auto requested = static_cast<std::size_t>(std::min<std::uint64_t>(byte_count, range.file_size - byte_offset));
    range.bytes.resize(requested);
    std::size_t obtained = 0;
    while (obtained < requested) {
        DWORD count = 0;
        if (!ReadFile(handle.get(), range.bytes.data() + obtained,
                      static_cast<DWORD>(requested - obtained), &count, nullptr)) {
            const DWORD error = GetLastError();
            log_failure(std::format("ReadFile path {} byte {} requested {}", path,
                byte_offset + obtained, requested - obtained), win32_failure(error));
            result.gap.insert(std::format("File range for {} was not fully read at byte {} because reading failed: {}.",
                path, byte_offset + obtained, win32_failure(error)));
            break;
        }
        if (count == 0) {
            result.gap.insert(std::format("File range for {} was not fully read because the file became shorter during reading.", path));
            break;
        }
        obtained += count;
    }
    range.bytes.resize(obtained);
    if (obtained != 0) result.data.emplace(std::move(range));
    return result;
}

Result<std::optional<DirectoryListing>> list_directory(std::string_view path, StopEvents stop, std::optional<std::size_t> max_entries) {
    Result<std::optional<DirectoryListing>> result;
    if (stop.requested()) {
        result.gap.insert("Directory " + std::string(path) + " was not listed because collection was stopped.");
        return result;
    }
    const auto directory = to_utf16(path);
    const auto pattern = (std::filesystem::path(directory) / L"*").wstring();
    WIN32_FIND_DATAW found{};
    FindHandle handle(FindFirstFileW(pattern.c_str(), &found));
    if (handle.get() == INVALID_HANDLE_VALUE) {
        handle.release();
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND) {
            const DWORD attributes = GetFileAttributesW(directory.c_str());
            if (attributes != INVALID_FILE_ATTRIBUTES) {
                if (attributes & FILE_ATTRIBUTE_DIRECTORY) result.data.emplace(DirectoryListing{});
                else result.data.emplace(std::nullopt);
            } else {
                const DWORD attribute_error = GetLastError();
                if (attribute_error == ERROR_FILE_NOT_FOUND || attribute_error == ERROR_PATH_NOT_FOUND)
                    result.data.emplace(std::nullopt);
                else {
                    log_failure(std::format("GetFileAttributesW directory {}", path), win32_failure(attribute_error));
                    result.gap.insert(std::format("Directory {} was not listed because its existence could not be checked.", path));
                }
            }
        } else if (error == ERROR_PATH_NOT_FOUND) result.data.emplace(std::nullopt);
        else {
            log_failure(std::format("FindFirstFileW directory {}", path), win32_failure(error));
            result.gap.insert(std::format("Directory {} was not listed because {}.", path, win32_failure(error)));
        }
        return result;
    }
    DirectoryListing listing;
    auto& files = listing.entries;
    for (;;) {
        if (stop.requested()) {
            listing.complete = false;
            result.gap.insert("Directory " + std::string(path) + " was not fully listed because collection was stopped.");
            break;
        }
        if (wcscmp(found.cFileName, L".") != 0 && wcscmp(found.cFileName, L"..") != 0) {
            if (max_entries && files.size() >= *max_entries) {
                listing.complete = false;
                result.gap.insert(std::format("Directory {} was not fully listed because the entry limit {} was reached.", path, *max_entries));
                break;
            }
            files.push_back(entry((std::filesystem::path(directory) / found.cFileName).wstring(), found));
        }
        if (FindNextFileW(handle.get(), &found)) continue;
        const DWORD error = GetLastError();
        if (error != ERROR_NO_MORE_FILES) {
            listing.complete = false;
            log_failure(std::format("FindNextFileW directory {}", path), win32_failure(error));
            result.gap.insert(std::format("Directory {} was not fully listed because {}.", path, win32_failure(error)));
        }
        break;
    }
    std::sort(files.begin(), files.end(), [](const auto& a, const auto& b) {
        return fold_case(to_utf16(a.path)) < fold_case(to_utf16(b.path));
    });
    result.data.emplace(std::move(listing));
    return result;
}

Result<std::optional<std::vector<AlternateStream>>> list_alternate_streams(std::string_view path, bool* complete) {
    Result<std::optional<std::vector<AlternateStream>>> result;
    if (complete) *complete = false;
    WIN32_FIND_STREAM_DATA found{};
    const auto wide = to_utf16(path);
    FindHandle handle(FindFirstStreamW(wide.c_str(), FindStreamInfoStandard, &found, 0));
    if (handle.get() == INVALID_HANDLE_VALUE) {
        handle.release();
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) { result.data.emplace(std::nullopt); if (complete) *complete = true; }
        else if (error == ERROR_HANDLE_EOF) { result.data.emplace(std::vector<AlternateStream>{}); if (complete) *complete = true; }
        else {
            log_failure(std::format("FindFirstStreamW path {}", path), win32_failure(error));
            result.gap.insert(std::format("Alternate stream identities for {} were not obtained.", path));
        }
        return result;
    }
    std::vector<AlternateStream> streams;
    do {
        if (wcscmp(found.cStreamName, L"::$DATA") == 0) continue;
        streams.push_back({to_utf8(found.cStreamName), static_cast<std::uint64_t>(found.StreamSize.QuadPart)});
    } while (FindNextStreamW(handle.get(), &found));
    if (const DWORD error = GetLastError(); error != ERROR_HANDLE_EOF) {
        log_failure(std::format("FindNextStreamW path {}", path), win32_failure(error));
        result.gap.insert(std::format("Further alternate stream identities for {} were not obtained.", path));
    } else if (complete) *complete = true;
    result.data.emplace(std::move(streams));
    return result;
}

Result<std::optional<ShortcutTarget>> read_shortcut(std::string_view path) {
    Result<std::optional<ShortcutTarget>> result;
    IShellLinkW* link = nullptr;
    HRESULT status = CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
        IID_IShellLinkW, reinterpret_cast<void**>(&link));
    if (FAILED(status)) {
        log_failure(std::format("CoCreateInstance(CLSID_ShellLink) path {}", path),
            hresult_failure(static_cast<std::uint32_t>(status)));
        result.gap.insert("Shortcut target was not read because the shell link parser was unavailable.");
        return result;
    }
    std::unique_ptr<IShellLinkW, decltype([](IShellLinkW* object) { object->Release(); })> owner(link);
    IPersistFile* persistence = nullptr;
    status = link->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&persistence));
    if (FAILED(status)) {
        log_failure(std::format("IShellLinkW::QueryInterface(IPersistFile) path {}", path),
            hresult_failure(static_cast<std::uint32_t>(status)));
        result.gap.insert(std::format("Shortcut {} was not read because {}.", path, hresult_failure(status)));
        return result;
    }
    std::unique_ptr<IPersistFile, decltype([](IPersistFile* object) { object->Release(); })> file_owner(persistence);
    const auto wide = to_utf16(path);
    status = persistence->Load(wide.c_str(), STGM_READ);
    if (FAILED(status)) {
        if (status == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ||
            status == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) || status == E_FAIL ||
            status == STG_E_INVALIDHEADER) result.data.emplace(std::nullopt);
        else {
            log_failure(std::format("IPersistFile::Load path {}", path),
                hresult_failure(static_cast<std::uint32_t>(status)));
            result.gap.insert(std::format("Shortcut {} was not read because {}.", path, hresult_failure(status)));
        }
        return result;
    }
    std::wstring target(32768, L'\0'), arguments(32768, L'\0');
    WIN32_FIND_DATAW found{};
    status = link->GetPath(target.data(), static_cast<int>(target.size()), &found, SLGP_RAWPATH);
    if (FAILED(status)) {
        log_failure(std::format("IShellLinkW::GetPath path {}", path),
            hresult_failure(static_cast<std::uint32_t>(status)));
        result.gap.insert("Shortcut target was not read because the link target could not be decoded.");
        return result;
    }
    status = link->GetArguments(arguments.data(), static_cast<int>(arguments.size()));
    target.resize(wcslen(target.c_str()));
    if (FAILED(status)) {
        log_failure(std::format("IShellLinkW::GetArguments path {}", path),
            hresult_failure(static_cast<std::uint32_t>(status)));
        result.gap.insert(std::format("Shortcut arguments for {} were not read; its target path was retained.", path));
        result.data.emplace(ShortcutTarget{to_utf8(target), std::nullopt});
        return result;
    }
    arguments.resize(wcslen(arguments.c_str()));
    result.data.emplace(ShortcutTarget{to_utf8(target), to_utf8(arguments)});
    return result;
}

namespace {

std::optional<std::vector<std::byte>> read_bytes(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) {
        const int error = errno;
        log_failure("opening Prefetch file " + to_utf8(path.wstring()),
            std::format("errno {} ({})", error, std::error_code(error, std::generic_category()).message()));
        return std::nullopt;
    }
    const auto end = file.tellg();
    if (end < 0 || end > 64 * 1024 * 1024) {
        const int error = errno;
        log_failure("reading Prefetch file size " + to_utf8(path.wstring()),
            end < 0 ? std::format("tellg failed: errno {} ({})", error, std::error_code(error, std::generic_category()).message()) :
                "file size exceeded the 64 MiB read cap");
        return std::nullopt;
    }
    file.seekg(0);
    std::vector<std::byte> bytes(static_cast<std::size_t>(end));
    file.read(reinterpret_cast<char*>(bytes.data()), end);
    if (!file) {
        const int error = errno;
        log_failure("reading Prefetch file " + to_utf8(path.wstring()),
            std::format("requested {} bytes: errno {} ({})", bytes.size(), error, std::error_code(error, std::generic_category()).message()));
        return std::nullopt;
    }
    return bytes;
}

std::optional<PrefetchRecord> parse_prefetch(const std::filesystem::path& path) {
    auto original = read_bytes(path);
    if (!original) return std::nullopt;
    if (original->size() < 8) {
        log_failure("parsing Prefetch file " + to_utf8(path.wstring()),
            std::format("header was truncated to {} bytes", original->size()));
        return std::nullopt;
    }
    std::span<const std::byte> bytes(*original);
    std::vector<std::byte> decompressed;
    if (std::memcmp(bytes.data(), "MAM\x04", 4) == 0) {
        const auto size = read_binary<std::uint32_t>(bytes, 4);
        if (!size || *size < 84 || *size > 64 * 1024 * 1024) {
            log_failure("parsing compressed Prefetch file " + to_utf8(path.wstring()),
                std::format("uncompressed byte count {} was outside [84, 67108864]", size.value_or(0)));
            return std::nullopt;
        }
        constexpr USHORT kXpressHuffman = 4;
        ULONG workspace_size = 0, fragment_size = 0, final_size = 0;
        auto status = g_platform.system.get_compression_workspace_size(kXpressHuffman,
            &workspace_size, &fragment_size);
        if (status != 0 || workspace_size > 64 * 1024 * 1024) {
            log_failure("RtlGetCompressionWorkSpaceSize for Prefetch " + to_utf8(path.wstring()),
                status != 0 ? nt_failure(static_cast<std::uint32_t>(status)) :
                    std::format("workspace byte count {} exceeded the 64 MiB cap", workspace_size));
            return std::nullopt;
        }
        std::vector<std::byte> workspace(workspace_size);
        decompressed.resize(*size);
        status = g_platform.system.decompress_buffer_ex(kXpressHuffman,
            reinterpret_cast<PUCHAR>(decompressed.data()), *size,
            reinterpret_cast<PUCHAR>(original->data() + 8),
            static_cast<ULONG>(original->size() - 8), &final_size, workspace.data());
        if (status != 0 || final_size != *size) {
            log_failure("RtlDecompressBufferEx for Prefetch " + to_utf8(path.wstring()),
                status != 0 ? nt_failure(static_cast<std::uint32_t>(status)) :
                    std::format("decompressed {} bytes instead of {}", final_size, *size));
            return std::nullopt;
        }
        bytes = decompressed;
    }
    if (bytes.size() < 84 || std::memcmp(bytes.data() + 4, "SCCA", 4) != 0) {
        log_failure("parsing Prefetch file " + to_utf8(path.wstring()),
            std::format("invalid SCCA header in {} bytes", bytes.size()));
        return std::nullopt;
    }
    // The common SCCA header establishes identity even for an unknown version.
    // Version-specific offsets below affect optional run facts, not the source file's existence.
    std::wstring image(30, L'\0');
    std::memcpy(image.data(), bytes.data() + 16, 60);
    const auto image_end = image.find(L'\0');
    if (image_end != std::wstring::npos) image.resize(image_end);
    const auto version = *read_binary<std::uint32_t>(bytes, 0);
    PrefetchRecord record{to_utf8(path.wstring()), to_utf8(image), std::nullopt};
    std::size_t run_offset = 0;
    std::size_t count_offset = 0;
    std::size_t run_slots = 1;
    if (version == 17) { run_offset = 84 + 36; count_offset = 84 + 60; }
    else if (version == 23) { run_offset = 84 + 44; count_offset = 84 + 68; }
    else if (version == 26) { run_offset = 84 + 44; count_offset = 84 + 124; run_slots = 8; }
    else if (version == 30 || version == 31) {
        const auto metrics = read_binary<std::uint32_t>(bytes, 84);
        run_offset = 84 + 44;
        if (!metrics || (*metrics != 296 && *metrics != 304)) {
            log_failure("parsing Prefetch file " + to_utf8(path.wstring()),
                std::format("version {} metrics offset {} was not recognized", version, metrics.value_or(0)));
            return record;
        }
        count_offset = 84 + (*metrics == 296 ? 116 : 124);
        run_slots = 8;
    } else {
        log_failure("parsing Prefetch file " + to_utf8(path.wstring()),
            std::format("version {} was not supported", version));
        return record;
    }
    for (std::size_t index = 0; index < run_slots; ++index) {
        const auto ticks = read_binary<std::uint64_t>(bytes, run_offset + index * sizeof(std::uint64_t));
        if (!ticks) {
            log_failure("parsing Prefetch information " + record.path,
                "run timestamps were truncated in the decoded layout");
            break;
        }
        if (!*ticks) continue;
        const auto time = filetime_to_utc(FILETIME{static_cast<DWORD>(*ticks), static_cast<DWORD>(*ticks >> 32)});
        if (!time) continue;
        if (!record.last_run || *time > *record.last_run) record.last_run = time;
        if (!record.earliest_run || *time < *record.earliest_run) record.earliest_run = time;
    }
    record.run_count = read_binary<std::uint32_t>(bytes, count_offset);
    if (!record.run_count) log_failure("parsing Prefetch information " + record.path,
        "run count was unavailable in the decoded layout");
    return record;
}

std::string sql_text(sqlite3_stmt* statement, int column) {
    const auto* text = sqlite3_column_text(statement, column);
    return text ? std::string(reinterpret_cast<const char*>(text)) : "";
}

std::optional<UtcTime> chromium_time(sqlite3_int64 micros) {
    if (micros <= 0 || micros > INT64_MAX / 10) return std::nullopt;
    const auto start = std::chrono::sys_days{std::chrono::year{1601}/1/1};
    return std::chrono::time_point_cast<UtcTicks>(start + std::chrono::microseconds{micros});
}

std::optional<std::string> firefox_target_path(std::string_view value) {
    const auto input = to_utf16(value);
    URL_COMPONENTSW parts{};
    parts.dwStructSize = sizeof(parts);
    parts.dwUrlPathLength = 1;
    parts.dwExtraInfoLength = 1;
    HRESULT status = S_OK;
    if (!InternetCrackUrlW(input.c_str(), static_cast<DWORD>(input.size()), 0, &parts))
        status = HRESULT_FROM_WIN32(GetLastError());
    if (SUCCEEDED(status) && (parts.nScheme != INTERNET_SCHEME_FILE || !parts.lpszUrlPath))
        status = E_INVALIDARG;
    std::wstring decoded;
    if (SUCCEEDED(status)) {
        const auto offset = static_cast<std::size_t>(parts.lpszUrlPath - input.data());
        if (offset > input.size() || parts.dwUrlPathLength > input.size() - offset) status = E_INVALIDARG;
        else {
            std::wstring encoded(parts.lpszUrlPath, parts.dwUrlPathLength);
            decoded.resize(encoded.size() + 1);
            DWORD length = static_cast<DWORD>(decoded.size());
            status = UrlUnescapeW(encoded.data(), decoded.data(), &length, URL_UNESCAPE_AS_UTF8);
            if (SUCCEEDED(status)) decoded.resize(length);
        }
    }
    if (SUCCEEDED(status)) {
        // WinINet includes the server in file-URI paths: "server/share", not a separate host.
        const bool localhost = starts_with_ignore_case(decoded, L"localhost/");
        if (localhost) decoded.erase(0, 10);
        if (decoded.size() >= 3 && decoded[0] == L'/' && decoded[2] == L':') decoded.erase(0, 1);
        if (!(decoded.size() >= 2 && decoded[1] == L':')) {
            if (!localhost && !decoded.empty() && decoded[0] != L'/') decoded = L"\\\\" + decoded;
            else status = E_INVALIDARG;
        }
    }
    if (FAILED(status)) {
        log_failure(std::format("decoding Firefox download target {}", value),
            hresult_failure(static_cast<std::uint32_t>(status)));
        return std::nullopt;
    }
    std::replace(decoded.begin(), decoded.end(), L'/', L'\\');
    return to_utf8(decoded);
}

bool read_browser_database(const std::filesystem::path& source, std::string_view browser,
    std::string_view sid, std::vector<BrowserDownload>& results, Gap& gap, StopEvents stop) {
    std::error_code error;
    const auto source_utf8 = to_utf8(source.wstring());
    const auto stopped = [&] {
        if (!stop.requested()) return false;
        gap.insert(std::format("Browser database {} was not fully read because collection was stopped.", source_utf8));
        return true;
    };
    if (stopped()) return false;
    if (!std::filesystem::exists(source, error)) {
        if (error) {
            log_failure("checking browser database " + source_utf8,
                std::format("{} ({})", error.value(), error.message()));
            gap.insert(std::format("Browser database {} could not be checked because {}.", source_utf8, error.message()));
        }
        return !error;
    }
    const auto directory = std::filesystem::current_path(error);
    if (error) {
        log_failure("locating temporary browser database directory for " + source_utf8,
            std::format("{} ({})", error.value(), error.message()));
        gap.insert(std::format("Browser database {} was not copied because a temporary file could not be created.", source_utf8));
        return false;
    }
    wchar_t temporary_name[MAX_PATH]{};
    if (!GetTempFileNameW(directory.c_str(), L"brw", 0, temporary_name)) {
        const DWORD failure = GetLastError();
        log_failure("GetTempFileNameW for browser database " + source_utf8, win32_failure(failure));
        gap.insert(std::format("Browser database {} was not copied because a temporary file could not be created.", source_utf8));
        return false;
    }
    // Declared before SQLite owners: reverse destruction finalizes statements and
    // closes the database before deleting the disposable main-file copy on every path.
    struct TemporaryCopy {
        std::filesystem::path path;
        ~TemporaryCopy() {
            std::error_code cleanup_error;
            std::filesystem::remove(path, cleanup_error);
            if (cleanup_error) log_failure("removing temporary browser database " + to_utf8(path.wstring()),
                std::format("{} ({})", cleanup_error.value(), cleanup_error.message()));
        }
    } copy{std::filesystem::path(temporary_name)};
    // Deliberately copy only the main file, without WAL or transaction coordination.
    // immutable=1 below prevents SQLite from consulting sidecars or changing this copy.
    std::filesystem::copy_file(source, copy.path, std::filesystem::copy_options::overwrite_existing, error);
    if (error) {
        log_failure(std::format("copying browser database {} -> {}", source_utf8, to_utf8(copy.path.wstring())),
            std::format("{} ({})", error.value(), error.message()));
        gap.insert(std::format("Browser database {} was not copied because {}.", source_utf8, error.message()));
        return false;
    }
    if (stopped()) return false;
    if (browser == "360se" && !decrypt_360_history(copy.path, source_utf8, sid, gap, stop)) return false;
    const auto copy_utf8 = to_utf8(copy.path.generic_wstring());
    std::string uri = "file:";
    for (const unsigned char ch : copy_utf8) {
        if (ch == ' ' || ch == '%' || ch == '?' || ch == '#') uri += std::format("%{:02X}", ch);
        else uri += static_cast<char>(ch);
    }
    uri += "?immutable=1";
    sqlite3* raw = nullptr;
    const int opened = sqlite3_open_v2(uri.c_str(), &raw, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, nullptr);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> database(raw, &sqlite3_close);
    if (opened != SQLITE_OK) {
        log_failure("sqlite3_open_v2 browser snapshot " + copy_utf8,
            std::format("SQLite {} ({})", opened, raw ? sqlite3_errmsg(raw) : "no database handle"));
        gap.insert(std::format("Browser download database {} was not opened because SQLite {} ({}).",
            source_utf8, opened, raw ? sqlite3_errmsg(raw) : "no database handle"));
        return false;
    }
    sqlite3_progress_handler(database.get(), 1000, [](void* context) {
        return static_cast<StopEvents*>(context)->requested() ? 1 : 0;
    }, &stop);
    const char* query = browser == "firefox" ?
        "SELECT p.url, a.content, a.dateAdded FROM moz_annos a JOIN moz_anno_attributes t ON t.id=a.anno_attribute_id JOIN moz_places p ON p.id=a.place_id WHERE t.name='downloads/destinationFileURI'" :
        "SELECT COALESCE(u.url,d.tab_url,''), COALESCE(d.target_path,d.current_path,''), d.start_time FROM downloads d LEFT JOIN downloads_url_chains u ON u.id=d.id AND u.chain_index=0";
    sqlite3_stmt* statement = nullptr;
    const int prepared = sqlite3_prepare_v2(database.get(), query, -1, &statement, nullptr);
    if (prepared != SQLITE_OK) {
        if (stopped()) return false;
        log_failure("sqlite3_prepare_v2 browser snapshot " + copy_utf8,
            std::format("SQLite {} ({}); SQL {}", prepared, sqlite3_errmsg(database.get()), query));
        gap.insert(std::format("Browser download database {} was not queried because SQLite {} ({}).",
            source_utf8, sqlite3_errcode(database.get()), sqlite3_errmsg(database.get())));
        return false;
    }
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> rows(statement, &sqlite3_finalize);
    bool complete = true;
    for (;;) {
        if (stopped()) { complete = false; break; }
        const int step = sqlite3_step(rows.get());
        if (step == SQLITE_DONE) break;
        if (step != SQLITE_ROW) {
            if (stopped()) { complete = false; break; }
            log_failure("sqlite3_step browser snapshot " + copy_utf8,
                std::format("SQLite {} ({})", step, sqlite3_errmsg(database.get())));
            gap.insert(std::format("Browser download database {} was only partly read because SQLite {} ({}).",
                source_utf8, step, sqlite3_errmsg(database.get())));
            complete = false;
            break;
        }
        const auto raw_time = sqlite3_column_int64(rows.get(), 2);
        std::optional<UtcTime> when;
        if (sqlite3_column_type(rows.get(), 2) == SQLITE_INTEGER && raw_time > 0 && raw_time <= INT64_MAX / 10) when = browser == "firefox" ?
            std::optional<UtcTime>(std::chrono::time_point_cast<UtcTicks>(
                std::chrono::sys_days{std::chrono::year{1970}/1/1} + std::chrono::microseconds{raw_time})) :
            chromium_time(raw_time);
        const auto target_source = sql_text(rows.get(), 1);
        std::optional<std::string> target;
        if (sqlite3_column_type(rows.get(), 1) != SQLITE_NULL) target = target_source;
        if (browser == "firefox" && target) target = firefox_target_path(target_source);
        results.push_back({std::string(browser), std::string(sid), sql_text(rows.get(), 0), target, when, target_source});
    }
    return complete;
}

} // namespace

Result<std::vector<PrefetchRecord>> query_prefetch(StopEvents stop, bool* complete) {
    Result<std::vector<PrefetchRecord>> result;
    if (complete) *complete = false;
    if (stop.requested()) {
        result.gap.insert("Prefetch files were not read because collection was stopped.");
        return result;
    }
    wchar_t windows[MAX_PATH]{};
    const UINT length = GetWindowsDirectoryW(windows, MAX_PATH);
    if (!length || length >= MAX_PATH) {
        const DWORD error = length ? ERROR_INSUFFICIENT_BUFFER : GetLastError();
        log_failure("GetWindowsDirectoryW for Prefetch", win32_failure(error));
        result.gap.insert("Prefetch files were not read because the Windows directory was unavailable.");
        return result;
    }
    const auto path = std::filesystem::path(windows) / L"Prefetch";
    std::vector<PrefetchRecord> records;
    std::error_code error;
    std::filesystem::directory_iterator it(path, error), end;
    if (error == std::errc::no_such_file_or_directory) {
        result.data.emplace();
        if (complete) *complete = true;
        return result;
    }
    for (; !error && it != end; it.increment(error)) {
        if (stop.requested()) break;
        if (fold_case(it->path().extension().wstring()) != L".PF") continue;
        auto record = parse_prefetch(it->path());
        if (record) records.push_back(std::move(*record));
        else records.push_back({to_utf8(it->path().wstring()), {}, std::nullopt});
    }
    if (error) {
        log_failure("enumerating Prefetch directory " + to_utf8(path.wstring()),
            std::format("{} ({})", error.value(), error.message()));
        result.gap.insert("Some Prefetch files were not read because the directory could not be enumerated.");
    }
    std::sort(records.begin(), records.end(), [](const auto& a, const auto& b) {
        return a.last_run.value_or(UtcTime{}) > b.last_run.value_or(UtcTime{});
    });
    if (stop.requested()) {
        result.gap.insert("Some Prefetch files were not read because collection was stopped.");
        if (records.empty()) return result;
    }
    if (error && records.empty()) return result;
    if (complete) *complete = !error && !stop.requested();
    result.data.emplace(std::move(records));
    return result;
}

Result<std::vector<BrowserDownload>> query_browser_downloads(StopEvents stop, bool* complete) {
    Result<std::vector<BrowserDownload>> result;
    if (complete) *complete = false;
    bool all_read = false;
    if (stop.requested()) {
        result.gap.insert("Browser downloads were not read because collection was stopped.");
        return result;
    }
    auto profiles = query_profiles(stop, &all_read);
    result.gap.merge(profiles.gap);
    if (!profiles.data) return result;
    std::vector<BrowserDownload> records;
    bool obtained = all_read && profiles.data->empty();
    std::string current_sid;
    const auto scan_profiles = [&](const std::filesystem::path& folder, std::string_view browser,
        std::wstring_view database_name) {
        std::error_code error;
        bool any_profile = false;
        for (std::filesystem::directory_iterator it(folder, error), end; !error && it != end; it.increment(error)) {
            if (stop.requested()) break;
            const bool directory_entry = it->is_directory(error);
            if (error) break;
            if (!directory_entry) continue;
            any_profile = true;
            const bool read = read_browser_database(it->path() / database_name, browser,
                current_sid, records, result.gap, stop);
            all_read &= read;
            obtained |= read;
        }
        if (!error && !any_profile && !stop.requested()) obtained = true;
        if (error == std::errc::no_such_file_or_directory) obtained = true;
        else if (error) {
            all_read = false;
            log_failure("enumerating browser profiles " + to_utf8(folder.wstring()),
                std::format("{} ({})", error.value(), error.message()));
            result.gap.insert("Some browser profile sources in " + to_utf8(folder.wstring()) + " were not obtained.");
        }
    };
    for (const auto& profile : *profiles.data) {
        if (stop.requested()) break;
        if (!profile.profile_path || profile.profile_path->find('%') != std::string::npos) {
            all_read = false;
            result.gap.insert("Browser download sources for " + profile.sid + " were not located because its profile directory was not obtained.");
            continue;
        }
        current_sid = profile.sid;
        const auto root = std::filesystem::path(to_utf16(*profile.profile_path));
        scan_profiles(root / L"AppData/Local/Microsoft/Edge/User Data", "edge", L"History");
        if (stop.requested()) break;
        scan_profiles(root / L"AppData/Local/Google/Chrome/User Data", "chrome", L"History");
        if (stop.requested()) break;
        scan_profiles(root / L"AppData/Roaming/360se6/User Data", "360se", L"360History");
        if (stop.requested()) break;
        scan_profiles(root / L"AppData/Roaming/Mozilla/Firefox/Profiles", "firefox", L"places.sqlite");
    }
    std::sort(records.begin(), records.end(), [](const auto& a, const auto& b) {
        return a.started_at.value_or(UtcTime{}) > b.started_at.value_or(UtcTime{});
    });
    if (stop.requested()) {
        result.gap.insert("Some browser profiles or download records were not read because collection was stopped.");
        if (records.empty() && !obtained) return result;
    }
    if (complete) *complete = all_read && !stop.requested();
    if (obtained || !records.empty()) result.data.emplace(std::move(records));
    return result;
}

namespace {

std::wstring everything_program(std::wstring_view name) {
    return (program_path().parent_path() / L"redist" / L"everything" / name).wstring();
}

std::wstring everything_instance() {
    return std::format(L" -instance investigator-{}", GetCurrentProcessId());
}

std::wstring indexed_volumes() {
    const DWORD required = GetLogicalDriveStringsW(0, nullptr);
    if (!required) {
        const DWORD error = GetLastError();
        log_failure("GetLogicalDriveStringsW for Everything", win32_failure(error));
        return {};
    }
    std::wstring drives(required, L'\0');
    const DWORD written = GetLogicalDriveStringsW(required, drives.data());
    if (!written || written >= required) {
        const DWORD error = written ? ERROR_INSUFFICIENT_BUFFER : GetLastError();
        log_failure("GetLogicalDriveStringsW for Everything", win32_failure(error));
        return {};
    }
    std::wstring included;
    for (const wchar_t* root = drives.c_str(); *root; root += std::wcslen(root) + 1) {
        const auto drive_type = GetDriveTypeW(root);
        if (root[1] != L':' || (drive_type != DRIVE_FIXED && drive_type != DRIVE_REMOVABLE))
            continue;
        const std::wstring device = std::wstring(L"\\\\.\\") + std::wstring(root, 2);
        HANDLE raw = CreateFileW(device.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
        UniqueHandle volume(raw == INVALID_HANDLE_VALUE ? nullptr : raw);
        USN_JOURNAL_DATA journal{};
        DWORD returned = 0;
        if (!volume) {
            const DWORD error = GetLastError();
            log_failure("CreateFileW for Everything volume " + to_utf8(device), win32_failure(error));
            g_file.skipped_volumes.insert(fold_case(std::wstring_view(root, 2)));
            continue;
        }
        if (!DeviceIoControl(volume.get(), FSCTL_QUERY_USN_JOURNAL, nullptr, 0,
            &journal, sizeof(journal), &returned, nullptr)) {
            const DWORD error = GetLastError();
            if (error != ERROR_JOURNAL_NOT_ACTIVE)
                log_failure("FSCTL_QUERY_USN_JOURNAL for Everything volume " + to_utf8(device), win32_failure(error));
            g_file.skipped_volumes.insert(fold_case(std::wstring_view(root, 2)));
            continue;
        }
        if (!included.empty()) included += L';';
        included += root;
    }
    return included;
}

std::optional<UtcTime> es_time(const nlohmann::json& value) {
    if (!value.is_number_unsigned()) return std::nullopt;
    const auto ticks = value.get<std::uint64_t>();
    return filetime_to_utc(FILETIME{static_cast<DWORD>(ticks), static_cast<DWORD>(ticks >> 32)});
}

} // namespace

std::optional<std::string> start_everything() {
    if (g_file.everything_child) return std::nullopt;
    g_file.skipped_volumes.clear();
    const auto volumes = indexed_volumes();
    if (volumes.empty()) return "Everything could not start because no volume with an accessible USN journal was found";
    const auto checker = quote_windows_argument(everything_program(L"es.exe")) + everything_instance() +
        std::format(L" -timeout {} -get-result-count", kEverythingReadyWaitSeconds * 1000);
    const auto executable = everything_program(L"Everything.exe");
    const auto command = quote_windows_argument(executable) + everything_instance() +
        L" -startup -no-db -no-auto-index -volumes " + quote_windows_argument(volumes);
    auto started = start_harness_child(command, nullptr, nullptr);
    if (!started.data) return "Everything instance could not be started";
    auto ready = run_harness_child(checker, kEverythingReadyWaitSeconds);
    if (!ready.data || ready.data->end != HarnessChildEnd::Exited || ready.data->exit_code != 0) {
        (void)run_harness_child(quote_windows_argument(executable) + everything_instance() + L" -exit", 30);
        return "Everything index was not ready before the startup deadline";
    }
    g_file.everything_child = std::move(*started.data);
    return std::nullopt;
}

Result<FileSearchResult> search_files(std::string_view query, std::uint32_t limit, std::uint32_t offset, StopEvents stop, std::optional<std::string_view> scope_volume) {
    Result<FileSearchResult> result;
    const auto stopped = [&] {
        if (!stop.requested()) return false;
        result.gap.insert("Requested file matches were not fully read because collection was stopped.");
        return true;
    };
    if (stopped()) return result;
    std::optional<std::wstring> requested_volume;
    if (scope_volume) {
        const auto wide = to_utf16(*scope_volume);
        if (wide.size() >= 2 && wide[1] == L':' &&
            ((wide[0] >= L'A' && wide[0] <= L'Z') || (wide[0] >= L'a' && wide[0] <= L'z')))
            requested_volume = fold_case(std::wstring_view(wide).substr(0, 2));
    }
    bool volume_scope_complete = true;
    for (const auto& volume : g_file.skipped_volumes) {
        if (requested_volume && *requested_volume != volume) continue;
        volume_scope_complete = false;
        result.gap.insert("Volume " + to_utf8(volume) + " was not included in the file index.");
    }
    std::error_code error;
    const auto directory = std::filesystem::absolute(L"artifacts");
    std::filesystem::create_directories(directory, error);
    if (error) {
        log_failure("creating Everything output directory " + to_utf8(directory.wstring()),
            std::format("{} ({})", error.value(), error.message()));
        result.gap.insert("Files were not searched because an index result file could not be created.");
        return result;
    }
    wchar_t temporary[MAX_PATH]{};
    if (!GetTempFileNameW(directory.c_str(), L"inv", 0, temporary)) {
        const DWORD failure = GetLastError();
        log_failure("GetTempFileNameW for Everything query " + std::string(query), win32_failure(failure));
        result.gap.insert("Files were not searched because an index result file could not be created.");
        return result;
    }
    const std::filesystem::path output(temporary);
    const auto expression = to_utf16(query);
    const auto command = quote_windows_argument(everything_program(L"es.exe")) + everything_instance() +
        std::format(L" -timeout 60000 -sort path-ascending -count {} -size -date-created -date-modified -attributes -date-format 2 -size-format 1 -no-digit-grouping -export-json {} -search* {}",
            static_cast<std::uint64_t>(offset) + limit + 1, quote_windows_argument(output.wstring()),
            expression);
    if (stopped()) {
        std::filesystem::remove(output, error);
        return result;
    }
    auto ran = run_harness_child(command, 60, stop);
    if (stopped()) {
        std::filesystem::remove(output, error);
        return result;
    }
    if (!ran.data || ran.data->end != HarnessChildEnd::Exited || ran.data->exit_code != 0) {
        if (ran.data && ran.data->end == HarnessChildEnd::Exited)
            log_failure("Everything query " + std::string(query),
                std::format("exit code {}; stderr: {}", ran.data->exit_code.value_or(0), to_valid_utf8(ran.data->stderr_bytes)));
        std::filesystem::remove(output, error);
        result.gap.insert("Files were not searched because the Everything query failed or timed out.");
        return result;
    }
    nlohmann::json document;
    try {
        {
            std::ifstream input(output, std::ios::binary);
            if (!input) {
                const int failure = errno;
                throw std::runtime_error(std::format("Everything result could not be opened: errno {} ({})",
                    failure, std::error_code(failure, std::generic_category()).message()));
            }
            document = input.peek() == std::char_traits<char>::eof() ?
                nlohmann::json::array() : nlohmann::json::parse(input);
        }
        std::filesystem::remove(output, error);
        if (error) log_failure("removing Everything result " + to_utf8(output.wstring()), win32_failure(error.value()));
        if (!document.is_array()) throw std::runtime_error("Everything result was not an array");
    } catch (const std::exception& exception) {
        log_failure(std::format("decoding Everything result {} for query {}", to_utf8(output.wstring()), query),
            to_valid_utf8(exception.what()));
        std::filesystem::remove(output, error);
        if (error) log_failure("removing Everything result " + to_utf8(output.wstring()), win32_failure(error.value()));
        result.gap.insert(std::format("Files were not searched because the Everything result could not be decoded: {}.", to_valid_utf8(exception.what())));
        return result;
    }
    if (stopped()) return result;
    document.erase(document.begin(), document.begin() + std::min<std::size_t>(offset, document.size()));
    FileSearchResult matches;
    matches.complete = volume_scope_complete;
    matches.truncated = document.size() > limit;
    if (matches.truncated) {
        document.erase(document.begin() + limit, document.end());
    }
    for (const auto& row : document) {
        if (stopped()) break;
        if (!row.is_object() || !row.value("filename", nlohmann::json{}).is_string()) {
            log_failure("decoding Everything query " + std::string(query),
                "result row was missing a filename: " + row.dump());
            matches.complete = false;
            result.gap.insert("Some Everything matches were not decoded because required path fields were absent.");
            continue;
        }
        auto full = std::filesystem::path(to_utf16(row.at("filename").get<std::string>())).lexically_normal();
        if (full.is_absolute()) {
            auto root_path = full.root_name();
            root_path += L"\\";
            full = root_path / full.relative_path();
        }
        while (full.has_relative_path() && full.filename().empty()) full = full.parent_path();
        std::optional<std::uint32_t> attributes;
        if (row.contains("attributes") && row["attributes"].is_number_unsigned() && row["attributes"].get<std::uint64_t>() <= UINT32_MAX) attributes = row["attributes"].get<std::uint32_t>();
        if (!full.is_absolute() || (full.filename().empty() && full != full.root_path())) {
            log_failure("decoding Everything query " + std::string(query),
                "result path was invalid: " + row.at("filename").get<std::string>());
            matches.complete = false;
            result.gap.insert("Some Everything matches were not decoded because their full paths were invalid.");
            continue;
        }
        std::optional<std::uint64_t> size;
        if (row.contains("size") && row["size"].is_number_unsigned()) size = row["size"].get<std::uint64_t>();
        matches.entries.push_back({to_utf8(full.wstring()), size, attributes,
            row.contains("date_created") ? es_time(row["date_created"]) : std::nullopt,
            row.contains("date_modified") ? es_time(row["date_modified"]) : std::nullopt});
    }
    std::sort(matches.entries.begin(), matches.entries.end(), [](const auto& a, const auto& b) {
        return a.path < b.path;
    });
    if (stop.requested()) matches.complete = false;
    if (stopped() && matches.entries.empty()) return result;
    result.data.emplace(std::move(matches));
    return result;
}

void stop_everything() {
    if (g_file.everything_child) {
        const auto command = quote_windows_argument(everything_program(L"Everything.exe")) + everything_instance() + L" -exit";
        (void)run_harness_child(command, 30);
        g_file.everything_child.reset();
    }
}

namespace {

struct VolumeRead {
    UniqueHandle volume;
    std::uint64_t serial;
    std::uint64_t target_id;
    bool directory;
};

std::optional<std::uint64_t> file_id64(const FILE_ID_INFO& info) {
    if (std::any_of(std::begin(info.FileId.Identifier) + 8,
        std::end(info.FileId.Identifier), [](BYTE byte) { return byte != 0; })) return std::nullopt;
    std::uint64_t id = 0;
    std::memcpy(&id, info.FileId.Identifier, sizeof(id));
    return id;
}

std::optional<std::uint64_t> directory_id(const std::filesystem::path& path, Gap& gap) {
    HANDLE raw = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE |
        FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND)
            log_failure("CreateFileW(USN directory) " + to_utf8(path.wstring()), win32_failure(error));
        gap.insert(std::format("USN directory {} was not opened because {}.", to_utf8(path.wstring()),
            win32_failure(error)));
        return std::nullopt;
    }
    UniqueHandle handle(raw);
    FILE_ID_INFO info{};
    if (!GetFileInformationByHandleEx(handle.get(), FileIdInfo, &info, sizeof(info))) {
        const DWORD error = GetLastError();
        log_failure("GetFileInformationByHandleEx(FileIdInfo) directory " + to_utf8(path.wstring()),
            win32_failure(error));
        gap.insert(std::format("USN directory identity for {} was not read.", to_utf8(path.wstring())));
        return std::nullopt;
    }
    auto id = file_id64(info);
    if (!id) gap.insert("Some USN directory IDs were not represented because they exceed the 64-bit public file ID type.");
    return id;
}

std::optional<UniqueHandle> open_volume(std::wstring_view path, Gap& gap) {
    wchar_t mount[MAX_PATH]{};
    if (!GetVolumePathNameW(std::wstring(path).c_str(), mount, MAX_PATH)) {
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND)
            log_failure("GetVolumePathNameW path " + to_utf8(path), win32_failure(error));
        gap.insert(std::format("USN volume for {} was not found because {}.", to_utf8(path), win32_failure(error)));
        return std::nullopt;
    }
    wchar_t guid[MAX_PATH]{};
    if (!GetVolumeNameForVolumeMountPointW(mount, guid, MAX_PATH)) {
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND)
            log_failure("GetVolumeNameForVolumeMountPointW mount " + to_utf8(mount), win32_failure(error));
        gap.insert(std::format("USN volume for {} was not found because {}.", to_utf8(path), win32_failure(error)));
        return std::nullopt;
    }
    std::wstring device(guid);
    if (!device.empty() && device.back() == L'\\') device.pop_back();
    HANDLE raw = CreateFileW(device.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE |
        FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND)
            log_failure("CreateFileW(USN volume) " + to_utf8(device), win32_failure(error));
        gap.insert(std::format("USN volume for {} was not opened because {}.", to_utf8(path), win32_failure(error)));
        return std::nullopt;
    }
    return UniqueHandle(raw);
}

Result<std::optional<USN_JOURNAL_DATA>> journal_info(HANDLE volume) {
    Result<std::optional<USN_JOURNAL_DATA>> result;
    USN_JOURNAL_DATA info{};
    DWORD bytes = 0;
    if (!DeviceIoControl(volume, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &info, sizeof(info), &bytes, nullptr)) {
        const DWORD code = GetLastError();
        if (code == ERROR_JOURNAL_NOT_ACTIVE) {
            result.data.emplace(std::nullopt);
            return result;
        }
        log_failure(std::format("FSCTL_QUERY_USN_JOURNAL volume handle 0x{:x}",
            reinterpret_cast<std::uintptr_t>(volume)), win32_failure(code));
        result.gap.insert(std::format("USN journal was not read because {}.", win32_failure(code)));
        return result;
    }
    result.data.emplace(info);
    return result;
}

Result<std::optional<VolumeRead>> open_usn_target(std::string_view path) {
    Result<std::optional<VolumeRead>> result;
    auto& gap = result.gap;
    const auto wide = to_utf16(path);
    HANDLE raw = CreateFileW(wide.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE |
        FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            result.data.emplace(std::nullopt);
            return result;
        }
        log_failure("CreateFileW(USN target) " + std::string(path), win32_failure(error));
        gap.insert(std::format("USN target {} was not opened because {}.", path, win32_failure(error)));
        return result;
    }
    UniqueHandle target(raw);
    FILE_ID_INFO id{};
    if (!GetFileInformationByHandleEx(target.get(), FileIdInfo, &id, sizeof(id))) {
        const DWORD error = GetLastError();
        log_failure("GetFileInformationByHandleEx(FileIdInfo) target " + std::string(path), win32_failure(error));
        gap.insert(std::format("USN file identity for {} was not read because {}.", path, win32_failure(error)));
        return result;
    }
    auto file_id = file_id64(id);
    if (!file_id) {
        gap.insert("USN target ID was not represented because it exceeds the 64-bit public file ID type.");
        return result;
    }
    BY_HANDLE_FILE_INFORMATION attributes{};
    if (!GetFileInformationByHandle(target.get(), &attributes)) {
        const DWORD error = GetLastError();
        log_failure("GetFileInformationByHandle(USN target) " + std::string(path), win32_failure(error));
        gap.insert(std::format("USN target attributes for {} were not read because {}.", path, win32_failure(error)));
        return result;
    }
    auto volume = open_volume(wide, gap);
    if (!volume) return result;
    result.data.emplace(VolumeRead{std::move(*volume), id.VolumeSerialNumber, *file_id,
        (attributes.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0});
    return result;
}

struct RawUsnEvent { std::uint64_t id; UsnEvent event; };

// READ_USN_JOURNAL_DATA_V1 and USN_RECORD_V3 are absent from older MinGW headers.
struct JournalRequestV1 {
    USN StartUsn;
    DWORD ReasonMask;
    DWORD ReturnOnlyOnClose;
    DWORDLONG Timeout;
    DWORDLONG BytesToWaitFor;
    DWORDLONG UsnJournalID;
    WORD MinMajorVersion;
    WORD MaxMajorVersion;
};

struct JournalRecordV3 {
    DWORD RecordLength;
    WORD MajorVersion;
    WORD MinorVersion;
    BYTE FileReferenceNumber[16];
    BYTE ParentFileReferenceNumber[16];
    USN Usn;
    LARGE_INTEGER TimeStamp;
    DWORD Reason;
    DWORD SourceInfo;
    DWORD SecurityId;
    DWORD FileAttributes;
    WORD FileNameLength;
    WORD FileNameOffset;
};

std::optional<std::uint64_t> journal_id64(const BYTE* bytes) {
    for (std::size_t i = 8; i < 16; ++i) if (bytes[i]) return std::nullopt;
    std::uint64_t id = 0;
    std::memcpy(&id, bytes, sizeof(id));
    return id;
}

Result<std::vector<RawUsnEvent>> read_journal(HANDLE volume, const USN_JOURNAL_DATA& info,
    bool oldest_only, StopEvents stop, bool* complete = nullptr) {
    Result<std::vector<RawUsnEvent>> result;
    if (complete) *complete = true;
    const auto missing = [&](std::string message) {
        if (complete) *complete = false;
        result.gap.insert(std::move(message));
    };
    JournalRequestV1 request{};
    request.StartUsn = info.FirstUsn;
    request.ReasonMask = 0xFFFFFFFF;
    request.ReturnOnlyOnClose = FALSE;
    // Bound this read to the journal instance and NextUsn observed when opening it;
    // records appended during collection do not extend this call's captured range.
    request.UsnJournalID = info.UsnJournalID;
    request.MinMajorVersion = 2;
    request.MaxMajorVersion = 4;
    std::vector<RawUsnEvent> events;
    const auto stopped = [&] {
        if (!stop.requested()) return false;
        missing("Some USN journal records were not read because collection was stopped.");
        if (!events.empty()) result.data.emplace(std::move(events));
        return true;
    };
    if (stopped()) return result;
    std::vector<std::byte> buffer(1024 * 1024);
    while (request.StartUsn < info.NextUsn) {
        if (stopped()) return result;
        DWORD bytes = 0;
        if (!DeviceIoControl(volume, FSCTL_READ_USN_JOURNAL, &request, sizeof(request),
            buffer.data(), static_cast<DWORD>(buffer.size()), &bytes, nullptr)) {
            const DWORD error = GetLastError();
            log_failure(std::format("FSCTL_READ_USN_JOURNAL journal {} at USN {}", info.UsnJournalID, request.StartUsn), win32_failure(error));
            missing("USN journal records were not delivered because reading the volume journal failed.");
            return result;
        }
        if (bytes < sizeof(USN) || bytes > buffer.size()) {
            log_failure(std::format("FSCTL_READ_USN_JOURNAL journal {} at USN {}", info.UsnJournalID, request.StartUsn),
                std::format("invalid returned bytes {} for buffer bytes {}", bytes, buffer.size()));
            missing("USN journal records were not delivered because the returned buffer length was invalid.");
            return result;
        }
        USN next = 0;
        std::memcpy(&next, buffer.data(), sizeof(next));
        if (next <= request.StartUsn) {
            log_failure(std::format("FSCTL_READ_USN_JOURNAL journal {} at USN {}", info.UsnJournalID, request.StartUsn),
                std::format("read position did not advance: next USN {}", next));
            missing("USN journal records were not delivered because the read position did not advance.");
            return result;
        }
        std::size_t offset = sizeof(USN);
        struct UsnHeader { DWORD RecordLength; WORD MajorVersion; WORD MinorVersion; };
        while (offset + sizeof(UsnHeader) <= bytes) {
            if (stopped()) return result;
            UsnHeader header{};
            std::memcpy(&header, buffer.data() + offset, sizeof(header));
            const auto record_length = static_cast<std::size_t>(header.RecordLength);
            if (record_length < sizeof(header) || record_length > bytes - offset) {
                log_failure(std::format("decoding USN journal {} at USN {} byte {}",
                    info.UsnJournalID, request.StartUsn, offset),
                    std::format("invalid record bytes {} in {} returned bytes", record_length, bytes));
                missing("Some USN records were not decoded because record boundaries were invalid.");
                break;
            }
            if (header.MajorVersion == 2 && header.RecordLength >= offsetof(USN_RECORD, FileName)) {
                USN_RECORD item{};
                std::memcpy(&item, buffer.data() + offset, offsetof(USN_RECORD, FileName));
                const auto name_offset = static_cast<std::size_t>(item.FileNameOffset);
                const auto name_length = static_cast<std::size_t>(item.FileNameLength);
                if (name_offset >= offsetof(USN_RECORD, FileName) && name_offset <= record_length &&
                    name_length % sizeof(wchar_t) == 0 && name_length <= record_length - name_offset) {
                    std::wstring name(name_length / sizeof(wchar_t), L'\0');
                    std::memcpy(name.data(), buffer.data() + offset + name_offset, name_length);
                    auto time = filetime_to_utc(FILETIME{static_cast<DWORD>(item.TimeStamp.QuadPart),
                        static_cast<DWORD>(static_cast<std::uint64_t>(item.TimeStamp.QuadPart) >> 32)});
                    if (!time) log_failure("decoding USN timestamp", "timestamp was not obtained; file identity and change were retained");
                    events.push_back({static_cast<std::uint64_t>(item.FileReferenceNumber),
                        {time, static_cast<std::uint64_t>(item.Usn), to_utf8(name),
                         static_cast<std::uint64_t>(item.ParentFileReferenceNumber),
                         item.Reason, (item.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0}});
                } else {
                    log_failure(std::format("decoding USN journal {} record {}", info.UsnJournalID, item.Usn),
                        std::format("invalid V2 name offset {} length {} in record bytes {}", name_offset, name_length, record_length));
                    missing("Some USN records were not decoded because name boundaries were invalid.");
                }
            } else if (header.MajorVersion == 3 && header.RecordLength >=
                offsetof(JournalRecordV3, FileNameOffset) + sizeof(WORD)) {
                JournalRecordV3 item{};
                std::memcpy(&item, buffer.data() + offset, offsetof(JournalRecordV3, FileNameOffset) + sizeof(WORD));
                const auto id = journal_id64(item.FileReferenceNumber);
                const auto parent = journal_id64(item.ParentFileReferenceNumber);
                const auto name_offset = static_cast<std::size_t>(item.FileNameOffset);
                const auto name_length = static_cast<std::size_t>(item.FileNameLength);
                if (!id || !parent) {
                    missing("Some USN V3 records were not represented because their 128-bit file IDs exceed the public 64-bit type.");
                } else if (name_offset >= offsetof(JournalRecordV3, FileNameOffset) + sizeof(WORD) &&
                    name_offset <= record_length && name_length % sizeof(wchar_t) == 0 &&
                    name_length <= record_length - name_offset) {
                    std::wstring name(name_length / sizeof(wchar_t), L'\0');
                    std::memcpy(name.data(), buffer.data() + offset + name_offset, name_length);
                    auto time = filetime_to_utc(FILETIME{static_cast<DWORD>(item.TimeStamp.QuadPart),
                        static_cast<DWORD>(static_cast<std::uint64_t>(item.TimeStamp.QuadPart) >> 32)});
                    if (!time) log_failure("decoding USN timestamp", "timestamp was not obtained; file identity and change were retained");
                    events.push_back({*id, {time, static_cast<std::uint64_t>(item.Usn),
                            to_utf8(name), *parent, item.Reason,
                            (item.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0}});
                } else {
                    log_failure(std::format("decoding USN journal {} record {}", info.UsnJournalID, item.Usn),
                        std::format("invalid V3 name offset {} length {} in record bytes {}", name_offset, name_length, record_length));
                    missing("Some USN V3 records were not decoded because name boundaries were invalid.");
                }
            } else if (header.MajorVersion == 4) {
                missing("USN V4 range records were skipped because they have no name or timestamp fields.");
            } else {
                log_failure(std::format("decoding USN journal {} at USN {} byte {}",
                    info.UsnJournalID, request.StartUsn, offset),
                    std::format("unsupported record version {}.{} or truncated record bytes {}",
                        header.MajorVersion, header.MinorVersion, record_length));
                missing("Some USN records were not decoded because their record version was unsupported.");
            }
            offset += record_length;
            if (!events.empty() && events.back().event.usn >= static_cast<std::uint64_t>(info.NextUsn))
                events.pop_back();
            if (oldest_only && !events.empty()) {
                result.data.emplace(std::move(events));
                return result;
            }
        }
        request.StartUsn = next;
    }
    result.data.emplace(std::move(events));
    return result;
}

} // namespace

Result<std::optional<UtcTime>> query_usn_start(std::string_view volume, StopEvents stop) {
    Result<std::optional<UtcTime>> result;
    if (stop.requested()) {
        result.gap.insert("The USN journal start for " + std::string(volume) + " was not read because collection was stopped.");
        return result;
    }
    auto handle = open_volume(to_utf16(volume), result.gap);
    if (!handle) return result;
    auto info = journal_info(handle->get());
    result.gap.merge(info.gap);
    if (!info.data) return result;
    if (!*info.data) { result.data.emplace(std::nullopt); return result; }
    auto events = read_journal(handle->get(), **info.data, true, stop);
    result.gap.merge(events.gap);
    if (!events.data) return result;
    if (events.data->empty()) result.data.emplace(std::nullopt);
    else if (events.data->front().event.timestamp) result.data.emplace(events.data->front().event.timestamp);
    else result.gap.insert("The oldest USN record time was not obtained.");
    return result;
}

namespace {
struct JournalData {
    Result<std::vector<RawUsnEvent>> read;
    bool complete = true;
    std::unordered_map<std::uint64_t, std::vector<std::size_t>> by_parent;
    std::unordered_map<std::uint64_t, std::vector<std::size_t>> by_id;
};
// Per-query links borrow the retained journal; current directory paths remain separate.
struct UsnDirectoryGraph {
    std::map<std::uint64_t, std::set<std::uint64_t>> children;
    std::map<std::uint64_t, const RawUsnEvent*> latest;
    std::map<std::uint64_t, std::filesystem::path> paths;
    std::set<std::uint64_t> unresolved;

    void add(const RawUsnEvent& record, std::optional<UtcTime> until) {
        if (!record.event.is_directory || (until && record.event.timestamp && *record.event.timestamp > *until)) return;
        // All retained parent edges participate in ancestry, but only the greatest
        // USN per directory supplies a path hint. This graph is not an event-time tree.
        children[record.event.parent_file_id].insert(record.id);
        const auto [at, inserted] = latest.try_emplace(record.id, &record);
        if (!inserted && at->second->event.usn < record.event.usn) at->second = &record;
    }
    bool extend(std::set<std::uint64_t>& identities, StopEvents stop) const {
        std::deque<std::uint64_t> pending(identities.begin(), identities.end());
        while (!pending.empty()) {
            if (stop.requested()) return false;
            const auto parent = pending.front(); pending.pop_front();
            if (const auto found = children.find(parent); found != children.end())
                for (const auto child : found->second) {
                    if (stop.requested()) return false;
                    if (identities.insert(child).second) pending.push_back(child);
                }
        }
        return true;
    }
    std::optional<std::filesystem::path> resolve(std::uint64_t identity,
        const std::map<std::uint64_t, std::filesystem::path>& current, StopEvents stop) {
        std::vector<std::uint64_t> trace;
        std::set<std::uint64_t> visited;
        auto at = identity;
        std::optional<std::filesystem::path> base;
        for (;;) {
            if (stop.requested()) return std::nullopt;
            if (const auto found = current.find(at); found != current.end()) { base = found->second; break; }
            if (const auto found = paths.find(at); found != paths.end()) { base = found->second; break; }
            const auto edge = latest.find(at);
            if (unresolved.contains(at) || !visited.insert(at).second || edge == latest.end() ||
                edge->second->event.file_name.empty() || edge->second->event.file_name == "." ||
                edge->second->event.file_name == ".." ||
                edge->second->event.file_name.find_first_of("\\/:") != std::string::npos || edge->second->event.file_name.find('\0') != std::string::npos) {
                unresolved.insert(trace.begin(), trace.end());
                unresolved.insert(at);
                return std::nullopt;
            }
            trace.push_back(at);
            at = edge->second->event.parent_file_id;
        }
        for (auto it = trace.rbegin(); it != trace.rend(); ++it) {
            if (stop.requested()) return std::nullopt;
            *base /= to_utf16(latest.at(*it)->event.file_name);
            paths[*it] = *base;
        }
        return base;
    }
};
using JournalCache = std::map<std::pair<std::uint64_t, std::uint64_t>, JournalData>;
Result<std::vector<UsnFileChange>> query_usn_changes_cached(
    const UsnChangeQuery& query, JournalCache& cache, UsnQueryCoverage& coverage, StopEvents stop) {
    Result<std::vector<UsnFileChange>> result;
    const auto stopped = [&] {
        if (!stop.requested()) return false;
        result.gap.insert("USN changes for " + query.path + " were not fully obtained because collection was stopped.");
        return true;
    };
    if (stopped()) return result;
    auto target = open_usn_target(query.path);
    result.gap.merge(target.gap);
    if (!target.data) return result;
    if (!*target.data) {
        result.gap.insert("USN history for " + query.path +
            " could not be matched because the current target no longer exists and its file ID is unknown; query an existing parent directory.");
        return result;
    }
    auto* opened = &**target.data;
    auto info = journal_info(opened->volume.get());
    result.gap.merge(info.gap);
    if (!info.data) return result;
    if (!*info.data) {
        result.gap.insert("USN changes were not available because the volume has no USN journal.");
        return result;
    }
    const auto key = std::pair{opened->serial, static_cast<std::uint64_t>((**info.data).UsnJournalID)};
    auto [cached, inserted] = cache.try_emplace(key);
    if (inserted) {
        auto& data = cached->second;
        data.read = read_journal(opened->volume.get(), **info.data, false, stop, &data.complete);
        if (stopped()) { result.gap.merge(data.read.gap); return result; }
        if (data.read.data) for (std::size_t i = 0; i < data.read.data->size(); ++i) {
            if (stopped()) return result;
            const auto& item = (*data.read.data)[i];
            data.by_parent[item.event.parent_file_id].push_back(i);
            data.by_id[item.id].push_back(i);
        }
    }
    const auto& indexed = cached->second;
    result.gap.merge(indexed.read.gap);
    if (!indexed.read.data) return result;
    const auto& raw = *indexed.read.data;
    coverage.journal_complete = indexed.complete;
    if (!raw.empty()) coverage.earliest_available = raw.front().event.timestamp;
    if (query.since && !raw.empty() && raw.front().event.timestamp && *raw.front().event.timestamp > *query.since)
        result.gap.insert(std::format("USN changes before {} were not available on this volume.",
            format_time(*raw.front().event.timestamp)));
    std::set<std::uint64_t> parents{opened->target_id};
    std::map<std::uint64_t, std::filesystem::path> directory_paths;
    if (opened->directory) directory_paths.emplace(opened->target_id, std::filesystem::path(to_utf16(query.path)));
    if (opened->directory && query.recursive) {
        std::deque<std::filesystem::path> pending{std::filesystem::path(to_utf16(query.path))};
        while (!pending.empty()) {
            if (stopped()) return result;
            auto directory = std::move(pending.front());
            pending.pop_front();
            auto listed = list_directory(to_utf8(directory.wstring()), stop);
            result.gap.merge(listed.gap);
            if (!listed.data || !*listed.data) {
                coverage.directories_complete = false;
                continue;
            }
            if (!(**listed.data).complete) coverage.directories_complete = false;
            for (const auto& child : (**listed.data).entries) {
                if (stopped()) return result;
                if (!(child.attributes.value_or(0) & FILE_ATTRIBUTE_DIRECTORY) ||
                    (child.attributes.value_or(0) & FILE_ATTRIBUTE_REPARSE_POINT)) continue;
                const auto path = std::filesystem::path(to_utf16(child.path));
                auto id = directory_id(path, result.gap);
                if (!id) coverage.directories_complete = false;
                if (id && parents.insert(*id).second) {
                    directory_paths.emplace(*id, path);
                    pending.push_back(path);
                }
            }
        }
    }
    // since filters returned events, not ancestry: an older directory move may be
    // the only surviving link from a matching file identity to the requested root.
    UsnDirectoryGraph historical;
    if (opened->directory && query.recursive) {
        for (const auto& record : raw) {
            if (stopped()) return result;
            historical.add(record, query.until);
        }
        if (!historical.extend(parents, stop)) { stopped(); return result; }
    }
    if (stopped()) return result;
    std::set<std::uint64_t> matches;
    if (!opened->directory) matches.insert(opened->target_id);
    else {
        for (const auto parent : parents) {
            if (stopped()) return result;
            if (const auto found = indexed.by_parent.find(parent); found != indexed.by_parent.end())
                for (const auto index : found->second) {
                    if (stopped()) return result;
                    if (!query.until || !raw[index].event.timestamp || *raw[index].event.timestamp <= *query.until) matches.insert(raw[index].id);
                }
        }
    }
    // Once a file ID matches the directory scope, retain all of its in-window events.
    // Reapplying the parent filter here would sever rename/move chains at the boundary.
    std::map<std::uint64_t, UsnFileChange> chains;
    const auto append = [&](const RawUsnEvent& item) {
        if (query.since && item.event.timestamp && *item.event.timestamp < *query.since) return;
        if (query.until && item.event.timestamp && *item.event.timestamp > *query.until) return;
        auto& chain = chains[item.id];
        chain.file_id = item.id;
        chain.volume_serial = opened->serial;
        chain.journal_id = (**info.data).UsnJournalID;
        chain.events.push_back(item.event);
    };
    for (const auto id : matches) {
        if (stopped()) break;
        if (const auto at = indexed.by_id.find(id); at != indexed.by_id.end())
            for (const auto index : at->second) {
                if (stopped()) break;
                append(raw[index]);
            }
    }
    std::vector<UsnFileChange> changes;
    for (auto& [id, chain] : chains) {
        std::sort(chain.events.begin(), chain.events.end(), [](const auto& a, const auto& b) {
            if (a.timestamp != b.timestamp) return a.timestamp < b.timestamp;
            return a.usn < b.usn;
        });
        const auto latest = std::ranges::max_element(chain.events, {}, &UsnEvent::usn);
        if (latest != chain.events.end()) {
            const auto parent_id = latest->parent_file_id;
            if (auto parent = historical.resolve(parent_id, directory_paths, stop)) {
                chain.last_parent_path = to_utf8(parent->wstring());
                chain.parent_path_historical = !directory_paths.contains(parent_id);
            }
            // Historical parent resolution is only a hint; a current path requires
            // a current directory mapping and a latest record without FILE_DELETE.
            if (opened->directory && (latest->reason_mask & USN_REASON_FILE_DELETE) == 0) {
                const auto parent = directory_paths.find(parent_id);
                if (parent != directory_paths.end())
                    chain.current_path = to_utf8((parent->second / to_utf16(latest->file_name)).wstring());
            } else if (!opened->directory && (latest->reason_mask & USN_REASON_FILE_DELETE) == 0) chain.current_path = query.path;
        }
        changes.push_back(std::move(chain));
    }
    std::sort(changes.begin(), changes.end(), [](const auto& a, const auto& b) {
        if (a.events.back().timestamp != b.events.back().timestamp)
            return a.events.back().timestamp > b.events.back().timestamp;
        return a.file_id < b.file_id;
    });
    if (stopped() && changes.empty()) return result;
    coverage.obtained = true;
    result.data.emplace(std::move(changes));
    return result;
}
} // namespace

Result<std::vector<UsnFileChange>> query_usn_changes_batch(std::span<const UsnChangeQuery> queries, StopEvents stop,
    std::vector<UsnQueryCoverage>* coverage) {
    if (coverage) coverage->assign(queries.size(), UsnQueryCoverage{});
    Result<std::vector<UsnFileChange>> result;
    JournalCache cache;
    std::vector<UsnFileChange> changes;
    bool obtained = queries.empty();
    for (std::size_t i = 0; i < queries.size(); ++i) {
        const auto& query = queries[i];
        if (stop.requested()) {
            result.gap.insert("Some requested USN paths were not read because collection was stopped.");
            break;
        }
        UsnQueryCoverage local_coverage;
        auto part = query_usn_changes_cached(query, cache, coverage ? (*coverage)[i] : local_coverage, stop);
        result.gap.merge(part.gap);
        if (!part.data) continue;
        obtained = true;
        for (auto& change : *part.data) changes.push_back(std::move(change));
    }
    if (obtained) result.data.emplace(std::move(changes));
    return result;
}

} // namespace investigator
