#include <windows.h>
#include <bcrypt.h>
#include <fcntl.h>
#include <io.h>

#include "preview/render.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <format>
#include <memory>
#include <stdexcept>

namespace {
struct CloseHandleDeleter { void operator()(void* value) const noexcept { CloseHandle(value); } };
struct UnmapDeleter { void operator()(const std::byte* value) const noexcept { UnmapViewOfFile(value); } };
using Handle = std::unique_ptr<void, CloseHandleDeleter>;

[[noreturn]] void file_error(std::string_view operation) {
    const auto error = GetLastError();
    throw std::runtime_error(std::format("{} failed (Win32 error {})", operation, error));
}

std::string sha256(std::span<const std::byte> bytes) {
    auto check = [](NTSTATUS status) {
        if (status < 0) throw std::runtime_error(std::format("SHA-256 failed (NTSTATUS 0x{:08x})", static_cast<std::uint32_t>(status)));
    };
    BCRYPT_HASH_HANDLE raw{};
    check(BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &raw, nullptr, 0, nullptr, 0, 0));
    const auto destroy = [](void* value) { BCryptDestroyHash(value); };
    const std::unique_ptr<void, decltype(destroy)> hash(raw, destroy);
    while (!bytes.empty()) {
        const auto count = static_cast<ULONG>(std::min<std::size_t>(bytes.size(), 1U << 20));
        // BCryptHashData's input is logically const despite its legacy PUCHAR signature.
        check(BCryptHashData(hash.get(), const_cast<PUCHAR>(reinterpret_cast<const UCHAR*>(bytes.data())), count, 0));
        bytes = bytes.subspan(count);
    }
    std::array<UCHAR, 32> digest{};
    check(BCryptFinishHash(hash.get(), digest.data(), static_cast<ULONG>(digest.size()), 0));
    std::string result;
    for (const auto value : digest) result += std::format("{:02x}", value);
    return result;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
    if (argc != 2) { std::fputs("usage: preview.exe <file>\n", stderr); return 2; }
    try {
        // One handle backs size, hash and parsing; deny shared writes so they describe the same bytes.
        const auto raw = CreateFileW(argv[1], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (raw == INVALID_HANDLE_VALUE) file_error("Open file");
        const Handle file(raw);
        if (GetFileType(file.get()) != FILE_TYPE_DISK) throw std::runtime_error("The requested path is not a regular disk file");
        FILE_STANDARD_INFO info{};
        if (!GetFileInformationByHandleEx(file.get(), FileStandardInfo, &info, sizeof(info))) file_error("Read file information");
        if (info.Directory || info.EndOfFile.QuadPart < 0) throw std::runtime_error("The requested path is not a regular file");
        const auto size = static_cast<std::size_t>(info.EndOfFile.QuadPart);
        Handle mapping;
        std::unique_ptr<const std::byte, UnmapDeleter> view;
        if (size) {
            mapping.reset(CreateFileMappingW(file.get(), nullptr, PAGE_READONLY, 0, 0, nullptr));
            if (!mapping) file_error("Map file");
            view.reset(static_cast<const std::byte*>(MapViewOfFile(mapping.get(), FILE_MAP_READ, 0, 0, 0)));
            if (!view) file_error("Read mapped file");
        }
        const std::span<const std::byte> bytes(view.get(), size);
        if (bytes.size() < 2 || bytes[0] != std::byte{'M'} || bytes[1] != std::byte{'Z'})
            throw std::invalid_argument("The input is not a PE file (DOS signature missing)");
        const auto output = preview::render_sample(argv[1], bytes, sha256(bytes));
        if (std::fwrite(output.data(), 1, output.size(), stdout) != output.size() || std::fflush(stdout) != 0)
            throw std::runtime_error("Markdown output could not be written");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "preview: %s\n", error.what());
        return 1;
    }
}
