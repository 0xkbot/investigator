#include "data/browser_360_internal.h"

#include "data/registry.h"
#include "store.h"

#include <bcrypt.h>
#include <wincrypt.h>
#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <format>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>

namespace investigator {
namespace {

using Digest = std::array<BYTE, 16>;
using CipherKey = std::unique_ptr<void, decltype([](void* key) { if (key) BCryptDestroyKey(key); })>;

constexpr std::array<BYTE, 32> kPasswordPadding{
    0x28,0xbf,0x4e,0x5e,0x4e,0x75,0x8a,0x41,0x64,0x00,0x4e,0x56,0xff,0xfa,0x01,0x08,
    0x2e,0x2e,0x00,0xb6,0xd0,0x68,0x3e,0x80,0x2f,0x0c,0xa9,0xfe,0x64,0x53,0x69,0x7a};
constexpr char kSqliteHeader[] = "SQLite format 3";

void check_crypto(NTSTATUS status, std::string_view operation) {
    if (!BCRYPT_SUCCESS(status)) throw std::runtime_error(std::format("{} failed: {}",
        operation, nt_failure(static_cast<std::uint32_t>(status))));
}

Digest md5(std::span<BYTE> input) {
    Digest output{};
    check_crypto(BCryptHash(BCRYPT_MD5_ALG_HANDLE, nullptr, 0, input.data(),
        static_cast<ULONG>(input.size()), output.data(), static_cast<ULONG>(output.size())), "BCryptHash MD5");
    return output;
}

std::array<BYTE, 32> hex_digest(const Digest& digest) {
    constexpr char digits[] = "0123456789abcdef";
    std::array<BYTE, 32> result{};
    for (std::size_t i = 0; i < digest.size(); ++i) {
        result[2 * i] = digits[digest[i] >> 4];
        result[2 * i + 1] = digits[digest[i] & 15];
    }
    return result;
}

CipherKey cipher_key(BCRYPT_ALG_HANDLE algorithm, Digest& secret) {
    BCRYPT_KEY_HANDLE raw = nullptr;
    const auto status = BCryptGenerateSymmetricKey(algorithm, &raw, nullptr, 0,
        secret.data(), static_cast<ULONG>(secret.size()), 0);
    CipherKey key(raw);
    check_crypto(status, "BCryptGenerateSymmetricKey");
    return key;
}

Digest history_key(std::string_view origin) {
    // 360SE 17.1.3217.64: 8 TEA cycles per block, then MD5 of all 192 bytes.
    std::array<BYTE, 192> buffer{};
    std::memcpy(buffer.data(), origin.data(), origin.size());
    std::array<std::uint32_t, 4> tea_key{};
    std::memcpy(tea_key.data(), buffer.data(), sizeof(tea_key));
    for (std::size_t offset = 0; offset < 128; offset += 8) {
        std::array<std::uint32_t, 2> block{};
        std::memcpy(block.data(), buffer.data() + offset, sizeof(block));
        std::uint32_t sum = 0;
        for (unsigned cycle = 0; cycle < 8; ++cycle) {
            sum += 0x9e3779b9;
            block[0] += ((block[1] << 4) + tea_key[0]) ^ (block[1] + sum) ^ ((block[1] >> 5) + tea_key[1]);
            block[1] += ((block[0] << 4) + tea_key[2]) ^ (block[0] + sum) ^ ((block[0] >> 5) + tea_key[3]);
        }
        std::memcpy(buffer.data() + offset, block.data(), sizeof(block));
    }
    // The 32 hexadecimal characters are the password bytes, not a decoded 16-byte key.
    // The remaining derivation follows the supported legacy wxSQLite3 codec.
    auto user = hex_digest(md5(buffer));
    auto padding = kPasswordPadding;
    auto digest = md5(padding);
    for (unsigned round = 0; round < 50; ++round) digest = md5(digest);
    auto owner = user;
    for (unsigned round = 0; round < 20; ++round) {
        auto secret = digest;
        for (auto& byte : secret) byte ^= static_cast<BYTE>(round);
        auto key = cipher_key(BCRYPT_RC4_ALG_HANDLE, secret);
        ULONG written = 0;
        check_crypto(BCryptEncrypt(key.get(), owner.data(), static_cast<ULONG>(owner.size()),
            nullptr, nullptr, 0, owner.data(), static_cast<ULONG>(owner.size()), &written, 0), "BCryptEncrypt RC4");
    }
    std::array<BYTE, 64> combined{};
    std::memcpy(combined.data(), user.data(), user.size());
    std::memcpy(combined.data() + user.size(), owner.data(), owner.size());
    digest = md5(combined);
    for (unsigned round = 0; round < 50; ++round) digest = md5(digest);
    return digest;
}

void decrypt_page(std::span<BYTE> bytes, const Digest& base_key, std::uint32_t page) {
    // SQLite page numbers are one-based; key material/IV use this x64 little-endian
    // format's exact page number, independently for each page (including page 1).
    std::array<BYTE, 24> material{};
    std::memcpy(material.data(), base_key.data(), base_key.size());
    std::memcpy(material.data() + 16, &page, sizeof(page));
    std::memcpy(material.data() + 20, "sAlT", 4);
    auto secret = md5(material);
    std::int64_t seed = std::bit_cast<std::int32_t>(page + std::uint32_t{1});
    std::array<std::uint32_t, 4> initial{};
    for (auto& value : initial) {
        seed = 40692 * (seed % 52774) - 3791 * (seed / 52774);
        if (seed < 0) seed += 2147483399;
        value = static_cast<std::uint32_t>(seed);
    }
    Digest iv_material{};
    std::memcpy(iv_material.data(), initial.data(), iv_material.size());
    auto iv = md5(iv_material);
    auto key = cipher_key(BCRYPT_AES_CBC_ALG_HANDLE, secret);
    ULONG written = 0;
    check_crypto(BCryptDecrypt(key.get(), bytes.data(), static_cast<ULONG>(bytes.size()), nullptr,
        iv.data(), static_cast<ULONG>(iv.size()), bytes.data(), static_cast<ULONG>(bytes.size()),
        &written, 0), "BCryptDecrypt AES-CBC");
}

void seek_copy(HANDLE file, std::uint64_t offset) {
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(file, position, nullptr, FILE_BEGIN)) {
        const auto error = GetLastError();
        throw std::runtime_error("SetFilePointerEx: " + win32_failure(error));
    }
}

void read_copy(HANDLE file, std::span<BYTE> bytes) {
    DWORD read = 0;
    if (!ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr)) {
        const auto error = GetLastError();
        throw std::runtime_error("ReadFile: " + win32_failure(error));
    }
    if (read != bytes.size()) throw std::runtime_error("the database copy was truncated");
}

} // namespace

bool decrypt_360_history(const std::filesystem::path& copy, std::string_view source,
    std::string_view user_sid, Gap& gap, StopEvents stop) {
    const auto failed = [&](std::string_view reason) {
        log_failure("decoding 360 browser database " + std::string(source), reason);
        gap.insert(std::format("360 browser download database {} was not read because {}.", source, reason));
        return false;
    };
    const auto stopped = [&] {
        if (!stop.requested()) return false;
        gap.insert(std::format("360 browser download database {} was not fully read because collection was stopped.", source));
        return true;
    };
    if (stopped()) return false;
    HANDLE raw = CreateFileW(copy.c_str(), GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (raw == INVALID_HANDLE_VALUE) {
        const auto error = GetLastError();
        return failed("the temporary copy could not be opened: " + win32_failure(error));
    }
    UniqueHandle file(raw);
    try {
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(file.get(), &size)) {
            const auto error = GetLastError();
            return failed("the copy size could not be read: " + win32_failure(error));
        }
        if (size.QuadPart < 32) return failed("the database header was truncated");
        std::array<BYTE, 32> encrypted_header{};
        read_copy(file.get(), encrypted_header);
        if (std::memcmp(encrypted_header.data(), kSqliteHeader, sizeof(kSqliteHeader)) == 0) return true;
        const auto registry_path = std::format("HKU\\{}\\Software\\360\\360se6\\Chrome", user_sid);
        auto value = query_value(registry_path, "history_read_origin");
        gap.merge(value.gap);
        if (!value.data) {
            gap.insert(std::format("360 browser download database {} was not decrypted because its user's history_read_origin registry value was unreadable.", source));
            return false;
        }
        if (!*value.data || (**value.data).type != REG_SZ || !(**value.data).text)
            return failed("its user's history_read_origin registry value was missing or not REG_SZ text");
        const auto& encoded = *(**value.data).text;
        DWORD count = 0;
        constexpr DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT;
        if (!CryptStringToBinaryA(encoded.c_str(), static_cast<DWORD>(encoded.size()), flags,
                nullptr, &count, nullptr, nullptr)) {
            const auto error = GetLastError();
            return failed("history_read_origin was not valid Base64: " + win32_failure(error));
        }
        std::string origins(count, '\0');
        if (!CryptStringToBinaryA(encoded.c_str(), static_cast<DWORD>(encoded.size()), flags,
                reinterpret_cast<BYTE*>(origins.data()), &count, nullptr, nullptr)) {
            const auto error = GetLastError();
            return failed("history_read_origin could not be decoded: " + win32_failure(error));
        }
        origins.resize(count);
        std::optional<Digest> base_key;
        std::uint32_t page_size = 0;
        for (std::size_t begin = 0; begin < origins.size();) {
            if (stopped()) return false;
            const auto end = origins.find(',', begin);
            const auto origin = std::string_view(origins).substr(begin,
                end == std::string::npos ? origins.size() - begin : end - begin);
            begin = end == std::string::npos ? origins.size() : end + 1;
            if (origin.size() != 32 || !std::ranges::all_of(origin, [](unsigned char ch) {
                    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
                })) continue;
            auto key = history_key(origin);
            // Trial decryption stays in memory. Validate both SQLite magic and page
            // geometry before committing to a candidate and modifying the disposable copy.
            auto header = encrypted_header;
            decrypt_page(header, key, 1);
            if (std::memcmp(header.data(), kSqliteHeader, sizeof(kSqliteHeader)) != 0) continue;
            page_size = (static_cast<std::uint32_t>(header[16]) << 8) | header[17];
            if (page_size == 1) page_size = 65536;
            if (page_size < 512 || page_size > 65536 || (page_size & (page_size - 1)) != 0 ||
                size.QuadPart % page_size != 0 || header[20] != 0 || header[21] != 64 ||
                header[22] != 32 || header[23] != 32) continue;
            base_key = key;
            break;
        }
        if (!base_key) return failed("no saved origin key matched the supported legacy AES-128-CBC database format");
        const auto pages = static_cast<std::uint64_t>(size.QuadPart) / page_size;
        if (pages > std::numeric_limits<std::uint32_t>::max()) return failed("the database page count exceeds the format's 32-bit page numbers");
        std::vector<BYTE> buffer(page_size);
        for (std::uint64_t index = 0; index < pages; ++index) {
            if (stopped()) return false;
            const auto offset = index * page_size;
            seek_copy(file.get(), offset);
            read_copy(file.get(), buffer);
            decrypt_page(buffer, *base_key, static_cast<std::uint32_t>(index + 1));
            seek_copy(file.get(), offset);
            DWORD written = 0;
            if (!WriteFile(file.get(), buffer.data(), page_size, &written, nullptr)) {
                const auto error = GetLastError();
                return failed("the decrypted copy could not be written: " + win32_failure(error));
            }
            if (written != page_size) return failed("the decrypted copy was only partly written");
        }
        return true;
    } catch (const std::runtime_error& error) {
        return failed(error.what());
    }
}

} // namespace investigator
