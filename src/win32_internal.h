#pragma once

#include "common.h"

#include <filesystem>
#include <span>
#include <cstring>

namespace investigator {

// Shared only by implementation files; these are not module interfaces.
std::optional<UtcTime> filetime_to_utc(FILETIME value);
// Immutable process-wide path, acquired on first use; throws system_error on failure.
const std::filesystem::path& program_path();
std::wstring quote_windows_argument(std::wstring_view value);

// Copies a source-format scalar/record without assuming byte-buffer alignment.
// Callers choose a trivially copyable T matching the Windows source layout.
template <class T> std::optional<T> read_binary(std::span<const std::byte> data, std::size_t offset) {
    if (offset > data.size() || sizeof(T) > data.size() - offset) return std::nullopt;
    T value{};
    std::memcpy(&value, data.data() + offset, sizeof(value));
    return value;
}

} // namespace investigator
