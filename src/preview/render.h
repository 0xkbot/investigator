#pragma once

#include <cstddef>
#include <span>
#include <string>
#include <string_view>

namespace preview {
// Borrows one complete, stable PE view; rejects inputs with unusable PE headers.
// Returns owned UTF-8 Markdown, at most 64 KiB.
std::string render_sample(std::wstring_view path, std::span<const std::byte> bytes, std::string_view sha256);
}
