#include "../internal.h"

#include <cstdlib>
#include <llvm/Demangle/Demangle.h>

namespace symbol_parser::detail {
namespace {
std::optional<std::string> legacy(std::string_view name) {
    if (!name.starts_with("_ZN") || !name.ends_with('E')) return {};
    std::vector<std::string> parts;
    std::size_t pos = 3;
    while (pos < name.size() - 1) {
        auto start = pos;
        while (pos < name.size() && name[pos] >= '0' && name[pos] <= '9') ++pos;
        std::size_t length = 0;
        auto result = std::from_chars(name.data() + start, name.data() + pos, length);
        if (result.ec != std::errc{} || !length || length > name.size() - pos - 1) return {};
        std::string part(name.substr(pos, length)); pos += length;
        if (part.starts_with("_$")) part.erase(0, 1);
        std::string decoded;
        for (std::size_t i = 0; i < part.size();) {
            if (part.substr(i).starts_with("..")) { decoded += "::"; i += 2; continue; }
            if (part[i] != '$') { decoded += part[i++]; continue; }
            auto end = part.find('$', i + 1);
            if (end == std::string::npos) return {};
            auto escape = std::string_view(part).substr(i + 1, end - i - 1);
            static const std::map<std::string_view, std::string_view> escapes{{"SP", "@"}, {"BP", "*"}, {"RF", "&"}, {"LT", "<"}, {"GT", ">"}, {"LP", "("}, {"RP", ")"}, {"C", ","}};
            if (auto it = escapes.find(escape); it != escapes.end()) decoded += it->second;
            else if (escape.starts_with('u')) {
                std::uint32_t cp = 0;
                auto parsed = std::from_chars(escape.data() + 1, escape.data() + escape.size(), cp, 16);
                if (parsed.ec != std::errc{} || parsed.ptr != escape.data() + escape.size() || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return {};
                append_utf8(decoded, static_cast<std::int32_t>(cp));
            } else return {};
            i = end + 1;
        }
        parts.push_back(std::move(decoded));
    }
    static const Regex hash(R"(h[0-9a-f]{16})");
    if (parts.size() < 2 || !hash.full(parts.back())) return {};
    parts.pop_back();
    return join(parts, "::");
}
std::pair<std::string, std::string> owner(std::string_view name) {
    if (!name.starts_with('<')) { auto sep = name.find("::"); return sep == std::string_view::npos ? std::pair<std::string, std::string>{} : std::pair{std::string(name.substr(0, sep)), std::string{}}; }
    int depth = 0;
    for (std::size_t i = 0; i < name.size(); ++i) {
        if (name[i] == '<') ++depth;
        if (name[i] == '>') --depth;
        if (depth != 0) continue;
        auto self = name.substr(1, i - 1);
        self = self.substr(0, self.find(" as "));
        static const Regex self_path(R"([A-Za-z_][A-Za-z0-9_]*::)");
        if (!self_path.match(self)) return {};
        return {std::string(self.substr(0, self.find("::"))), std::string(self)};
    }
    return {};
}
} // namespace

std::optional<LanguageInfo> collect_rust(const Image& image, std::vector<std::string>& gaps) {
    LanguageBuilder builder(Language::Rust);
    static const Regex legacy_pattern(R"(_ZN.+17h[0-9a-f]{16}E)");
    static const Regex v0_pattern(R"(_R\d*[CNMXYIB][0-9A-Za-z_])");
    bool confirmed = false;
    for (const auto& source : image.symbols) {
        if (!source.kind) continue;
        auto name = std::string_view(source.name);
        if (!legacy_pattern.full(name) && !v0_pattern.match(name)) {
            if (name.empty()) continue;
            name.remove_prefix(1);
            if (!legacy_pattern.full(name) && !v0_pattern.match(name)) continue;
        }
        bool old = name.starts_with("_ZN");
        std::optional<std::string> decoded;
        if (name.size() <= 65536) {
            if (old) decoded = legacy(name);
            else {
                std::unique_ptr<char, decltype(&std::free)> value(llvm::rustDemangle(name), std::free);
                if (value) decoded = std::string(value.get());
            }
        }
        if (decoded && (decoded->empty() || decoded->find('?') != std::string::npos)) decoded.reset();
        if (!decoded && !old) continue;
        confirmed = true;
        Symbol symbol{source.name, decoded, *source.kind, source.file_offset, source.declaration};
        if (!decoded) { gaps.push_back("Some Rust legacy names could not be reliably decoded; their original names were retained."); builder.add({}, {}, std::move(symbol)); continue; }
        auto [crate, type] = owner(*decoded);
        builder.add(crate.empty() ? std::nullopt : std::optional(LanguageBuilder::Module{ModuleKind::Crate, crate}),
                    type.empty() ? std::nullopt : std::optional(LanguageBuilder::Type{TypeKind::Type, type}), std::move(symbol));
    }
    std::vector<std::string> paths;
    for (const auto& [language, path] : image.compile_units) if (language == 0x1c) paths.push_back(path);
    for (const auto& segment : image.segments) {
        if (segment.executable || segment.file_offset > image.data.size()) continue;
        auto skip = (image.pointer_size - segment.va % image.pointer_size) % image.pointer_size;
        auto size = std::min<std::uint64_t>(segment.file_size, image.data.size() - segment.file_offset);
        if (size < skip) continue;
        for (std::uint64_t pos = skip; pos + 2 * image.pointer_size + 8 <= size; pos += image.pointer_size) {
            auto pointer = *integer(image.data, segment.file_offset + pos, image.pointer_size);
            auto length = *integer(image.data, segment.file_offset + pos + image.pointer_size, image.pointer_size);
            if (length < 4 || length > 4096) continue;
            auto target = image.segment(pointer);
            if (!target || target->executable) continue;
            auto raw = image.read(pointer, length);
            if (!raw || !as_text(*raw).ends_with(".rs")) continue;
            auto line = *integer(image.data, segment.file_offset + pos + 2 * image.pointer_size, 4);
            auto column = *integer(image.data, segment.file_offset + pos + 2 * image.pointer_size + 4, 4);
            if (!line || line >= 10'000'000 || !column || column >= 100'000) continue;
            auto path = utf8(as_text(*raw));
            if (!path) continue;
            auto cps = codepoints(*path);
            if (std::ranges::all_of(*cps, [](auto cp) { auto cat = utf8proc_category(cp.first); return is_printable(cp.first) && cat != UTF8PROC_CATEGORY_CC; })) paths.push_back(*path);
        }
    }
    if (!confirmed && paths.empty()) return {};
    return builder.finish(std::move(paths));
}
} // namespace symbol_parser::detail
