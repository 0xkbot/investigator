#include "../internal.h"

namespace symbol_parser::detail {
namespace {
std::optional<std::string> short_name(const Image& image, std::uint64_t address) {
    auto length = image.word(address, 1);
    if (!length || !*length || address == UINT64_MAX) return {};
    auto raw = image.read(address + 1, *length);
    if (!raw || !std::ranges::all_of(*raw, [](auto byte) { auto c = std::to_integer<unsigned>(byte); return c >= 0x21 && c < 0x7f; })) return {};
    return latin1(as_text(*raw));
}
struct DelphiClass {
    std::uint64_t address, name_address, method_table;
    std::string name;
    std::optional<std::string> unit;
    bool extended;
};
std::optional<DelphiClass> read_class(const Image& image, std::uint64_t address, unsigned base) {
    auto slot = [&](unsigned index) -> std::optional<std::uint64_t> {
        auto delta = std::uint64_t(base + index) * image.pointer_size;
        return address >= delta ? image.word(address - delta) : std::nullopt;
    };
    auto name_address = slot(2), size = slot(1), parent = slot(0), type_info = slot(6), methods = slot(4);
    if (!name_address || !size || !parent || !type_info || !methods || *size < image.pointer_size || *size > 16 * 1024 * 1024) return {};
    if (*parent && !image.word(*parent)) return {};
    auto name = short_name(image, *name_address);
    if (!name) return {};
    DelphiClass found{address, *name_address, *methods, *name, {}, base == 12};
    if (*type_info) {
        if (image.word(*type_info, 1) != 7) return {};
        auto length = image.word(*type_info + 1, 1);
        if (length && *type_info < UINT64_MAX - 2 - *length - 2 * image.pointer_size - 2)
            found.unit = short_name(image, *type_info + 2 + *length + 2 * image.pointer_size + 2);
    }
    return found;
}
struct Method { std::uint64_t size, address, declaration; std::string name; };
std::optional<Method> method(const Image& image, std::uint64_t address) {
    if (address > UINT64_MAX - 2 - image.pointer_size) return {};
    auto size = image.word(address, 2), code = image.word(address + 2);
    auto name = short_name(image, address + 2 + image.pointer_size);
    if (!size || !code || !name || *size < 2 + image.pointer_size + 1 + name->size()) return {};
    return Method{*size, *code, address, *name};
}
} // namespace

std::optional<LanguageInfo> collect_delphi(const Image& image, std::vector<std::string>& gaps) {
    if (as_text(image.data).find(std::string_view("\x07TObject", 8)) == std::string_view::npos) return {};
    std::vector<std::pair<std::uint64_t, std::uint64_t>> anchors;
    auto size = image.pointer_size;
    for (const auto& s : image.segments) {
        if (s.file_offset > image.data.size()) continue;
        auto count = std::min<std::uint64_t>(s.file_size, image.data.size() - s.file_offset) / size;
        for (std::uint64_t i = 0; i < count; ++i) {
            auto word = *integer(image.data, s.file_offset + i * size, size);
            auto slot = s.va + i * size;
            for (auto distance : {std::uint64_t(22 * size), std::uint64_t(19 * size), std::uint64_t(size)})
                if (slot <= UINT64_MAX - distance && word == slot + distance) anchors.emplace_back(word, distance);
        }
    }
    std::ranges::sort(anchors);
    std::vector<DelphiClass> classes;
    for (auto [address, distance] : anchors) if (distance != size) {
        auto found = read_class(image, address, distance == 22 * size ? 12 : 9);
        if (found) classes.push_back(*found);
    }
    if (classes.empty()) return {};
    LanguageBuilder builder(Language::Delphi);
    for (const auto& found : classes) {
        std::optional<LanguageBuilder::Module> module;
        std::optional<LanguageBuilder::Type> type;
        if (found.unit) { module = {{ModuleKind::Unit, *found.unit}}; type = {{TypeKind::Type, found.name}}; }
        else gaps.push_back("Some Delphi classes have no readable unit name; their symbols remain unowned.");
        if (auto offset = image.offset(found.address)) builder.add(module, type, Symbol{found.name, {}, SymbolKind::Variable, *offset, image.offset(found.name_address)});
        if (!found.method_table) continue;
        auto count = image.word(found.method_table, 2);
        auto pos = found.method_table + 2;
        bool complete = count.has_value();
        std::vector<Method> methods;
        if (count) for (std::uint64_t i = 0; i < *count; ++i) {
            auto entry = method(image, pos);
            if (!entry || pos > UINT64_MAX - entry->size) { complete = false; break; }
            methods.push_back(*entry); pos += entry->size;
        }
        auto extended = complete && found.extended ? image.word(pos, 2) : std::optional<std::uint64_t>{0};
        if (!extended) complete = false;
        if (extended) for (std::uint64_t i = 0; i < *extended; ++i) {
            auto pointer = image.word(pos + 2 + i * (size + 4));
            auto entry = pointer ? method(image, *pointer) : std::nullopt;
            if (!entry) { complete = false; break; }
            methods.push_back(*entry);
        }
        if (!complete) gaps.push_back("Some Delphi method tables are truncated or have invalid records; only complete methods were retained.");
        std::set<std::uint64_t> seen;
        for (const auto& entry : methods) {
            if (!seen.insert(entry.address).second) continue;
            auto offset = image.offset(entry.address, true);
            if (!offset) { gaps.push_back("Some Delphi method entries have no executable file bytes; those methods were omitted."); continue; }
            builder.add(module, type, Symbol{found.name + "." + entry.name, {}, SymbolKind::Function, *offset, image.offset(entry.declaration)});
        }
    }
    for (auto [address, distance] : anchors) if (distance == size && image.word(address, 1) == 15 && address <= UINT64_MAX - 256 - size - 18) {
        auto name = short_name(image, address + 1);
        if (!name) continue;
        auto unit = short_name(image, address + 2 + name->size() + size + 1 + 16);
        if (unit) builder.add({{ModuleKind::Unit, *unit}}, {{TypeKind::Type, *name}});
        else gaps.push_back("Some Delphi interfaces have no readable unit name; those hierarchy nodes were omitted.");
    }
    return builder.finish();
}
} // namespace symbol_parser::detail
