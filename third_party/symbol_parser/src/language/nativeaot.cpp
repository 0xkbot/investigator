#include "../internal.h"

namespace symbol_parser::detail {
namespace {
struct Metadata {
    Bytes blob;
    bool failed = false;
    std::size_t undecodable = 0, budget = 1'000'000;
    std::map<std::uint64_t, std::pair<std::string, std::string>> types;
    std::vector<std::uint64_t> type_order;
    std::map<std::uint64_t, std::string> strings;
    std::set<std::pair<char, std::uint64_t>> visited;

    std::uint64_t number(std::size_t& pos) {
        if (failed || !fits(blob, pos, 1)) { failed = true; return 0; }
        auto first = *integer(blob, pos, 1);
        for (unsigned width = 0; width < 4; ++width) if (!(first & (std::uint64_t{1} << width))) {
            if (!fits(blob, pos, width + 1)) { failed = true; return 0; }
            auto value = first >> (width + 1);
            for (unsigned i = 0; i < width; ++i) value |= *integer(blob, pos + 1 + i, 1) << (8 * i + 7 - width);
            pos += width + 1;
            return value;
        }
        if ((first & 16) || !fits(blob, pos, 5)) { failed = true; return 0; }
        auto result = *integer(blob, pos + 1, 4);
        pos += 5;
        return result;
    }
    std::uint64_t offset(std::size_t& pos) {
        auto value = number(pos);
        if (value >= blob.size()) failed = true;
        return value;
    }
    void skip(std::size_t& pos, std::uint64_t count) {
        if (count > blob.size()) { failed = true; return; }
        for (std::uint64_t i = 0; i < count && !failed; ++i) number(pos);
    }
    std::vector<std::uint64_t> handles(std::size_t& pos) {
        auto count = number(pos);
        if (pos > blob.size() || count > 1'000'000 || count > blob.size() - pos) { failed = true; return {}; }
        std::vector<std::uint64_t> result;
        for (std::uint64_t i = 0; i < count && !failed; ++i) result.push_back(offset(pos));
        return result;
    }
    std::string text(std::uint64_t offset_value) {
        if (failed || !offset_value) return {};
        if (auto it = strings.find(offset_value); it != strings.end()) return it->second;
        auto pos = static_cast<std::size_t>(offset_value);
        auto size = number(pos);
        if (failed || size > 4096 || !fits(blob, pos, size)) { failed = true; return {}; }
        auto value = utf8(as_text(blob.subspan(pos, static_cast<std::size_t>(size))));
        if (!value) ++undecodable;
        return strings.emplace(offset_value, value.value_or("")).first->second;
    }
    bool enter(char kind, std::uint64_t offset_value, unsigned depth) {
        if (failed || visited.contains({kind, offset_value})) return false;
        if (depth > 256 || !budget || offset_value >= blob.size()) { failed = true; return false; }
        --budget;
        visited.emplace(kind, offset_value);
        return true;
    }
    void type(std::uint64_t at, const std::string& ns, const std::string& enclosing, const std::string& assembly, unsigned depth) {
        if (!enter('t', at, depth)) return;
        auto pos = static_cast<std::size_t>(at);
        skip(pos, 3);
        auto name_offset = offset(pos);
        skip(pos, 3);
        auto nested = handles(pos);
        handles(pos);
        auto name = text(name_offset);
        auto full = name.empty() ? "" : !enclosing.empty() ? enclosing + "+" + name : !ns.empty() ? ns + "." + name : name;
        if (!failed && !full.empty()) {
            if (!types.contains(at)) type_order.push_back(at);
            types[at] = {full, assembly};
        }
        if (!full.empty()) for (auto child : nested) type(child, ns, full, assembly, depth + 1);
    }
    void name_space(std::uint64_t at, const std::string& parent, const std::string& assembly, unsigned depth) {
        if (!enter('n', at, depth)) return;
        auto pos = static_cast<std::size_t>(at);
        skip(pos, 1);
        auto name_offset = offset(pos);
        auto children_types = handles(pos);
        auto forwarders = number(pos);
        skip(pos, forwarders);
        auto children = handles(pos);
        auto name = text(name_offset);
        auto ns = parent.empty() ? name : name.empty() ? parent : parent + "." + name;
        for (auto child : children_types) type(child, ns, "", assembly, depth + 1);
        for (auto child : children) name_space(child, ns, assembly, depth + 1);
    }
    void scope(std::uint64_t at) {
        if (!enter('s', at, 0)) return;
        auto pos = static_cast<std::size_t>(at);
        skip(pos, 1);
        auto name = offset(pos);
        skip(pos, 5);
        auto key_size = number(pos);
        if (!fits(blob, pos, key_size)) { failed = true; return; }
        pos += static_cast<std::size_t>(key_size);
        skip(pos, 1);
        auto root = offset(pos);
        auto assembly = text(name);
        name_space(root, "", assembly, 1);
    }
    void parse() {
        if (integer(blob, 0, 4) != 0xdeaddffd) { failed = true; return; }
        std::size_t pos = 4;
        auto roots = handles(pos);
        for (auto root : roots) scope(root);
    }
};
struct ReadyHeader { std::uint64_t address; std::map<std::uint32_t, Range> sections; std::size_t mapped; };
} // namespace

std::optional<LanguageInfo> collect_nativeaot(const Image& image, std::vector<std::string>& gaps) {
    std::optional<ReadyHeader> best;
    auto data = as_text(image.data);
    for (const auto& segment : image.segments) {
        if (segment.executable || segment.file_offset > image.data.size()) continue;
        auto end = segment.file_offset + std::min<std::uint64_t>(segment.file_size, image.data.size() - segment.file_offset);
        auto pos = data.find(std::string_view("RTR\0", 4), static_cast<std::size_t>(segment.file_offset));
        while (pos != std::string_view::npos && pos < end) {
            auto address = image.address(pos);
            auto raw = address && *address % 8 == 0 ? image.read(*address, 16) : std::nullopt;
            if (raw && integer(*raw, 4, 2).value_or(0) > 0 && integer(*raw, 4, 2).value_or(101) <= 100 && integer(*raw, 14, 1) == 24 && integer(*raw, 15, 1) == 1) {
                auto count = *integer(*raw, 12, 2);
                auto rows = count && count <= 0x50 ? image.read(*address + 16, count * 24) : std::nullopt;
                if (rows) {
                    ReadyHeader candidate{*address, {}, 0};
                    for (std::uint64_t i = 0; i < count; ++i) {
                        auto id = static_cast<std::uint32_t>(*integer(*rows, i * 24, 4));
                        auto low = *integer(*rows, i * 24 + 8, 8), high = *integer(*rows, i * 24 + 16, 8);
                        if (high > low) { candidate.sections.try_emplace(id, low, high); if (image.offset(low)) ++candidate.mapped; }
                    }
                    if (candidate.mapped && (!best || candidate.mapped > best->mapped || (candidate.mapped == best->mapped && candidate.address < best->address))) best = std::move(candidate);
                }
            }
            pos = data.find(std::string_view("RTR\0", 4), pos + 4);
        }
    }
    if (!best) return {};
    LanguageBuilder builder(Language::NativeAot);
    auto identity = [&](std::string message) { gaps.push_back(std::move(message)); return builder.finish({}, false); };
    if (image.pointer_size != 8) return identity("32-bit NativeAOT metadata recovery is unsupported; only language identity was obtained.");
    auto metadata = best->sections.find(313);
    if (metadata == best->sections.end()) metadata = best->sections.find(326);
    if (metadata == best->sections.end()) return identity("NativeAOT EmbeddedMetadata is absent; assemblies, types and methods were not obtained.");
    auto [start, end] = metadata->second;
    auto blob = end - start >= 4 && end - start <= 64 * 1024 * 1024 ? image.read(start, end - start) : std::nullopt;
    if (!blob) return identity("NativeAOT EmbeddedMetadata is outside readable bytes or its supported size; names were not obtained.");
    Metadata reader{*blob, false, 0, 1'000'000, {}, {}, {}, {}};
    reader.parse();
    if (reader.failed) return identity("NativeAOT EmbeddedMetadata records are invalid or exceed traversal bounds; names were not obtained.");
    for (auto offset : reader.type_order) {
        const auto& type = reader.types.at(offset);
        if (!type.second.empty()) builder.add({{ModuleKind::Assembly, type.second}}, {{TypeKind::Type, type.first}});
    }
    if (reader.undecodable) gaps.push_back("Some NativeAOT names are invalid UTF-8; their structures were omitted.");
    auto mapping = best->sections.find(327);
    if (mapping == best->sections.end()) return identity("NativeAOT StackTrace method mapping is absent; methods were not obtained.");
    auto map_data = image.read(mapping->second.first, mapping->second.second - mapping->second.first);
    auto count = map_data ? integer(*map_data, 0, 4) : std::nullopt;
    if (!count || *count > 1'000'000) return identity("NativeAOT StackTrace method mapping is unreadable; methods were not obtained.");
    std::size_t pos = 4;
    std::uint64_t owner = 0, name_offset = 0;
    std::map<std::uint64_t, std::set<std::tuple<std::string, std::uint64_t, std::uint64_t>>> methods;
    for (std::uint64_t i = 0; i < *count; ++i) {
        if (!fits(*map_data, pos, 1)) return identity("NativeAOT StackTrace commands are truncated; methods were not obtained.");
        auto command = *integer(*map_data, pos++, 1);
        if (command & ~std::uint64_t{0x1f}) return identity("NativeAOT StackTrace commands have invalid flags; methods were not obtained.");
        if (command & 1) {
            auto next = integer(*map_data, pos, 4);
            if (!next) return identity("NativeAOT method owner is truncated; methods were not obtained.");
            owner = *next & 0x01ffffff; pos += 4;
        }
        unsigned fields = ((command & 2) ? 1u : 0u) + ((command & 4) ? 1u : 0u) + ((command & 8) ? 2u : 0u);
        Metadata numbers{*map_data, false, 0, 0, {}, {}, {}, {}};
        for (unsigned j = 0; j < fields; ++j) { auto value = numbers.number(pos); if (j == 0 && (command & 2)) name_offset = value; }
        auto relative = integer(*map_data, pos, 4);
        if (numbers.failed || !relative) return identity("NativeAOT method integers or rel32 are truncated; methods were not obtained.");
        auto delta = static_cast<std::int32_t>(*relative);
        auto origin = mapping->second.first + pos;
        pos += 4;
        if ((delta < 0 && origin < std::uint64_t(-std::int64_t(delta))) || (delta >= 0 && origin > UINT64_MAX - static_cast<std::uint32_t>(delta))) { gaps.push_back("Some NativeAOT method addresses overflow; those methods were omitted."); continue; }
        auto target = delta < 0 ? origin - std::uint64_t(-std::int64_t(delta)) : origin + static_cast<std::uint32_t>(delta);
        auto name = reader.text(name_offset);
        if (reader.failed) return identity("NativeAOT method name references are invalid; methods were not obtained.");
        auto offset = image.offset(target, true);
        if (!reader.types.contains(owner) || name.empty() || !offset) { gaps.push_back("Some NativeAOT methods lack a reliable name, type or executable location; those methods were omitted."); continue; }
        methods[target].emplace(name, owner, *offset);
    }
    for (const auto& [target, candidates] : methods) {
        (void)target;
        if (candidates.size() != 1) { gaps.push_back("Some NativeAOT entries are shared by folded methods; ambiguous methods were omitted."); continue; }
        const auto& [name, type_offset, offset] = *candidates.begin();
        const auto& [type, assembly] = reader.types[type_offset];
        builder.add(assembly.empty() ? std::nullopt : std::optional(LanguageBuilder::Module{ModuleKind::Assembly, assembly}),
                    assembly.empty() ? std::nullopt : std::optional(LanguageBuilder::Type{TypeKind::Type, type}),
                    Symbol{name, {}, SymbolKind::Function, offset, {}});
    }
    return builder.finish();
}
} // namespace symbol_parser::detail
