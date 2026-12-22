#include "internal.h"

namespace symbol_parser {
namespace {
using namespace detail;

struct PeReader {
    struct Section { Segment mapped; std::uint64_t declared_offset; std::uint64_t declared_rva; };
    Bytes data;
    Image image;
    std::vector<Section> sections;
    std::array<Range, 16> directories{};
    std::uint64_t image_size = 0, headers = 0;
    std::vector<std::string>& gaps;

    std::optional<Range> map(std::uint64_t rva) const {
        if (rva >= image_size) return {};
        if (rva < headers) return Range{rva, headers};
        for (std::size_t i = 0; i < sections.size(); ++i) {
            const auto& s = sections[i].mapped;
            auto size = fits(data, s.file_offset, s.raw_size) ? std::max(s.raw_size, s.virtual_size) : s.virtual_size;
            if (i + 1 < sections.size() && sections[i + 1].declared_rva > sections[i].declared_rva)
                size = std::min(size, sections[i + 1].declared_rva - s.rva);
            if (rva < s.rva || rva - s.rva >= size || s.file_offset > data.size()) continue;
            auto delta = rva - s.rva;
            auto available = std::min<std::uint64_t>(s.raw_size, data.size() - s.file_offset);
            if (delta >= available) return {};
            return Range{s.file_offset + delta, s.file_offset + available};
        }
        return {};
    }
    std::optional<Bytes> read(std::uint64_t rva, std::uint64_t size) const {
        auto m = map(rva);
        if (!m || size > m->second - m->first) return {};
        return data.subspan(static_cast<std::size_t>(m->first), static_cast<std::size_t>(size));
    }
    std::optional<std::uint64_t> word(std::uint64_t rva, unsigned size) const {
        auto raw = read(rva, size);
        return raw ? integer(*raw, 0, size) : std::nullopt;
    }
    std::optional<std::string> text(std::uint64_t rva) const {
        auto m = map(rva);
        auto raw = m ? c_string(data, m->first, m->second) : std::nullopt;
        return raw ? std::optional(latin1(*raw)) : std::nullopt;
    }
    void imports(std::vector<ImportModule>& output, unsigned directory, std::vector<Range>& excluded) {
        auto [rva, size] = directories[directory];
        if (!rva) return;
        bool delayed = directory == 13;
        unsigned row = delayed ? 32 : 20;
        bool terminated = false;
        for (std::uint64_t index = 0; index < size / row; ++index) {
            auto pos = rva + index * row;
            auto raw = read(pos, row);
            if (!raw) { gaps.push_back("Import descriptors are truncated; remaining modules were not obtained."); return; }
            if (std::ranges::all_of(*raw, [](auto b) { return b == std::byte{0}; })) { terminated = true; break; }
            auto name = *integer(*raw, delayed ? 4 : 12, 4);
            auto table = *integer(*raw, 0, 4);
            if (delayed) {
                table = *integer(*raw, 16, 4);
                if (!(*integer(*raw, 0, 4) & 1)) {
                    if (name < image.base || (table && table < image.base)) { gaps.push_back("A delay import uses unmappable VA fields; that module was omitted."); continue; }
                    name -= image.base;
                    if (table) table -= image.base;
                }
            } else if (!table) table = *integer(*raw, 16, 4);
            auto module_name = text(name);
            if (!module_name) { gaps.push_back("An import module name is unreadable; that descriptor was omitted."); continue; }
            ImportModule module{*module_name, delayed ? ImportSource::Delay : ImportSource::Normal, map(pos)->first, map(name)->first, {}};
            auto raw_name = c_string(data, map(name)->first, map(name)->second);
            excluded.emplace_back(module.name_file_offset, module.name_file_offset + raw_name->size() + 1);
            if (!table) gaps.push_back("An import lookup table is absent; its module's symbols were not obtained.");
            else {
                module.symbols.emplace();
                for (std::uint64_t i = 0;; ++i) {
                    auto thunk = table + i * image.pointer_size;
                    auto value = word(thunk, image.pointer_size);
                    if (!value) { gaps.push_back("An import lookup table is not terminated in readable bytes; only complete symbols were retained."); break; }
                    if (!*value) break;
                    ImportSymbol symbol{{}, map(thunk)->first};
                    if (*value & (std::uint64_t{1} << (8 * image.pointer_size - 1))) symbol.identity = static_cast<std::uint16_t>(*value & 0xffff);
                    else {
                        auto target = *value & 0x7fffffff;
                        auto hint = word(target, 2);
                        auto named = hint ? text(target + 2) : std::nullopt;
                        if (!named) { gaps.push_back("An import Hint/Name entry is unreadable; that symbol was omitted."); continue; }
                        symbol.identity = NamedImport{*named, static_cast<std::uint16_t>(*hint), map(target)->first};
                        auto raw_text = c_string(data, map(target + 2)->first, map(target + 2)->second);
                        excluded.emplace_back(map(target)->first, map(target)->first + 2 + raw_text->size() + 1);
                    }
                    module.symbols->push_back(std::move(symbol));
                }
            }
            output.push_back(std::move(module));
        }
        if (!terminated) gaps.push_back("Import descriptors have no terminator within the declared directory; only readable descriptors were retained.");
    }
};

} // namespace

ParseResult<PeFile> parse_pe(std::span<const std::byte> bytes, bool collect_text) {
    using namespace detail;
    ParseResult<PeFile> result;
    auto fail = [&result](std::string reason) { result.gaps.push_back(std::move(reason)); return result; };
    if (integer(bytes, 0, 2) != 0x5a4d) return fail("The input has no readable DOS signature; PE facts were not obtained.");
    auto nt = integer(bytes, 0x3c, 4);
    if (!nt || integer(bytes, *nt, 4) != 0x4550 || !fits(bytes, *nt, 24)) return fail("The PE signature or COFF header is unreadable.");
    auto optional = *nt + 24;
    auto optional_size = *integer(bytes, *nt + 20, 2);
    auto magic = integer(bytes, optional, 2);
    bool wide = magic == 0x20b;
    if ((magic != 0x10b && !wide) || optional_size < (wide ? 112u : 96u) || !fits(bytes, optional, optional_size))
        return fail("The PE optional header is truncated or unsupported; PE facts were not obtained.");
    PeFile file{};
    file.machine = static_cast<std::uint16_t>(*integer(bytes, *nt + 4, 2));
    file.pointer_size = wide ? 8 : 4;
    file.image_base = *integer(bytes, optional + (wide ? 24 : 28), wide ? 8 : 4);
    PeReader pe{bytes, {}, {}, {}, *integer(bytes, optional + 56, 4), std::min<std::uint64_t>(*integer(bytes, optional + 60, 4), bytes.size()), result.gaps};
    pe.image.data = bytes;
    pe.image.base = file.image_base;
    pe.image.pointer_size = file.pointer_size;
    auto directory_start = optional + (wide ? 112 : 96);
    auto directory_count = *integer(bytes, optional + (wide ? 108 : 92), 4);
    auto available_directories = (optional_size - (wide ? 112 : 96)) / 8;
    for (std::size_t i = 0; i < std::min<std::uint64_t>({16, directory_count, available_directories}); ++i)
        pe.directories[i] = {*integer(bytes, directory_start + i * 8, 4), *integer(bytes, directory_start + i * 8 + 4, 4)};
    if (directory_count > available_directories) result.gaps.push_back("The declared data directory array is truncated; unavailable directories were not checked.");
    auto section_count = *integer(bytes, *nt + 6, 2);
    auto section_start = optional + optional_size;
    auto symbol_table = *integer(bytes, *nt + 12, 4), symbol_count = *integer(bytes, *nt + 16, 4);
    auto string_table = symbol_table + symbol_count * 18;
    auto string_size = symbol_table ? integer(bytes, string_table, 4) : std::nullopt;
    bool strings_readable = string_size && *string_size >= 4 && fits(bytes, string_table, *string_size);
    auto section_alignment = *integer(bytes, optional + 32, 4), file_alignment = *integer(bytes, optional + 36, 4);
    auto alignment = section_alignment < 0x1000 ? file_alignment : section_alignment;
    std::uint64_t image_end = *integer(bytes, optional + 60, 4);
    for (std::uint64_t i = 0; i < section_count; ++i) {
        auto pos = section_start + i * 40;
        if (!fits(bytes, pos, 40)) { result.gaps.push_back("The section table is truncated; remaining sections, language detection and overlay coverage are limited."); break; }
        std::string_view name = as_text(bytes.subspan(static_cast<std::size_t>(pos), 8));
        while (!name.empty() && name.back() == '\0') name.remove_suffix(1);
        std::string section_name = latin1(name);
        if (name.starts_with('/') && strings_readable) {
            std::uint64_t index = 0;
            auto parsed = std::from_chars(name.data() + 1, name.data() + name.size(), index);
            if (parsed.ec == std::errc{} && parsed.ptr == name.data() + name.size() && index < *string_size) {
                auto long_name = c_string(bytes, string_table + index, string_table + *string_size);
                if (long_name && !long_name->empty()) section_name = latin1(*long_name);
            }
        }
        auto rva = *integer(bytes, pos + 12, 4), raw = *integer(bytes, pos + 20, 4);
        auto virtual_size = *integer(bytes, pos + 8, 4), raw_size = *integer(bytes, pos + 16, 4);
        auto mapped_rva = alignment ? rva - rva % alignment : rva;
        auto mapped_raw = section_alignment < 0x1000 && rva == raw ? raw : raw & ~std::uint64_t{0x1ff};
        if (mapped_rva > UINT64_MAX - file.image_base) { result.gaps.push_back("A section VA overflows the address space; language detection for that section was omitted."); continue; }
        Segment segment{section_name, file.image_base + mapped_rva, mapped_rva, virtual_size, mapped_raw,
                        std::min(raw_size, virtual_size ? virtual_size : raw_size), raw_size,
                        bool(*integer(bytes, pos + 36, 4) & 0x20000020)};
        pe.sections.push_back({segment, raw, rva});
        if (segment.file_size) pe.image.segments.push_back(segment);
        if (raw_size) image_end = std::max(image_end, raw + raw_size);
    }
    std::stable_sort(pe.sections.begin(), pe.sections.end(), [](const auto& a, const auto& b) { return a.declared_rva < b.declared_rva; });
    std::stable_sort(pe.image.segments.begin(), pe.image.segments.end(), [](const auto& a, const auto& b) { return a.va < b.va; });
    file.entry_points.emplace();
    auto entry = *integer(bytes, optional + 16, 4);
    if (entry) {
        auto mapped = pe.map(entry);
        file.entry_points->push_back({EntrySource::PeEntry, entry, mapped ? std::optional(mapped->first) : std::nullopt});
        if (entry <= UINT64_MAX - file.image_base) pe.image.entries.push_back(file.image_base + entry);
    }
    if (auto tls = pe.directories[9].first) {
        auto callbacks = pe.word(tls + (wide ? 24 : 12), file.pointer_size);
        if (!callbacks) result.gaps.push_back("The TLS callback pointer is unreadable; TLS entry points were not obtained.");
        else if (*callbacks) {
            if (*callbacks < file.image_base) result.gaps.push_back("The TLS callback array VA is below the image base; callbacks were not obtained.");
            else for (std::uint64_t i = 0;; ++i) {
                auto value = pe.word(*callbacks - file.image_base + i * file.pointer_size, file.pointer_size);
                if (!value) { result.gaps.push_back("The TLS callback array is truncated; only complete entry points were retained."); break; }
                if (!*value) break;
                auto mapped = *value >= file.image_base ? pe.map(*value - file.image_base) : std::nullopt;
                file.entry_points->push_back({EntrySource::TlsCallback, *value, mapped ? std::optional(mapped->first) : std::nullopt});
            }
        }
    }
    file.imports.emplace();
    std::vector<Range> excluded;
    pe.imports(*file.imports, 1, excluded);
    pe.imports(*file.imports, 13, excluded);
    file.exports.emplace();
    if (auto directory = pe.directories[0]; directory.first) {
        auto header = pe.read(directory.first, 40);
        if (!header) { file.exports.reset(); result.gaps.push_back("The export directory header is unreadable; exports were not obtained."); }
        else {
            auto base = *integer(*header, 16, 4), count = *integer(*header, 20, 4), name_count = *integer(*header, 24, 4);
            auto addresses = *integer(*header, 28, 4), names = *integer(*header, 32, 4), ordinals = *integer(*header, 36, 4);
            std::map<std::uint64_t, std::vector<std::string>> aliases;
            for (std::uint64_t i = 0; i < name_count; ++i) {
                auto rva = pe.word(names + i * 4, 4), index = pe.word(ordinals + i * 2, 2);
                if (!rva || !index) { result.gaps.push_back("Export names or ordinal indices are truncated; only complete aliases were retained."); break; }
                auto name = pe.text(*rva);
                if (!name) { result.gaps.push_back("An export name is unreadable; that alias was omitted."); continue; }
                if (*index < count) aliases[*index].push_back(*name);
                else result.gaps.push_back("An export name refers outside the address table; that alias was omitted.");
            }
            for (std::uint64_t i = 0; i < count; ++i) {
                auto slot = addresses + i * 4;
                auto rva = pe.word(slot, 4);
                if (!rva) { result.gaps.push_back("The export address table is truncated; remaining exports were not obtained."); break; }
                if (!*rva) continue;
                if (base + i > UINT32_MAX) { result.gaps.push_back("An export ordinal overflows its format; that export was omitted."); continue; }
                auto mapped = pe.map(*rva);
                Export item{static_cast<std::uint32_t>(base + i), aliases[i], pe.map(slot)->first,
                            LocalExport{static_cast<std::uint32_t>(*rva), mapped ? std::optional(mapped->first) : std::nullopt}};
                if (*rva >= directory.first && *rva - directory.first < directory.second) {
                    auto target = pe.text(*rva);
                    if (!target) { result.gaps.push_back("An export forwarder target is unreadable; that export was omitted."); continue; }
                    item.target = ForwardedExport{*target};
                } else if (mapped) {
                    for (const auto& name : item.names) pe.image.symbols.push_back({name, mapped->first, {}, {}});
                }
                file.exports->push_back(std::move(item));
            }
        }
    }
    // COFF precedes exports in the language collectors' authoritative input order.
    std::vector<FormatSymbol> coff;
    if (symbol_table && symbol_count) {
        if (!fits(bytes, symbol_table, symbol_count * 18)) result.gaps.push_back("The COFF symbol table is truncated; COFF language symbols were not obtained.");
        else for (std::uint64_t i = 0; i < symbol_count;) {
            auto pos = symbol_table + i * 18;
            auto aux = *integer(bytes, pos + 17, 1);
            if (aux >= symbol_count - i) { result.gaps.push_back("A COFF auxiliary record count exceeds the table; its trailing symbol was omitted."); break; }
            i += 1 + aux;
            auto section = static_cast<std::int16_t>(*integer(bytes, pos + 12, 2));
            // Section numbers refer to declaration order, not the RVA-sorted mapping.
            if (section < 1 || static_cast<std::uint64_t>(section) > section_count) continue;
            auto declared = section_start + static_cast<std::uint64_t>(section - 1) * 40;
            if (!fits(bytes, declared, 40)) continue;
            auto raw_size = *integer(bytes, declared + 16, 4), raw = *integer(bytes, declared + 20, 4);
            auto rva = *integer(bytes, declared + 12, 4);
            auto mapped_raw = section_alignment < 0x1000 && rva == raw ? raw : raw & ~std::uint64_t{0x1ff};
            auto value = *integer(bytes, pos + 8, 4), type = *integer(bytes, pos + 14, 2), storage = *integer(bytes, pos + 16, 1);
            bool executable = bool(*integer(bytes, declared + 36, 4) & 0x20000020);
            std::optional<SymbolKind> kind;
            if ((storage == 2 || storage == 3) && type >> 4 == 2) { if (executable) kind = SymbolKind::Function; }
            else if (storage == 2 && !executable) kind = SymbolKind::Variable;
            if (!kind || value >= raw_size || !fits(bytes, mapped_raw + value, 1)) continue;
            std::optional<std::string_view> name;
            if (*integer(bytes, pos, 4) == 0) {
                auto index = *integer(bytes, pos + 4, 4);
                if (strings_readable && index >= 4 && index < *string_size) name = c_string(bytes, string_table + index, string_table + *string_size);
            } else {
                auto text = as_text(bytes.subspan(static_cast<std::size_t>(pos), 8));
                while (!text.empty() && text.back() == '\0') text.remove_suffix(1);
                name = text;
            }
            if (name && !name->empty()) coff.push_back({latin1(*name), mapped_raw + value, kind, pos});
            else result.gaps.push_back("A COFF symbol name is unreadable; that symbol was omitted.");
        }
    }
    coff.insert(coff.end(), std::make_move_iterator(pe.image.symbols.begin()), std::make_move_iterator(pe.image.symbols.end()));
    pe.image.symbols = std::move(coff);
    read_dwarf(pe.image, result.gaps);
    auto add = [&file](std::optional<LanguageInfo> info) { if (info) file.languages.push_back(std::move(*info)); };
    add(collect_go(pe.image, result.gaps, excluded));
    add(collect_rust(pe.image, result.gaps));
    add(collect_delphi(pe.image, result.gaps));
    add(collect_vb6(pe.image, result.gaps));
    add(collect_nativeaot(pe.image, result.gaps));
    std::set<std::uint64_t> claimed;
    for (const auto& info : file.languages) if (info.symbols) for (const auto& symbol : *info.symbols) claimed.insert(symbol.file_offset);
    add(collect_cpp(pe.image, claimed, result.gaps));
    if (auto cli = pe.directories[14]; cli.first) {
        file.managed.emplace();
        auto header = cli.second >= 24 ? pe.read(cli.first, 24) : std::nullopt;
        if (!header || *integer(*header, 0, 4) < 24) result.gaps.push_back("The CLI header is truncated; managed metadata was not obtained.");
        else {
            auto flags = static_cast<std::uint32_t>(*integer(*header, 16, 4));
            auto entry_token = static_cast<std::uint32_t>(*integer(*header, 20, 4));
            file.managed->flags = flags;
            auto metadata = pe.read(*integer(*header, 8, 4), *integer(*header, 12, 4));
            if (metadata) file.managed = collect_managed(*metadata, flags, entry_token, collect_text, result.gaps);
            else result.gaps.push_back("The CLI metadata range is unreadable; managed preview facts were not obtained.");
        }
    }
    if (collect_text && !file.managed) {
        std::vector<Range> ranges;
        auto resource = pe.directories[2].first;
        for (const auto& section : pe.sections) {
            const auto& s = section.mapped;
            if (!s.raw_size || s.name.starts_with(".debug_")) continue;
            if (resource >= s.rva && resource && resource - s.rva < std::max(s.raw_size, s.virtual_size)) continue;
            if (!fits(bytes, section.declared_offset, s.raw_size)) result.gaps.push_back("A section's file bytes are truncated; its strings were scanned only where readable.");
            if (section.declared_offset < bytes.size()) ranges.emplace_back(section.declared_offset, std::min<std::uint64_t>(bytes.size(), section.declared_offset + s.raw_size));
        }
        if (pe.sections.size() == section_count) {
            if (image_end < bytes.size()) ranges.emplace_back(image_end, bytes.size());
            auto cert = pe.directories[4];
            if (cert.first && cert.second) excluded.emplace_back(cert.first, cert.first + ((cert.second + 7) & ~std::uint64_t{7}));
        } else result.gaps.push_back("The image end cannot be confirmed; overlay strings were not scanned.");
        if (strings_readable) excluded.emplace_back(symbol_table, string_table + *string_size);
        file.strings = collect_strings(bytes, subtract_ranges(std::move(ranges), excluded));
    }
    // Repeated corrupt entries share one coverage explanation rather than flooding the caller.
    Names seen;
    std::erase_if(result.gaps, [&seen](const auto& message) { return !seen.insert(message).second; });
    result.data = std::move(file);
    return result;
}
} // namespace symbol_parser
