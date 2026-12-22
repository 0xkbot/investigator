#include "../internal.h"

namespace symbol_parser::detail {
namespace {
// Only compilation-unit attributes are consumed; no DIE tree, line program or expressions.
struct DwarfValue { std::optional<std::uint64_t> number; std::optional<std::string> text; bool string_index = false; };
struct DwarfReader {
    Bytes info, abbrev, strings, line_strings, offsets;
    std::size_t cursor = 0, end = 0;
    unsigned offset_size = 4, address_size = 4, version = 0;
    bool failed = false;
    std::optional<std::uint64_t> fixed(unsigned n) {
        if (cursor > end || n > end - cursor) { failed = true; return {}; }
        auto value = integer(info, cursor, n);
        if (!value) failed = true;
        else cursor += n;
        return value;
    }
    std::optional<std::uint64_t> variable() {
        auto value = uleb(info.first(end), cursor);
        if (!value) failed = true;
        return value;
    }
    bool skip(std::uint64_t n) {
        if (cursor > end || n > end - cursor) { failed = true; return false; }
        cursor += static_cast<std::size_t>(n);
        return true;
    }
    DwarfValue value(std::uint64_t form, std::optional<std::uint64_t> implicit = {}, unsigned depth = 0) {
        DwarfValue out;
        if (failed || depth > 8) { failed = true; return out; }
        unsigned width = 0;
        switch (form) {
        case 0x01: width = address_size; break;
        case 0x05: case 0x12: width = 2; break;
        case 0x06: case 0x13: case 0x1c: width = 4; break;
        case 0x07: case 0x14: case 0x20: case 0x24: width = 8; break;
        case 0x0b: case 0x0c: case 0x11: width = 1; break;
        case 0x0e: case 0x17: case 0x1d: case 0x1f: case 0x1f20: case 0x1f21: width = offset_size; break;
        case 0x10: width = version == 2 ? address_size : offset_size; break;
        case 0x25: case 0x29: width = 1; break;
        case 0x26: case 0x2a: width = 2; break;
        case 0x27: case 0x2b: width = 3; break;
        case 0x28: case 0x2c: width = 4; break;
        case 0x08: {
            auto raw = c_string(info, cursor, end);
            if (!raw) failed = true;
            else { out.text = utf8(*raw); cursor += raw->size() + 1; }
            return out;
        }
        case 0x03: case 0x04: case 0x09: case 0x0a: case 0x18: {
            auto count = form == 0x03 ? fixed(2) : form == 0x04 ? fixed(4) : form == 0x0a ? fixed(1) : variable();
            if (count) skip(*count);
            return out;
        }
        case 0x0d: case 0x0f: case 0x15: case 0x1a: case 0x1b: case 0x22: case 0x23: case 0x1f01: case 0x1f02:
            out.number = variable();
            out.string_index = form == 0x1a || form == 0x1f02;
            return out;
        case 0x16: { auto indirect = variable(); return indirect ? value(*indirect, {}, depth + 1) : out; }
        case 0x19: out.number = 1; return out;
        case 0x1e: skip(16); return out;
        case 0x21: out.number = implicit; return out;
        default: failed = true; return out;
        }
        out.number = fixed(width);
        out.string_index = form >= 0x25 && form <= 0x28;
        if (out.number && (form == 0x0e || form == 0x1f)) {
            auto source = form == 0x0e ? strings : line_strings;
            auto raw = c_string(source, *out.number, source.size());
            if (raw) out.text = utf8(*raw); else failed = true;
        }
        // Supplementary strings need another input and cannot be resolved from this file.
        if (form == 0x1d || form == 0x1f21) failed = true;
        return out;
    }
};
} // namespace

void read_dwarf(Image& image, std::vector<std::string>& gaps) {
    auto section = [&](std::string_view name) -> Bytes {
        for (const auto& s : image.segments) if (s.name == name && s.file_offset < image.data.size())
            return image.data.subspan(static_cast<std::size_t>(s.file_offset), static_cast<std::size_t>(std::min<std::uint64_t>(s.file_size, image.data.size() - s.file_offset)));
        return {};
    };
    DwarfReader reader{section(".debug_info"), section(".debug_abbrev"), section(".debug_str"), section(".debug_line_str"), section(".debug_str_offsets")};
    if (reader.info.empty()) return;
    auto partial = [&] { gaps.push_back("DWARF compilation units are truncated, unsupported or unreadable; only complete language and source-path pairs were retained."); };
    while (reader.cursor < reader.info.size()) {
        reader.end = reader.info.size();
        reader.failed = false;
        auto length = reader.fixed(4);
        if (!length) { partial(); break; }
        reader.offset_size = 4;
        if (*length == 0xffffffff) { length = reader.fixed(8); reader.offset_size = 8; }
        if (!length || *length > reader.info.size() - reader.cursor || *length < 7) { partial(); break; }
        reader.end = reader.cursor + static_cast<std::size_t>(*length);
        auto version = reader.fixed(2);
        if (!version || *version < 2 || *version > 5) { partial(); reader.cursor = reader.end; continue; }
        reader.version = static_cast<unsigned>(*version);
        std::optional<std::uint64_t> abbrev_offset;
        if (*version == 5) {
            auto unit_type = reader.fixed(1), address = reader.fixed(1);
            abbrev_offset = reader.fixed(reader.offset_size);
            if (!unit_type || !address || (*unit_type != 1 && *unit_type != 3)) { partial(); reader.cursor = reader.end; continue; }
            reader.address_size = static_cast<unsigned>(*address);
            if (*unit_type == 3) reader.skip(8);
        } else {
            abbrev_offset = reader.fixed(reader.offset_size);
            auto address = reader.fixed(1);
            reader.address_size = static_cast<unsigned>(address.value_or(0));
        }
        auto code = reader.variable();
        if (!abbrev_offset || !code || !*code || (reader.address_size != 4 && reader.address_size != 8) || *abbrev_offset >= reader.abbrev.size()) { partial(); reader.cursor = reader.end; continue; }
        std::size_t p = static_cast<std::size_t>(*abbrev_offset);
        std::vector<std::tuple<std::uint64_t, std::uint64_t, std::optional<std::uint64_t>>> attributes;
        bool found = false, broken = false;
        while (p < reader.abbrev.size()) {
            auto abbrev_code = uleb(reader.abbrev, p), tag = uleb(reader.abbrev, p);
            if (!abbrev_code || !*abbrev_code || !tag || !fits(reader.abbrev, p, 1)) { broken = true; break; }
            ++p; // children
            std::vector<decltype(attributes)::value_type> current;
            while (p < reader.abbrev.size()) {
                auto name = uleb(reader.abbrev, p), form = uleb(reader.abbrev, p);
                if (!name || !form) { broken = true; break; }
                if (!*name && !*form) break;
                std::optional<std::uint64_t> implicit;
                if (*form == 0x21) { implicit = uleb(reader.abbrev, p); if (!implicit) { broken = true; break; } }
                current.emplace_back(*name, *form, implicit);
            }
            if (broken) break;
            if (*abbrev_code == *code) { attributes = std::move(current); found = *tag == 0x11; break; }
        }
        if (!found || broken) { partial(); reader.cursor = reader.end; continue; }
        std::optional<std::uint64_t> language, string_base;
        DwarfValue name;
        for (const auto& [attribute, form, implicit] : attributes) {
            auto value = reader.value(form, implicit);
            if (attribute == 0x13) language = value.number;
            if (attribute == 0x03) name = std::move(value);
            if (attribute == 0x72) string_base = value.number;
            if (reader.failed) break;
        }
        if (name.string_index && name.number) {
            auto base = string_base.value_or(0);
            if (base > reader.offsets.size() || *name.number > (reader.offsets.size() - base) / reader.offset_size) reader.failed = true;
            else {
                auto offset = integer(reader.offsets, base + *name.number * reader.offset_size, reader.offset_size);
                auto raw = offset ? c_string(reader.strings, *offset, reader.strings.size()) : std::nullopt;
                if (raw) name.text = utf8(*raw); else reader.failed = true;
            }
        }
        if (!reader.failed && language && name.text) image.compile_units.emplace_back(*language, *name.text);
        else if (reader.failed || (language && !name.text)) partial();
        reader.cursor = reader.end;
    }
}
} // namespace symbol_parser::detail
