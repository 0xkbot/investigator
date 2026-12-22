#include "../internal.h"

namespace symbol_parser::detail {
std::optional<LanguageInfo> collect_vb6(const Image& image, std::vector<std::string>& gaps) {
    std::optional<std::uint64_t> address;
    for (auto entry : image.entries) {
        auto code = image.read(entry, 6);
        if (!code || integer(*code, 0, 1) != 0x68 || integer(*code, 5, 1) != 0xe8) continue;
        auto target = *integer(*code, 1, 4);
        auto raw = image.read(target, 0x68);
        if (raw && as_text(*raw).starts_with("VB5!")) { address = target; break; }
    }
    if (!address) {
        auto data = as_text(image.data);
        for (auto pos = data.find("VB5!"); pos != std::string_view::npos; pos = data.find("VB5!", pos + 1)) {
            auto candidate = image.address(pos);
            auto raw = candidate ? image.read(*candidate, 0x68) : std::nullopt;
            if (raw && image.read(*integer(*raw, 0x30, 4), 0x24 + 528)) { address = candidate; break; }
        }
    }
    if (!address) return {};
    LanguageBuilder builder(Language::Vb6);
    auto identity = [&](std::string message, std::optional<std::vector<std::string>> paths = {}) {
        gaps.push_back(std::move(message)); return builder.finish(std::move(paths), false);
    };
    auto header = image.read(*address, 0x68);
    auto project = image.read(*integer(*header, 0x30, 4), 0x24 + 528);
    if (!project) return identity("VB6 ProjectInfo is unreadable; objects and procedures were not obtained.");
    std::optional<std::vector<std::string>> paths;
    auto path_buffer = project->subspan(0x24);
    for (std::size_t pos = 0; pos + 1 < path_buffer.size(); pos += 2) if (integer(path_buffer, pos, 2) == 0) {
        auto path = utf16(path_buffer.first(pos));
        if (path) {
            auto cps = codepoints(*path);
            if (std::ranges::all_of(*cps, [](auto cp) { auto cat = utf8proc_category(cp.first); return cat != UTF8PROC_CATEGORY_CC && cat != UTF8PROC_CATEGORY_CF && is_printable(cp.first); })) {
                paths.emplace(); if (!path->empty()) paths->push_back(*path);
            }
        }
        break;
    }
    if (!paths) gaps.push_back("The VB6 project source path is not strictly decodable or printable; that path was not obtained.");
    auto objects = image.read(*integer(*project, 4, 4), 0x44);
    if (!objects) return identity("VB6 ObjectTable is unreadable; objects and procedures were not obtained.", std::move(paths));
    bool native = *integer(*project, 0x20, 4) != 0;
    auto project_name = image.text(*integer(*objects, 0x40, 4), 260);
    std::optional<LanguageBuilder::Module> module;
    if (project_name && !project_name->empty()) module = {{ModuleKind::Project, latin1(*project_name)}};
    else gaps.push_back("The VB6 project name is unreadable; object hierarchy could not be assigned to a project.");
    auto count = *integer(*objects, 0x2a, 2), array = *integer(*objects, 0x30, 4);
    std::set<std::uint64_t> seen;
    for (std::uint64_t index = 0; index < count; ++index) {
        auto descriptor = image.read(array + index * 0x30, 0x30);
        if (!descriptor) { gaps.push_back("The VB6 object table is truncated; remaining objects were not obtained."); break; }
        auto object_name = image.text(*integer(*descriptor, 0x18, 4), 260);
        if (!object_name || object_name->empty()) { gaps.push_back("Some VB6 object names are unreadable; those objects and procedures were omitted."); continue; }
        std::optional<LanguageBuilder::Type> type;
        if (module) type = {{TypeKind::ObjectModule, latin1(*object_name)}};
        builder.add(module, type);
        auto names = *integer(*descriptor, 0x1c, 4), name_array = *integer(*descriptor, 0x20, 4);
        auto info = image.read(*integer(*descriptor, 0, 4), 0x28);
        auto methods = info ? *integer(*info, 0x20, 2) : 0;
        if (!native) { if (names || methods) gaps.push_back("VB6 objects use p-code; procedure bodies were not located and no native functions were delivered."); continue; }
        if (!info || names != methods) { gaps.push_back("Some VB6 procedure name and address tables are missing or disagree; those procedures were not paired."); continue; }
        auto method_array = *integer(*info, 0x24, 4);
        for (std::uint64_t i = 0; i < methods; ++i) {
            auto name_pointer = image.word(name_array + i * 4, 4), entry = image.word(method_array + i * 4, 4);
            auto name = name_pointer && *name_pointer ? image.text(*name_pointer, 260) : std::nullopt;
            auto offset = entry && *entry ? image.offset(*entry, true) : std::nullopt;
            if (!name || name->empty() || !offset) { gaps.push_back("Some VB6 procedures lack a readable name or executable file entry; those procedures were omitted."); continue; }
            builder.add(module, type, Symbol{latin1(*name), {}, SymbolKind::Function, *offset, {}});
            seen.insert(*offset);
        }
    }
    auto main = *integer(*header, 0x2c, 4);
    auto main_offset = native && main ? image.offset(main, true) : std::nullopt;
    if (main_offset && !seen.contains(*main_offset)) builder.add(module, {}, Symbol{"Main", {}, SymbolKind::Function, *main_offset, {}});
    return builder.finish(std::move(paths));
}
} // namespace symbol_parser::detail
