#include <windows.h>

#include "render.h"
#include <symbol_parser/denoising.h>

#include <algorithm>
#include <format>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <utility>
#include <vector>

namespace preview {
namespace {
using namespace symbol_parser;
constexpr std::size_t kKiB = 1024;

std::string escaped(std::string_view value) {
    std::string result;
    for (std::size_t i = 0; i < value.size(); ++i) {
        const auto ch = value[i];
        const auto byte = static_cast<unsigned char>(ch);
        if (byte == 0xc2 && i + 1 < value.size()) {
            const auto next = static_cast<unsigned char>(value[i + 1]);
            if (next >= 0x80 && next <= 0x9f) { result += std::format("\\u{:04x}", next); ++i; continue; }
        }
        if (byte == 0xe2 && i + 2 < value.size() && static_cast<unsigned char>(value[i + 1]) == 0x80) {
            const auto next = static_cast<unsigned char>(value[i + 2]);
            if (next == 0xa8 || next == 0xa9) { result += next == 0xa8 ? "\\u2028" : "\\u2029"; i += 2; continue; }
        }
        switch (ch) {
        case '\\': result += "\\\\"; break;
        case '\n': result += "\\n"; break;
        case '\t': result += "\\t"; break;
        case '\r': result += "\\r"; break;
        case '"': result += "\\\""; break;
        default:
            if (byte < 32 || byte == 127) result += std::format("\\x{:02x}", byte);
            else result += ch;
        }
    }
    return result;
}

std::string path_utf8(std::wstring_view value) {
    std::wstring cleaned;
    for (std::size_t i = 0; i < value.size(); ++i) {
        const auto ch = value[i];
        if (ch >= 0xd800 && ch <= 0xdbff && i + 1 < value.size() && value[i + 1] >= 0xdc00 && value[i + 1] <= 0xdfff) {
            cleaned += ch; cleaned += value[++i];
        } else if (ch >= 0xd800 && ch <= 0xdfff) cleaned += std::format(L"\\u{:04x}", static_cast<unsigned>(ch));
        else cleaned += ch;
    }
    value = cleaned;
    if (value.empty()) return {};
    const auto length = static_cast<int>(value.size());
    const auto size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), length, nullptr, 0, nullptr, nullptr);
    if (!size) throw std::runtime_error("UTF-16 text could not be converted to UTF-8");
    std::string out(static_cast<std::size_t>(size), '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), length, out.data(), size, nullptr, nullptr))
        throw std::runtime_error("UTF-16 text could not be converted to UTF-8");
    return out;
}

std::size_t backtick_run(std::string_view value) {
    std::size_t longest = 0, current = 0;
    for (const auto ch : value) { current = ch == '`' ? current + 1 : 0; longest = std::max(longest, current); }
    return longest;
}

// A section owns its exact Markdown budget, including adaptive fences and omission notes.
class Block {
public:
    Block(std::string_view title, std::size_t budget) : title_(title), budget_(budget) {}
    std::size_t available() const { return budget_ > used() ? budget_ - used() : 0; }
    bool add(std::string_view value) {
        const auto fence = std::max(fence_, backtick_run(value) + 1);
        const auto cost = value.size() + 1 + 2 * (fence - fence_);
        if (cost > available()) { ++omitted_; return false; }
        body_.append(value); body_ += '\n'; fence_ = fence; return true;
    }
    std::string finish() const {
        if (body_.empty() && !omitted_) return {};
        const std::string fence(fence_, '`');
        auto out = "## " + title_ + "\n\n" + fence + "text\n" + body_ + fence + "\n\n";
        if (omitted_) out += std::format("Omitted for display budget: {} records.\n\n", omitted_);
        return out;
    }
private:
    std::size_t used() const { return title_.size() + body_.size() + 2 * fence_ + 144; }
    std::string title_, body_;
    std::size_t budget_, fence_ = 3, omitted_ = 0;
};

std::string_view language_name(Language language) {
    switch (language) {
    case Language::Cpp: return "C/C++";
    case Language::Go: return "Go";
    case Language::Rust: return "Rust";
    case Language::Delphi: return "Delphi";
    case Language::Vb6: return "VB6";
    case Language::NativeAot: return "NativeAOT";
    }
    throw std::logic_error("Unknown language");
}

std::string_view module_name(ModuleKind kind) {
    switch (kind) {
    case ModuleKind::Namespace: return "namespace";
    case ModuleKind::Package: return "package";
    case ModuleKind::Module: return "module";
    case ModuleKind::Crate: return "crate";
    case ModuleKind::Unit: return "unit";
    case ModuleKind::Project: return "project";
    case ModuleKind::Assembly: return "assembly";
    }
    throw std::logic_error("Unknown module kind");
}

std::string_view type_name(TypeKind kind) {
    switch (kind) {
    case TypeKind::Class: return "class";
    case TypeKind::Type: return "type";
    case TypeKind::Receiver: return "receiver";
    case TypeKind::ObjectModule: return "object";
    }
    throw std::logic_error("Unknown type kind");
}

std::string machine_name(std::uint16_t machine) {
    switch (machine) {
    case IMAGE_FILE_MACHINE_I386: return "x86";
    case IMAGE_FILE_MACHINE_AMD64: return "x64";
    case IMAGE_FILE_MACHINE_ARMNT: return "ARM32";
    case IMAGE_FILE_MACHINE_ARM64: return "ARM64";
    default: return "other";
    }
}

void native_preview(const PeFile& file, Block& functions, Block& variables, Block& sources) {
    std::set<std::uint64_t> entries;
    if (file.entry_points) for (const auto& entry : *file.entry_points) if (entry.file_offset) entries.insert(*entry.file_offset);
    std::set<std::pair<std::uint64_t, std::string>> exports;
    if (file.exports) for (const auto& item : *file.exports) if (const auto* local = std::get_if<LocalExport>(&item.target); local && local->file_offset)
        for (const auto& name : item.names) exports.emplace(*local->file_offset, name);
    for (const auto& language : file.languages) {
        const auto selection = select_symbols(language);
        struct Group { std::string header; std::vector<std::size_t> functions, variables; };
        std::vector<Group> groups{{std::string(language_name(language.language)), {}, {}}};
        std::vector<std::size_t> owner(language.symbols ? language.symbols->size() : 0, 0);
        auto add_group = [&](std::string header, const std::optional<SymbolRange>& range) {
            const auto index = groups.size(); groups.push_back({std::move(header), {}, {}});
            if (range) for (auto i = range->begin; i < range->end; ++i) owner[i] = index;
        };
        for (const auto& selected : selection.modules) {
            const auto& module = language.modules[selected.module_index];
            const auto header = std::format("{} / {} {}", language_name(language.language), module_name(module.kind), escaped(module.name));
            add_group(header, module.symbols);
            for (const auto i : selected.type_indices) {
                const auto& type = module.types[i];
                add_group(header + std::format("\n  {} {}", type_name(type.kind), escaped(type.name)), type.symbols);
            }
        }
        std::size_t duplicate_exports = 0;
        if (language.symbols) for (const auto i : selection.symbol_indices) {
            const auto& symbol = (*language.symbols)[i];
            if (symbol.kind == SymbolKind::Function && exports.contains({symbol.file_offset, symbol.name})) { ++duplicate_exports; continue; }
            (symbol.kind == SymbolKind::Function ? groups[owner[i]].functions : groups[owner[i]].variables).push_back(i);
        }
        auto rank = [&](std::size_t i) {
            const auto& symbol = (*language.symbols)[i];
            if (entries.contains(symbol.file_offset)) return 0;
            if (language.language == Language::Go && (symbol.name == "main.main" || symbol.name == "main.init")) return 1;
            return 2;
        };
        for (auto& group : groups) std::stable_sort(group.functions.begin(), group.functions.end(), [&](auto a, auto b) { return rank(a) < rank(b); });
        std::stable_sort(groups.begin(), groups.end(), [&](const auto& a, const auto& b) {
            return (a.functions.empty() ? 3 : rank(a.functions.front())) < (b.functions.empty() ? 3 : rank(b.functions.front()));
        });
        for (const auto& group : groups) {
            auto emit = [&](Block& block, const std::vector<std::size_t>& indices) {
                bool first = true;
                for (const auto i : indices) {
                    const auto& symbol = (*language.symbols)[i];
                    auto name = escaped(symbol.demangled_name.value_or(symbol.name));
                    if (symbol.demangled_name && *symbol.demangled_name != symbol.name) name += " [raw: " + escaped(symbol.name) + "]";
                    if (entries.contains(symbol.file_offset)) name += " [entry]";
                    if (block.add((first ? group.header + "\n" : "") + "    " + name)) first = false;
                }
            };
            emit(functions, group.functions); emit(variables, group.variables);
            if (group.functions.empty() && group.variables.empty() && group.header != language_name(language.language)) functions.add(group.header + "\n    (metadata only; no selected named members)");
        }
        if (!language.symbols) functions.add(std::format("{}: symbols unavailable; see Coverage.", language_name(language.language)));
        else if (selection.symbol_indices.empty() && selection.modules.empty()) functions.add(std::format("{}: None after filtering ({} parsed symbols).", language_name(language.language), language.symbols->size()));
        if (duplicate_exports) functions.add(std::format("{}: {} named export duplicates shown in Exports.", language_name(language.language), duplicate_exports));
        if (language.source_paths) for (const auto i : selection.source_path_indices) sources.add(std::format("{}: {}", language_name(language.language), escaped((*language.source_paths)[i])));
        if (language.obfuscated_names) {
            sources.add("Go: obfuscated metadata; names were not fully recovered.");
            for (const auto& name : *language.obfuscated_names) sources.add("  name example: " + escaped(name));
        }
    }
    if (file.languages.empty()) functions.add("No supported native language structure was confirmed; see Coverage for parsing limits.");
}

void managed_preview(const ManagedInfo& info, Block& assembly, Block& types, Block& external,
                     Block& imports, Block& resources, Block& entries) {
    assembly.add("CLI metadata; source language is not inferred.");
    assembly.add("Assembly: " + escaped(info.assembly_name.value_or("Unavailable")));
    assembly.add("Version: " + escaped(info.assembly_version.value_or("Unavailable")));
    assembly.add("Runtime: " + escaped(info.runtime_version.value_or("Unavailable")));
    assembly.add(std::format("COR20 flags: 0x{:08x}", info.flags));
    for (const auto& item : info.assemblies) assembly.add("Reference: " + escaped(item.name) + " " + escaped(item.version));
    const auto selected = select_managed(info);
    for (const auto& type : info.types) for (const auto& method : type.methods) {
        if (method.entry != ManagedEntry::None) entries.add(std::format("{}: {}::{}", method.entry == ManagedEntry::Declared ? "CLI entry" : "Module initializer", escaped(type.name), escaped(method.signature.value_or(method.name))));
    }
    for (const auto& selected_type : selected.types) {
        const auto& type = info.types[selected_type.type_index];
        bool first = true;
        if (selected_type.method_indices.empty()) types.add(escaped(type.name) + "\n    (no methods)");
        for (const auto i : selected_type.method_indices) {
            const auto& method = type.methods[i];
            const auto text = escaped(method.signature.value_or(method.name)) + (method.signature ? "" : " [signature unavailable]") + (method.entry == ManagedEntry::None ? "" : " [entry]");
            if (types.add((first ? escaped(type.name) + "\n" : "") + "    " + text)) first = false;
        }
    }
    if (selected.types.empty()) types.add(info.types.empty() ? "No confirmed types; see Coverage." : "None after filtering.");
    external.add(std::format("System assembly/type groups hidden: {}", selected.system_type_groups));
    for (const auto i : selected.external_member_indices) {
        const auto& item = info.external_members[i];
        const auto scope = item.assembly_index ? info.assemblies[*item.assembly_index].name : "unresolved assembly";
        external.add(std::format("[{}] {}::{}", escaped(scope), escaped(item.type_name), escaped(item.signature.value_or(item.name))));
    }
    if (selected.external_member_indices.empty()) external.add("None after filtering; see Coverage for unresolved records.");
    for (const auto& item : info.imports) {
        const auto& type = info.types[item.type_index]; const auto& method = type.methods[item.method_index];
        imports.add(std::format("{}!{} -> {}::{}", escaped(item.module), escaped(item.name), escaped(type.name), escaped(method.signature.value_or(method.name))));
    }
    if (info.imports.empty()) imports.add("No confirmed P/Invoke declarations; see Coverage.");
    for (const auto& item : info.resources) resources.add(escaped(item.name) + (item.linked_file ? " -> " + escaped(*item.linked_file) : ""));
    if (info.resources.empty()) resources.add("No confirmed resource names; see Coverage.");
}

void string_preview(const PeFile& file, Block& block) {
    const bool managed = file.managed.has_value();
    if (managed ? !file.managed->strings : !file.strings) { block.add("Unavailable; see Coverage."); return; }
    const auto count = managed ? file.managed->strings->size() : file.strings->size();
    // StringDisplay borrows these texts; reserve before filling so growth cannot invalidate its views.
    std::vector<std::string> lines; lines.reserve(count);
    std::vector<StringDisplay> displays; displays.reserve(count);
    std::size_t overlong = 0;
    for (std::size_t i = 0; i < count; ++i) {
        const auto& value = managed ? (*file.managed->strings)[i].value : (*file.strings)[i].value;
        if (value.size() > 8 * kKiB) { ++overlong; continue; }
        auto line = "\"" + escaped(value) + "\"";
        if (line.size() + 1 > block.available()) { ++overlong; continue; }
        lines.push_back(std::move(line));
        displays.push_back({i, lines.back(), lines.back().size() + 1});
    }
    // Reserve explanatory lines before giving the selector its actual remaining byte budget.
    block.add(std::format("Parsed candidates: {}; overlong candidates excluded from display: {}.", count, overlong));
    const auto selected = managed ? select_strings(*file.managed, displays, block.available() > 100 ? block.available() - 100 : 0)
                                  : select_strings(file, displays, block.available() > 100 ? block.available() - 100 : 0);
    std::map<std::size_t, std::string_view> by_index;
    for (const auto& display : displays) by_index.emplace(display.string_index, display.text);
    for (const auto i : selected.string_indices) block.add(by_index.at(i));
    block.add(std::format("Selected: {}; eligible but unselected: {}.", selected.string_indices.size(), selected.unselected));
    if (selected.string_indices.empty()) block.add(count ? "None after filtering or display budget." : "None.");
}

} // namespace

std::string render_sample(std::wstring_view path, std::span<const std::byte> bytes, std::string_view sha256) {
    Block file_block("File", 4 * kKiB), coverage("Coverage", 4 * kKiB);
    file_block.add("Path: \"" + escaped(path_utf8(path)) + "\"");
    file_block.add(std::format("Size: {} bytes", bytes.size()));
    file_block.add("SHA-256: " + std::string(sha256));
    const auto parsed = parse_pe(bytes);
    if (!parsed.data) {
        auto reason = std::string("The input has no usable PE headers.");
        for (const auto& gap : parsed.gaps) reason += " " + gap;
        throw std::invalid_argument(reason);
    }
    for (const auto& gap : parsed.gaps) coverage.add(escaped(gap));
    if (parsed.gaps.empty()) coverage.add("No known parsing gaps within the supported static preview scope.");
    const auto& file = *parsed.data;
    file_block.add(file.managed ? "Format: PE with CLI metadata declaration" : "Format: native PE");
    file_block.add(std::format("Machine: {} (0x{:04x})", machine_name(file.machine), file.machine));
    file_block.add(file.pointer_size == 8 ? "Optional header: PE32+ (64-bit)" : "Optional header: PE32 (32-bit)");
    file_block.add(std::format("Image base: 0x{:x}", file.image_base));
    for (const auto& language : file.languages) file_block.add("Confirmed language structure: " + std::string(language_name(language.language)));
    Block entries("Entry points", 2 * kKiB), imports("Imports", 6 * kKiB), exports("Exports", 3 * kKiB);
    Block functions("Functions", 8 * kKiB), variables("Variables", 3 * kKiB), sources("Source paths", 2 * kKiB);
    Block assembly("Managed assembly", 4 * kKiB), types("Managed types", 8 * kKiB), external("External APIs", 4 * kKiB);
    Block pinvoke("P/Invoke", 2 * kKiB), resources("Resources", 2 * kKiB), strings("Strings", 8 * kKiB);
    if (file.entry_points) {
        for (const auto& entry : *file.entry_points) entries.add(std::format("{}: 0x{:x}", entry.source == EntrySource::PeEntry ? "PE entry RVA" : "TLS callback VA", entry.address));
        if (file.entry_points->empty()) entries.add("No PE entry or TLS callbacks declared.");
    } else entries.add("Unavailable; see Coverage.");
    if (file.imports) {
        for (const auto& module : *file.imports) {
            const auto label = std::format("{}{}", escaped(module.name), module.source == ImportSource::Delay ? " [delay]" : "");
            if (!module.symbols) { imports.add(label + ": members unavailable; see Coverage."); continue; }
            if (module.symbols->empty()) imports.add(label + ": no imports.");
            bool first = true;
            for (const auto& symbol : *module.symbols) {
                const auto* name = std::get_if<NamedImport>(&symbol.identity);
                const auto identity = name ? escaped(name->name) : std::format("ordinal {}", std::get<std::uint16_t>(symbol.identity));
                if (imports.add((first ? label + "\n" : "") + "    " + identity)) first = false;
            }
        }
        if (file.imports->empty()) imports.add("None.");
    } else imports.add("Unavailable; see Coverage.");
    if (file.exports) {
        for (const auto& item : *file.exports) {
            auto line = std::format("ordinal {}", item.ordinal);
            for (const auto& name : item.names) line += " / " + escaped(name);
            if (const auto* forward = std::get_if<ForwardedExport>(&item.target)) line += " -> " + escaped(forward->target);
            exports.add(line);
        }
        if (file.exports->empty()) exports.add("None.");
    } else exports.add("Unavailable; see Coverage.");
    native_preview(file, functions, variables, sources);
    if (file.managed) managed_preview(*file.managed, assembly, types, external, pinvoke, resources, entries);
    string_preview(file, strings);
    const auto result = "# Sample preview\n\n" + file_block.finish() + coverage.finish() + entries.finish() + imports.finish() + exports.finish() +
        functions.finish() + variables.finish() + sources.finish() + assembly.finish() + types.finish() + external.finish() + pinvoke.finish() + resources.finish() + strings.finish();
    if (result.size() > 64 * kKiB) throw std::logic_error("Markdown section budgets exceed the report budget");
    return result;
}
} // namespace preview
