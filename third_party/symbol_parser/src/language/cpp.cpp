#include "../internal.h"

#include <cstdlib>
#include <llvm/Demangle/Demangle.h>

namespace symbol_parser::detail {
namespace {
struct Decoded { bool mangled = false; std::optional<std::string> name; std::optional<SymbolKind> kind; };
Decoded decode(std::string_view name) {
    if (name.starts_with('?')) {
        if (name.find("?$") != std::string_view::npos || name.starts_with("??_")) return {true, {}, {}};
        auto end = name.find("@@");
        if (end == std::string_view::npos || end + 2 >= name.size()) return {true, {}, {}};
        char code = name[end + 2];
        if (code >= '0' && code <= '4') return {true, {}, SymbolKind::Variable};
        if (code >= 'A' && code <= 'Z') return {true, {}, SymbolKind::Function};
        return {true, {}, {}};
    }
    if (name.starts_with("__Z")) name.remove_prefix(1);
    if (!name.starts_with("_Z")) return {};
    static const Regex rust_hash(R"(17h[0-9a-f]{16}E\z)");
    if (rust_hash.search(name)) return {};
    // Keep the baseline's MSVC raw spelling; use Itanium decoding only where it did.
    std::unique_ptr<char, decltype(&std::free)> decoded(llvm::itaniumDemangle(name), std::free);
    if (!decoded) return {};
    std::string demangled(decoded.get());
    return {true, demangled, demangled.find('(') != std::string::npos ? SymbolKind::Function : SymbolKind::Variable};
}
std::optional<std::vector<std::string>> scopes(const Symbol& symbol) {
    auto result = declaration_scopes(symbol.name);
    if (!result && symbol.demangled_name) result = declaration_scopes(*symbol.demangled_name);
    return result;
}
} // namespace

std::optional<LanguageInfo> collect_cpp(const Image& image, const std::set<std::uint64_t>& claimed, std::vector<std::string>& gaps) {
    static const std::set<std::uint64_t> languages{0x1, 0x2, 0x4, 0xc, 0x19, 0x1a, 0x1d, 0x21, 0x2a, 0x2b, 0x2c};
    std::optional<std::vector<std::string>> paths;
    for (const auto& [language, name] : image.compile_units) if (languages.contains(language)) { if (!paths) paths.emplace(); paths->push_back(name); }
    bool confirmed = paths.has_value();
    std::vector<Symbol> symbols;
    std::map<std::string, std::vector<std::string>> classes;
    std::vector<std::string> class_order;
    for (const auto& source : image.symbols) {
        if (claimed.contains(source.file_offset)) continue;
        if (source.name.size() > 65536) { gaps.push_back("A C++ format name exceeds the supported demangling size; its language binding was not obtained."); continue; }
        auto decoded = decode(source.name);
        confirmed = confirmed || decoded.mangled;
        Symbol symbol{source.name, decoded.name, source.kind.value_or(SymbolKind::Function), source.file_offset, source.declaration};
        auto scope = scopes(symbol);
        if (scope && !scope->empty()) {
            bool evidence = starts_any(source.name, {"??0", "??1", "??_7", "??_R0", ".?AV", ".?AU"}) || member_declaration(source.name);
            if (decoded.name && starts_any(*decoded.name, {"vtable for ", "typeinfo for ", "typeinfo name for "})) evidence = true;
            if (decoded.name) {
                const auto& last = scope->back();
                std::string escaped;
                for (char c : last) { if (std::string_view(R"(\.^$|()[]{}*+?)").find(c) != std::string_view::npos) escaped += '\\'; escaped += c; }
                if (!evidence && Regex("(?:^|\\W)" + escaped + "(?:<.*>)?::~?" + escaped + "\\(").search(*decoded.name)) evidence = true;
            }
            if (evidence) {
                auto name = join(*scope, "::");
                if (classes.try_emplace(name, *scope).second) class_order.push_back(std::move(name));
            }
        }
        if (decoded.name && starts_any(*decoded.name, {"vtable for ", "typeinfo for ", "typeinfo name for ", "VTT for ", "construction vtable for ", "guard variable for ", "reference temporary "})) continue;
        if (!source.kind) {
            if (!decoded.kind) continue;
            auto va = image.address(source.file_offset);
            if (!va || (*decoded.kind == SymbolKind::Function && !image.offset(*va, true))) continue;
            symbol.kind = *decoded.kind;
        }
        symbols.push_back(std::move(symbol));
    }
    if (!confirmed) return {};
    LanguageBuilder builder(Language::Cpp);
    auto place = [&](const std::optional<std::vector<std::string>>& scope, std::optional<Symbol> symbol) {
        if (!scope) { builder.add({}, {}, std::move(symbol)); return; }
        std::size_t first = scope->size(), last = 0;
        std::vector<std::string> prefix;
        for (std::size_t i = 0; i < scope->size(); ++i) {
            prefix.push_back((*scope)[i]);
            if (classes.contains(join(prefix, "::"))) { first = std::min(first, i); last = i + 1; }
        }
        std::vector<std::string> namespace_parts(scope->begin(), scope->begin() + static_cast<std::ptrdiff_t>(first));
        auto ns = join(namespace_parts, "::");
        std::optional<LanguageBuilder::Type> type;
        if (last) type = {{TypeKind::Class, join(std::vector<std::string>(scope->begin() + static_cast<std::ptrdiff_t>(first), scope->begin() + static_cast<std::ptrdiff_t>(last)), "::")}};
        builder.add({{ModuleKind::Namespace, ns.empty() ? "::" : ns}}, type, std::move(symbol));
    };
    for (auto& symbol : symbols) { auto scope = scopes(symbol); place(scope, std::move(symbol)); }
    for (const auto& name : class_order) place(classes.at(name), {});
    return builder.finish(std::move(paths));
}
} // namespace symbol_parser::detail
