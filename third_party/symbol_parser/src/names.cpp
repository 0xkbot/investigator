#include "internal.h"

namespace symbol_parser::detail {
namespace rules {
#include "../data/libraries.inc"
#include "../data/symbols.inc"
}
namespace {
using namespace rules::libraries;
using namespace rules::symbols;
using Path = std::vector<std::string>;
using Parsed = std::optional<std::pair<Path, std::size_t>>;
bool digit(char c) { return c >= '0' && c <= '9'; }
bool alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
std::optional<std::pair<std::string, std::size_t>> identifier(std::string_view text, std::size_t pos, Path& refs) {
    auto end = text.find('@', pos);
    if (end == std::string_view::npos || end <= pos) return {};
    std::string value(text.substr(pos, end - pos));
    if (refs.size() < 10) refs.push_back(value);
    return std::pair{value, end + 1};
}
std::optional<std::pair<std::string, std::size_t>> template_name(std::string_view, std::size_t, unsigned);
std::optional<std::size_t> skip_type(std::string_view text, std::size_t pos, Path& refs, unsigned depth);
std::optional<std::size_t> skip_argument(std::string_view text, std::size_t pos, Path& refs, unsigned depth) {
    if (pos >= text.size() || depth > 128) return {};
    auto rest = text.substr(pos);
    if (starts_any(rest, {"$0", "$2", "?"})) {
        auto number = _MSVC_NUMBER_RE.match(text, pos + (text[pos] == '$' ? 2 : 1));
        return number ? std::optional(number->end()) : std::nullopt;
    }
    if (starts_any(rest, {"$$V", "$$Z", "$$T"})) return pos + 3;
    if (rest.starts_with("$S")) return pos + 2;
    if (starts_any(rest, {"$$C", "$$Q", "$$R"})) return skip_type(text, pos + 3 + (text[pos + 2] == 'C' ? 1 : 0), refs, depth + 1);
    return skip_type(text, pos, refs, depth + 1);
}
std::optional<std::pair<std::string, std::size_t>> template_name(std::string_view text, std::size_t pos, unsigned depth) {
    if (depth > 128 || pos + 2 > text.size()) return {};
    Path empty;
    auto id = identifier(text, pos + 2, empty);
    if (!id) return {};
    pos = id->second;
    Path refs;
    while (pos < text.size() && text[pos] != '@') {
        auto next = skip_argument(text, pos, refs, depth + 1);
        if (!next || *next <= pos || *next > text.size()) return {};
        pos = *next;
    }
    if (pos >= text.size()) return {};
    return std::pair{id->first, pos + 1};
}
std::optional<std::size_t> skip_type(std::string_view text, std::size_t pos, Path& refs, unsigned depth) {
    if (pos >= text.size() || depth > 128) return {};
    char code = text[pos];
    if (digit(code) || std::string_view("CDEFGHIJKMNOXZ").find(code) != std::string_view::npos) return pos + 1;
    if (code == '_') return pos + 2 <= text.size() ? std::optional(pos + 2) : std::nullopt;
    if (std::string_view("PQRSAB").find(code) != std::string_view::npos) {
        ++pos;
        while (pos < text.size() && std::string_view("EFI").find(text[pos]) != std::string_view::npos) ++pos;
        if (pos >= text.size() || std::string_view("ABCD").find(text[pos]) == std::string_view::npos) return {};
        return skip_type(text, pos + 1, refs, depth + 1);
    }
    if (std::string_view("VUT").find(code) != std::string_view::npos || text.substr(pos).starts_with("W4")) {
        pos += code == 'W' ? 2 : 1;
        while (pos < text.size() && text[pos] != '@') {
            if (digit(text[pos])) ++pos;
            else if (text.substr(pos).starts_with("?$")) {
                auto parsed = template_name(text, pos, depth + 1);
                if (!parsed) return {};
                refs.push_back(parsed->first); pos = parsed->second;
            } else if (text.substr(pos).starts_with("?A")) {
                auto end = text.find('@', pos); if (end == std::string_view::npos) return {}; pos = end + 1;
            } else if (text[pos] == '?') return {};
            else {
                auto id = identifier(text, pos, refs); if (!id) return {}; pos = id->second;
            }
        }
        return pos < text.size() ? std::optional(pos + 1) : std::nullopt;
    }
    return {};
}
Parsed msvc_symbol(std::string_view text, std::size_t pos, unsigned depth = 0) {
    if (pos >= text.size() || text[pos] != '?' || depth > 128) return {};
    ++pos;
    Path refs, scopes;
    std::optional<std::pair<std::string, std::size_t>> parsed;
    if (text.substr(pos).starts_with("?$")) { parsed = template_name(text, pos, depth + 1); if (parsed) refs.push_back(parsed->first); }
    else if (pos < text.size() && text[pos] == '?') {
        if (auto special = _MSVC_SPECIAL_NAME_RE.match(text, pos)) parsed = std::pair{std::string{}, special->end()};
    } else parsed = identifier(text, pos, refs);
    if (!parsed) return {};
    auto entity = parsed->first;
    pos = parsed->second;
    while (pos < text.size() && text[pos] != '@') {
        if (digit(text[pos])) {
            auto index = static_cast<std::size_t>(text[pos] - '0');
            if (index >= refs.size()) return {};
            scopes.push_back(refs[index]); ++pos;
        } else if (text.substr(pos).starts_with("?$")) {
            parsed = template_name(text, pos, depth + 1); if (!parsed) return {};
            scopes.push_back(parsed->first); refs.push_back(parsed->first); pos = parsed->second;
        } else if (text.substr(pos).starts_with("?A")) {
            auto end = text.find('@', pos); if (end == std::string_view::npos) return {};
            scopes.emplace_back(_ANONYMOUS_NAMESPACE); pos = end + 1;
        } else if (text[pos] == '?') {
            auto number = _MSVC_NUMBER_RE.match(text, pos + 1);
            if (!number || number->end() >= text.size() || text[number->end()] != '?') return {};
            auto enclosing = msvc_symbol(text, number->end() + 1, depth + 1);
            if (!enclosing) return {};
            return std::pair{enclosing->first, text.size()};
        } else { parsed = identifier(text, pos, refs); if (!parsed) return {}; scopes.push_back(parsed->first); pos = parsed->second; }
    }
    if (pos >= text.size()) return {};
    std::ranges::reverse(scopes);
    scopes.push_back(entity);
    return std::pair{scopes, pos + 1};
}
std::optional<Path> msvc_path(std::string_view name) {
    std::string normalized(name);
    if (starts_any(name, {".?AV", ".?AU"})) normalized = "??_R0" + std::string(name.substr(1));
    else if (name.starts_with('.')) normalized.erase(0, 1);
    auto parsed = msvc_symbol(normalized, 0);
    return parsed ? std::optional(parsed->first) : std::nullopt;
}
std::optional<std::size_t> length_end(std::string_view text, std::size_t pos) {
    auto start = pos;
    while (pos < text.size() && digit(text[pos])) ++pos;
    if (pos == start) return {};
    std::uint64_t length = 0;
    auto parsed = std::from_chars(text.data() + start, text.data() + pos, length);
    if (parsed.ec != std::errc{} || length > text.size() - pos) return {};
    return pos + static_cast<std::size_t>(length);
}
std::optional<std::size_t> itanium_group(std::string_view text, std::size_t pos, unsigned recursion = 0) {
    if (recursion > 128) return {};
    int depth = 0;
    while (pos < text.size()) {
        char c = text[pos], next = pos + 1 < text.size() ? text[pos + 1] : '\0';
        if (digit(c)) { auto end = length_end(text, pos); if (!end) return {}; pos = *end; continue; }
        if (std::string_view("INXJFZ").find(c) != std::string_view::npos || (c == 'D' && (next == 't' || next == 'T')) || text.substr(pos).starts_with("Ul")) { ++depth; pos += c == 'D' || c == 'U' ? 2 : 1; continue; }
        if (c == 'E') { if (--depth == 0) return pos + 1; }
        else if (c == 'L') {
            if (next == '_') return {};
            auto start = next == 'N' ? itanium_group(text, pos + 1, recursion + 1) : digit(next) ? length_end(text, pos + 1) : std::optional(pos + 2);
            if (!start) return {};
            auto end = text.find('E', *start); if (end == std::string_view::npos) return {}; pos = end;
        } else if (c == 'T' || c == 'A' || (c == 'S' && !(next >= 'a' && next <= 'z'))) {
            auto end = text.find('_', pos); if (end == std::string_view::npos) return {}; pos = end;
        } else if (c == 'S' || c == 'D') ++pos;
        ++pos;
    }
    return {};
}
std::optional<Path> itanium_path(std::string_view name) {
    auto prefix = _ITANIUM_PREFIX_RE.match(name);
    if (!prefix) return {};
    bool metadata = prefix->has(_ITANIUM_PREFIX_RE.group_index("metadata"));
    auto nested = prefix->group(_ITANIUM_PREFIX_RE.group_index("nested"));
    auto pos = prefix->end();
    Path path;
    if (nested.empty()) {
        if (name.substr(pos).starts_with("St")) { path.push_back("std"); pos += 2; }
        auto end = length_end(name, pos); if (!end) return {};
        while (pos < name.size() && digit(name[pos])) ++pos;
        path.emplace_back(name.substr(pos, *end - pos)); if (metadata) path.emplace_back(); return path;
    }
    if (name.substr(pos).starts_with("St")) { path.push_back("std"); pos += 2; }
    while (pos < name.size() && name[pos] != 'E') {
        char c = name[pos], next = pos + 1 < name.size() ? name[pos + 1] : '\0';
        if (digit(c)) {
            auto end = length_end(name, pos); if (!end) return {};
            while (pos < name.size() && digit(name[pos])) ++pos;
            auto component = name.substr(pos, *end - pos);
            path.emplace_back(component == _ITANIUM_ANONYMOUS_NAMESPACE ? _ANONYMOUS_NAMESPACE : component); pos = *end;
        } else if (path.empty()) return {};
        else if (c == 'I') { auto end = itanium_group(name, pos); if (!end) return {}; pos = *end; }
        else if (c == 'B' && digit(next)) { auto end = length_end(name, pos + 1); if (!end) return {}; pos = *end; }
        else if ((c == 'C' || c == 'D') && digit(next)) { path.emplace_back(); pos += 2; }
        else if (c >= 'a' && c <= 'z' && alpha(next) && pos + 2 < name.size() && (name[pos + 2] == 'E' || name[pos + 2] == 'I')) { path.push_back("operator"); pos += 2; }
        else return {};
    }
    if (pos >= name.size() || path.empty()) return {};
    if (path.size() > 1 && _RUST_LEGACY_HASH_RE.full(path.back())) path.pop_back();
    if (metadata) path.emplace_back();
    return path;
}
std::optional<Path> demangled_path(std::string_view raw) {
    std::string text(raw);
    for (auto pos = text.find(_ANONYMOUS_NAMESPACE); pos != std::string::npos; pos = text.find(_ANONYMOUS_NAMESPACE, pos + 1)) text.replace(pos, _ANONYMOUS_NAMESPACE.size(), 1, '\0');
    text = _RUST_HASH_RE.replace(text, "");
    for (auto prefix : _DEMANGLED_METADATA_PREFIXES) if (text.starts_with(prefix)) { text = text.substr(text.find(" for ") + 5) + "::"; break; }
    if (text.find("::") == std::string::npos && text.find('(') == std::string::npos) return {};
    text = _OPERATOR_RE.replace(text, "operator");
    Path tokens;
    int depth = 0;
    std::size_t start = 0, end = 0;
    for (; end < text.size(); ++end) {
        char c = text[end];
        if (c == '<') ++depth;
        else if (c == '>' && depth > 0 && (!end || text[end - 1] != '-')) --depth;
        else if (!depth && c == '(') break;
        else if (!depth && c == ' ') { tokens.push_back(text.substr(start, end - start)); start = end + 1; }
    }
    tokens.push_back(text.substr(start, end - start));
    for (auto& token : tokens) token.erase(0, token.find_first_not_of("*&"));
    std::erase(tokens, "");
    if (tokens.empty()) return {};
    std::string declared = tokens.back();
    for (auto convention : _CALLING_CONVENTIONS) if (auto pos = declared.rfind(convention); pos != std::string::npos) declared.erase(0, pos + convention.size());
    unsigned others = 0;
    for (std::size_t i = 0; i + 1 < tokens.size(); ++i) {
        auto token = std::string_view(tokens[i]);
        while (!token.empty() && (token.back() == '*' || token.back() == '&')) token.remove_suffix(1);
        if (!_DECLARATION_KEYWORDS.contains(token) && !std::ranges::any_of(_CALLING_CONVENTIONS, [&](auto c) { return token.find(c) != std::string_view::npos; })) ++others;
    }
    if (others > 1 || !_DECLARED_NAME_RE.match(declared)) return {};
    if (declared.starts_with('<')) {
        auto close = declared.rfind('>');
        if (close == std::string::npos) return {};
        auto inner = declared.substr(1, close - 1);
        auto as = inner.find(" as ");
        auto self = inner.substr(0, as), trait = as == std::string::npos ? "" : inner.substr(as + 4);
        if (self.find("::") != std::string::npos) self.erase(0, self.find_first_not_of("&*[("));
        declared = (self.find("::") != std::string::npos ? self : trait) + declared.substr(close + 1);
    }
    for (;;) { auto stripped = _TEMPLATE_ARGUMENTS_RE.replace(declared, ""); if (stripped == declared) break; declared = std::move(stripped); }
    Path path = split(declared, "::");
    for (auto& part : path) {
        part = part.substr(0, part.find('<'));
        for (auto pos = part.find('\0'); pos != std::string::npos; pos = part.find('\0', pos + _ANONYMOUS_NAMESPACE.size())) part.replace(pos, 1, _ANONYMOUS_NAMESPACE);
    }
    return path.empty() || path[0].empty() ? std::nullopt : std::optional(path);
}
bool library_root(std::string_view root) { return _LIBRARY_ROOTS.contains(root) || _LIBRARY_CLASSES.contains(root) || _LIBRARY_ROOT_RE.full(root); }
bool library_scopes(const std::optional<Path>& path) { return path && !path->empty() && (library_root((*path)[0]) || (path->size() >= 2 && _LIBRARY_NESTED_ROOTS.contains({(*path)[0], (*path)[1]}))); }
bool library_module(std::string_view raw) {
    std::string name(raw);
    for (auto pos = name.find("%2e"); pos != std::string::npos; pos = name.find("%2e", pos + 1)) name.replace(pos, 3, ".");
    name = _ESCAPED_UPPER_RE.replace(name, [](const Match& m) { auto s = std::string(m.group(1)); s[0] = static_cast<char>(s[0] - 'a' + 'A'); return s; });
    return std::ranges::any_of(_LIBRARY_MODULE_PREFIXES, [&](auto prefix) { return name.starts_with(prefix) && (prefix.ends_with('/') || name.size() == prefix.size() || std::string_view("/.:@%").find(name[prefix.size()]) != std::string_view::npos); });
}
std::string crate_root(std::string_view component) {
    auto root = _CARGO_VERSION_SUFFIX_RE.replace(component, "");
    std::ranges::replace(root, '-', '_');
    if (root.ends_with("_rs")) root.resize(root.size() - 3);
    auto alias = _CARGO_CRATE_ALIASES.find(root);
    return alias == _CARGO_CRATE_ALIASES.end() ? root : std::string(alias->second);
}
std::string_view named(const Match& match, const Regex& regex, std::string_view name) { return match.group(regex.group_index(name)); }
bool library_dependency(const Match& m) { return !m.has(_DEPENDENCY_PATH_RE.group_index("checkout")) || library_root(crate_root(named(m, _DEPENDENCY_PATH_RE, "crate"))); }
bool library_path(std::string_view path) {
    path = trim(path);
    if (_LIBRARY_PATH_RE.full(path) || library_module(path)) return true;
    auto m = _DEPENDENCY_PATH_RE.match(path);
    return m && m->end() == path.size() && library_dependency(*m);
}
std::string go_root(std::string_view name) { return std::string(name.substr(0, name.find('/') == std::string_view::npos ? name.find('.') : name.find('/'))); }
std::string go_package(std::string_view name) {
    name = name.substr(0, name.find('['));
    auto slash = name.rfind('/');
    auto dot = name.find('.', slash == std::string_view::npos ? 0 : slash + 1);
    std::string package(name.substr(0, dot));
    for (auto pos = package.find("%2e"); pos != std::string::npos; pos = package.find("%2e", pos + 1)) package.replace(pos, 3, ".");
    return package;
}
bool go_dependency(std::string_view path, const Names& deps) {
    if (deps.contains(path)) return true;
    for (auto pos = path.find('/'); pos != std::string_view::npos; pos = path.find('/', pos + 1)) if (deps.contains(path.substr(0, pos))) return true;
    return false;
}
std::string rust_root(std::string_view text) {
    auto first = text.find_first_not_of("<&*[(");
    text = first == std::string_view::npos ? std::string_view{} : text.substr(first);
    for (auto prefix : {"mut ", "const ", "dyn "}) if (text.starts_with(prefix)) text.remove_prefix(std::string_view(prefix).size());
    if (auto m = _RUST_PATH_ROOT_PATTERN.match(text)) return std::string(m->group(1));
    if (auto m = _RUST_TRAIT_ROOT_PATTERN.search(text)) return std::string(m->group(1));
    return {};
}
bool toolchain_path(std::string_view value) {
    std::string normalized(value);
    std::ranges::replace(normalized, '\\', '/');
    if (auto m = _GO_TOOLCHAIN_SOURCE_PATTERN.search(normalized)) {
        auto root = named(*m, _GO_TOOLCHAIN_SOURCE_PATTERN, "root");
        if (root.empty()) root = named(*m, _GO_TOOLCHAIN_SOURCE_PATTERN, "module");
        if (_GO_STANDARD_ROOTS.contains(root.substr(0, root.find('/'))) || library_module(root)) return true;
    }
    if (_RUST_TOOLCHAIN_SOURCE_PATTERN.search(normalized) || _C_TOOLCHAIN_SOURCE_PATTERN.search(normalized)) return true;
    for (const auto& m : _DEPENDENCY_PATH_RE.all(value)) if (_SYSTEM_MODULE_ROOTS.at("rust").contains(crate_root(named(m, _DEPENDENCY_PATH_RE, "crate")))) return true;
    return false;
}
bool go_symbol(std::string_view value, const Names& deps) {
    if (_GO_GENERATED_NAME_PATTERN.search(value)) return true;
    auto slash = value.find('/'), dot = value.find('.');
    auto cps = codepoints(value);
    bool no_space = cps && !std::ranges::any_of(*cps, [](auto cp) { return is_space(cp.first); });
    return library_module(value) || (slash != std::string_view::npos && _GO_STANDARD_ROOTS.contains(value.substr(0, slash)) && value.substr(slash + 1).find('.') != std::string_view::npos) ||
        (dot != std::string_view::npos && dot + 1 < value.size() && _GO_STANDARD_ROOTS.contains(value.substr(0, dot)) && no_space) ||
        (slash != std::string_view::npos && slash + 1 < value.size() && no_space && go_dependency(go_package(value), deps));
}
std::string_view language_key(Language language) {
    switch (language) {
    case Language::Cpp: return "c_cpp";
    case Language::Go: return "go";
    case Language::Rust: return "rust";
    case Language::Delphi: return "delphi";
    case Language::Vb6: return "vb6";
    case Language::NativeAot: return "nativeaot";
    }
    throw std::logic_error("Invalid language");
}
} // namespace

std::optional<std::vector<std::string>> declaration_scopes(std::string_view name) {
    name = trim(name);
    auto path = starts_any(name, {"?", ".?"}) ? msvc_path(name) : _IDENTIFIER_RE.full(name) ? itanium_path(name) : demangled_path(name);
    if (path && !path->empty()) path->pop_back();
    return path;
}
bool member_declaration(std::string_view name) {
    name = trim(name);
    if (name.starts_with('?')) { auto parsed = msvc_symbol(name, 0); return parsed && parsed->first.size() > 1 && _MSVC_MEMBER_CODE_RE.match(name, parsed->second).has_value(); }
    auto prefix = _ITANIUM_PREFIX_RE.match(name);
    return prefix && !prefix->has(_ITANIUM_PREFIX_RE.group_index("metadata")) && prefix->group(_ITANIUM_PREFIX_RE.group_index("nested")).size() > 1;
}
Names dependencies(const std::optional<std::vector<std::string>>& paths) {
    Names roots;
    if (!paths) return roots;
    for (const auto& path : *paths) {
        auto text = trim(path);
        auto m = _DEPENDENCY_PATH_RE.match(text);
        if (!m || m->end() != text.size()) continue;
        auto crate = named(*m, _DEPENDENCY_PATH_RE, "crate");
        if (!crate.empty() && !m->has(_DEPENDENCY_PATH_RE.group_index("checkout"))) roots.insert(crate_root(crate));
        else {
            auto module = named(*m, _DEPENDENCY_PATH_RE, "gomod");
            if (module.empty()) module = named(*m, _DEPENDENCY_PATH_RE, "gotrim");
            if (!module.empty()) {
                auto normalized = _PATH_SEPARATOR_RE.replace(module, "/");
                roots.insert(_ESCAPED_UPPER_RE.replace(normalized, [](const Match& escaped) { auto v = std::string(escaped.group(1)); v[0] = static_cast<char>(v[0] - 'a' + 'A'); return v; }));
            }
        }
    }
    return roots;
}
bool library_name(std::string_view name) {
    name = trim(name);
    if (_BUILTIN_ID_RE.full(name) || library_module(name)) return true;
    if (_IDENTIFIER_RE.full(name)) {
        if (_C_API_NAME_RE.full(name) || library_scopes(itanium_path(name))) return true;
        auto m = _ITANIUM_GLOBAL_ENTITY_RE.match(name);
        if (!m) return false;
        std::uint64_t length = 0; auto number = m->group(1);
        std::from_chars(number.data(), number.data() + number.size(), length);
        auto entity = name.substr(m->end(), static_cast<std::size_t>(std::min<std::uint64_t>(length, name.size() - m->end())));
        return _C_API_NAME_RE.full(entity) || library_root(entity);
    }
    if (starts_any(name, {"?", ".?"})) {
        auto path = msvc_path(name);
        if (path && path->size() > 1) return library_scopes(path);
        if (name.starts_with('.')) name.remove_prefix(1);
        auto m = _MSVC_GLOBAL_ENTITY_RE.match(name);
        return m && (_C_API_NAME_RE.full(m->group(1)) || library_root(m->group(1)));
    }
    auto path = demangled_path(name);
    return library_scopes(path) || (path && path->size() == 1 && _C_API_NAME_RE.full((*path)[0]));
}
bool system_module(Language language, std::string_view name, const Names& deps) {
    if (library_module(name)) return true;
    Path scopes;
    static const Regex separators(R"(::|\.)");
    std::size_t start = 0;
    for (const auto& m : separators.all(name)) { if (m.start() > start) scopes.emplace_back(name.substr(start, m.start() - start)); start = m.end(); }
    if (start < name.size()) scopes.emplace_back(name.substr(start));
    if (library_scopes(scopes)) return true;
    if (language == Language::Go) return name.starts_with("type..") || _GO_STANDARD_ROOTS.contains(name.substr(0, name.find('/'))) || go_dependency(name, deps);
    if (language == Language::Delphi && (_DELPHI_RUNTIME_UNIT_PATTERN.match(name) || _DELPHI_LEGACY_UNITS.contains(lower(name)))) return true;
    auto separator = _MODULE_ROOT_SEPARATOR_PATTERN.search(name);
    auto root = name.substr(0, separator ? separator->start() : name.size());
    if (language == Language::Cpp && _C_RESERVED_ROOT_PATTERN.match(root)) return true;
    auto systems = _SYSTEM_MODULE_ROOTS.find(language_key(language));
    return (systems != _SYSTEM_MODULE_ROOTS.end() && systems->second.contains(root)) || (language == Language::Rust && deps.contains(root));
}
bool system_symbol(Language language, std::string_view name, std::string_view demangled, const Names& deps) {
    auto library_symbol = [](std::string_view value) {
        if (_C_RUNTIME_SYMBOL_PATTERN.match(value) || library_name(value)) return true;
        if (value.find("::") == std::string_view::npos) return false;
        auto scopes = declaration_scopes(value);
        return scopes && !scopes->empty() && _DECLARATION_SYSTEM_ROOTS.contains(scopes->front());
    };
    if (library_symbol(name) || library_symbol(demangled)) return true;
    switch (language) {
    case Language::Go: return name.find('.') == std::string_view::npos || _GO_STANDARD_ROOTS.contains(go_root(name)) || starts_any(name, {"go:", "type:", "go.", "type.."}) || go_dependency(go_package(name), deps);
    case Language::Rust: return _SYSTEM_MODULE_ROOTS.at("rust").contains(rust_root(demangled)) || deps.contains(rust_root(demangled)) || (!_RUST_TRAIT_ROOT_PATTERN.search(demangled) && _RUST_PRIMITIVE_SELF_PATTERN.match(demangled));
    case Language::Delphi: { auto type = name.substr(0, name.find('.')); return _DELPHI_RUNTIME_CLASS_PATTERN.match(type).has_value() || _DELPHI_LEGACY_CLASSES.contains(type); }
    case Language::Cpp: case Language::Vb6: case Language::NativeAot: return false;
    }
    return false;
}
bool system_path(Language language, std::string_view path) {
    if (language == Language::Go && (path.starts_with('<') || _GO_STANDARD_ROOTS.contains(go_root(path)))) return true;
    return toolchain_path(path) || library_path(path);
}
bool symbol_text(std::string_view value, const Names& deps) {
    if (system_symbol(Language::Cpp, value, "", {}) || _C_SYMBOL_STRING_PATTERN.match(value) || _API_SET_PATTERN.full(value) || _RUST_V0_SYMBOL_PATTERN.full(value) || _DELPHI_QUALIFIED_UNIT_PATTERN.full(value) || go_symbol(value, deps) || toolchain_path(value) || library_path(value)) return true;
    auto cps = codepoints(value);
    if (cps && cps->size() > 1 && (!is_alpha((*cps)[0].first) || (*cps)[1].first == '*' || (*cps)[1].first == '[') && go_symbol(value.substr((*cps)[1].second), deps)) return true;
    if (!deps.empty() && value.find("::") != std::string_view::npos) { auto scopes = declaration_scopes(value); return scopes && !scopes->empty() && deps.contains(scopes->front()); }
    return false;
}
bool library_message(std::string_view value) {
    auto m = _LIBRARY_MESSAGE_RE.match(value);
    if (!m) return false;
    auto owner = named(*m, _LIBRARY_MESSAGE_RE, "owner");
    return owner.empty() || _LIBRARY_CLASSES.contains(owner) || _LIBRARY_ROOT_RE.full(owner);
}
bool contains_library_path(std::string_view value) {
    if (_LIBRARY_PATH_RE.search(value)) return true;
    for (const auto& m : _DEPENDENCY_PATH_RE.all(value)) if (library_dependency(m)) return true;
    return false;
}
std::string remove_library_paths(std::string_view value) {
    auto removed = _LIBRARY_PATH_RE.replace(value, " ");
    return _DEPENDENCY_PATH_RE.replace(removed, [](const Match& m) { return library_dependency(m) ? " " : std::string(m.group()); });
}
} // namespace symbol_parser::detail
