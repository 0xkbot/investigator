#pragma once

#include "symbol_parser/parsing.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include <utf8proc.h>

namespace symbol_parser::detail {

using Bytes = std::span<const std::byte>;
using Range = std::pair<std::uint64_t, std::uint64_t>;
using Names = std::set<std::string, std::less<>>;

inline bool fits(Bytes data, std::uint64_t offset, std::uint64_t size) {
    return offset <= data.size() && size <= data.size() - offset;
}
inline std::optional<std::uint64_t> integer(Bytes data, std::uint64_t offset, unsigned size, bool big = false) {
    if (size > 8 || !fits(data, offset, size)) return {};
    std::uint64_t result = 0;
    for (unsigned i = 0; i < size; ++i)
        result |= std::uint64_t(std::to_integer<unsigned char>(data[static_cast<std::size_t>(offset) + i])) << (8 * (big ? size - 1 - i : i));
    return result;
}
inline std::string_view as_text(Bytes data) {
    return {reinterpret_cast<const char*>(data.data()), data.size()};
}
inline Bytes as_bytes(std::string_view text) {
    return {reinterpret_cast<const std::byte*>(text.data()), text.size()};
}
inline std::optional<std::string_view> c_string(Bytes data, std::uint64_t offset, std::uint64_t end) {
    if (offset >= end || end > data.size()) return {};
    auto text = as_text(data).substr(static_cast<std::size_t>(offset), static_cast<std::size_t>(end - offset));
    auto zero = text.find('\0');
    if (zero == std::string_view::npos) return {};
    return text.substr(0, zero);
}
void append_utf8(std::string& out, std::int32_t cp);
std::optional<std::vector<std::pair<std::int32_t, std::size_t>>> codepoints(std::string_view text);
std::optional<std::string> utf8(std::string_view text);
std::optional<std::string> utf16(Bytes data, bool big = false);
std::string latin1(std::string_view text);
std::string lower(std::string_view text);
bool is_space(std::int32_t cp);
bool is_alpha(std::int32_t cp);
bool is_printable(std::int32_t cp);
std::string_view trim(std::string_view text);
std::vector<std::string> split(std::string_view text, std::string_view separator);
std::string join(const std::vector<std::string>& parts, std::string_view separator);
bool starts_any(std::string_view text, std::initializer_list<std::string_view> prefixes);
std::optional<std::uint64_t> uleb(Bytes data, std::size_t& cursor);

struct Match {
    std::string_view text;
    std::vector<std::pair<std::size_t, std::size_t>> groups;
    std::size_t start() const { return groups[0].first; }
    std::size_t end() const { return groups[0].second; }
    std::string_view group(std::size_t index = 0) const {
        if (index >= groups.size() || groups[index].first == std::string_view::npos) return {};
        return text.substr(groups[index].first, groups[index].second - groups[index].first);
    }
    bool has(std::size_t index) const { return index < groups.size() && groups[index].first != std::string_view::npos; }
};

class Regex {
public:
    explicit Regex(std::string_view pattern, std::uint32_t flags = 0);
    std::optional<Match> search(std::string_view text, std::size_t start = 0) const;
    std::optional<Match> match(std::string_view text, std::size_t start = 0) const;
    bool full(std::string_view text) const;
    std::vector<Match> all(std::string_view text) const;
    std::string replace(std::string_view text, const std::function<std::string(const Match&)>& replacement) const;
    std::string replace(std::string_view text, std::string_view replacement) const;
    std::size_t group_index(std::string_view name) const;
private:
    std::unique_ptr<pcre2_code, decltype(&pcre2_code_free)> code_{nullptr, pcre2_code_free};
    std::optional<Match> run(std::string_view text, std::size_t start, std::uint32_t flags) const;
};

struct Segment {
    std::string name;
    std::uint64_t va = 0;
    std::uint64_t rva = 0;
    std::uint64_t virtual_size = 0;
    std::uint64_t file_offset = 0;
    std::uint64_t file_size = 0;
    std::uint64_t raw_size = 0;
    bool executable = false;
};
struct FormatSymbol {
    std::string name;
    std::uint64_t file_offset;
    std::optional<SymbolKind> kind;
    std::optional<std::uint64_t> declaration;
};
struct Image {
    Bytes data;
    unsigned pointer_size = 0;
    std::uint64_t base = 0;
    std::vector<Segment> segments;
    std::vector<FormatSymbol> symbols;
    std::vector<std::uint64_t> entries;
    std::vector<std::pair<std::uint64_t, std::string>> compile_units;
    const Segment* segment(std::uint64_t va) const;
    std::optional<std::uint64_t> offset(std::uint64_t va, bool code = false) const;
    std::optional<std::uint64_t> address(std::uint64_t offset) const;
    std::optional<Bytes> read(std::uint64_t va, std::uint64_t size) const;
    std::optional<std::uint64_t> word(std::uint64_t va, unsigned size = 0) const;
    std::optional<std::string_view> text(std::uint64_t va, std::size_t limit = 4096) const;
};

// Drafts retain insertion order and construct one contiguous symbol array on publication.
class LanguageBuilder {
public:
    explicit LanguageBuilder(Language language) : language_(language) {}
    using Module = std::pair<ModuleKind, std::string>;
    using Type = std::pair<TypeKind, std::string>;
    void add(std::optional<Module> module, std::optional<Type> type = {}, std::optional<Symbol> symbol = {});
    LanguageInfo finish(std::optional<std::vector<std::string>> paths = {}, bool have_symbols = true);
private:
    struct TypeDraft { Type key; std::vector<Symbol> symbols; };
    struct ModuleDraft { Module key; std::vector<Symbol> symbols; std::vector<TypeDraft> types; };
    Language language_;
    std::vector<ModuleDraft> modules_;
    std::vector<Symbol> unowned_;
    std::map<Module, std::size_t> module_indices_;
    std::map<std::tuple<std::size_t, TypeKind, std::string>, std::size_t> type_indices_;
};

std::optional<LanguageInfo> collect_go(const Image&, std::vector<std::string>&, std::vector<Range>&);
std::optional<LanguageInfo> collect_rust(const Image&, std::vector<std::string>&);
std::optional<LanguageInfo> collect_cpp(const Image&, const std::set<std::uint64_t>&, std::vector<std::string>&);
std::optional<LanguageInfo> collect_delphi(const Image&, std::vector<std::string>&);
std::optional<LanguageInfo> collect_vb6(const Image&, std::vector<std::string>&);
std::optional<LanguageInfo> collect_nativeaot(const Image&, std::vector<std::string>&);
void read_dwarf(Image&, std::vector<std::string>&);
ManagedInfo collect_managed(Bytes metadata, std::uint32_t flags, std::uint32_t entry,
                            bool collect_text, std::vector<std::string>& gaps);
std::vector<Range> subtract_ranges(std::vector<Range> ranges, const std::vector<Range>& excluded);
std::vector<StringCandidate> collect_strings(Bytes, const std::vector<Range>&);
std::optional<std::vector<std::string>> declaration_scopes(std::string_view name);
bool member_declaration(std::string_view name);
Names dependencies(const std::optional<std::vector<std::string>>& paths);
bool library_name(std::string_view name);
bool system_module(Language, std::string_view name, const Names&);
bool system_symbol(Language, std::string_view name, std::string_view demangled, const Names&);
bool system_path(Language, std::string_view path);
bool symbol_text(std::string_view value, const Names&);
bool library_message(std::string_view value);
bool contains_library_path(std::string_view value);
std::string remove_library_paths(std::string_view value);

enum class TextCategory : std::size_t { Network, Command, Path, Registry, Other };
using TextMatches = std::array<Names, 5>;
TextMatches text_matches(std::string_view value);
std::optional<std::string> public_suffix(std::string_view value);

} // namespace symbol_parser::detail
