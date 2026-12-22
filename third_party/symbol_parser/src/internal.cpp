#include "internal.h"

#include <stdexcept>

namespace symbol_parser::detail {

void append_utf8(std::string& out, std::int32_t cp) {
    std::array<utf8proc_uint8_t, 4> bytes{};
    auto size = utf8proc_encode_char(cp, bytes.data());
    out.append(reinterpret_cast<const char*>(bytes.data()), static_cast<std::size_t>(size));
}
std::optional<std::vector<std::pair<std::int32_t, std::size_t>>> codepoints(std::string_view text) {
    std::vector<std::pair<std::int32_t, std::size_t>> result;
    for (std::size_t pos = 0; pos < text.size();) {
        std::int32_t cp = 0;
        auto n = utf8proc_iterate(reinterpret_cast<const utf8proc_uint8_t*>(text.data() + pos),
                                 static_cast<utf8proc_ssize_t>(text.size() - pos), &cp);
        if (n < 1) return {};
        result.emplace_back(cp, pos);
        pos += static_cast<std::size_t>(n);
    }
    return result;
}
std::optional<std::string> utf8(std::string_view text) {
    if (!codepoints(text)) return {};
    return std::string(text);
}
std::optional<std::string> utf16(Bytes data, bool big) {
    if (data.size() % 2) return {};
    std::string out;
    for (std::size_t pos = 0; pos < data.size(); pos += 2) {
        auto cp = static_cast<std::int32_t>(*integer(data, pos, 2, big));
        if (cp >= 0xd800 && cp <= 0xdbff) {
            auto next = integer(data, pos + 2, 2, big);
            if (!next || *next < 0xdc00 || *next > 0xdfff) return {};
            cp = 0x10000 + ((cp - 0xd800) << 10) + static_cast<std::int32_t>(*next - 0xdc00);
            pos += 2;
        } else if (cp >= 0xdc00 && cp <= 0xdfff) return {};
        append_utf8(out, cp);
    }
    return out;
}
std::string latin1(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (unsigned char byte : text) append_utf8(out, byte);
    return out;
}
std::string lower(std::string_view text) {
    std::string out;
    auto cps = codepoints(text);
    if (!cps) throw std::logic_error("Invalid internal UTF-8");
    for (auto [cp, pos] : *cps) {
        (void)pos;
        if (cp == 0x130) { out += "i\xcc\x87"; continue; }
        append_utf8(out, utf8proc_tolower(cp));
    }
    return out;
}
bool is_space(std::int32_t cp) {
    auto cat = utf8proc_category(cp);
    return (cp >= 9 && cp <= 13) || (cp >= 0x1c && cp <= 0x20) || cp == 0x85 || cat == UTF8PROC_CATEGORY_ZS || cat == UTF8PROC_CATEGORY_ZL || cat == UTF8PROC_CATEGORY_ZP;
}
bool is_alpha(std::int32_t cp) {
    auto cat = utf8proc_category(cp);
    return cat >= UTF8PROC_CATEGORY_LU && cat <= UTF8PROC_CATEGORY_LO;
}
bool is_printable(std::int32_t cp) {
    if (cp == 9 || cp == 10 || cp == 13) return true;
    auto cat = utf8proc_category(cp);
    return cat != UTF8PROC_CATEGORY_CN && cat != UTF8PROC_CATEGORY_CC && cat != UTF8PROC_CATEGORY_CF &&
        cat != UTF8PROC_CATEGORY_CS && cat != UTF8PROC_CATEGORY_CO && cat != UTF8PROC_CATEGORY_ZL && cat != UTF8PROC_CATEGORY_ZP;
}
std::string_view trim(std::string_view text) {
    auto cps = codepoints(text);
    if (!cps || cps->empty()) return text;
    std::size_t first = 0, last = cps->size();
    while (first < last && is_space((*cps)[first].first)) ++first;
    while (last > first && is_space((*cps)[last - 1].first)) --last;
    auto begin = first < cps->size() ? (*cps)[first].second : text.size();
    auto end = last < cps->size() ? (*cps)[last].second : text.size();
    return text.substr(begin, end - begin);
}
std::vector<std::string> split(std::string_view text, std::string_view separator) {
    std::vector<std::string> out;
    for (std::size_t start = 0;;) {
        auto end = text.find(separator, start);
        out.emplace_back(text.substr(start, end == std::string_view::npos ? end : end - start));
        if (end == std::string_view::npos) break;
        start = end + separator.size();
    }
    return out;
}
std::string join(const std::vector<std::string>& parts, std::string_view separator) {
    std::string out;
    for (const auto& part : parts) { if (&part != &parts.front()) out += separator; out += part; }
    return out;
}
bool starts_any(std::string_view text, std::initializer_list<std::string_view> prefixes) {
    return std::ranges::any_of(prefixes, [text](auto prefix) { return text.starts_with(prefix); });
}
std::optional<std::uint64_t> uleb(Bytes data, std::size_t& cursor) {
    std::uint64_t value = 0;
    for (unsigned shift = 0; shift < 64 && cursor < data.size(); shift += 7) {
        unsigned byte = std::to_integer<unsigned char>(data[cursor++]);
        if (shift == 63 && (byte & 0xfe)) return {};
        value |= std::uint64_t(byte & 0x7f) << shift;
        if (!(byte & 0x80)) return value;
    }
    return {};
}

Regex::Regex(std::string_view pattern, std::uint32_t flags) {
    int error = 0;
    PCRE2_SIZE offset = 0;
    code_.reset(pcre2_compile(reinterpret_cast<PCRE2_SPTR>(pattern.data()), pattern.size(), flags | PCRE2_UTF | PCRE2_UCP, &error, &offset, nullptr));
    if (!code_) throw std::logic_error("Invalid compiled rule at " + std::to_string(offset) + ": " + std::string(pattern.substr(0, 120)));
}
std::optional<Match> Regex::run(std::string_view text, std::size_t start, std::uint32_t flags) const {
    std::unique_ptr<pcre2_match_data, decltype(&pcre2_match_data_free)> state(pcre2_match_data_create_from_pattern(code_.get(), nullptr), pcre2_match_data_free);
    if (!state) throw std::bad_alloc();
    int count = pcre2_match(code_.get(), reinterpret_cast<PCRE2_SPTR>(text.data()), text.size(), start, flags, state.get(), nullptr);
    if (count == PCRE2_ERROR_NOMATCH) return {};
    if (count < 0) throw std::runtime_error("Rule matching failed: " + std::to_string(count));
    auto* pairs = pcre2_get_ovector_pointer(state.get());
    Match result{text, {}};
    auto groups = pcre2_get_ovector_count(state.get());
    for (std::uint32_t i = 0; i < groups; ++i) result.groups.emplace_back(pairs[i * 2], pairs[i * 2 + 1]);
    return result;
}
std::optional<Match> Regex::search(std::string_view text, std::size_t start) const { return run(text, start, 0); }
std::optional<Match> Regex::match(std::string_view text, std::size_t start) const { return run(text, start, PCRE2_ANCHORED); }
bool Regex::full(std::string_view text) const { auto m = run(text, 0, PCRE2_ANCHORED | PCRE2_ENDANCHORED); return m.has_value(); }
std::vector<Match> Regex::all(std::string_view text) const {
    std::vector<Match> result;
    for (std::size_t pos = 0; pos <= text.size();) {
        auto m = search(text, pos);
        if (!m) break;
        auto end = m->end();
        result.push_back(std::move(*m));
        if (end > pos) pos = end;
        else { if (pos == text.size()) break; ++pos; while (pos < text.size() && (static_cast<unsigned char>(text[pos]) & 0xc0) == 0x80) ++pos; }
    }
    return result;
}
std::string Regex::replace(std::string_view text, const std::function<std::string(const Match&)>& replacement) const {
    std::string out;
    std::size_t start = 0;
    for (const auto& m : all(text)) { out += text.substr(start, m.start() - start); out += replacement(m); start = m.end(); }
    out += text.substr(start);
    return out;
}
std::string Regex::replace(std::string_view text, std::string_view replacement) const {
    return replace(text, [replacement](const Match&) { return std::string(replacement); });
}
std::size_t Regex::group_index(std::string_view name) const {
    std::string terminated(name);
    auto result = pcre2_substring_number_from_name(code_.get(), reinterpret_cast<PCRE2_SPTR>(terminated.c_str()));
    if (result < 0) throw std::logic_error("Missing rule group: " + terminated);
    return static_cast<std::size_t>(result);
}

const Segment* Image::segment(std::uint64_t va) const {
    for (const auto& s : segments) if (va >= s.va && va - s.va < s.file_size) return &s;
    return nullptr;
}
std::optional<std::uint64_t> Image::offset(std::uint64_t va, bool code) const {
    auto* s = segment(va);
    if (!s || (code && !s->executable) || s->file_offset > data.size() || va - s->va >= data.size() - s->file_offset) return {};
    return s->file_offset + va - s->va;
}
std::optional<std::uint64_t> Image::address(std::uint64_t pos) const {
    for (const auto& s : segments) if (pos >= s.file_offset && pos - s.file_offset < s.file_size && s.va <= UINT64_MAX - (pos - s.file_offset)) return s.va + pos - s.file_offset;
    return {};
}
std::optional<Bytes> Image::read(std::uint64_t va, std::uint64_t size) const {
    if (size && va > UINT64_MAX - (size - 1)) return {};
    auto* s = segment(va);
    auto pos = offset(va);
    if (!s || !pos || size > s->file_size - (va - s->va) || !fits(data, *pos, size)) return {};
    return data.subspan(static_cast<std::size_t>(*pos), static_cast<std::size_t>(size));
}
std::optional<std::uint64_t> Image::word(std::uint64_t va, unsigned size) const {
    if (!size) size = pointer_size;
    auto raw = read(va, size);
    return raw ? integer(*raw, 0, size) : std::nullopt;
}
std::optional<std::string_view> Image::text(std::uint64_t va, std::size_t limit) const {
    auto pos = offset(va);
    auto* s = segment(va);
    if (!pos || !s) return {};
    auto count = std::min<std::uint64_t>({limit, s->file_size - (va - s->va), data.size() - *pos});
    return c_string(data, *pos, *pos + count);
}

void LanguageBuilder::add(std::optional<Module> module, std::optional<Type> type, std::optional<Symbol> symbol) {
    if (!module) { if (symbol) unowned_.push_back(std::move(*symbol)); return; }
    auto [it, added] = module_indices_.try_emplace(*module, modules_.size());
    if (added) modules_.push_back({*module, {}, {}});
    auto& draft = modules_[it->second];
    if (!type) { if (symbol) draft.symbols.push_back(std::move(*symbol)); return; }
    auto key = std::tuple{it->second, type->first, type->second};
    auto [index, new_type] = type_indices_.try_emplace(std::move(key), draft.types.size());
    if (new_type) draft.types.push_back({*type, {}});
    if (symbol) draft.types[index->second].symbols.push_back(std::move(*symbol));
}
LanguageInfo LanguageBuilder::finish(std::optional<std::vector<std::string>> paths, bool have_symbols) {
    LanguageInfo info{language_, {}, {}, {}, {}};
    std::vector<Symbol> symbols;
    for (auto& m : modules_) {
        auto begin = symbols.size();
        symbols.insert(symbols.end(), std::make_move_iterator(m.symbols.begin()), std::make_move_iterator(m.symbols.end()));
        ModuleInfo module{m.key.first, std::move(m.key.second), {}, {}};
        for (auto& t : m.types) {
            auto start = symbols.size();
            symbols.insert(symbols.end(), std::make_move_iterator(t.symbols.begin()), std::make_move_iterator(t.symbols.end()));
            module.types.push_back({t.key.first, std::move(t.key.second), have_symbols ? std::optional(SymbolRange{start, symbols.size()}) : std::nullopt});
        }
        if (have_symbols) module.symbols = SymbolRange{begin, symbols.size()};
        info.modules.push_back(std::move(module));
    }
    if (have_symbols) {
        symbols.insert(symbols.end(), std::make_move_iterator(unowned_.begin()), std::make_move_iterator(unowned_.end()));
        info.symbols = std::move(symbols);
    }
    if (paths) {
        Names seen;
        info.source_paths.emplace();
        for (auto& path : *paths) if (seen.insert(path).second) info.source_paths->push_back(std::move(path));
    }
    return info;
}
std::vector<Range> subtract_ranges(std::vector<Range> ranges, const std::vector<Range>& excluded) {
    for (auto [low, high] : excluded) {
        std::vector<Range> next;
        for (auto [start, end] : ranges) {
            if (end <= low || start >= high) next.emplace_back(start, end);
            else { if (start < low) next.emplace_back(start, low); if (end > high) next.emplace_back(high, end); }
        }
        ranges = std::move(next);
    }
    return ranges;
}
} // namespace symbol_parser::detail
