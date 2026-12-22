#include "internal.h"

namespace symbol_parser::detail {
namespace {
#include "../data/latin.inc"
bool ascii_byte(unsigned c) { return c == 9 || c == 10 || c == 13 || (c >= 0x20 && c <= 0x7e); }
bool latin_unit(unsigned c) { return ascii_byte(c) || (c >= 0xa0 && c <= 0xff); }
bool letters(std::string_view value) {
    unsigned run = 0;
    for (unsigned char c : value) { run = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ? run + 1 : 0; if (run >= 4) return true; }
    return false;
}
bool latin_script(std::int32_t cp) {
    auto it = std::lower_bound(latin_letters.begin(), latin_letters.end(), cp, [](auto range, auto value) { return range.second < value; });
    return it != latin_letters.end() && cp >= it->first;
}
struct Wide {
    StringCandidate item;
    std::tuple<bool, std::int64_t, bool, bool> evidence;
    bool has_wide;
};
template<class Item, class Function>
bool overlaps(const std::vector<Item>& items, std::uint64_t longest, std::uint64_t start, std::uint64_t end, Function predicate) {
    auto get = [](const auto& item) -> const StringCandidate& {
        if constexpr (std::is_same_v<Item, Wide>) return item.item;
        else return item;
    };
    auto first = start > longest ? start - longest : 0;
    auto it = std::lower_bound(items.begin(), items.end(), first, [&](const auto& item, auto pos) { return get(item).file_offset < pos; });
    for (; it != items.end() && get(*it).file_offset < end; ++it)
        if (get(*it).file_offset + get(*it).byte_length > start && predicate(*it)) return true;
    return false;
}

std::vector<StringCandidate> scan(Bytes chunk, std::uint64_t base) {
    auto raw = as_text(chunk);
    auto terminated = [&](std::size_t end) { return end == raw.size() || raw[end] == '\0'; };
    std::vector<StringCandidate> ascii, utf8_items;
    for (std::size_t pos = 0; pos < raw.size();) {
        if (!ascii_byte(static_cast<unsigned char>(raw[pos]))) { ++pos; continue; }
        auto start = pos;
        while (pos < raw.size() && ascii_byte(static_cast<unsigned char>(raw[pos]))) ++pos;
        if (pos - start >= 6 && terminated(pos)) ascii.push_back({base + start, pos - start, TextEncoding::Ascii, std::string(raw.substr(start, pos - start))});
    }
    auto read_cp = [&](std::size_t pos, std::int32_t& cp) -> std::size_t {
        auto c = static_cast<unsigned char>(raw[pos]);
        if (c < 0x80) { cp = c; return ascii_byte(c) ? 1 : 0; }
        auto n = utf8proc_iterate(reinterpret_cast<const utf8proc_uint8_t*>(raw.data() + pos), static_cast<utf8proc_ssize_t>(std::min<std::size_t>(4, raw.size() - pos)), &cp);
        return n > 0 ? static_cast<std::size_t>(n) : 0;
    };
    for (std::size_t pos = 0; pos < raw.size();) {
        std::int32_t cp = 0;
        if (!read_cp(pos, cp)) { ++pos; continue; }
        std::vector<std::pair<std::int32_t, std::size_t>> run;
        auto start = pos;
        bool non_ascii = false;
        while (pos < raw.size()) {
            auto n = read_cp(pos, cp);
            if (!n) break;
            run.emplace_back(cp, pos); non_ascii = non_ascii || cp > 0x7f; pos += n;
        }
        if (!non_ascii || run.size() < 6) continue;
        std::size_t first = 0;
        for (std::size_t i = 0; i <= run.size(); ++i) if (i == run.size() || !is_printable(run[i].first)) {
            if (i - first >= 6) {
                auto low = run[first].second, high = i == run.size() ? pos : run[i].second;
                auto piece = raw.substr(low, high - low);
                bool has_non_ascii = false, all_latin = true;
                unsigned ascii_letters = 0;
                for (std::size_t j = first; j < i; ++j) {
                    auto value = run[j].first;
                    if (value > 0x7f) { has_non_ascii = true; all_latin = all_latin && latin_script(value); }
                    else if ((value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z')) ++ascii_letters;
                }
                if (has_non_ascii && (letters(piece) || (all_latin && ascii_letters >= 3)) && terminated(high)) utf8_items.push_back({base + low, high - low, TextEncoding::Utf8, std::string(piece)});
            }
            first = i + 1;
        }
        (void)start;
    }
    std::vector<StringCandidate> single;
    std::uint64_t utf_longest = 0;
    for (const auto& item : utf8_items) utf_longest = std::max(utf_longest, item.byte_length);
    for (auto& item : ascii) if (!overlaps(utf8_items, utf_longest, item.file_offset, item.file_offset + item.byte_length,
        [&](const auto& other) { return other.file_offset <= item.file_offset && other.file_offset + other.byte_length >= item.file_offset + item.byte_length; })) single.push_back(std::move(item));
    single.insert(single.end(), std::make_move_iterator(utf8_items.begin()), std::make_move_iterator(utf8_items.end()));
    std::stable_sort(single.begin(), single.end(), [](const auto& a, const auto& b) { return a.file_offset < b.file_offset; });
    std::uint64_t single_longest = 0;
    for (const auto& item : single) single_longest = std::max(single_longest, item.byte_length);
    std::vector<Wide> wide;
    for (bool big : {false, true}) for (unsigned alignment : {0u, 1u}) {
        if (raw.size() < alignment) continue;
        auto count = (raw.size() - alignment) / 2;
        if (count < 6) continue;
        std::vector<unsigned> units(count);
        for (std::size_t i = 0; i < count; ++i) units[i] = static_cast<unsigned>(*integer(chunk, alignment + i * 2, 2, big));
        auto allowed = [](unsigned c) { return latin_unit(c) || (c >= 0x2000 && c <= 0x206f); };
        for (std::size_t pos = 0; pos < count;) {
            if (!allowed(units[pos])) { ++pos; continue; }
            auto start = pos;
            unsigned latin_run = 0, max_latin_run = 0;
            while (pos < count && allowed(units[pos])) { latin_run = latin_unit(units[pos]) ? latin_run + 1 : 0; max_latin_run = std::max(max_latin_run, latin_run); ++pos; }
            bool bom = start > 0 && units[start - 1] == 0xfeff;
            if (pos - start < 6 || (max_latin_run < 4 && !bom)) continue;
            std::size_t first = start;
            for (std::size_t i = start; i <= pos; ++i) if (i == pos || !is_printable(static_cast<std::int32_t>(units[i]))) {
                if (i <= first) { first = i + 1; continue; }
                bool bounded = i == count || units[i] == 0;
                bool piece_bom = first == start && bom;
                bool has_wide = std::any_of(units.begin() + static_cast<std::ptrdiff_t>(first), units.begin() + static_cast<std::ptrdiff_t>(i), [](auto unit) { return unit > 0xff; });
                std::vector<std::pair<std::size_t, std::size_t>> pieces;
                bool feature = false;
                unsigned run = 0;
                for (auto j = first; j < i; ++j) { run = units[j] <= 0xff ? run + 1 : 0; feature = feature || run >= 4; }
                if (!has_wide || piece_bom || (bounded && feature)) pieces.emplace_back(first, i);
                else for (auto j = first; j < i;) {
                    if (!latin_unit(units[j])) { ++j; continue; }
                    auto begin = j;
                    while (j < i && latin_unit(units[j])) ++j;
                    pieces.emplace_back(begin, j);
                }
                for (auto [low, high] : pieces) {
                    if (high - low < 6) continue;
                    bool ended = high == count || units[high] == 0;
                    if (!ended && !(units[high] > 0xff && is_alpha(static_cast<std::int32_t>(units[high])))) continue;
                    std::string value;
                    std::int64_t latin_count = 0, wide_count = 0;
                    for (auto j = low; j < high; ++j) { append_utf8(value, static_cast<std::int32_t>(units[j])); if (units[j] > 0xff) ++wide_count; else ++latin_count; }
                    bool has_bom = low > 0 && units[low - 1] == 0xfeff;
                    StringCandidate candidate{base + alignment + 2 * low, 2 * (high - low), big ? TextEncoding::Utf16Be : TextEncoding::Utf16Le, std::move(value)};
                    auto candidate_end = candidate.file_offset + candidate.byte_length;
                    if (wide_count && !has_bom && overlaps(single, single_longest, candidate.file_offset, candidate_end, [&](const auto& other) {
                        return (other.file_offset <= candidate.file_offset && other.file_offset + other.byte_length >= candidate_end) ||
                            (letters(other.value) && other.file_offset + other.byte_length < base + raw.size() && raw[static_cast<std::size_t>(other.file_offset + other.byte_length - base)] == '\0');
                    })) continue;
                    wide.push_back({std::move(candidate), {has_bom, latin_count - wide_count, ended, !big}, wide_count > 0});
                }
                first = i + 1;
            }
        }
    }
    std::stable_sort(wide.begin(), wide.end(), [](const auto& a, const auto& b) { return a.evidence > b.evidence; });
    std::vector<Wide> accepted;
    std::uint64_t longest = 0;
    for (auto& item : wide) {
        if (overlaps(accepted, longest, item.item.file_offset, item.item.file_offset + item.item.byte_length, [&](const auto& other) { return other.evidence > item.evidence; })) continue;
        longest = std::max(longest, item.item.byte_length);
        auto at = std::upper_bound(accepted.begin(), accepted.end(), item.item.file_offset, [](auto offset, const auto& other) { return offset < other.item.file_offset; });
        accepted.insert(at, std::move(item));
    }
    std::vector<StringCandidate> result;
    for (auto& item : single) if (!overlaps(accepted, longest, item.file_offset, item.file_offset + item.byte_length, [&](const auto& other) {
        return other.item.file_offset <= item.file_offset && other.item.file_offset + other.item.byte_length >= item.file_offset + item.byte_length;
    })) result.push_back(std::move(item));
    for (auto& item : accepted) result.push_back(std::move(item.item));
    return result;
}
} // namespace

std::vector<StringCandidate> collect_strings(Bytes data, const std::vector<Range>& ranges) {
    std::vector<StringCandidate> result;
    std::set<std::tuple<std::uint64_t, TextEncoding, std::uint64_t>> seen;
    for (auto [low, high] : ranges) {
        if (high <= low || !fits(data, low, high - low)) continue;
        auto candidates = scan(data.subspan(static_cast<std::size_t>(low), static_cast<std::size_t>(high - low)), low);
        for (auto& item : candidates) if (seen.emplace(item.file_offset, item.encoding, item.byte_length).second) result.push_back(std::move(item));
    }
    std::stable_sort(result.begin(), result.end(), [](const auto& a, const auto& b) { return std::tie(a.file_offset, a.encoding) < std::tie(b.file_offset, b.encoding); });
    return result;
}
} // namespace symbol_parser::detail
