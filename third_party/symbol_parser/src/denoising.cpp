#include "symbol_parser/denoising.h"
#include "internal.h"

#include <bit>
#include <cmath>
#include <cstring>
#include <queue>

#include <marisa.h>

namespace symbol_parser {
using namespace detail;
namespace {
namespace rules {
#include "../data/projection.inc"
#include "../data/grouping.inc"
#include "../data/lexicon.inc"
}
using namespace rules::projection;

struct Lexicon {
    marisa::Trie trie;
    std::vector<double> costs;
    Lexicon() {
        trie.map(rules::lexicon_trie.data(), rules::lexicon_trie.size());
        auto varint = [](std::size_t& cursor) {
            std::uint64_t value = 0;
            for (unsigned shift = 0;; shift += 7) {
                auto byte = rules::lexicon_cost_deltas[cursor++];
                value |= std::uint64_t(byte & 127) << shift;
                if (!(byte & 128)) return value;
            }
        };
        auto unzig = [](std::uint64_t value) {
            return value & 1 ? -static_cast<std::int64_t>(value / 2) - 1 : static_cast<std::int64_t>(value / 2);
        };
        std::vector<double> sorted(rules::lexicon_cost_count);
        for (std::size_t block = 0; block < rules::lexicon_cost_offsets.size(); ++block) {
            std::size_t cursor = rules::lexicon_cost_offsets[block];
            std::uint64_t bits = 0;
            std::memcpy(&bits, rules::lexicon_cost_deltas.data() + cursor, sizeof(bits));
            cursor += sizeof(bits);
            auto start = block * rules::lexicon_cost_block_size;
            sorted[start] = std::bit_cast<double>(bits);
            std::int64_t first = 0, second = 0;
            for (std::size_t i = 1; i < rules::lexicon_cost_block_size && start + i < sorted.size(); ++i) {
                auto delta = varint(cursor);
                if (i == 1) first = static_cast<std::int64_t>(delta);
                else if (i == 2) { second = unzig(delta); first += second; }
                else { second += unzig(delta); first += second; }
                bits += static_cast<std::uint64_t>(first);
                sorted[start + i] = std::bit_cast<double>(bits);
            }
        }
        costs.resize(rules::lexicon_word_count);
        constexpr auto missing = (std::uint32_t{1} << rules::lexicon_cost_id_bits) - 1;
        for (std::size_t i = 0; i < costs.size(); ++i) {
            auto bit = i * rules::lexicon_cost_id_bits, offset = bit / 8;
            auto packed = std::uint32_t(rules::lexicon_cost_ids[offset]) |
                (std::uint32_t(rules::lexicon_cost_ids[offset + 1]) << 8) |
                (std::uint32_t(rules::lexicon_cost_ids[offset + 2]) << 16);
            auto index = (packed >> (bit % 8)) & missing;
            if (index != missing) costs[i] = sorted[index];
        }
    }
    bool known(std::size_t id) const {
        return (rules::lexicon_known[id / 8] & (1u << (id % 8))) != 0;
    }
};
const Lexicon& lexicon() { static const Lexicon value; return value; }

class Phrases {
    struct Node { std::map<std::int32_t, std::size_t> next; std::size_t failure = 0, length = 0; };
    std::vector<Node> nodes_{1};
    static std::int32_t fold(std::int32_t cp) {
        if (cp == 0x130 || cp == 0x131) return 'i';
        if (cp == 0x17f) return 's';
        return utf8proc_tolower(cp);
    }
public:
    Phrases() {
        for (auto phrase : LIBRARY_PARTS) {
            auto cps = codepoints(phrase);
            std::size_t node = 0;
            for (auto [cp, pos] : *cps) {
                (void)pos; cp = fold(cp);
                auto it = nodes_[node].next.find(cp);
                if (it == nodes_[node].next.end()) { auto next = nodes_.size(); nodes_[node].next.emplace(cp, next); nodes_.emplace_back(); node = next; }
                else node = it->second;
            }
            nodes_[node].length = std::max(nodes_[node].length, cps->size());
        }
        std::queue<std::size_t> queue;
        for (auto [cp, child] : nodes_[0].next) { (void)cp; queue.push(child); }
        while (!queue.empty()) {
            auto node = queue.front(); queue.pop();
            for (auto [cp, child] : nodes_[node].next) {
                auto fallback = nodes_[node].failure;
                while (fallback && !nodes_[fallback].next.contains(cp)) fallback = nodes_[fallback].failure;
                if (auto it = nodes_[fallback].next.find(cp); it != nodes_[fallback].next.end()) nodes_[child].failure = it->second;
                // Shorter suffix outputs are traversed when matching, preserving leftmost-longest selection.
                queue.push(child);
            }
        }
    }
    std::vector<Range> ranges(std::string_view value) const {
        auto cps = codepoints(value);
        std::map<std::size_t, std::size_t> longest;
        std::size_t node = 0;
        for (std::size_t i = 0; i < cps->size(); ++i) {
            auto cp = fold((*cps)[i].first);
            while (node && !nodes_[node].next.contains(cp)) node = nodes_[node].failure;
            if (auto it = nodes_[node].next.find(cp); it != nodes_[node].next.end()) node = it->second;
            for (auto output = node; output; output = nodes_[output].failure) if (auto length = nodes_[output].length) {
                auto start = (*cps)[i + 1 - length].second;
                auto end = i + 1 < cps->size() ? (*cps)[i + 1].second : value.size();
                longest[start] = std::max(longest[start], end);
            }
        }
        std::vector<Range> result;
        std::size_t cursor = 0;
        for (auto [start, end] : longest) if (start >= cursor) { result.emplace_back(start, end); cursor = end; }
        return result;
    }
    std::string remove(std::string_view value) const {
        std::string result;
        std::size_t cursor = 0;
        for (auto [start, end] : ranges(value)) { result += value.substr(cursor, static_cast<std::size_t>(start) - cursor); result += ' '; cursor = static_cast<std::size_t>(end); }
        result += value.substr(cursor);
        return result;
    }
};
const Phrases& phrases() { static const Phrases value; return value; }

Names known_names(const PeFile& file) {
    Names names;
    if (file.imports) for (const auto& module : *file.imports) if (module.symbols) for (const auto& symbol : *module.symbols)
        if (const auto* named = std::get_if<NamedImport>(&symbol.identity)) names.insert(named->name);
    if (file.exports) for (const auto& item : *file.exports) names.insert(item.names.begin(), item.names.end());
    for (const auto& language : file.languages) {
        auto deps = dependencies(language.source_paths);
        if (language.symbols) for (const auto& symbol : *language.symbols) {
            names.insert(symbol.name);
            if (symbol.demangled_name) names.insert(*symbol.demangled_name);
            if (language.language == Language::Go && system_symbol(Language::Go, symbol.name, "", deps)) {
                auto dot = symbol.name.rfind('.'); names.insert(symbol.name.substr(dot == std::string::npos ? 0 : dot + 1));
            }
        }
        if (language.source_paths) names.insert(language.source_paths->begin(), language.source_paths->end());
        for (const auto& module : language.modules) { names.insert(module.name); for (const auto& type : module.types) names.insert(type.name); }
    }
    return names;
}
bool repeats(std::string_view value, const Names& names) {
    if (names.contains(value)) return true;
    auto cps = codepoints(value);
    return cps && cps->size() > 1 && !is_alpha((*cps)[0].first) && names.contains(value.substr((*cps)[1].second));
}
struct WordMeasure { std::size_t words = 0, covered = 0; };
WordMeasure token_measure(std::string_view token) {
    const auto& data = lexicon();
    const std::string reverse(token.rbegin(), token.rend());
    marisa::Agent query;
    query.set_query(reverse.data(), reverse.size());
    bool known = data.trie.lookup(query) && data.known(query.key().id());
    if (token.size() < 6 || known) return known ? WordMeasure{1, token.size()} : WordMeasure{};
    std::vector<double> cost(token.size() + 1, std::numeric_limits<double>::infinity());
    std::vector<std::size_t> lengths(token.size() + 1, 1);
    cost[0] = 0;
    for (std::size_t end = 1; end <= token.size(); ++end) {
        std::pair<double, std::size_t> best{std::numeric_limits<double>::infinity(), 1};
        query.set_query(reverse.data() + token.size() - end, std::min(end, rules::lexicon_max_word_length));
        while (data.trie.common_prefix_search(query)) {
            auto value = data.costs[query.key().id()];
            if (value == 0) continue;
            auto length = query.key().length();
            auto total = cost[end - length] + value;
            if (std::pair{total, length} < best) best = {total, length};
        }
        cost[end] = best.first; lengths[end] = best.second;
    }
    WordMeasure result;
    for (auto pos = token.size(); pos;) {
        auto length = lengths[pos];
        if (length >= 3) {
            query.set_query(reverse.data() + token.size() - pos, length);
            if (data.trie.lookup(query) && data.known(query.key().id())) { ++result.words; result.covered += length; }
        }
        pos -= length;
    }
    return result;
}
std::pair<std::size_t, double> words(std::string_view value, std::unordered_map<std::string, WordMeasure>& cache) {
    auto cps = codepoints(value);
    std::size_t characters = 0;
    if (cps) {
        for (const auto& [cp, pos] : *cps) { (void)pos; if (!is_space(cp)) ++characters; }
        for (std::size_t i = 0; i < cps->size();) {
            auto cat = utf8proc_category((*cps)[i].first);
            if (cat < UTF8PROC_CATEGORY_PC || cat > UTF8PROC_CATEGORY_PO) { ++i; continue; }
            auto start = i;
            while (i < cps->size()) { cat = utf8proc_category((*cps)[i].first); if (cat < UTF8PROC_CATEGORY_PC || cat > UTF8PROC_CATEGORY_PO) break; ++i; }
            if (i - start <= 2) characters -= i - start;
        }
    }
    std::size_t recognized = 0, covered = 0;
    for (const auto& token : _ALPHA_TOKEN_RE.all(value)) {
        auto name = lower(token.group());
        auto it = cache.find(name);
        if (it == cache.end()) it = cache.emplace(name, token_measure(name)).first;
        recognized += it->second.words; covered += it->second.covered;
    }
    return {recognized, characters ? double(covered) / double(characters) : 0};
}
struct Analysis { TextMatches matches; std::size_t category = 4; double score = 0; bool admitted = false, eligible = false; };
Analysis analyze(std::string_view value, const Names& deps, std::unordered_map<std::string, WordMeasure>& cache, bool filter_text, bool filter_symbols) {
    Analysis result;
    result.matches = text_matches(value);
    std::size_t count = 0;
    for (std::size_t i = 0; i < 4; ++i) if (!result.matches[i].empty()) { if (!count) result.category = i; ++count; }
    static constexpr std::array<double, 5> weights{40, 35, 25, 40, 0};
    result.score = weights[result.category] + std::min(10.0, 5.0 * double(count ? count - 1 : 0));
    auto lowered = lower(trim(value));
    bool whole = LIBRARY_VALUES.contains(lowered) || std::ranges::any_of(LIBRARY_PREFIXES, [&](auto prefix) { return lowered.starts_with(prefix); }) || library_message(trim(value));
    bool boilerplate = whole || !phrases().ranges(value).empty() || contains_library_path(value);
    bool infrastructure = std::ranges::any_of(result.matches[0], [](const auto& domain) { return _INFRASTRUCTURE_DOMAINS.contains(domain); });
    if (boilerplate || infrastructure) result.score *= 0.5;
    auto [word_count, coverage] = words(value, cache);
    auto cps = codepoints(value);
    result.score += 10 * coverage + 4 * double(std::min<std::size_t>(cps ? cps->size() : 0, 64)) / 64;
    auto content = result.matches;
    if (boilerplate) {
        auto remainder = whole ? "" : phrases().remove(remove_library_paths(value));
        content = text_matches(remainder);
        std::tie(word_count, coverage) = words(remainder, cache);
    }
    bool content_anchor = std::ranges::any_of(std::span(content).first(4), [](const auto& branches) { return !branches.empty(); });
    result.admitted = content_anchor || (word_count >= 2 && coverage >= 0.7);
    result.eligible = (!filter_text || result.admitted) && (!filter_symbols || !symbol_text(value, deps));
    return result;
}
struct CandidateView { const std::string& value; std::uint64_t order; TextEncoding encoding; };
struct Group { std::vector<std::size_t> members; bool similar = false; std::size_t display_limit = 0; };
std::vector<Group> groups(const std::vector<std::size_t>& ranked, std::span<const CandidateView> items,
                          const std::map<std::string, Analysis>& analyses, const std::vector<const StringDisplay*>& displays) {
    using namespace rules::grouping;
    struct Value { std::size_t category; std::string value; std::vector<std::size_t> members; bool consumed = false; };
    std::vector<Value> values;
    std::map<std::pair<std::size_t, std::string>, std::size_t> index;
    for (std::size_t pos = 0; pos < ranked.size(); ++pos) {
        const auto& item = items[ranked[pos]];
        auto cat = analyses.at(item.value).category;
        auto [it, added] = index.try_emplace({cat, item.value}, values.size());
        if (added) values.push_back({cat, item.value, {}, false});
        values[it->second].members.push_back(pos);
    }
    std::vector<Group> result;
    auto collect = [&](const auto& buckets) {
        for (const auto& [key, identities] : buckets) {
            (void)key;
            if (identities.size() < 2) continue;
            Group group{{}, true, 0};
            for (auto id : identities) { if (values[id].consumed) continue; values[id].consumed = true; group.members.insert(group.members.end(), values[id].members.begin(), values[id].members.end()); }
            if (!group.members.empty()) { std::ranges::sort(group.members); result.push_back(std::move(group)); }
        }
    };
    std::map<std::vector<std::string>, std::vector<std::size_t>> patterns;
    for (std::size_t i = 0; i < values.size(); ++i) {
        const auto& value = values[i];
        std::vector<std::string> key{std::to_string(value.category)};
        std::size_t start = 0, literal_chars = 0;
        auto add = [&](std::string_view part) { auto literal = _SEPARATOR_RUN_RE.replace(part, ""); auto cps = codepoints(literal); literal_chars += cps ? cps->size() : 0; key.push_back(literal); };
        for (const auto& m : _VARIABLE_RUN_RE.all(value.value)) { add(std::string_view(value.value).substr(start, m.start() - start)); start = m.end(); }
        add(std::string_view(value.value).substr(start));
        if (literal_chars >= 3) patterns[key].push_back(i);
    }
    collect(patterns);
    std::map<std::pair<std::size_t, std::string>, std::vector<std::size_t>> prefixes;
    for (std::size_t i = 0; i < values.size(); ++i) if (!values[i].consumed) {
        const auto& value = values[i];
        std::optional<std::string> prefix;
        if (value.category == 2) { auto m = _DIRECTORY_ENTRY_RE.match(value.value); if (m && m->end() == value.value.size()) prefix = std::string(m->group(1)); }
        else if (value.category == 0) if (auto suffix = public_suffix(value.value)) prefix = value.value.substr(0, value.value.size() - suffix->size());
        if (prefix) { auto literal = _SEPARATOR_RUN_RE.replace(*prefix, ""); auto cps = codepoints(literal); if (cps && cps->size() >= 3) prefixes[{value.category, *prefix}].push_back(i); }
    }
    collect(prefixes);
    for (const auto& value : values) if (!value.consumed) result.push_back({value.members, false, 0});
    std::ranges::sort(result, [](const auto& a, const auto& b) { return a.members.front() < b.members.front(); });
    for (auto& group : result) {
        std::set<std::string_view> unique;
        for (auto position : group.members) if (auto* display = displays[ranked[position]]) unique.insert(display->text);
        group.display_limit = unique.size();
    }
    return result;
}
} // namespace

LanguageSelection select_symbols(const LanguageInfo& language) {
    LanguageSelection result;
    auto deps = dependencies(language.source_paths);
    std::vector<bool> hidden(language.symbols ? language.symbols->size() : 0);
    auto hide = [&](const std::optional<SymbolRange>& range) { if (range) std::fill(hidden.begin() + static_cast<std::ptrdiff_t>(range->begin), hidden.begin() + static_cast<std::ptrdiff_t>(range->end), true); };
    for (std::size_t index = 0; index < language.modules.size(); ++index) {
        const auto& module = language.modules[index];
        if (system_module(language.language, module.name, deps)) { hide(module.symbols); continue; }
        SelectedModule selected{index, {}};
        for (std::size_t i = 0; i < module.types.size(); ++i) {
            const auto& type = module.types[i];
            auto qualified = module.name == "::" ? type.name : module.name + "::" + type.name;
            if (system_symbol(Language::Cpp, qualified, "", {}) || system_module(language.language, qualified, deps)) hide(type.symbols);
            else selected.type_indices.push_back(i);
        }
        result.modules.push_back(std::move(selected));
    }
    if (language.symbols) for (std::size_t i = 0; i < language.symbols->size(); ++i) {
        const auto& symbol = (*language.symbols)[i];
        if (!hidden[i] && !system_symbol(language.language, symbol.name, symbol.demangled_name.value_or(""), deps)) result.symbol_indices.push_back(i);
    }
    if (language.source_paths) for (std::size_t i = 0; i < language.source_paths->size(); ++i) if (!system_path(language.language, (*language.source_paths)[i])) result.source_path_indices.push_back(i);
    return result;
}

namespace {
StringSelection select_text(std::span<const CandidateView> items, std::span<const StringDisplay> display_values,
    std::size_t budget_bytes, const Names& names, const Names& deps, bool filter_text, bool filter_symbols,
    std::size_t item_limit) {
    std::map<std::tuple<std::uint64_t, TextEncoding, std::string>, std::size_t> identities;
    std::vector<std::size_t> unique;
    std::vector<std::size_t> canonical(items.size());
    for (std::size_t i = 0; i < items.size(); ++i) {
        auto [it, added] = identities.try_emplace({items[i].order, items[i].encoding, items[i].value}, i);
        canonical[i] = it->second;
        if (added) unique.push_back(i);
    }
    std::vector<const StringDisplay*> displays(items.size(), nullptr);
    for (const auto& value : display_values) if (!repeats(items[value.string_index].value, names) && !displays[canonical[value.string_index]]) displays[canonical[value.string_index]] = &value;
    std::map<std::string, Analysis> analyses;
    std::unordered_map<std::string, WordMeasure> word_cache;
    for (auto i : unique) if (!analyses.contains(items[i].value)) analyses.emplace(items[i].value, analyze(items[i].value, deps, word_cache, filter_text, filter_symbols));
    static constexpr std::array<std::string_view, 5> encodings{"ascii", "utf-8", "utf-16le", "utf-16be", ""};
    static constexpr std::array<std::string_view, 5> categories{"network", "command", "path", "registry", "other"};
    auto rank_key = [&](std::size_t pos) {
        const auto& item = items[pos]; const auto& analysis = analyses.at(item.value);
        return std::tuple{!displays[pos] || !analysis.eligible, !analysis.admitted, -analysis.score, item.order,
                          encodings[static_cast<std::size_t>(item.encoding)], categories[analysis.category], std::string_view(item.value)};
    };
    std::stable_sort(unique.begin(), unique.end(), [&](auto a, auto b) { return rank_key(a) < rank_key(b); });
    auto grouped = groups(unique, items, analyses, displays);
    std::vector<std::size_t> group_of(unique.size());
    for (std::size_t i = 0; i < grouped.size(); ++i) for (auto member : grouped[i].members) group_of[member] = i;
    using Key = std::tuple<int, std::size_t, std::string>;
    struct Candidate { std::size_t position; double base; std::vector<std::pair<Key, double>> keys; };
    std::vector<Candidate> candidates;
    for (std::size_t position = 0; position < unique.size(); ++position) {
        auto index = unique[position];
        const auto& analysis = analyses.at(items[index].value);
        if (!displays[index] || !analysis.eligible || !grouped[group_of[position]].display_limit) continue;
        Candidate candidate{position, 1 + analysis.score, {}};
        bool any = false;
        for (std::size_t category = 0; category < 4; ++category) if (!analysis.matches[category].empty()) {
            any = true; candidate.keys.push_back({{0, category, ""}, 0.5});
            for (const auto& branch : analysis.matches[category]) candidate.keys.push_back({{1, category, branch}, 1});
        }
        if (!any) candidate.keys.push_back({{0, 4, ""}, 0.5});
        if (grouped[group_of[position]].similar) candidate.keys.push_back({{2, group_of[position], ""}, 0.5});
        candidates.push_back(std::move(candidate));
    }
    std::map<Key, std::size_t> coverage;
    auto ratio = [&](std::size_t candidate_index) {
        const auto& candidate = candidates[candidate_index];
        double total = 0, novelty = 0;
        for (const auto& [key, weight] : candidate.keys) { total += weight; novelty += weight * std::pow(0.5, double(coverage[key])); }
        if (total) novelty /= total; else novelty = 1;
        return candidate.base * (0.05 + 0.95 * novelty) / double(displays[unique[candidate.position]]->byte_cost);
    };
    using HeapEntry = std::pair<double, std::size_t>;
    std::priority_queue<HeapEntry, std::vector<HeapEntry>, std::greater<>> heap;
    for (std::size_t i = 0; i < candidates.size(); ++i) heap.emplace(-ratio(i), i);
    std::vector<std::size_t> chosen, group_counts(grouped.size());
    std::array<std::size_t, 5> category_counts{};
    std::set<std::pair<std::size_t, std::string>> shown_values;
    auto remaining = budget_bytes;
    while (!heap.empty() && chosen.size() < item_limit) {
        auto [old_ratio, id] = heap.top(); heap.pop(); (void)old_ratio;
        const auto& candidate = candidates[id];
        auto position = candidate.position, index = unique[position], group_index = group_of[position];
        const auto& group = grouped[group_index];
        const auto& item = items[index];
        auto category = analyses.at(item.value).category;
        if (category_counts[category] >= 100 || group_counts[group_index] >= group.display_limit || shown_values.contains({group_index, item.value})) continue;
        auto cost = displays[index]->byte_cost;
        if (cost > remaining) continue;
        auto current = -ratio(id);
        if (!heap.empty() && std::pair{current, id} > heap.top()) { heap.emplace(current, id); continue; }
        remaining -= cost; chosen.push_back(position); ++category_counts[category]; ++group_counts[group_index];
        if (group.similar) shown_values.emplace(group_index, item.value);
        for (const auto& [key, weight] : candidate.keys) { (void)weight; ++coverage[key]; }
    }
    std::ranges::sort(chosen);
    StringSelection result{{}, candidates.size() - chosen.size()};
    std::set<std::string_view> shown;
    for (auto position : chosen) {
        auto* display = displays[unique[position]];
        if (shown.insert(display->text).second) result.string_indices.push_back(display->string_index);
    }
    return result;
}
} // namespace

StringSelection select_strings(const PeFile& file, std::span<const StringDisplay> displays, std::size_t budget_bytes) {
    std::vector<CandidateView> items;
    for (const auto& item : *file.strings) items.push_back({item.value, item.file_offset, item.encoding});
    Names deps;
    for (const auto& language : file.languages) { auto roots = dependencies(language.source_paths); deps.insert(roots.begin(), roots.end()); }
    return select_text(items, displays, budget_bytes, known_names(file), deps, true, true, items.size());
}

StringSelection select_strings(const ManagedInfo& info, std::span<const StringDisplay> display_values, std::size_t budget_bytes) {
    std::vector<CandidateView> items;
    for (const auto& item : *info.strings) items.push_back({item.value, items.size(), TextEncoding::Utf8});
    std::vector<StringDisplay> displays;
    for (const auto& item : display_values) if ((*info.strings)[item.string_index].source != ManagedStringSource::Identifier) displays.push_back(item);
    return select_text(items, displays, budget_bytes, {}, {}, false, false, 400);
}
} // namespace symbol_parser
