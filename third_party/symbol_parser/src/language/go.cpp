#include "../internal.h"

namespace symbol_parser::detail {
namespace {
struct GoTable {
    std::uint64_t base = 0, count = 0, functions = 0, names = 0, text = 0, moduledata = 0;
    unsigned generation = 0, width = 0, row = 0;
    std::optional<Range> files;
    std::vector<Range> excluded;
};
struct GoFunction { std::uint64_t entry; std::string raw; std::optional<std::uint64_t> id; };

std::vector<GoFunction> functions(const Image& image, const GoTable& table, std::vector<std::string>& gaps, bool first = false) {
    bool narrow = table.generation >= 18;
    unsigned width = narrow ? 4 : table.width;
    unsigned id_offset = table.generation == 2 ? table.width + 28 : table.generation == 16 ? table.width + 32 : table.generation == 18 ? 36 : 40;
    std::vector<GoFunction> result;
    for (std::uint64_t i = 0; i < table.count; ++i) {
        auto pos = table.functions + i * table.row;
        auto entry = integer(image.data, pos, width), record = integer(image.data, pos + width, width);
        if (!entry || !record) { gaps.push_back("Go functab is truncated; remaining functions were not obtained."); break; }
        auto origin = table.generation == 2 ? table.base : table.functions;
        if (*record > image.data.size() || origin > image.data.size() - *record) { gaps.push_back("A Go function record is outside the file; that function was omitted."); continue; }
        auto name_offset = integer(image.data, origin + *record + width, 4);
        if (!name_offset || *name_offset > image.data.size() || table.names > image.data.size() - *name_offset) { gaps.push_back("A Go function name offset is unreadable; that function was omitted."); continue; }
        auto start = table.names + *name_offset;
        auto name = c_string(image.data, start, std::min<std::uint64_t>(image.data.size(), start + 4096));
        if (!name) { gaps.push_back("A Go function name has no readable terminator; that function was omitted."); continue; }
        if (narrow && *entry > UINT64_MAX - table.text) { gaps.push_back("A Go function entry overflows its address; that function was omitted."); continue; }
        result.push_back({narrow ? table.text + *entry : *entry, std::string(*name), integer(image.data, origin + *record + id_offset, 1)});
        if (first) break;
    }
    return result;
}

std::optional<GoTable> header(const Image& image, std::uint64_t base, unsigned generation, unsigned width) {
    std::array<std::uint64_t, 8> words{};
    for (unsigned i = 0; i < 8; ++i) {
        auto value = integer(image.data, base + 8 + i * width, width);
        if (!value) return {};
        words[i] = *value;
    }
    if (!words[0] || words[0] >= 10'000'000) return {};
    GoTable t{};
    t.base = base; t.generation = generation; t.width = width; t.count = words[0];
    if (generation == 2) { t.functions = base + 8 + width; t.names = base; t.row = 2 * width; }
    else if (generation == 16) {
        if (std::ranges::any_of(std::span(words).subspan(2, 5), [&](auto offset) { return offset > image.data.size() || base > image.data.size() - offset; })) return {};
        t.functions = base + words[6]; t.names = base + words[2]; t.files = Range{base + words[4], base + words[5]}; t.row = 2 * width;
        t.excluded = {{base + words[2], base + words[3]}, *t.files};
    } else {
        if (std::ranges::any_of(std::span(words).subspan(3), [&](auto offset) { return offset > image.data.size() || base > image.data.size() - offset; })) return {};
        auto address = image.address(base);
        if (!address || (width == 4 && *address > UINT32_MAX)) return {};
        std::string needle(width, '\0');
        for (unsigned i = 0; i < width; ++i) needle[i] = static_cast<char>(*address >> (8 * i));
        bool found = false;
        for (const auto& s : image.segments) {
            if (s.executable || s.file_offset > image.data.size()) continue;
            auto end = s.file_offset + std::min<std::uint64_t>(s.file_size, image.data.size() - s.file_offset);
            auto data = as_text(image.data);
            auto pos = data.find(needle, static_cast<std::size_t>(s.file_offset));
            while (pos != std::string_view::npos && pos + width <= end) {
                auto text = integer(image.data, pos + 22 * width, width);
                if (text && image.offset(*text, true)) { t.moduledata = pos; t.text = *text; found = true; break; }
                pos = data.find(needle, pos + 1);
            }
            if (found) break;
        }
        if (!found) return {};
        t.functions = base + words[7]; t.names = base + words[3]; t.files = Range{base + words[5], base + words[6]}; t.row = 8;
        t.excluded = {{base + words[3], base + words[4]}, *t.files};
    }
    std::vector<std::string> ignored;
    auto first = functions(image, t, ignored, true);
    if (first.empty() || first.front().raw.empty()) return {};
    return t;
}

std::pair<std::string, std::string> owner(std::string_view name) {
    auto boundary = std::min(name.find('['), name.find('('));
    if (boundary == std::string_view::npos) boundary = name.size();
    auto slash = name.substr(0, boundary).rfind('/');
    auto dot = name.find('.', slash == std::string_view::npos ? 0 : slash + 1);
    if (dot == std::string_view::npos || dot > boundary || dot == 0 || (slash != std::string_view::npos && dot == slash + 1)) return {};
    std::string package(name.substr(0, dot));
    if (package.find(':') != std::string::npos || package == "go" || package == "type") return {};
    auto rest = name.substr(dot + 1);
    if (rest.starts_with("(*") && rest.find(')') != std::string_view::npos) {
        auto type = rest.substr(2, rest.find(')') - 2);
        type = type.substr(0, type.find('['));
        return {package, std::string(type)};
    }
    std::vector<std::string> parts;
    int depth = 0;
    std::size_t start = 0;
    for (std::size_t i = 0; i < rest.size(); ++i) {
        if (rest[i] == '[' || rest[i] == '(') ++depth;
        if (rest[i] == ']' || rest[i] == ')') --depth;
        if (rest[i] == '.' && depth == 0) { parts.emplace_back(rest.substr(start, i - start)); start = i + 1; }
    }
    parts.emplace_back(rest.substr(start));
    static const Regex closure(R"((?:func|gowrap|deferwrap)\d+|\d+)");
    if (parts.size() >= 2 && parts[0] != "init" && parts[0] != "glob" && !parts[1].empty() && !closure.full(parts[1]))
        return {package, parts[0].substr(0, parts[0].find('['))};
    return {package, {}};
}
} // namespace

std::optional<LanguageInfo> collect_go(const Image& image, std::vector<std::string>& gaps, std::vector<Range>& excluded) {
    std::optional<GoTable> table;
    for (std::size_t pos = 4; fits(image.data, pos, 4); ++pos) {
        if (image.data[pos] != std::byte{0} || image.data[pos + 1] != std::byte{0}) continue;
        auto min_lc = *integer(image.data, pos + 2, 1), width = *integer(image.data, pos + 3, 1);
        if ((min_lc != 1 && min_lc != 2 && min_lc != 4) || (width != 4 && width != 8)) continue;
        auto magic = *integer(image.data, pos - 4, 4);
        unsigned generation = magic == 0xfffffffb ? 2 : magic == 0xfffffffa ? 16 : magic == 0xfffffff0 ? 18 : magic == 0xfffffff1 ? 20 : 0;
        if (!generation) {
            std::vector<std::uint64_t> offsets;
            for (unsigned i = 0; i < 8; ++i) {
                auto w = integer(image.data, pos - 4 + 8 + i * width, static_cast<unsigned>(width));
                if (!w) break;
                offsets.push_back(*w);
            }
            auto header_size = 8 + 8 * width;
            if (offsets.size() != 8 || !offsets[0] || offsets[0] >= 10'000'000 || offsets[3] < header_size || offsets[3] > header_size + 64 || !std::is_sorted(offsets.begin() + 3, offsets.end())) continue;
            generation = 20;
        }
        table = header(image, pos - 4, generation, static_cast<unsigned>(width));
        if (table) break;
    }
    if (!table) return {};
    LanguageBuilder builder(Language::Go);
    std::optional<std::string> version, module_text;
    std::string_view build_magic("\xff Go buildinf:", 14);
    auto build = as_text(image.data).find(build_magic);
    if (build != std::string_view::npos && fits(image.data, build, 32)) {
        auto width = static_cast<unsigned>(*integer(image.data, build + 14, 1));
        auto flags = *integer(image.data, build + 15, 1);
        std::array<std::optional<std::string>, 2> values;
        if (flags & 2) {
            auto cursor = build + 32;
            for (auto& value : values) {
                auto size = uleb(image.data, cursor);
                if (!size || !fits(image.data, cursor, *size)) break;
                value = std::string(as_text(image.data.subspan(cursor, static_cast<std::size_t>(*size))));
                cursor += static_cast<std::size_t>(*size);
            }
        } else if (width == 4 || width == 8) {
            for (std::size_t i = 0; i < 2; ++i) {
                auto address = integer(image.data, build + 16 + i * width, width, bool(flags & 1));
                auto raw = address ? image.read(*address, 2 * width) : std::nullopt;
                if (!raw) continue;
                auto pointer = integer(*raw, 0, width, bool(flags & 1)), size = integer(*raw, width, width, bool(flags & 1));
                auto body = image.read(*pointer, *size);
                if (body) values[i] = std::string(as_text(*body));
            }
        }
        version = values[0] ? utf8(*values[0]) : std::nullopt;
        module_text = values[1];
        if (module_text && module_text->size() >= 33 && (*module_text)[module_text->size() - 17] == '\n') module_text = module_text->substr(16, module_text->size() - 32);
        if (module_text) module_text = utf8(*module_text);
        if (module_text) {
            for (const auto& line : split(*module_text, "\n")) {
                auto fields = split(line, "\t");
                if (fields.size() >= 2 && (fields[0] == "mod" || fields[0] == "dep") && !fields[1].empty()) builder.add({{ModuleKind::Module, fields[1]}});
            }
        } else gaps.push_back("Go buildinfo module text is unreadable; build dependencies were not obtained.");
    }
    auto rows = functions(image, *table, gaps);
    static const Names entries{"runtime.rt0_go", "runtime.main", "main.main"};
    static const Names core{"errors.(*errorString).Error", "os.(*File).Write", "syscall.Errno.Error", "syscall.(*LazyDLL).Load", "internal/poll.(*FD).Write", "sync.(*Once).doSlow"};
    Names raw_names;
    std::map<std::uint64_t, std::string> raw_by_entry;
    for (const auto& row : rows) { raw_names.insert(row.raw); raw_by_entry[row.entry] = row.raw; }
    bool obfuscated = !std::ranges::all_of(entries, [&](const auto& n) { return raw_names.contains(n); }) || !std::ranges::any_of(core, [&](const auto& n) { return raw_names.contains(n); });
    int minor = -1;
    static const Regex version_pattern(R"(go1\.(\d+))");
    if (version) if (auto m = version_pattern.search(*version)) {
        auto number = m->group(1);
        std::from_chars(number.data(), number.data() + number.size(), minor);
    }
    int main_id = minor >= 12 && minor <= 16 ? 1 : minor == 17 ? 18 : minor >= 18 && minor <= 21 ? 17 : minor >= 22 && minor <= 24 ? 18 : minor >= 25 && minor <= 27 ? 17 : -1;
    std::map<std::uint64_t, std::string> structural;
    if (main_id < 0) gaps.push_back("Go funcID layout is unverified for the build version; runtime.main and package initializers were not structurally checked.");
    else {
        std::vector<std::uint64_t> candidates;
        for (const auto& row : rows) if (row.id && *row.id == static_cast<unsigned>(main_id)) candidates.push_back(row.entry);
        if (candidates.size() == 1) { if (raw_by_entry[candidates[0]] != "runtime.main") structural[candidates[0]] = "runtime.main"; }
        else gaps.push_back("Go funcID does not identify a unique runtime.main; that structural name was not restored.");
        unsigned task_word = minor >= 21 && minor <= 25 ? 58 : minor == 26 ? 59 : minor == 27 ? 56 : 0;
        if (task_word && table->moduledata) {
            auto pos = table->moduledata + task_word * image.pointer_size;
            auto array = integer(image.data, pos, image.pointer_size), count = integer(image.data, pos + image.pointer_size, image.pointer_size);
            auto mapped = array ? image.offset(*array) : std::nullopt;
            if (!mapped || !count || *count > image.data.size() / image.pointer_size) gaps.push_back("Go moduledata.inittasks is unreadable; package initializer names were not restored.");
            else {
                std::size_t order = 0;
                static const Regex init_name(R"(\.init(?:\.\d+)?\z)");
                for (std::uint64_t i = 0; i < *count; ++i) {
                    auto task_va = integer(image.data, *mapped + i * image.pointer_size, image.pointer_size);
                    auto state = task_va ? image.word(*task_va, 4) : std::nullopt;
                    auto nfns = task_va ? image.word(*task_va + 4, 4) : std::nullopt;
                    std::vector<std::uint64_t> functions_in_task;
                    bool valid = state == 0 && nfns && *nfns <= image.data.size() / image.pointer_size;
                    if (valid) for (std::uint64_t j = 0; j < *nfns; ++j) {
                        auto fn = image.word(*task_va + 8 + j * image.pointer_size);
                        if (!fn || !image.offset(*fn, true)) { valid = false; break; }
                        functions_in_task.push_back(*fn);
                    }
                    if (!valid) { gaps.push_back("A Go initTask is invalid; it and remaining package initializer names were not restored."); break; }
                    for (auto fn : functions_in_task) { if (!init_name.search(raw_by_entry[fn])) structural.try_emplace(fn, "go_init_" + std::to_string(order)); ++order; }
                }
            }
        }
    }
    std::vector<std::pair<std::string, std::string>> hidden;
    if (obfuscated) gaps.push_back("Go function names are obfuscated; only main-package, entry, structural and linker-generated names were delivered.");
    for (const auto& row : rows) {
        auto name = structural.contains(row.entry) ? std::optional(structural[row.entry]) : utf8(row.raw);
        if (!name) { gaps.push_back("Some Go names are not valid UTF-8; those functions were omitted."); continue; }
        if (name->empty()) continue;
        auto offset = image.offset(row.entry, true);
        if (!offset) { gaps.push_back("Some Go entries have no executable file bytes; those functions were omitted."); continue; }
        auto [package, receiver] = owner(*name);
        if (obfuscated && !structural.contains(row.entry) && package != "main" && !entries.contains(row.raw) && !starts_any(*name, {"type:", "type..", "go:", "go.buildid"})) { hidden.emplace_back(package, *name); continue; }
        std::optional<LanguageBuilder::Module> module;
        std::optional<LanguageBuilder::Type> type;
        if (!package.empty()) module = {{ModuleKind::Package, package}};
        if (!receiver.empty()) type = {{TypeKind::Receiver, receiver}};
        builder.add(module, type, Symbol{*name, {}, SymbolKind::Function, *offset, {}});
    }
    std::optional<std::vector<std::string>> paths(std::in_place);
    auto add_path = [&](std::string_view raw) {
        auto path = utf8(raw);
        if (!path) gaps.push_back("Some Go file-table paths are invalid UTF-8; those paths were omitted.");
        else if (!path->empty() && *path != "?") paths->push_back(*path);
    };
    if (table->files) {
        auto [start, end] = *table->files;
        if (end < start || !fits(image.data, start, end - start)) { paths.reset(); gaps.push_back("The Go file table is outside the input; source paths were not obtained."); }
        else for (const auto& path : split(as_text(image.data.subspan(static_cast<std::size_t>(start), static_cast<std::size_t>(end - start))), std::string_view("\0", 1))) add_path(path);
    } else {
        auto offset = integer(image.data, table->functions + table->count * table->row + table->width, 4);
        auto count = offset ? integer(image.data, table->base + *offset, 4) : std::nullopt;
        if (!count || *count > 1'000'000) { paths.reset(); gaps.push_back("The Go 1.2 file table is unreadable; source paths were not obtained."); }
        else for (std::uint64_t i = 1; i < *count; ++i) {
            auto entry = integer(image.data, table->base + *offset + 4 * i, 4);
            auto path = entry ? c_string(image.data, table->base + *entry, std::min<std::uint64_t>(image.data.size(), table->base + *entry + 4096)) : std::nullopt;
            if (path) add_path(*path); else gaps.push_back("Some Go file-table records are unreadable; those paths were omitted.");
        }
    }
    auto info = builder.finish(std::move(paths));
    if (obfuscated) {
        info.obfuscated_names.emplace();
        Names packages;
        for (const auto& [package, name] : hidden) if (packages.insert(package).second && info.obfuscated_names->size() < 5) info.obfuscated_names->push_back(name);
        for (const auto& [package, name] : hidden) { (void)package; if (info.obfuscated_names->size() >= 5) break; if (std::ranges::find(*info.obfuscated_names, name) == info.obfuscated_names->end()) info.obfuscated_names->push_back(name); }
    }
    excluded.insert(excluded.end(), table->excluded.begin(), table->excluded.end());
    return info;
}
} // namespace symbol_parser::detail
