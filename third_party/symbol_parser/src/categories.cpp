#include "internal.h"

namespace symbol_parser::detail {
namespace {
#include "../data/categories.inc"
#include "../data/suffixes.inc"
using namespace categories;

struct Domain { std::string suffix, name, subdomain; };
std::optional<Domain> domain(std::string_view host) {
    if (host.size() > 253 || !_HOST_RE.full(host)) return {};
    auto labels = split(host, ".");
    std::size_t matched = 0;
    for (std::size_t i = 0; i < labels.size(); ++i) {
        auto tail = join(std::vector<std::string>(labels.begin() + static_cast<std::ptrdiff_t>(i), labels.end()), ".");
        if (public_suffixes.contains("!" + tail)) { matched = labels.size() - i - 1; break; }
        if (public_suffixes.contains(tail)) matched = std::max(matched, labels.size() - i);
        if (i + 1 < labels.size()) {
            auto suffix = join(std::vector<std::string>(labels.begin() + static_cast<std::ptrdiff_t>(i + 1), labels.end()), ".");
            if (public_suffixes.contains("*." + suffix)) matched = std::max(matched, labels.size() - i);
        }
    }
    if (!matched || matched >= labels.size()) return {};
    auto index = labels.size() - matched;
    return Domain{join(std::vector<std::string>(labels.begin() + static_cast<std::ptrdiff_t>(index), labels.end()), "."), labels[index - 1],
                  join(std::vector<std::string>(labels.begin(), labels.begin() + static_cast<std::ptrdiff_t>(index - 1)), ".")};
}
std::string registered(const Domain& host) { return host.name + "." + host.suffix; }
bool ip(std::string_view host) {
    auto parts = split(host, ".");
    if (parts.size() != 4) return false;
    for (const auto& part : parts) {
        if (part.empty() || (part.size() > 1 && part[0] == '0')) return false;
        unsigned value = 0;
        auto parsed = std::from_chars(part.data(), part.data() + part.size(), value);
        if (parsed.ec != std::errc{} || parsed.ptr != part.data() + part.size() || value > 255) return false;
    }
    return true;
}
std::vector<std::pair<std::string, std::string>> urls(std::string_view value) {
    std::vector<std::pair<std::string, std::string>> result;
    for (const auto& match : _SCHEME_URL_RE.all(value)) {
        auto candidate = match.group();
        if (_URL_INVALID_RE.search(candidate) || _INVALID_PERCENT_RE.search(candidate)) continue;
        auto start = candidate.find("://") + 3;
        auto end = candidate.find_first_of("/?#", start);
        if (end == std::string_view::npos) end = candidate.size();
        auto authority = candidate.substr(start, end - start);
        if (authority.empty()) continue;
        auto at = authority.find('@');
        if (at != std::string_view::npos) {
            if (authority.find('@', at + 1) != std::string_view::npos || !_URL_USERINFO_RE.full(authority.substr(0, at))) continue;
            authority.remove_prefix(at + 1);
        }
        // The migration baseline accepts IPv4, registered DNS names and localhost.
        if (authority.empty() || authority.starts_with('[') || authority.ends_with(':')) continue;
        auto colon = authority.find(':');
        auto host = lower(authority.substr(0, colon));
        if (colon != std::string_view::npos) {
            auto port = authority.substr(colon + 1);
            unsigned number = 0;
            auto parsed = std::from_chars(port.data(), port.data() + port.size(), number);
            if (port.empty() || parsed.ec != std::errc{} || parsed.ptr != port.data() + port.size() || number > 65535) continue;
        }
        if (host.ends_with('.')) host.pop_back();
        if (host != "localhost" && !domain(host) && !ip(host)) continue;
        auto path_end = candidate.find_first_of("?#", end);
        auto path = end < candidate.size() && candidate[end] == '/' ? std::string(candidate.substr(end, path_end == std::string_view::npos ? path_end : path_end - end)) : "";
        result.emplace_back(host, path);
    }
    return result;
}
std::size_t previous(std::string_view value, std::size_t pos) {
    if (!pos) return 0;
    --pos;
    while (pos && (static_cast<unsigned char>(value[pos]) & 0xc0) == 0x80) --pos;
    return pos;
}
bool space_at(std::string_view value, std::size_t pos) {
    std::int32_t cp = 0;
    auto n = utf8proc_iterate(reinterpret_cast<const utf8proc_uint8_t*>(value.data() + pos), static_cast<utf8proc_ssize_t>(value.size() - pos), &cp);
    return n > 0 && is_space(cp);
}
std::string named_fragment(std::string_view value, std::size_t start, std::size_t end) {
    if (start && (value[start - 1] == '"' || value[start - 1] == '\'')) {
        auto close = value.find(value[start - 1], end);
        if (close != std::string_view::npos) return std::string(value.substr(start, close - start));
    }
    if (!trim(value.substr(0, start)).empty()) {
        auto stop = value.find_first_of(" \t\"'", end);
        return std::string(value.substr(start, stop == std::string_view::npos ? stop : stop - start));
    }
    return std::string(value.substr(start));
}
std::vector<std::string> registry(std::string_view value) {
    std::vector<std::string> result;
    for (const auto& m : _REGISTRY_RE.all(value)) {
        auto start = m.start();
        while (start) { auto pos = previous(value, start); if (space_at(value, pos) || value[pos] == '"' || value[pos] == '\'') break; start = pos; }
        auto key = named_fragment(value, start, m.end());
        if (_CONTROL_RE.search(key)) continue;
        auto body = std::string_view(key);
        if (body.starts_with('\\')) body.remove_prefix(1);
        if (body.ends_with('\\')) body.remove_suffix(1);
        auto parts = split(body, "\\");
        if (!std::ranges::all_of(parts, [](const auto& p) { auto cps = codepoints(p); return !trim(p).empty() && cps && cps->size() <= 255; })) continue;
        bool absolute = _REGISTRY_ROOT_RE.full(parts[0]);
        if ((lower(parts[0]).starts_with("hkey_") && !absolute) || (absolute && parts.size() < 2)) continue;
        if (std::ranges::find(result, key) == result.end()) result.push_back(key);
    }
    return result;
}
std::vector<std::string> ipc(std::string_view value) {
    std::vector<std::string> result;
    for (const auto& m : _IPC_RE.all(value)) {
        auto name = named_fragment(value, m.start(), m.end());
        auto tail = std::string_view(name).substr(m.end() - m.start());
        if (trim(tail).empty() || _CONTROL_RE.search(name)) continue;
        auto cps = codepoints(name);
        if (!cps) continue;
        if (m.has(_IPC_RE.group_index("object"))) {
            if (tail.find('\\') != std::string_view::npos || cps->size() > 260) continue;
        } else if (m.has(_IPC_RE.group_index("pipe"))) {
            auto parts = split(m.group(_IPC_RE.group_index("pipe")), "\\");
            if (parts.size() < 3) continue;
            auto server = lower(parts[2]);
            if (server != "." && server != "?" && (server.size() > 253 || !_HOST_RE.full(server))) continue;
            if (cps->size() > 256 || (lower(name).find("\\pipe\\") != std::string::npos && tail.find('\\') != std::string_view::npos)) continue;
        }
        auto parts = split(tail, "\\");
        if (std::ranges::any_of(parts, [](const auto& p) { return trim(p).empty(); })) continue;
        if (std::ranges::find(result, name) == result.end()) result.push_back(name);
    }
    return result;
}
std::string path_fragment(std::string_view value, std::size_t start, std::size_t end) {
    if (start && (value[start - 1] == '"' || value[start - 1] == '\'')) {
        auto close = value.find(value[start - 1], end);
        if (close != std::string_view::npos) return std::string(value.substr(start, close - start));
    }
    auto boundary = _PATH_FRAGMENT_END_RE.search(value, end);
    auto stop = boundary ? boundary->start() : value.size();
    if (!trim(value.substr(0, start)).empty()) for (auto pos = end; pos < stop; ++pos) if (space_at(value, pos)) { stop = pos; break; }
    auto text = value.substr(start, stop - start);
    auto cps = codepoints(text);
    if (cps) { auto last = cps->size(); while (last && is_space((*cps)[last - 1].first)) --last; if (last < cps->size()) text = text.substr(0, (*cps)[last].second); }
    return std::string(text);
}
bool valid_path(std::string_view value) {
    if (value.empty() || _CONTROL_RE.search(value)) return false;
    bool windows = _WINDOWS_PATH_FORM_RE.search(value).has_value() || value.find('\\') != std::string_view::npos;
    auto path = starts_any(value, {"\\\\?\\", "\\\\.\\"}) ? value.substr(4) : value;
    if (windows && _WINDOWS_PATH_INVALID_RE.search(path)) return false;
    auto root = _PATH_ROOT_RE.match(path);
    auto rest = root ? path.substr(root->end()) : path;
    auto cps = codepoints(rest);
    if (root && (!cps || cps->size() < 3)) return false;
    std::vector<std::string> parts;
    std::size_t start = 0;
    for (const auto& m : _PATH_SEPARATOR_RE.all(rest)) { if (m.start() > start) parts.emplace_back(rest.substr(start, m.start() - start)); start = m.end(); }
    if (start < rest.size()) parts.emplace_back(rest.substr(start));
    if (parts.empty()) return false;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        auto name = std::string_view(parts[i]);
        if (name == "." || name == "..") continue;
        if (windows && i + 1 == parts.size()) {
            auto streams = split(name, ":");
            if (!(streams.size() == 1 || ((streams.size() == 2 || streams.size() == 3) && !streams.front().empty() && !streams.back().empty()))) return false;
            name = name.substr(0, name.find(':'));
        } else if (windows && name.find(':') != std::string_view::npos) return false;
        if (!_PATH_COMPONENT_START_RE.match(name) || !_PATH_COMPONENT_ALNUM_RE.search(name) || name != trim(name) || (windows && name.ends_with('.'))) return false;
    }
    return true;
}
std::vector<std::string> paths(std::string_view value, const std::vector<std::string>& fragments) {
    std::string masked(value);
    for (const auto& fragment : fragments) for (auto pos = masked.find(fragment); pos != std::string::npos; pos = masked.find(fragment, pos + fragment.size())) masked.replace(pos, fragment.size(), fragment.size(), ' ');
    masked = _SCHEME_URL_SPAN_RE.replace(masked, [](const Match& m) { return lower(m.group()).starts_with("file://") ? std::string(m.group()) : std::string(m.group().size(), ' '); });
    std::vector<std::string> result;
    for (const auto& m : _PATH_ANCHOR_RE.all(masked)) { auto fragment = path_fragment(masked, m.start(), m.end()); if (valid_path(fragment)) result.push_back(fragment); }
    auto no_urls = _SCHEME_URL_SPAN_RE.replace(masked, [](const Match& m) { return std::string(m.group().size(), ' '); });
    for (const auto& m : _RELATIVE_PATH_RE.all(no_urls)) {
        auto start = m.start();
        while (start) { auto pos = previous(masked, start); if (space_at(masked, pos) || masked[pos] == '"' || masked[pos] == '\'') break; start = pos; }
        auto fragment = path_fragment(masked, start, m.end());
        if (!_PATH_ANCHOR_RE.match(fragment) && valid_path(fragment)) result.push_back(fragment);
    }
    return result;
}
std::string branch(std::string_view path) {
    std::vector<std::string> parts;
    std::size_t start = 0;
    auto add = [&](std::string_view piece) { if (!trim(piece).empty()) parts.push_back(lower(_DIGIT_RUN_RE.replace(piece, "#"))); };
    for (const auto& m : _PATH_SEPARATOR_RE.all(path)) { add(path.substr(start, m.start() - start)); start = m.end(); }
    add(path.substr(start));
    if (parts.size() > 2) parts.resize(2);
    return join(parts, "\\");
}
} // namespace

std::optional<std::string> public_suffix(std::string_view value) {
    auto parsed = domain(lower(value));
    if (!parsed || parsed->suffix.size() > value.size()) return {};
    return std::string(value.substr(value.size() - parsed->suffix.size()));
}
TextMatches text_matches(std::string_view value) {
    TextMatches result;
    auto& network = result[0];
    for (const auto& [host, path] : urls(value)) {
        auto parsed = domain(host);
        auto name = parsed ? registered(*parsed) : host;
        network.insert(name);
        auto parts = split(path, "/");
        auto first = std::ranges::find_if(parts, [](const auto& p) { return !p.empty(); });
        if (first != parts.end()) network.insert(name + "/" + lower(_DIGIT_RUN_RE.replace(*first, "#")));
    }
    for (const auto& m : _BARE_HOST_RE.all(value)) {
        auto host = std::string(m.group());
        if (host.ends_with('.')) host.pop_back();
        auto parsed = domain(host);
        if (!parsed) continue;
        auto first = host.substr(0, host.find('.'));
        if (std::ranges::count(host, '.') >= 2 && domain("placeholder." + first)) continue;
        if (_FILE_LIKE_SUFFIXES.contains(parsed->suffix)) { if (parsed->subdomain.empty()) continue; }
        else if (parsed->suffix.size() > 2) { if (parsed->name.size() < 3) continue; }
        else if (parsed->name.size() < 5 || (host != lower(trim(value)) && parsed->subdomain.empty())) continue;
        network.insert(registered(*parsed));
    }
    for (const auto& m : _IPV4_RE.all(value)) if (ip(m.group())) network.emplace(m.group());
    for (const auto& m : _EMAIL_RE.all(value)) {
        auto local = m.group(_EMAIL_RE.group_index("local"));
        auto host = lower(m.group(_EMAIL_RE.group_index("host")));
        if (host.ends_with('.')) host.pop_back();
        auto parsed = domain(host);
        auto parts = split(local, ".");
        if (local.size() <= 64 && std::ranges::all_of(parts, [](const auto& p) { return !p.empty(); }) && parsed) network.insert(registered(*parsed));
    }
    for (const auto* pattern : {&_COMMAND_LINE_RE, &_USAGE_RE, &_OPTION_COMMAND_RE}) for (const auto& m : pattern->all(value)) result[1].insert(lower(m.group(1)));
    for (const auto& m : _SCRIPT_CALL_RE.all(value)) for (std::size_t i = m.groups.size(); i > 1; --i) if (m.has(i - 1)) { result[1].insert(lower(m.group(i - 1))); break; }
    auto keys = registry(value), names = ipc(value);
    std::vector<std::string> fragments(keys);
    fragments.insert(fragments.end(), names.begin(), names.end());
    for (const auto& path : paths(value, fragments)) result[2].insert(branch(path));
    for (const auto& path : names) result[2].insert(branch(path));
    for (const auto& key : keys) result[3].insert(branch(key));
    return result;
}
} // namespace symbol_parser::detail
