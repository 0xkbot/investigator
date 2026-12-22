#include "tools/registry.h"
#include "tools/overview.h"
#include <agent.h>

#include "data/registry.h"

#include <algorithm>
#include <map>
#include <tuple>
#include <cstring>
#include <format>
#include <utility>

namespace investigator {
namespace {

struct RegistryPage {
    Gap gap;
    std::vector<TextPageItem> display;
    TextPagePosition position;
    bool complete = true;
    std::size_t row_limit = kRegistryRowsPerWindow;
    std::string overview;
    std::map<std::string, std::pair<std::size_t, std::size_t>> branches;
};

constexpr std::string_view kValueHeader = "name\ttype\tvalue\tformat\ttotal_bytes\tflags\n";

std::string value_row(const RegistryValue& value) {
    const auto name = value.name.empty() ? "(Default)" : value.name;
    if (!value.data_obtained)
        return tsv_row({name, "-", "not obtained", "-", "-", "-"});
    std::string text, flags;
    std::string_view format = "hex";
    if (value.text) {
        text = *value.text;
        format = "text";
        if (run_artifact_path(*value.text)) flags = "run_artifact";
    } else if (value.type == REG_DWORD && value.data.size() >= sizeof(DWORD)) {
        DWORD number = 0;
        std::memcpy(&number, value.data.data(), sizeof(number));
        text = std::format("{} (0x{:x})", number, number);
        format = "number";
    } else if (value.type == REG_QWORD && value.data.size() >= sizeof(std::uint64_t)) {
        std::uint64_t number = 0;
        std::memcpy(&number, value.data.data(), sizeof(number));
        text = std::format("{} (0x{:x})", number, number);
        format = "number";
    }
    const char* type = value.type == REG_SZ ? "REG_SZ" : value.type == REG_EXPAND_SZ ? "REG_EXPAND_SZ" :
        value.type == REG_MULTI_SZ ? "REG_MULTI_SZ" : value.type == REG_DWORD ? "REG_DWORD" :
        value.type == REG_QWORD ? "REG_QWORD" : value.type == REG_BINARY ? "REG_BINARY" : "REG_OTHER";
    if (format == "hex") {
        const auto limit = value.data.size();
        for (std::size_t i = 0; i < limit; ++i) {
            text += std::format("{:02x}", std::to_integer<unsigned>(value.data[i]));
            if (i % 32 == 31) text += '\n';
        }
        if (limit % 32) text += '\n';
    }
    return tsv_row({name, type, text, format, std::to_string(value.data.size()), flags});
}

void render_key(std::string_view path, const RegistryKey& key, unsigned remaining,
                RegistryPage& page, StopEvents stop, std::string branch = {}) {
    if (stop.requested()) {
        page.complete = false;
        page.gap.insert("Further registry keys were not read because collection was interrupted or cancelled.");
        return;
    }
    page.complete &= key.complete;
    auto text = tsv_row({path_display(path)}) + "Last write: " +
        (key.last_write_time ? format_time(*key.last_write_time) : "-") + ".\n";
    if (!key.values.empty()) text += kValueHeader;
    ++page.branches[branch].first;
    for (const auto& value : key.values) {
        page.complete &= value.data_obtained;
        ++page.branches[branch].second;
        text += value_row(value);
    }
    text += '\n';
    page.display.push_back({{}, std::move(text)});
    // The last requested level reads values only; probing its children would
    // widen both the requested identity range and required access rights.
    if (!remaining) return;
    for (const auto& subkey : key.subkeys) {
        if (stop.requested()) {
            page.complete = false;
            page.gap.insert("Further registry keys were not read because collection was interrupted or cancelled.");
            break;
        }
        const auto child = std::string(path) + "\\" + subkey;
        auto queried = query_key(child, stop, remaining > 1);
        page.gap.merge(queried.gap);
        if (!queried.data || !*queried.data) page.complete = false;
        if (queried.data && *queried.data)
            render_key(child, **queried.data, remaining - 1, page, stop, branch.empty() ? child : branch);
    }
}

} // namespace

ToolExecution query_registry(ToolInvocation& invocation) {
    const bool continuation = invocation.page != nullptr;
    auto page = std::static_pointer_cast<RegistryPage>(invocation.page);
    if (!page) {
        const auto& args = invocation.arguments;
        const auto path = path_from_display(args.at("path").get<std::string>());
        const bool named = args.contains("name");
        const auto depth = named ? 0u : uint32_argument(args, "depth", 1u);
        if (!named && depth > 4) return {ToolStatus::Failed, "depth: maximum is 4", {}, false};
        page = std::make_shared<RegistryPage>();
        // A supplied empty name identifies the default value; absence selects
        // a tree query. Do not collapse these two inputs into one empty string.
        if (named) {
            auto queried = query_value(path, args["name"].get<std::string>());
            if (!queried.data) return tool_result(ToolStatus::Failed, queried.gap, {});
            if (!*queried.data) return tool_result(ToolStatus::Ok, queried.gap, "value does not exist\n");
            page->gap = std::move(queried.gap);
            page->complete = (**queried.data).data_obtained;
            page->display.push_back({{}, tsv_row({path_display(path)}) +
                std::string(kValueHeader) + value_row(**queried.data)});
        } else {
            auto root = query_key(path, {invocation.task.interrupt_event, invocation.task.cancel_event}, depth > 0);
            if (!root.data) return tool_result(ToolStatus::Failed, root.gap, {});
            if (!*root.data) return tool_result(ToolStatus::Ok, root.gap, "key does not exist\n");
            page->gap = std::move(root.gap);
            page->display.push_back({{}, std::format("Subkey expansion depth: {}.\n", depth), false});
            render_key(path, **root.data, depth, *page,
                {invocation.task.interrupt_event, invocation.task.cancel_event});
        }
        if (!named) {
            if (page->branches.size() > 1 && text_page_overflows(page->display, page->row_limit)) {
                std::vector<decltype(page->branches)::const_iterator> ordered;
                for (auto at = page->branches.cbegin(); at != page->branches.cend(); ++at) ordered.push_back(at);
                std::sort(ordered.begin(), ordered.end(), [](const auto a, const auto b) {
                    const auto ac = a->second.first + a->second.second, bc = b->second.first + b->second.second;
                    return ac != bc ? ac > bc : a->first < b->first;
                });
                if (ordered.front()->second.first + ordered.front()->second.second > 1) {
                    append_query_overview(page->overview, "Registry branch observations:\nrow_kind\tbranch\tkeys_observed\tvalues_observed\n");
                    std::size_t shown = 0, members = 0;
                    std::vector<std::string> selected_branches;
                    for (std::size_t step = 0; step < ordered.size(); ++step) {
                        const auto index = step % 2 == 0 ? step / 2 : ordered.size() - 1 - step / 2;
                        const auto at = ordered[index];
                        if (!append_query_overview(page->overview, tsv_row({at->first.empty() ? "root" : "branch", path_display(at->first),
                                std::to_string(at->second.first), std::to_string(at->second.second)}), 2048)) continue;
                        ++shown; members += at->second.first + at->second.second;
                        if (!at->first.empty() && selected_branches.size() < 3) selected_branches.push_back(at->first);
                    }
                    if (shown < ordered.size()) {
                        std::size_t total = 0;
                        for (const auto& [branch, counts] : page->branches) total += counts.first + counts.second;
                        append_query_overview(page->overview, std::format(
                            "{} other observed branches ({} key/value records) are not expanded.\n",
                            ordered.size() - shown, total - members), 1536);
                    }
                    std::string calls;
                    for (const auto& branch : selected_branches) {
                        auto narrowed = args; narrowed["path"] = path_display(branch); narrowed["depth"] = depth - 1;
                        calls += tsv_row({"select_subset", "registry__query", narrowed.dump()});
                    }
                    if (!calls.empty()) append_query_overview(page->overview, "intent\ttool\targuments\n" + calls);
                }
            }
        }
        invocation.page = page;
    }
    const auto status = page->complete ? ToolStatus::Ok : ToolStatus::Limited;
    const auto overview = std::exchange(page->overview, {});
    const auto prefix = overview.empty() ? std::string{} : fence_host_text(overview);
    const auto window = take_text_page(page->display, page->position, page->row_limit, kOutputPreviewBytes - 2048 - prefix.size());
    auto result = tool_result(status, page->gap, prefix + window.content, continuation);
    result.has_more = window.has_more;
    return result;
}

ToolExecution search_registry(ToolInvocation& invocation) {
    const bool continuation = invocation.page != nullptr;
    auto page = std::static_pointer_cast<RegistryPage>(invocation.page);
    if (!page) {
        const auto& args = invocation.arguments;
        const auto limit = uint32_argument(args, "limit", 200u);
        if (limit > 2000) return {ToolStatus::Failed, "limit: maximum is 2000", {}, false};
        if (limit == 0) return {ToolStatus::Failed, "limit: expected 1 through 2000", {}, false};
        const auto root = path_from_display(args.at("root").get<std::string>());
        const auto text = args.at("text").get<std::string>();
        auto searched = search_tree(root, text, {invocation.task.interrupt_event, invocation.task.cancel_event});
        if (!searched.data) return tool_result(ToolStatus::Failed, searched.gap, {});
        if (!*searched.data) return tool_result(ToolStatus::Ok, searched.gap, "root does not exist\n");
        page = std::make_shared<RegistryPage>();
        page->gap = std::move(searched.gap);
        page->complete = (**searched.data).complete;
        page->row_limit = limit;
        auto& hits = (**searched.data).hits;
        const auto target = fold_case(to_utf16(text));
        const auto hit_name = [](const RegistryHit& hit) -> std::string_view {
            if (hit.value_name) return *hit.value_name;
            const auto separator = hit.key_path.find_last_of('\\');
            return std::string_view(hit.key_path).substr(separator == std::string::npos ? 0 : separator + 1);
        };
        std::stable_sort(hits.begin(), hits.end(), [&](const auto& a, const auto& b) {
            const bool ae = fold_case(to_utf16(hit_name(a))) == target, be = fold_case(to_utf16(hit_name(b))) == target;
            if (ae != be) return ae;
            if (a.value_name.has_value() != b.value_name.has_value()) return !a.value_name;
            return std::tuple{std::string_view(a.key_path), hit_name(a)} < std::tuple{std::string_view(b.key_path), hit_name(b)};
        });
        page->display.push_back({{}, "Search root:\n" + tsv_row({path_display(root)}) +
            "Name contains:\n" + tsv_row({text}) +
            (hits.empty() ? "No matching key or value names were obtained.\n" : ""), false});
        std::map<std::string, std::size_t> branches;
        for (const auto& hit : hits) {
            auto branch = std::string_view(hit.key_path).substr(std::min(root.size(), hit.key_path.size()));
            while (branch.starts_with('\\')) branch.remove_prefix(1);
            ++branches[std::string(branch.substr(0, branch.find('\\')))];
        }
        const bool has_grouped_branch = std::ranges::any_of(branches, [](const auto& item) {
            return !item.first.empty() && item.second > 1;
        });
        for (const auto& hit : hits) {
            page->display.push_back({"path\tkind\tname\n", tsv_row({path_display(hit.key_path),
                hit.value_name ? "value" : "key", hit_name(hit)})});
        }
        if (hits.size() > 1 && text_page_overflows(page->display, limit)) {
            if (!has_grouped_branch) {
                append_query_overview(page->overview, "Only singleton first-level branches or root hits were obtained; no branch distribution is expanded.\n");
            } else {
                std::vector<decltype(branches)::const_iterator> ordered;
                for (auto at = branches.cbegin(); at != branches.cend(); ++at) ordered.push_back(at);
                std::sort(ordered.begin(), ordered.end(), [](const auto a, const auto b) {
                    return a->second != b->second ? a->second > b->second : a->first < b->first;
                });
                append_query_overview(page->overview, "Observed name-hit branches:\nrow_kind\tbranch\thits\n");
                std::size_t shown = 0, members = 0;
                std::vector<std::string> selected_branches;
                for (std::size_t step = 0; step < ordered.size(); ++step) {
                    const auto index = step % 2 == 0 ? step / 2 : ordered.size() - 1 - step / 2;
                    const auto at = ordered[index];
                    if (!append_query_overview(page->overview, tsv_row({at->first.empty() ? "root" : "branch", at->first,
                            std::to_string(at->second)}), 2048)) continue;
                    ++shown; members += at->second;
                    if (!at->first.empty() && selected_branches.size() < 3) selected_branches.push_back(at->first);
                }
                if (shown < branches.size()) append_query_overview(page->overview, std::format(
                    "{} other observed branches ({} name hits) are not expanded.\n",
                    branches.size() - shown, hits.size() - members), 1536);
                std::string calls;
                for (const auto& branch : selected_branches) {
                    auto narrowed = args;
                    narrowed["root"] = path_display(root + "\\" + branch);
                    calls += tsv_row({"select_subset", "registry__search", narrowed.dump()});
                }
                if (!calls.empty()) append_query_overview(page->overview, "intent\ttool\targuments\n" + calls);
            }
        }
        invocation.page = page;
    }
    const auto status = page->complete ? ToolStatus::Ok : ToolStatus::Limited;
    const auto overview = std::exchange(page->overview, {});
    const auto prefix = overview.empty() ? std::string{} : fence_host_text(overview);
    const auto window = take_text_page(page->display, page->position, page->row_limit, kOutputPreviewBytes - 2048 - prefix.size());
    auto result = tool_result(status, page->gap, prefix + window.content, continuation);
    result.has_more = window.has_more;
    return result;
}

// 中文审计译文：registry__query
// 读取注册表键及其最后写入时间、值和指定深度内的子键，或按名称读取单个值。
// path：键路径，如 HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run。
// name：仅读取此名称的值；空字符串表示默认值。省略时返回该键的全部值。
// depth：包含的子键层数；0 表示仅返回值；默认 1，最多 4。给出 name 时忽略。
const Tool registry_query_tool{"registry__query", "Read a registry key with its last-write time, values and subkeys up to a depth, or read a single value by name.",
    R"({"type":"object","properties":{"path":{"type":"string","description":"Key path such as HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run."},"name":{"type":"string","description":"Value name to read alone; empty string for the default value. When omitted, all values of the key are returned."},"depth":{"type":"integer","description":"Levels of subkeys to include; 0 means values only; defaults to 1, up to 4. Ignored when name is given."}},"required":["path"],"additionalProperties":false})",
    &query_registry};
// 中文审计译文：registry__search
// 在根键下按子串搜索键名和值名。
// root：搜索的根键路径，如 HKLM\SOFTWARE。
// text：用于匹配键名和值名的子串，不区分大小写。
// limit：每个展示窗口的命中数；默认 200，最多 2000。
const Tool registry_search_tool{"registry__search", "Search key names and value names under a root by substring.",
    R"({"type":"object","properties":{"root":{"type":"string","description":"Key path to search under, such as HKLM\\SOFTWARE."},"text":{"type":"string","description":"Case-insensitive substring to match against key and value names."},"limit":{"type":"integer","description":"Hits per display window; defaults to 200, up to 2000."}},"required":["root","text"],"additionalProperties":false})",
    &search_registry};

} // namespace investigator
