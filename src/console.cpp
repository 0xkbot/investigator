#include "console.h"

#include "agent.h"
#include "config.h"
#include "tools/tools.h"

#include <algorithm>
#include <charconv>
#include <cwctype>
#include <format>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <utility>

namespace investigator {
namespace {

constexpr int kBackground = 0x1e1e2e;
constexpr int kForeground = 0xcdd6f4;
constexpr int kSecondary = 0xa6adc8;
constexpr int kAccent = 0xb4befe;
constexpr int kTool = 0x94e2d5;
constexpr int kThinking = 0xcba6f7;
constexpr int kActive = 0x89b4fa;
constexpr int kWarning = 0xf9e2af;
constexpr int kError = 0xf38ba8;
constexpr int kSurface = 0x313244;
constexpr int kToolSurface = 0x252536;
constexpr int kBorder = 0x6c7086;
constexpr int kSelection = kActive;

struct Row {
    struct Span {
        std::size_t start, length;
        bool bold = false;
        bool code = false;
        int color = 0;
    };
    std::wstring text;
    int color = 0;
    bool bold = false;
    int background = 0;
    std::optional<std::pair<std::size_t, std::size_t>> origin = std::nullopt; // Event index and wrapped row, for history anchoring.
    std::vector<Span> spans{};
};

void append_label(Row& row, std::wstring_view label, int color, bool bold = false) {
    row.spans.push_back({row.text.size(), label.size(), bold, false, color});
    row.text += label;
}

void select_row(Row& row) {
    row.color = kBackground;
    row.bold = true;
    row.background = kSelection;
    row.spans.clear();
}


enum class EditKind { None, Typing, Erasing, Other };
struct DraftEdit {
    std::wstring text;
    std::size_t caret;
};

struct Draft {
    std::wstring text;
    std::size_t caret = 0;
    std::vector<DraftEdit> undo, redo;
    EditKind edit_kind = EditKind::None;
    std::chrono::steady_clock::time_point edited_at{};
    std::optional<int> desired_column;
};

struct QuestionEditor {
    std::string tool_call_id;
    Draft draft;
    std::size_t choice = 0;
    std::size_t scroll = 0;
    bool options = false;
    bool follow_choice = false;
    bool submitted = false;
    bool visible = false;
};

struct CommandHint {
    std::wstring_view name;
    std::wstring_view description;
};

constexpr CommandHint kCommandHints[]{
    {L"/help", L"快捷键帮助"},
    {L"/tasks", L"选择任务"},
    {L"/view", L"查看任务，0为主流程"},
    {L"/background", L"阅读完整背景"},
    {L"/question", L"回答待答问题"},
    {L"/plan", L"查看处置方案"},
    {L"/approve", L"查看方案，F2批准"},
    {L"/interrupt", L"打断当前任务"},
    {L"/finish", L"正常结束审阅"},
    {L"/exit", L"取消本次运行"},
};

struct View {
    // UI-thread-owned presentation and drafts; task business state stays in AgentState.
    std::vector<DisplayEvent> events;
    Draft draft;
    std::optional<QuestionEditor> question;
    std::size_t scroll = 0;
    std::optional<std::pair<std::size_t, std::size_t>> anchor;
    int cached_width = 0;
    std::vector<std::optional<std::vector<Row>>> cached_rows;
    std::size_t background_scroll = 0;
    std::size_t plan_scroll = 0;
    std::optional<std::size_t> detail_event;
    std::size_t detail_scroll = 0;
    std::string background;
    std::optional<std::size_t> stream_event;
    std::optional<std::size_t> reasoning_event;
    std::optional<std::size_t> tool_event;
    std::string progress;
    std::string tool_preview;
    std::chrono::steady_clock::time_point progress_started{};
    std::vector<std::wstring> sent;
    std::size_t history = 0;
    std::wstring unsent_draft;
    std::size_t unsent_caret = 0;
    std::wstring command_query;
    std::size_t command_choice = 0;
    bool command_hints_hidden = false;
};

std::vector<const CommandHint*> command_matches(View& view) {
    const auto& draft = view.draft;
    if (view.command_query != draft.text) {
        view.command_query = draft.text;
        view.command_choice = 0;
        view.command_hints_hidden = false;
    }
    std::vector<const CommandHint*> matches;
    if (view.command_hints_hidden || !draft.text.starts_with(L'/') ||
        draft.caret != draft.text.size() ||
        std::ranges::any_of(draft.text, [](wchar_t ch) { return std::iswspace(ch); })) return matches;
    for (const auto& hint : kCommandHints)
        if (hint.name.starts_with(draft.text)) matches.push_back(&hint);
    return matches;
}

enum class Panel { None, Tasks, Background, Help, Detail, Question, Plan };

struct ConsoleState {
    // Shared queue and approval handoff use mutex; view/layout/input state belongs to the UI thread.
    std::mutex mutex;
    std::vector<DisplayEvent> pending;
    std::map<TaskId, View> views;
    TaskId view_task_id = 0;
    std::optional<bool> approval_result;
    TaskId approval_task_id = 0;
    std::string approval_prompt;
    std::string approval_reason;
    std::string approval_risk;
    std::size_t approval_scroll = 0;
    std::size_t approval_info_scroll = 0;
    bool approval_info = false;
    bool approval_selected = false;
    bool approval_visible = false; // Protected by mutex; no decisions before the request is painted.
    bool enter_down = false;
    bool f2_down = false;
    TaskId displayed_plan_task_id = 0;
    std::optional<DisposalProposal> displayed_plan;
    std::chrono::steady_clock::time_point last_text_key{};
    unsigned rapid_chars = 0;
    bool paste_burst = false;
    bool last_was_cr = false;
    std::optional<TaskId> submit_task;
    std::string submit_question_id;
    std::chrono::steady_clock::time_point submit_after{};
    HANDLE input = nullptr, output = nullptr;
    HANDLE wake_event = nullptr, stop_event = nullptr;
    HANDLE approval_event = nullptr, approval_available = nullptr;
    DWORD input_mode = 0, output_mode = 0;
    std::thread thread;
    bool running = false;
    Panel panel = Panel::None;
    std::size_t help_scroll = 0;
    TaskId selected_task_id = 0;
    std::string notice;
    std::chrono::steady_clock::time_point notice_until{};
    int screen_width = 0, screen_height = 0;
    bool modal = false;
    int cursor_row = 0, cursor_col = 0;
    std::vector<std::wstring> last_rows;
} g_console;

void write_raw(std::wstring_view text) {
    while (!text.empty()) {
        DWORD written = 0;
        if (!WriteConsoleW(g_console.output, text.data(), static_cast<DWORD>(text.size()), &written, nullptr) || !written) break;
        text.remove_prefix(written);
    }
}

std::wstring safe_text(std::string_view text) {
    // Escape untrusted controls before any renderer adds its own terminal styles.
    const auto wide = to_utf16(to_valid_utf8(text));
    std::wstring result;
    result.reserve(wide.size());
    for (wchar_t ch : wide) {
        if (ch == L'\r') continue;
        if (ch == L'\n') result += ch;
        else if (ch == L'\t') result += L"    ";
        else if (ch < 0x20 || ch == 0x7f || (ch >= 0x80 && ch <= 0x9f) ||
                 (ch >= 0x202a && ch <= 0x202e))
            result += std::format(L"\\u{:04X}", static_cast<unsigned>(ch));
        else result += ch;
    }
    return result;
}

int cells(wchar_t ch) {
    if ((ch >= 0x300 && ch <= 0x36f) || (ch >= 0x1ab0 && ch <= 0x1aff) ||
        (ch >= 0x1dc0 && ch <= 0x1dff) || (ch >= 0x20d0 && ch <= 0x20ff) ||
        (ch >= 0xfe20 && ch <= 0xfe2f) ||
        (ch >= 0xfe00 && ch <= 0xfe0f) || ch == 0x200d) return 0;
    if ((ch >= 0x1100 && ch <= 0x115f) || (ch >= 0x2e80 && ch <= 0xa4cf) ||
        (ch >= 0xac00 && ch <= 0xd7a3) || (ch >= 0xf900 && ch <= 0xfaff) ||
        (ch >= 0xfe10 && ch <= 0xfe6f) || (ch >= 0xff01 && ch <= 0xff60) ||
        (ch >= 0xd800 && ch <= 0xdbff)) return 2;
    return 1;
}

std::wstring fit(std::wstring_view text, int width) {
    std::wstring result;
    int used = 0;
    for (std::size_t i = 0; i < text.size() && used < width; ++i) {
        const int size = cells(text[i]);
        if (used + size > width) break;
        result += text[i];
        used += size;
        if (text[i] >= 0xd800 && text[i] <= 0xdbff && i + 1 < text.size() &&
            text[i + 1] >= 0xdc00 && text[i + 1] <= 0xdfff) result += text[++i];
    }
    result.append(std::max(0, width - used), L' ');
    return result;
}

std::vector<std::wstring> wrap(std::wstring_view text, int width) {
    std::vector<std::wstring> lines(1);
    int used = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const wchar_t ch = text[i];
        if (ch == L'\n') { lines.emplace_back(); used = 0; continue; }
        const int size = cells(ch);
        if (used + size > width && !lines.back().empty()) { lines.emplace_back(); used = 0; }
        lines.back() += ch;
        used += size;
        if (ch >= 0xd800 && ch <= 0xdbff && i + 1 < text.size() &&
            text[i + 1] >= 0xdc00 && text[i + 1] <= 0xdfff) lines.back() += text[++i];
    }
    return lines;
}

TaskId viewed_task() {
    return g_console.view_task_id ? g_console.view_task_id : g_agent.front_task_id.load();
}


int text_cells(std::wstring_view text);
std::wstring clipped(std::wstring_view value, int width);
std::wstring single_line(std::string_view text);

void show_notice(std::string text) {
    g_console.notice = std::move(text);
    g_console.notice_until = std::chrono::steady_clock::now() + std::chrono::seconds(4);
}

bool has_detail(const DisplayEvent& event) {
    return event.kind == DisplayKind::Reasoning ||
        (event.kind == DisplayKind::ToolDone && event.tool_result.has_value());
}

const wchar_t* status_label(TaskStatus status) {
    switch (status) {
    case TaskStatus::Running: return L"运行中";
    case TaskStatus::AwaitingUser: return L"等待回复";
    case TaskStatus::Completed: return L"已完成";
    case TaskStatus::Failed: return L"失败";
    case TaskStatus::Cancel: return L"已取消";
    }
    std::unreachable();
}

void add_lines(std::vector<Row>& rows, std::wstring_view text, int width,
               int color = 0, bool bold = false, int background = 0) {
    for (auto& line : wrap(text, width)) rows.push_back({std::move(line), color, bold, background});
}

Row inline_markdown(std::wstring_view text, std::size_t heading_level = 0) {
    Row row{{}, heading_level == 1 ? kAccent : 0, heading_level != 0};
    bool strong = false;
    std::wstring_view strong_marker;
    const auto append = [&](std::wstring_view value, bool code) {
        const auto start = row.text.size();
        row.text += value;
        if (!value.empty() && (strong || code)) {
            if (!row.spans.empty() && row.spans.back().start + row.spans.back().length == start &&
                row.spans.back().bold == strong && row.spans.back().code == code)
                row.spans.back().length += value.size();
            else row.spans.push_back({start, value.size(), strong, code});
        }
    };
    for (std::size_t at = 0; at < text.size();) {
        if (text[at] == L'`') {
            auto end = at + 1;
            while (end < text.size() && text[end] == L'`') ++end;
            const auto marker = text.substr(at, end - at);
            auto close = text.find(marker, end);
            while (close != text.npos &&
                ((close && text[close - 1] == L'`') ||
                 (close + marker.size() < text.size() && text[close + marker.size()] == L'`')))
                close = text.find(marker, close + marker.size());
            if (close != text.npos) {
                append(text.substr(end, close - end), true);
                at = close + marker.size();
                continue;
            }
            append(marker, false); at = end; continue;
        }
        const auto marker = text.substr(at, 2);
        const bool underscores = marker == L"__" &&
            (at == 0 || std::iswspace(text[at - 1])) &&
            [&] {
                const auto end = text.find(marker, at + 2);
                return end != text.npos && (end + 2 == text.size() || std::iswspace(text[end + 2]) ||
                    std::wstring_view(L",;!?，。；！？").find(text[end + 2]) != std::wstring_view::npos);
            }();
        if ((strong && marker == strong_marker) ||
            (!strong && (marker == L"**" || underscores) && text.find(marker, at + 2) != text.npos)) {
            strong = !strong;
            strong_marker = marker;
            at += 2;
            continue;
        }
        append(text.substr(at, 1), false);
        ++at;
    }
    return row;
}

void add_styled(std::vector<Row>& rows, const Row& source, int width, std::wstring_view indent = L"  ") {
    std::size_t at = 0;
    for (const auto& part : wrap(source.text, std::max(1, width - text_cells(indent)))) {
        Row line{std::wstring(indent) + part, source.color, source.bold, source.background};
        for (const auto& span : source.spans) {
            const auto begin = std::max(at, span.start);
            const auto end = std::min(at + part.size(), span.start + span.length);
            if (begin < end) line.spans.push_back({indent.size() + begin - at, end - begin, span.bold, span.code, span.color});
        }
        rows.push_back(std::move(line));
        at += part.size();
        if (at < source.text.size() && source.text[at] == L'\n') ++at;
    }
}

std::vector<std::wstring> table_cells(std::wstring_view line) {
    std::vector<std::wstring> result;
    const auto first = line.find_first_not_of(L" \t");
    if (first == line.npos || line[first] != L'|') return result;
    std::size_t start = first + 1, code = 0;
    for (std::size_t at = start; at < line.size(); ++at) {
        if (line[at] == L'`') {
            std::size_t count = 1;
            while (at + count < line.size() && line[at + count] == L'`') ++count;
            if (!code) code = count;
            else if (code == count) code = 0;
            at += count - 1;
        } else if (line[at] == L'|' && !code && (at == 0 || line[at - 1] != L'\\')) {
            auto value = line.substr(start, at - start);
            const auto left = value.find_first_not_of(L" \t");
            result.emplace_back(left == value.npos ? L"" :
                value.substr(left, value.find_last_not_of(L" \t") - left + 1));
            start = at + 1;
        }
    }
    return result;
}

void add_markdown(std::vector<Row>& rows, std::string_view text, int width) {
    const auto body = safe_text(text);
    std::vector<std::wstring> source;
    for (std::size_t at = 0;;) {
        const auto end = body.find(L'\n', at);
        source.push_back(body.substr(at, end == body.npos ? end : end - at));
        if (end == body.npos) break;
        at = end + 1;
    }
    bool code = false;
    std::size_t fence_length = 0;
    wchar_t fence_character = 0;
    for (std::size_t at = 0; at < source.size(); ++at) {
        auto line = source[at];
        if (!code && at + 1 < source.size()) {
            const auto headers = table_cells(line);
            const auto separators = table_cells(source[at + 1]);
            if (!headers.empty() && separators.size() == headers.size() &&
                std::all_of(separators.begin(), separators.end(), [](const auto& cell) {
                    return cell.find(L'-') != cell.npos && cell.find_first_not_of(L"-:") == cell.npos;
                })) {
                std::vector<std::vector<Row>> records;
                std::vector<int> widths;
                for (const auto& header : headers) widths.push_back(text_cells(inline_markdown(header).text));
                auto next = at + 2;
                for (; next < source.size(); ++next) {
                    const auto values = table_cells(source[next]);
                    if (values.size() != headers.size()) break;
                    std::vector<Row> record;
                    for (std::size_t column = 0; column < headers.size(); ++column) {
                        record.push_back(inline_markdown(values[column]));
                        widths[column] = std::max(widths[column], text_cells(record.back().text));
                    }
                    records.push_back(std::move(record));
                }
                int total = 2;
                for (int size : widths) total += size + 2;
                if (total <= width) {
                    const auto append_record = [&](const std::vector<Row>& values, bool header) {
                        Row output{L"  ", 0, header};
                        for (std::size_t column = 0; column < values.size(); ++column) {
                            const auto offset = output.text.size();
                            output.text += fit(values[column].text, widths[column]) + L"  ";
                            for (auto span : values[column].spans) {
                                span.start += offset; output.spans.push_back(span);
                            }
                        }
                        rows.push_back(std::move(output));
                    };
                    std::vector<Row> titles;
                    for (const auto& header : headers) titles.push_back(inline_markdown(header));
                    append_record(titles, true);
                    for (const auto& record : records) append_record(record, false);
                } else for (const auto& record : records) {
                    for (std::size_t column = 0; column < headers.size(); ++column) {
                        auto value = record[column];
                        const auto prefix = inline_markdown(headers[column]).text + L": ";
                        for (auto& span : value.spans) span.start += prefix.size();
                        value.text = prefix + value.text;
                        add_styled(rows, value, width);
                    }
                    rows.push_back({});
                }
                at = next - 1;
                continue;
            }
        }
        const auto start = line.find_first_not_of(L' ');
        std::size_t run = 0;
        if (start != line.npos && start <= 3 && (line[start] == L'`' || line[start] == L'~'))
            while (start + run < line.size() && line[start + run] == line[start]) ++run;
        if (!code && run >= 3) {
            code = true; fence_character = line[start]; fence_length = run;
        } else if (code && run >= fence_length && line[start] == fence_character &&
            line.find_first_not_of(L" \t", start + run) == line.npos) code = false;
        else if (code) add_styled(rows, {line, 0, false, kSurface}, width, L"    ");
        else {
            if (line.find_first_not_of(L" \t") == line.npos) {
                if (!rows.empty() && !rows.back().text.empty()) rows.push_back({});
                continue;
            }
            std::size_t marks = 0;
            while (marks < 6 && marks < line.size() && line[marks] == L'#') ++marks;
            const bool heading = marks && marks < line.size() && line[marks] == L' ';
            if (heading) {
                line.erase(0, marks + 1);
                if (marks <= 2 && !rows.empty() && !rows.back().text.empty()) rows.push_back({});
            }
            const auto spaces = line.find_first_not_of(L' ');
            const auto indent = (spaces != line.npos && spaces ? 2 + spaces : 2) + (heading && marks >= 3 ? 2 : 0);
            add_styled(rows, inline_markdown(spaces == line.npos ? L"" : std::wstring_view(line).substr(spaces), heading ? marks : 0),
                width, std::wstring(indent, L' '));
        }
    }
}

void add_block_border(std::vector<Row>& rows, std::size_t first, int background = 0) {
    for (auto i = first; i < rows.size(); ++i) {
        auto& row = rows[i];
        // Event content already has a two-cell inset; replace it with the gutter.
        if (row.text.empty()) row.text = L"  │";
        else {
            row.text.replace(0, 2, L"  │ ");
            for (auto& span : row.spans) span.start += 2;
        }
        row.spans.insert(row.spans.begin(), {2, 1, false, false, kBorder});
        if (background) row.background = background;
    }
}

void add_event(std::vector<Row>& rows, const DisplayEvent& event, int width, bool detailed) {
    switch (event.kind) {
    case DisplayKind::AssistantText: {
        if (detailed) add_markdown(rows, event.text, width);
        else {
            std::vector<Row> body;
            add_markdown(body, event.text, width - 2);
            while (!body.empty() && body.back().text.empty()) body.pop_back();
            const auto first = rows.size();
            Row title{L"  "};
            append_label(title, L"分析", kAccent, true);
            rows.push_back(std::move(title));
            rows.insert(rows.end(), std::make_move_iterator(body.begin()), std::make_move_iterator(body.end()));
            add_block_border(rows, first);
        }
        if (rows.empty() || !rows.back().text.empty()) rows.push_back({});
        break;
    }
    case DisplayKind::TaskBackground:
        if (detailed) add_markdown(rows, event.text, width);
        else rows.push_back({L"  " + clipped(single_line(event.text), width - 2), kSecondary});
        rows.push_back({});
        break;
    case DisplayKind::Reasoning: {
        if (detailed) add_lines(rows, safe_text(event.text), width);
        else {
            Row row{L"  ", kSecondary};
            append_label(row, L"思考", kThinking);
            row.text += L" · " + clipped(single_line(event.text), std::max(1, width - 9));
            rows.push_back(std::move(row));
            rows.push_back({});
        }
        break;
    }
    case DisplayKind::UserMessage: {
        const auto first = rows.size();
        add_styled(rows, {safe_text(event.text), 0, false, kSurface}, width, L"> ");
        for (auto i = first; i < rows.size(); ++i)
            rows[i].spans.insert(rows[i].spans.begin(), {0, 2, true, false, kActive});
        rows.push_back({});
        break;
    }
    case DisplayKind::ToolStart:
    case DisplayKind::ToolDone: {
        const auto first = rows.size();
        const int content_width = detailed ? width : width - 2;
        const bool starting = event.kind == DisplayKind::ToolStart;
        const auto result_status = starting ? ToolStatus::Ok : event.tool_result->status;
        const int color = starting ? kActive : result_status == ToolStatus::Ok ? kSecondary :
            result_status == ToolStatus::Limited ? kWarning : kError;
        const auto status = starting ? L"正在" : result_status == ToolStatus::Ok ? L"完成" :
            result_status == ToolStatus::Limited ? L"读取受限" : L"失败";
        Row title{detailed ? L"" : L"  "};
        if (!detailed) append_label(title, L"工具 · ", kSecondary);
        append_label(title, status, color, !starting && result_status != ToolStatus::Ok);
        if (event.tool_result && event.tool_result->has_more) title.text += L" · 尚有后续";
        const auto action = single_line(event.text);
        const int action_width = content_width - text_cells(title.text) - 3;
        if (detailed || action_width >= 8) {
            title.text += L" · ";
            append_label(title, detailed ? action : clipped(action, action_width), kTool);
            if (detailed) add_styled(rows, title, width);
            else rows.push_back(std::move(title));
        } else {
            rows.push_back(std::move(title));
            Row action_row{L"  "};
            append_label(action_row, clipped(action, content_width - 2), kTool);
            rows.push_back(std::move(action_row));
        }
        if (!event.tool_reason.empty()) {
            if (detailed) add_styled(rows, {L"理由: " + safe_text(event.tool_reason)}, content_width, L"    ");
            else rows.push_back({L"    " + clipped(L"理由: " + single_line(event.tool_reason), content_width - 4)});
        }
        if (event.tool_result) {
            std::vector<Row> preview;
            bool truncated = false;
            const auto excerpt = [&](const std::string& value) {
                auto size = detailed ? value.size() : std::min(value.size(), static_cast<std::size_t>(width * 16));
                if (size < value.size()) {
                    truncated = true;
                    while (size && (static_cast<unsigned char>(value[size]) & 0xc0) == 0x80) --size;
                }
                return safe_text(std::string_view(value).substr(0, size));
            };
            if (!event.tool_result->details.empty())
                add_styled(preview, {excerpt(event.tool_result->details)}, content_width, L"    ");
            if (!event.tool_result->content.empty())
                add_styled(preview, {excerpt(event.tool_result->content)}, content_width, L"    ");
            if (!detailed && (preview.size() > 3 || truncated)) {
                if (preview.size() > 3) preview.resize(3);
                preview.back().text = clipped(preview.back().text, content_width - 6) + L" ...";
            }
            rows.insert(rows.end(), std::make_move_iterator(preview.begin()), std::make_move_iterator(preview.end()));
            if (detailed) rows.push_back({std::format(L"  {} 字节", event.tool_result->content.size()), kSecondary});
        }
        if (!detailed) add_block_border(rows, first, kToolSurface);
        rows.push_back({});
        break;
    }
    case DisplayKind::ChildTask:
    case DisplayKind::TaskEnded:
    case DisplayKind::Notice:
        if (event.kind == DisplayKind::TaskEnded && event.task_status == TaskStatus::Failed) {
            Row row;
            append_label(row, L"失败", kError, true);
            row.text += L" · " + safe_text(event.text);
            add_styled(rows, row, width);
        } else add_styled(rows, {safe_text(event.text), kSecondary}, width);
        break;
    case DisplayKind::Error: {
        Row row;
        append_label(row, L"错误", kError, true);
        row.text += L" · " + safe_text(event.text);
        add_styled(rows, row, width);
        rows.push_back({});
        break;
    }
    case DisplayKind::TaskCreated:
    case DisplayKind::AssistantChunk:
    case DisplayKind::AssistantEnd:
    case DisplayKind::Progress:
    case DisplayKind::Approval:
    case DisplayKind::Question:
    case DisplayKind::Plan:
    case DisplayKind::ToolCallPreview:
        break;
    }
}

void append_row(std::wstring& output, const Row& row, int width, bool newline = true) {
    const auto style = [&](bool bold, bool code, int color = 0) {
        const int foreground = color ? color : row.color ? row.color : kForeground;
        const int background = code ? kSurface : row.background ? row.background : kBackground;
        output += std::format(L"\x1b[0;38;2;{};{};{};48;2;{};{};{}m",
            (foreground >> 16) & 255, (foreground >> 8) & 255, foreground & 255,
            (background >> 16) & 255, (background >> 8) & 255, background & 255);
        if (row.bold || bold) output += L"\x1b[1m";
    };
    auto text = fit(row.text, width - 1);
    const auto last = text.find_last_not_of(L' ');
    text.resize(last == text.npos ? 0 : last + 1);
    style(false, false);
    output += L"\x1b[2K";
    std::size_t at = 0;
    for (const auto& span : row.spans) {
        if (span.start >= text.size()) break;
        output += text.substr(at, span.start - at);
        style(span.bold, span.code, span.color);
        const auto end = std::min(text.size(), span.start + span.length);
        output += text.substr(span.start, end - span.start);
        style(false, false); at = end;
    }
    output += text.substr(at);
    output += L"\x1b[K\x1b[0m";
    if (newline) output += L"\r\n";
}

void paint_rows(const std::vector<Row>& rows, int width, int height, bool modal,
                int cursor_row = 0, int cursor_col = 0) {
    // Compare fully styled rows, including backgrounds; repaint only changed lines within one synchronized frame.
    const bool reset = g_console.modal != modal || g_console.screen_width != width ||
        g_console.screen_height != height || g_console.last_rows.size() != rows.size();
    std::vector<std::wstring> rendered;
    rendered.reserve(rows.size());
    std::wstring changes = reset ? L"\x1b[2J" : L"";
    for (std::size_t i = 0; i < rows.size(); ++i) {
        std::wstring line;
        append_row(line, rows[i], width, false);
        if (reset || line != g_console.last_rows[i])
            changes += std::format(L"\x1b[{};1H", i + 1) + line;
        rendered.push_back(std::move(line));
    }
    if (changes.empty() && cursor_row == g_console.cursor_row &&
        cursor_col == g_console.cursor_col) return;
    std::wstring output = L"\x1b[?2026h\x1b[?25l" + changes;
    if (cursor_row) output += std::format(L"\x1b[{};{}H\x1b[?25h", cursor_row, cursor_col);
    output += L"\x1b[?2026l";
    write_raw(output);
    g_console.last_rows = std::move(rendered);
    g_console.screen_width = width;
    g_console.screen_height = height;
    g_console.modal = modal;
    g_console.cursor_row = cursor_row;
    g_console.cursor_col = cursor_col;
}

int text_cells(std::wstring_view text) {
    int width = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        width += cells(text[i]);
        if (text[i] >= 0xd800 && text[i] <= 0xdbff && i + 1 < text.size() &&
            text[i + 1] >= 0xdc00 && text[i + 1] <= 0xdfff) ++i;
    }
    return width;
}

std::wstring clipped(std::wstring_view value, int width) {
    if (text_cells(value) <= width) return std::wstring(value);
    auto result = fit(value, width - 3);
    result.erase(result.find_last_not_of(L' ') + 1);
    return result + L"...";
}

std::wstring single_line(std::string_view text) {
    auto result = safe_text(text);
    std::replace(result.begin(), result.end(), L'\n', L' ');
    return result;
}

struct TaskEntry {
    const TaskInfo* task;
    std::size_t depth;
};

std::vector<TaskEntry> task_tree(const std::vector<TaskInfo>& tasks) {
    std::map<TaskId, std::vector<const TaskInfo*>> children;
    for (const auto& task : tasks) children[task.parent_task_id.value_or(0)].push_back(&task);
    for (auto& group : children) std::ranges::sort(group.second, {}, &TaskInfo::task_id);
    std::vector<TaskEntry> pending, result;
    if (const auto roots = children.find(0); roots != children.end())
        for (auto it = roots->second.rbegin(); it != roots->second.rend(); ++it) pending.push_back({*it, 0});
    while (!pending.empty()) {
        const auto entry = pending.back();
        pending.pop_back();
        result.push_back(entry);
        if (const auto found = children.find(entry.task->task_id); found != children.end())
            for (auto it = found->second.rbegin(); it != found->second.rend(); ++it)
                pending.push_back({*it, entry.depth + 1});
    }
    return result;
}

QuestionEditor& question_editor(View& view, const UserQuestion& question) {
    if (!view.question || view.question->tool_call_id != question.tool_call_id) {
        view.question.emplace();
        view.question->tool_call_id = question.tool_call_id;
        view.question->choice = question.options.size();
    }
    return *view.question;
}

void open_panel(Panel panel) {
    if (panel == Panel::Question) {
        const auto task = get_task(viewed_task());
        if (!task || !task->question) { show_notice("当前任务没有待答问题"); return; }
        question_editor(g_console.views[task->task_id], *task->question).visible = false;
    }
    g_console.submit_task.reset();
    g_console.displayed_plan.reset();
    g_console.panel = g_console.panel == panel ? Panel::None : panel;
    auto& view = g_console.views[viewed_task()];
    if (g_console.panel == Panel::Tasks) {
        g_console.selected_task_id = viewed_task();
    } else if (g_console.panel == Panel::Help) g_console.help_scroll = 0;
    else if (g_console.panel == Panel::Background) view.background_scroll = 0;
    else if (g_console.panel == Panel::Plan) view.plan_scroll = 0;
    else if (g_console.panel == Panel::Detail) {
        if (!view.detail_event) {
            const auto found = std::find_if(view.events.rbegin(), view.events.rend(), has_detail);
            if (found != view.events.rend())
                view.detail_event = static_cast<std::size_t>(std::distance(view.events.begin(), found.base()) - 1);
        }
        if (!view.detail_event) {
            g_console.panel = Panel::None;
            show_notice("当前没有工具或思考详情");
        }
        view.detail_scroll = 0;
    }
}

std::wstring task_name(const TaskInfo& task) {
    if (!task.task_description.empty())
        return single_line(task.task_description.substr(0, task.task_description.find('\n')));
    return task.parent_task_id ? L"子任务" : task.phase == TaskPhase::Disposal ? L"处置复核" : L"本机调查";
}

std::wstring input_prefix(TaskId task_id, bool read_only) {
    return std::format(L"> #{}{} ", task_id, read_only ? L" 只读" : L"");
}

void add_disposal_plan_rows(std::vector<Row>& rows, const DisposalPlan& plan, int width) {
    add_lines(rows, L"目标与约束", width, kAccent, true);
    add_markdown(rows, plan.summary, width);
    for (const auto& step : plan.steps) {
        const wchar_t* status = nullptr;
        int color = kSecondary;
        switch (step.status) {
        case DisposalStepStatus::Pending: status = L"待执行"; break;
        case DisposalStepStatus::Running: status = L"执行中"; color = kActive; break;
        case DisposalStepStatus::Partial: status = L"部分完成"; color = kWarning; break;
        case DisposalStepStatus::Completed: status = L"已完成"; break;
        case DisposalStepStatus::Blocked: status = L"受阻"; color = kWarning; break;
        case DisposalStepStatus::Skipped: status = L"已跳过"; break;
        }
        rows.push_back({});
        add_lines(rows, safe_text(step.id) + L" · " + status, width, color, true);
        add_markdown(rows, step.action, width);
        if (!step.result.empty()) {
            add_lines(rows, L"当前结果", width, kAccent, true);
            add_markdown(rows, step.result, width);
        }
        if (!step.evidence.empty()) {
            add_lines(rows, L"证据引用", width, kAccent, true);
            for (const auto& reference : step.evidence) add_lines(rows, L"- " + safe_text(reference), width);
        }
    }
}

bool can_request_disposal_plan(const TaskInfo& task) {
    return task.task_id == g_agent.front_task_id.load() && !task.parent_task_id && task.status == TaskStatus::AwaitingUser &&
        !task.question && !task.proposed_plan;
}

void add_disposal_plan_changes(std::vector<Row>& rows, const DisposalPlan& approved,
    const DisposalPlan& proposed, int width) {
    add_lines(rows, L"本次变更对照", width, kAccent, true);
    bool changed = false;
    if (approved.summary != proposed.summary) {
        changed = true;
        add_lines(rows, L"目标与约束已修改 · 原内容", width, kWarning, true);
        add_markdown(rows, approved.summary, width);
        add_lines(rows, L"待批准内容", width, kAccent, true);
        add_markdown(rows, proposed.summary, width);
    }
    const auto order = [](const DisposalPlan& plan) {
        std::wstring text;
        for (const auto& step : plan.steps) {
            if (!text.empty()) text += L" → ";
            text += safe_text(step.id);
        }
        return text;
    };
    const auto previous_order = order(approved), next_order = order(proposed);
    if (previous_order != next_order) {
        changed = true;
        add_lines(rows, L"步骤排列对照", width, kWarning, true);
        add_lines(rows, L"原排列：" + previous_order, width);
        add_lines(rows, L"待批准：" + next_order, width);
    }
    for (const auto& step : proposed.steps) {
        const auto old = std::ranges::find(approved.steps, step.id, &DisposalStep::id);
        if (old == approved.steps.end()) {
            changed = true;
            add_lines(rows, L"新增步骤 " + safe_text(step.id), width, kWarning, true);
            add_markdown(rows, step.action, width);
        } else if (old->action != step.action) {
            changed = true;
            add_lines(rows, L"修改步骤 " + safe_text(step.id) + L" · 原动作", width, kWarning, true);
            add_markdown(rows, old->action, width);
            add_lines(rows, L"待批准动作", width, kAccent, true);
            add_markdown(rows, step.action, width);
        }
    }
    for (const auto& step : approved.steps) {
        if (std::ranges::find(proposed.steps, step.id, &DisposalStep::id) != proposed.steps.end()) continue;
        changed = true;
        add_lines(rows, L"删除步骤 " + safe_text(step.id), width, kWarning, true);
        add_markdown(rows, step.action, width);
    }
    if (!changed) add_lines(rows, L"批准动作、约束和顺序未变化；请核对本次提交说明。", width);
    rows.push_back({});
}

std::wstring disposal_progress_text(const DisposalPlan& plan, bool paused, int width) {
    std::size_t completed = 0, blocked = 0, skipped = 0;
    const DisposalStep* active = nullptr;
    for (const auto& step : plan.steps) {
        if (step.status == DisposalStepStatus::Completed) ++completed;
        else if (step.status == DisposalStepStatus::Blocked) ++blocked;
        else if (step.status == DisposalStepStatus::Skipped) ++skipped;
        if (step.status == DisposalStepStatus::Running || step.status == DisposalStepStatus::Partial ||
            step.status == DisposalStepStatus::Blocked) {
            if (!active || (active->status != DisposalStepStatus::Running && step.status == DisposalStepStatus::Running)) active = &step;
        }
    }
    std::wstring text = paused ? L"处置动作已暂停 · " : L"";
    if (active) {
        text += safe_text(active->id) + (active->status == DisposalStepStatus::Running ? L"执行中 · " :
            active->status == DisposalStepStatus::Blocked ? L"受阻 · " : L"部分完成 · ");
    }
    text += std::format(L"完成{}/{} · 受阻{}", completed, plan.steps.size(), blocked);
    if (skipped) text += std::format(L" · 跳过{}", skipped);
    const std::wstring hint = L" · Ctrl+P方案";
    return clipped(text, std::max(1, width - 1 - text_cells(hint))) + hint;
}

void render_modal(int width, int height, TaskId target, const std::vector<TaskInfo>& tasks,
                  View& view, const std::vector<Row>* backdrop = nullptr) {
    const int inner = width - 3;
    const bool light = g_console.panel == Panel::Tasks || g_console.panel == Panel::Help;
    std::vector<Row> body;
    std::size_t selected_row = 0;
    std::wstring title, context, columns;
    std::optional<DisposalProposal> shown_plan;
    switch (g_console.panel) {
    case Panel::Tasks: {
        title = L"切换任务";
        const auto tree = task_tree(tasks);
        if (!tree.empty() && std::ranges::none_of(tree, [](const TaskEntry& entry) {
            return entry.task->task_id == g_console.selected_task_id;
        })) g_console.selected_task_id = tree.front().task->task_id;
        const int status_width = text_cells(status_label(TaskStatus::AwaitingUser));
        const int name_width = inner - 2 - status_width - 2 - text_cells(L"查看") - 2;
        columns = L"  " + fit(L"任务", name_width) + L"  " + fit(L"状态", status_width) + L"  查看";
        for (const auto& entry : tree) {
            const auto& task = *entry.task;
            const bool selected = task.task_id == g_console.selected_task_id;
            const auto indent = std::wstring(2 * std::min(entry.depth, static_cast<std::size_t>((name_width - 8) / 2)), L' ');
            if (selected) {
                selected_row = body.size();
                context = std::format(L"#{}{} · {}s · {}", task.task_id,
                    task.task_id == g_agent.front_task_id.load() ? L" 主流程" : L"",
                    std::chrono::duration_cast<std::chrono::seconds>(task.ended_at.value_or(now_utc()) - task.started_at).count(),
                    task_name(task));
            }
            Row row{(selected ? L"> " : L"  ") + indent +
                fit(clipped(task_name(task), name_width - text_cells(indent)), name_width - text_cells(indent)) + L"  ",
                0, false, kSurface};
            const auto* status = task.question ? L"待答问题" : task.proposed_plan ? L"方案待审" : status_label(task.status);
            if (task.status == TaskStatus::Failed || task.status == TaskStatus::AwaitingUser)
                append_label(row, status, task.status == TaskStatus::Failed ? kError : kActive, true);
            else row.text += status;
            row.text.append(status_width - text_cells(status), L' ');
            row.text += task.task_id == target ? L"  当前" : L"      ";
            if (selected) select_row(row);
            body.push_back(std::move(row));
        }
        if (tree.empty()) body.push_back({L"暂无任务", 0, false, kSurface});
        break;
    }
    case Panel::Help:
        title = L"快捷键";
        for (auto text : {L"Enter 发送  Shift+Enter / Ctrl+J 换行", L"F1 帮助保留草稿；空草稿 ? 帮助",
                          L"/ 命令提示：上下选择 Tab补全 Esc收起",
                          L"上下编辑，首尾取历史；Alt+上下 历史",
                          L"Home/End 行首尾  Ctrl+Home/End 草稿首尾", L"Ctrl+Z 撤销  Ctrl+Y 重做  Ctrl+V 粘贴",
                          L"Ctrl+左右 按词移动  Ctrl+W 删词", L"Ctrl+A/E 行首尾  Ctrl+U/K 删至行首尾",
                          L"Ctrl+T 任务  Ctrl+F 返回主流程", L"Ctrl+B 背景  Ctrl+O 当前条目全文",
                          L"PgUp/PgDn 阅读  Ctrl+L 返回最新", L"Esc / Ctrl+C 打断当前任务",
                          L"/view <id> 查看  /view 0 跟随主流程", L"/finish 正常结束审阅并清理", L"/exit 取消本次运行",
                          L"审批：上下选择 Enter确认 Tab说明",
                          L"Ctrl+R 待答问题；Esc查证，草稿保留",
                          L"Ctrl+P /plan /approve 查看处置方案", L"方案视图：F2明确批准 Esc返回讨论"})
            add_lines(body, text, inner);
        context = L"模型 " + single_line(g_config.llm.model) +
            (g_config.auto_mode ? L" · 处置脚本按风险审批" : L" · 脚本需审批");
        break;
    case Panel::Background:
        title = std::format(L"完整背景 · #{}", target);
        if (view.background.empty()) add_lines(body, L"正在准备任务背景。", inner);
        else add_markdown(body, view.background, inner);
        break;
    case Panel::Detail:
        if (view.detail_event && *view.detail_event < view.events.size()) {
            const auto& event = view.events[*view.detail_event];
            title = std::format(L"#{} · {}", target,
                event.kind == DisplayKind::Reasoning ? L"思考全文" : single_line(event.text));
            add_event(body, event, inner, true);
        } else {
            title = std::format(L"详情 · #{}", target);
            add_lines(body, L"该条目已离开近期记录。", inner);
        }
        break;
    case Panel::Plan: {
        const auto task = std::ranges::find(tasks, target, &TaskInfo::task_id);
        const auto approved = get_disposal_plan();
        const bool paused = disposal_actions_paused();
        title = std::format(L"处置方案 · #{}", target);
        if (paused) add_lines(body, L"处置动作已暂停；调查、采集、复核与讨论仍可继续。", inner, kWarning, true);
        if (g_config.investigation_only)
            add_lines(body, L"仅调查模式：方案供讨论，不批准执行。", inner, kWarning, true);
        if (task != tasks.end() && task->proposed_plan) {
            shown_plan = task->proposed_plan;
            add_lines(body, L"待分析员审计批准；关闭面板可继续讨论。", inner, kWarning);
            add_lines(body, L"本次提交说明", inner, kAccent, true);
            add_markdown(body, task->proposed_plan->reason, inner);
            if (approved) add_disposal_plan_changes(body, *approved, task->proposed_plan->plan, inner);
            add_lines(body, L"待批准的完整方案", inner, kAccent, true);
            add_disposal_plan_rows(body, task->proposed_plan->plan, inner);
        } else {
            if (approved) {
                add_lines(body, L"当前显示已批准方案，没有新的待审方案。", inner, kAccent, true);
            } else add_lines(body, L"尚无待审处置方案；报告中的建议还需整理为完整方案。", inner);
            if (task != tasks.end() && can_request_disposal_plan(*task))
                add_lines(body, L"可返回对话继续讨论，或按 Enter 请求整理并提交待审方案。", inner, kActive);
            else if (task != tasks.end() && (task->parent_task_id || task->status == TaskStatus::Completed))
                add_lines(body, L"此视图只供查看；Ctrl+F 返回主流程后讨论或提交方案。", inner);
            else add_lines(body, L"请等待当前工作结束，或返回对话补充意见。", inner);
            if (approved) add_disposal_plan_rows(body, *approved, inner);
        }
        context = std::format(L"任务 #{} · {}", target, shown_plan ?
            g_config.investigation_only ? L"仅供讨论，不批准执行" :
            task->phase == TaskPhase::Investigation ? L"F2批准完整方案并开始处置" : L"F2批准完整方案并恢复处置" :
            task != tasks.end() && can_request_disposal_plan(*task) ? L"Enter请求提交待审方案，不代表批准" : L"只读；Esc返回");
        break;
    }
    case Panel::None:
    case Panel::Question: return;
    }
    if (g_console.panel == Panel::Background || g_console.panel == Panel::Detail) {
        const auto task = std::ranges::find(tasks, target, &TaskInfo::task_id);
        context = std::format(L"任务 #{}", target);
        if (task != tasks.end()) context += L" · " + task_name(*task);
    }
    const int panel_height = light ? std::min(height - 4,
        std::max(6, std::min(static_cast<int>(body.size()) + 4, height / 2 + 2))) : height;
    const int top = height - panel_height;
    std::vector<Row> rows = backdrop ? *backdrop : std::vector<Row>(height);
    for (int i = top; i < height; ++i) rows[i] = {L"", 0, false, light ? kSurface : 0};
    const auto available = static_cast<std::size_t>(panel_height - 4);
    const auto maximum = body.size() > available ? body.size() - available : 0;
    std::size_t start = 0;
    if (g_console.panel == Panel::Tasks)
        start = std::min(selected_row > available / 2 ? selected_row - available / 2 : 0, maximum);
    else {
        auto& scroll = g_console.panel == Panel::Background ? view.background_scroll :
            g_console.panel == Panel::Help ? g_console.help_scroll :
            g_console.panel == Panel::Plan ? view.plan_scroll : view.detail_scroll;
        scroll = std::min(scroll, maximum); start = scroll;
    }
    const auto position = g_console.panel == Panel::Tasks ?
        std::format(L"{}/{}", tasks.empty() ? 0 : selected_row + 1, tasks.size()) :
        std::format(L"{}-{}/{}", body.empty() ? 0 : start + 1,
            std::min(body.size(), start + available), body.size());
    const int title_width = inner - text_cells(position) - 2;
    rows[top] = {L" " + fit(clipped(title, title_width), title_width) + L"  " + position,
        kAccent, true, light ? kSurface : 0};
    if (!columns.empty()) rows[top + 1] = {L" " + columns, kAccent, true, kSurface};
    for (std::size_t i = 0; i < available && start + i < body.size(); ++i) {
        auto row = body[start + i];
        row.text = L" " + row.text;
        for (auto& span : row.spans) ++span.start;
        if (light && !row.background) row.background = kSurface;
        rows[top + 2 + i] = std::move(row);
    }
    if (g_console.panel == Panel::Tasks) {
        rows[height - 2] = {L" " + clipped(context, inner), 0, false, kSurface};
        rows.back() = {L" Esc返回 上下选择 Enter查看", 0, false, kSurface};
    } else {
        rows[height - 2] = {L" " + clipped(context, inner), light ? 0 : kSecondary, false, light ? kSurface : 0};
        std::wstring hints = L"Esc返回";
        if (g_console.panel == Panel::Plan) {
            const auto task = std::ranges::find(tasks, target, &TaskInfo::task_id);
            if (shown_plan && !g_config.investigation_only) hints = L"Esc讨论 F2批准";
            else if (task != tasks.end() && can_request_disposal_plan(*task)) hints = L"Esc讨论 Enter请求拟案";
        }
        for (auto hint : {L"PgUp/PgDn翻页", g_console.panel == Panel::Detail ? L"左右条目" :
                g_console.panel == Panel::Help ? L"F1帮助" : L"Home/End首尾"})
            if (text_cells(hints) + 1 + text_cells(hint) <= inner) hints += L" " + std::wstring(hint);
        rows.back() = {L" " + hints, light ? 0 : kSecondary, false, light ? kSurface : 0};
    }
    paint_rows(rows, width, height, !light);
    if (g_console.panel == Panel::Plan) {
        g_console.displayed_plan_task_id = target;
        g_console.displayed_plan = std::move(shown_plan);
    }
}

struct DraftLine {
    std::size_t start, end;
};

std::size_t next_character(std::wstring_view text, std::size_t at) {
    if (at >= text.size()) return text.size();
    if (text[at] >= 0xd800 && text[at] <= 0xdbff && at + 1 < text.size() &&
        text[at + 1] >= 0xdc00 && text[at + 1] <= 0xdfff) ++at;
    ++at;
    while (at < text.size() && text[at] != L'\n' && cells(text[at]) == 0) ++at;
    return at;
}

std::size_t previous_character(std::wstring_view text, std::size_t at) {
    if (!at) return 0;
    --at;
    while (at && text[at] != L'\n' && cells(text[at]) == 0) --at;
    if (at && text[at] >= 0xdc00 && text[at] <= 0xdfff &&
        text[at - 1] >= 0xd800 && text[at - 1] <= 0xdbff) --at;
    return at;
}

std::vector<DraftLine> draft_lines(std::wstring_view text, int width) {
    std::vector<DraftLine> lines;
    std::size_t start = 0;
    int used = 0;
    for (std::size_t at = 0; at < text.size();) {
        if (text[at] == L'\n') { lines.push_back({start, at}); start = ++at; used = 0; continue; }
        const auto end = next_character(text, at);
        const int size = text_cells(text.substr(at, end - at));
        if (used + size > width) { lines.push_back({start, at}); start = at; used = 0; }
        used += size; at = end;
    }
    lines.push_back({start, text.size()});
    if (used == width) lines.push_back({text.size(), text.size()});
    return lines;
}

std::size_t draft_line_at(const std::vector<DraftLine>& lines, std::size_t caret) {
    std::size_t line = 0;
    while (line + 1 < lines.size() && lines[line + 1].start <= caret) ++line;
    return line;
}

void render_approval(std::vector<Row>& rows, int width, int height, TaskId task_id) {
    const auto split = g_console.approval_prompt.find('\n');
    const auto path = std::string_view(g_console.approval_prompt).substr(0, split);
    const auto script = split == std::string::npos ? std::string_view{} :
        std::string_view(g_console.approval_prompt).substr(split + 1);
    rows[3] = {std::format(L"脚本审批 · task-{} · {}", task_id,
        g_console.approval_info ? L"申请说明" : L"脚本全文"), kWarning, true, kSurface};
    rows[4] = {clipped(g_console.approval_risk.empty() ?
        L"理由: " + single_line(g_console.approval_reason) :
        L"风险: " + single_line(g_console.approval_risk), width - 1), 0, false, kSurface};
    rows[5] = {clipped(L"文件: " + single_line(path), width - 1), kTool, false, kSurface};
    std::vector<std::wstring> body;
    std::vector<std::size_t> line_numbers;
    std::size_t total_lines = 0;
    if (g_console.approval_info) {
        body = wrap(L"理由: " + safe_text(g_console.approval_reason) +
            (g_console.approval_risk.empty() ? L"" : L"\n风险: " + safe_text(g_console.approval_risk)) +
            L"\n文件: " + safe_text(path), width - 2);
    } else if (script.empty()) {
        body.emplace_back(L"（空脚本）");
    } else {
        const auto text = safe_text(script);
        for (std::size_t at = 0; at < text.size();) {
            const auto end = text.find(L'\n', at);
            const auto prefix = std::format(L"{} ", total_lines + 1);
            const auto parts = wrap(std::wstring_view(text).substr(at,
                end == std::wstring::npos ? end : end - at), width - 2 - text_cells(prefix));
            ++total_lines;
            for (std::size_t part = 0; part < parts.size(); ++part) {
                body.push_back((part ? std::wstring(prefix.size(), L' ') : prefix) + parts[part]);
                line_numbers.push_back(total_lines);
            }
            if (end == std::wstring::npos) break;
            at = end + 1;
        }
    }
    const auto visible = static_cast<std::size_t>(height - 10);
    auto& scroll = g_console.approval_info ? g_console.approval_info_scroll : g_console.approval_scroll;
    scroll = std::min(scroll, body.size() > visible ? body.size() - visible : 0);
    for (std::size_t i = 0; i < visible; ++i)
        rows[6 + i] = {scroll + i < body.size() ? body[scroll + i] : L"", 0, false, kSurface};
    rows[height - 4] = {std::wstring(g_console.approval_selected ? L"> " : L"  ") + L"批准并执行",
        0, false, kSurface};
    rows[height - 3] = {std::wstring(g_console.approval_selected ? L"  " : L"> ") + L"拒绝（不执行）",
        0, false, kSurface};
    select_row(rows[height - (g_console.approval_selected ? 4 : 3)]);
    rows[height - 2] = {L"上下选择 Enter确认 Tab说明/脚本", 0, false, kSurface};
    const auto end = std::min(body.size(), scroll + visible);
    rows[height - 1] = {g_console.approval_info ?
        std::format(L"说明 {}-{}/{} PgUp/PgDn Esc中断", scroll + 1, end, body.size()) :
        std::format(L"脚本 {}-{}/{}行 PgUp/PgDn Esc中断",
            total_lines ? line_numbers[scroll] : 0, total_lines ? line_numbers[end - 1] : 0, total_lines),
        0, false, kSurface};
}

void render_question(std::vector<Row>& rows, int width, int height, const UserQuestion& question, QuestionEditor& editor) {
    auto& draft = editor.draft;
    const int input_width = width - 3;
    const auto lines = draft_lines(draft.text, input_width);
    const auto caret_line = draft_line_at(lines, draft.caret);
    const int input_rows = std::min<int>(std::clamp(height / 5, 1, 4), static_cast<int>(lines.size()));
    const int label_row = height - input_rows - 3;
    const auto visible = static_cast<std::size_t>(label_row - 4);
    rows[3] = {editor.submitted ? L"回答已接收，正在返回任务" :
        editor.options ? L"向分析员提问 · 选择候选项" : L"向分析员提问 · 任意回复", kWarning, true};
    std::vector<Row> body;
    add_lines(body, safe_text(question.question), width - 1, 0, true);
    add_lines(body, safe_text(question.context), width - 1, kSecondary);
    body.push_back({});
    std::size_t selected_row = 0;
    for (std::size_t i = 0; i < question.options.size() + 2; ++i) {
        const auto start = body.size();
        const auto label = i < question.options.size() ?
            std::format(L"{}. {}", i + 1, safe_text(question.options[i].label)) :
            i == question.options.size() ? L"仅自由回复（不选预设项）" : L"暂不回答";
        add_lines(body, (i == editor.choice ? L"> " : L"  ") + label, width - 1);
        if (i == editor.choice) {
            selected_row = start;
            if (editor.options) select_row(body[start]);
        }
        if (i < question.options.size())
            add_lines(body, L"  " + safe_text(question.options[i].description), width - 1, kSecondary);
    }
    auto& scroll = editor.scroll;
    if (editor.follow_choice) {
        if (selected_row < scroll) scroll = selected_row;
        else if (selected_row >= scroll + visible) scroll = selected_row - visible + 1;
        editor.follow_choice = false;
    }
    scroll = std::min(scroll, body.size() > visible ? body.size() - visible : 0);
    for (std::size_t i = 0; i < visible && scroll + i < body.size(); ++i)
        rows[4 + i] = std::move(body[scroll + i]);
    rows[label_row] = {L"自由回复（无需选项，可补充）", kActive};
    const auto input_start = caret_line >= static_cast<std::size_t>(input_rows) ? caret_line - input_rows + 1 : 0;
    for (int i = 0; i < input_rows; ++i) {
        const auto& line = lines[input_start + i];
        rows[label_row + 1 + i] = {(i == 0 ? L"> " : L"  ") + draft.text.substr(line.start, line.end - line.start),
            0, false, kSurface};
    }
    if (draft.text.empty()) {
        auto& row = rows[label_row + 1];
        append_label(row, L" 直接输入任意回复", kSecondary);
    }
    rows[height - 2] = {editor.options ? L"Tab回复 上下选择 Enter提交" : L"Tab选项 Enter提交 Ctrl+J换行", kSecondary};
    if (!g_console.notice.empty() && std::chrono::steady_clock::now() < g_console.notice_until)
        rows.back() = {clipped(single_line(g_console.notice), width - 1), kWarning};
    else rows.back() = {std::format(L"{}-{}/{} PgUp/PgDn翻页 Esc查证",
        scroll + 1, std::min(body.size(), scroll + visible), body.size()), kSecondary};
    const auto& caret = lines[caret_line];
    const bool editing = !editor.options && !editor.submitted;
    paint_rows(rows, width, height, true,
        editing ? label_row + 2 + static_cast<int>(caret_line - input_start) : 0,
        editing ? 3 + text_cells(std::wstring_view(draft.text).substr(caret.start, draft.caret - caret.start)) : 0);
}

void render() {
    CONSOLE_SCREEN_BUFFER_INFO info{};
    if (!GetConsoleScreenBufferInfo(g_console.output, &info)) return;
    const int width = info.srWindow.Right - info.srWindow.Left + 1;
    const int height = info.srWindow.Bottom - info.srWindow.Top + 1;
    if (width < 35 || height < 12) {
        if (g_console.screen_width != width || g_console.screen_height != height || !g_console.last_rows.empty()) {
            write_raw(L"\x1b[H\x1b[2J请将终端调整至至少 35 列、12 行。");
            g_console.screen_width = width; g_console.screen_height = height; g_console.last_rows.clear();
        }
        return;
    }
    TaskId approval = 0;
    {
        std::lock_guard lock(g_console.mutex);
        approval = g_console.approval_task_id;
        if (approval && std::any_of(g_console.pending.begin(), g_console.pending.end(),
            [](const DisplayEvent& event) { return event.kind == DisplayKind::Approval; })) return;
    }
    const TaskId previous = viewed_task();
    const TaskId target = approval ? approval : previous;
    auto& view = g_console.views[target];
    const auto tasks = list_tasks();
    if (!approval && (g_console.panel == Panel::Background || g_console.panel == Panel::Detail || g_console.panel == Panel::Plan)) {
        render_modal(width, height, target, tasks, view); return;
    }
    const auto current = std::ranges::find(tasks, target, &TaskInfo::task_id);
    const auto name = current == tasks.end() ? L"等待任务" : task_name(*current);
    const bool disposal = current != tasks.end() && current->phase == TaskPhase::Disposal;
    const auto phase = disposal ? L"处置" : L"调查";
    const auto disposal_plan = disposal ? get_disposal_plan() : std::nullopt;
    const bool disposal_paused = disposal && disposal_actions_paused();
    std::vector<Row> rows(height);
    if (approval) {
        rows[0] = {clipped(std::format(L"{} / #{} · {}", phase, target, name), width - 1), 0, true};
        rows[1] = {clipped(L"目标 " + name, width - 1), 0};
        rows[2] = {clipped(std::format(L"审批后返回 #{}", previous), width - 1), kSecondary};
        render_approval(rows, width, height, approval);
        paint_rows(rows, width, height, true);
        std::lock_guard lock(g_console.mutex);
        if (g_console.approval_task_id == approval &&
            std::none_of(g_console.pending.begin(), g_console.pending.end(),
                [](const DisplayEvent& event) { return event.kind == DisplayKind::Approval; }))
            g_console.approval_visible = true;
        return;
    }
    if (g_console.panel == Panel::Question) {
        if (current != tasks.end() && current->question) {
            auto& editor = question_editor(view, *current->question);
            rows[0] = {clipped(std::format(L"{} / #{} · {}", phase, target, name), width - 1), 0, true};
            rows[1] = {clipped(L"问题持续待答 · Ctrl+R返回 · Ctrl+Q退出", width - 1), kSecondary};
            rows[2] = {clipped(L"Ctrl+B背景 Ctrl+O详情 Ctrl+T任务", width - 1), kSecondary};
            render_question(rows, width, height, *current->question, editor);
            editor.visible = true;
            return;
        }
        g_console.panel = Panel::None;
    }
    const bool read_only = current != tasks.end() && current->status != TaskStatus::Running &&
        current->status != TaskStatus::AwaitingUser;
    const auto prefix = input_prefix(target, read_only);
    const int input_width = std::max(1, width - text_cells(prefix) - 3);
    const auto lines = draft_lines(view.draft.text, input_width);
    const auto caret_line = draft_line_at(lines, view.draft.caret);
    const int input_rows = std::min<int>(std::clamp(height / 4, 2, 5), static_cast<int>(lines.size()));
    const int progress_row = height - input_rows - 4;
    const auto commands = g_console.panel == Panel::None ? command_matches(view) : std::vector<const CommandHint*>{};
    const auto available = static_cast<std::size_t>(progress_row);
    std::vector<Row> conversation;
    const auto& events = view.events;
    const auto first = !view.scroll && !view.anchor && events.size() > static_cast<std::size_t>(height * 2) ?
        events.size() - height * 2 : 0;
    if (!first) {
        conversation.push_back({});
        conversation.push_back({L"  >_ Investigator", kAccent, true});
        add_styled(conversation, {std::wstring(phase) + L" / " + name, kSecondary}, width - 1, L"     ");
        add_styled(conversation, {std::wstring(g_config.auto_mode ? L"处置脚本按风险审批" : L"脚本需审批") +
            L" · 模型 " + single_line(g_config.llm.model), kSecondary}, width - 1, L"     ");
        conversation.push_back({});
        for (std::size_t i = 0; i < conversation.size(); ++i)
            conversation[i].origin = std::pair{std::size_t{0}, i};
    }
    if (view.cached_width != width) {
        view.cached_rows.clear();
        view.cached_width = width;
    }
    view.cached_rows.resize(events.size());
    for (std::size_t index = first; index < events.size(); ++index) {
        auto& cached = view.cached_rows[index];
        if (!cached) {
            cached.emplace();
            add_event(*cached, events[index], width - 2, false);
        }
        for (std::size_t line = 0; line < cached->size(); ++line) {
            conversation.push_back((*cached)[line]);
            conversation.back().origin = std::pair{index + 1, line};
        }
    }
    while (!conversation.empty() && conversation.back().text.empty()) conversation.pop_back();
    const auto maximum = conversation.size() > available ? conversation.size() - available : 0;
    std::size_t offset = maximum - std::min(view.scroll, maximum);
    if (view.anchor) {
        std::optional<std::size_t> anchored;
        for (std::size_t i = 0; i < conversation.size(); ++i) {
            if (!conversation[i].origin || conversation[i].origin->first != view.anchor->first) continue;
            if (!anchored || conversation[i].origin->second <= view.anchor->second) anchored = i;
            else break;
        }
        if (anchored) offset = std::min(maximum, *anchored);
    }
    view.scroll = maximum - offset;
    view.anchor = view.scroll && offset < conversation.size() ? conversation[offset].origin : std::nullopt;
    view.detail_event.reset();
    std::size_t detail_end = events.size();
    for (std::size_t i = 0; i < available && offset + i < conversation.size(); ++i) {
        const auto& row = conversation[offset + i];
        if (row.origin && row.origin->first) {
            detail_end = row.origin->first;
            if (has_detail(events[detail_end - 1])) view.detail_event = detail_end - 1;
        }
        rows[i] = row;
    }
    if (!view.detail_event) {
        for (std::size_t i = detail_end; i > 0; --i)
            if (has_detail(events[i - 1])) { view.detail_event = i - 1; break; }
        if (!view.detail_event) for (std::size_t i = detail_end; i < events.size(); ++i)
            if (has_detail(events[i])) { view.detail_event = i; break; }
    }
    if (conversation.empty()) rows[3] = {read_only ? L"  该任务暂无对话记录。" : L"  可在下方补充调查目标或线索。", kSecondary};
    if (current != tasks.end() && current->status == TaskStatus::AwaitingUser) {
        rows[progress_row].text = L"  ";
        if (current->proposed_plan) {
            append_label(rows[progress_row], L"方案待审", kWarning, true);
            rows[progress_row].text += g_config.investigation_only ?
                L" · Ctrl+P查看 · 仅调查模式" : L" · Ctrl+P查看并批准，可继续讨论";
        } else if (current->question) {
            append_label(rows[progress_row], L"等待回复", kActive, true);
            rows[progress_row].text += L" · Ctrl+R回答问题";
        } else if (disposal_paused) {
            append_label(rows[progress_row], L"待提交修订方案", kWarning, true);
            rows[progress_row].text += L" · Ctrl+P请求提交";
        } else {
            append_label(rows[progress_row], current->report ? L"已有报告" : L"等待回复", kActive, true);
            rows[progress_row].text += current->report ? L" · Ctrl+P拟案，可继续追问" : L"，可继续补充指令";
        }
    }
    else if (read_only)
        rows[progress_row] = {std::format(L"  {} · Ctrl+F 返回主流程", status_label(current->status)), kSecondary};
    else if (!view.progress.empty()) {
        const auto elapsed = std::chrono::steady_clock::now() - view.progress_started;
        const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(elapsed).count();
        const auto text = view.progress == "Thinking" ? L"正在分析" : view.progress == "Compacting" ? L"正在整理上下文" :
            view.progress == "Preparing tool" ? L"准备调用工具" : view.progress == "Running tool" ? L"工具执行中" : L"";
        auto& row = rows[progress_row];
        row.text = L"  ";
        row.color = kSecondary;
        append_label(row, *text ? std::wstring(text) : single_line(view.progress),
            view.progress == "Thinking" || view.progress == "Compacting" ? kThinking : kActive);
        if (view.progress == "Preparing tool") {
            row.text += L" · ";
            append_label(row, single_line(view.tool_preview), kTool);
        }
        row.text += std::format(L" · {}s · Esc打断", seconds);
        row.text = clipped(row.text, width - 1);
    }
    auto& separator = rows[progress_row + 1];
    if (disposal_plan) separator = {
        L" " + disposal_progress_text(*disposal_plan, disposal_paused, width - 1),
        disposal_paused ? kWarning : kSecondary};
    else separator = {std::wstring(width - 1, L'─'), kBorder};
    const auto input_start = caret_line >= static_cast<std::size_t>(input_rows) ? caret_line - input_rows + 1 : 0;
    for (int i = 0; i < input_rows; ++i) {
        const auto& line = lines[input_start + i];
        rows[progress_row + 2 + i] = {L" " + (i == 0 ? prefix : std::wstring(text_cells(prefix), L' ')) +
            view.draft.text.substr(line.start, line.end - line.start), 0, false, kSurface};
        if (i == 0) rows[progress_row + 2 + i].spans.push_back({1, prefix.size(), true, false, kActive});
    }
    if (view.draft.text.empty()) {
        auto& row = rows[progress_row + 2];
        append_label(row, read_only ? L" 任务已结束" : L" 输入补充指令", kSecondary);
    }
    if (!commands.empty()) {
        const auto count = std::min<std::size_t>(std::clamp(height / 4, 1, 5), commands.size());
        const auto start = view.command_choice >= count ? view.command_choice - count + 1 : 0;
        const auto top = static_cast<std::size_t>(progress_row) - count - 1;
        rows[top] = {std::format(L"  命令 · {}/{}", view.command_choice + 1, commands.size()), kAccent, true, kSurface};
        for (std::size_t i = 0; i < count; ++i) {
            const bool selected = start + i == view.command_choice;
            const auto& hint = *commands[start + i];
            auto& row = rows[top + i + 1];
            row = {clipped(std::wstring(selected ? L"> " : L"  ") + fit(hint.name, 12) + L" " +
                std::wstring(hint.description), width - 1), 0, false, kSurface};
            if (selected) select_row(row);
        }
    }
    if (!g_console.notice.empty() && std::chrono::steady_clock::now() >= g_console.notice_until)
        g_console.notice.clear();
    std::wstring footer;
    if (!commands.empty()) footer = L"上下选择 Tab补全 Enter确认 Esc收起";
    else if (g_console.panel == Panel::None && view.draft.text.starts_with(L"/view ") &&
        view.draft.text.find(L'\n') == std::wstring::npos)
        footer = L"/view <任务ID> · 0为主流程";
    else if (view.scroll) footer = L"Ctrl+L返回最新 · F1帮助";
    else if (!g_console.notice.empty()) footer = single_line(g_console.notice);
    else if (read_only) footer = L"只读 · Ctrl+T任务 · F1帮助";
    else if (!view.draft.text.empty()) footer = L"Enter发送 · Ctrl+J换行 · F1帮助";
    else {
        footer = current != tasks.end() && current->status == TaskStatus::AwaitingUser &&
            current->report && !current->question && !current->proposed_plan ?
            L"/finish结束审阅 · F1帮助" : L"F1 帮助 · Ctrl+T 任务";
        const auto append_hint = [&](std::wstring_view hint) {
            if (text_cells(footer) + text_cells(hint) <= width - 1) footer += hint;
        };
        if (g_console.view_task_id && target != g_agent.front_task_id.load())
            append_hint(L" · Ctrl+F 主流程");
        if (view.detail_event) append_hint(L" · Ctrl+O 详情");
    }
    rows.back() = {clipped(footer, width - 1), kSecondary};
    if (g_console.panel != Panel::None) {
        render_modal(width, height, target, tasks, view, &rows); return;
    }
    const auto& caret = lines[caret_line];
    const int cursor_row = progress_row + 3 + static_cast<int>(caret_line - input_start);
    const int cursor_col = 2 + text_cells(prefix) + text_cells(std::wstring_view(view.draft.text).substr(caret.start, view.draft.caret - caret.start));
    paint_rows(rows, width, height, false, cursor_row, cursor_col);
}

void trim_history(View& view) {
    if (view.events.size() <= 2000 || view.stream_event || view.reasoning_event || view.tool_event) return;
    view.events.erase(view.events.begin(), view.events.begin() + 500);
    view.cached_rows.clear();
    if (view.anchor) {
        if (view.anchor->first > 500) view.anchor->first -= 500;
        else { view.anchor.reset(); view.scroll = std::numeric_limits<std::size_t>::max(); }
    }
    if (view.detail_event) {
        if (*view.detail_event >= 500) *view.detail_event -= 500;
        else view.detail_event.reset();
    }
}

void apply_events() {
    std::vector<DisplayEvent> events;
    // Do not hold the producer/approval mutex while querying tasks or updating presentation state.
    { std::lock_guard lock(g_console.mutex); events.swap(g_console.pending); }
    for (auto& event : events) {
        auto& view = g_console.views[event.task_id];
        if (event.kind == DisplayKind::Progress) {
            view.progress = event.text;
            view.progress_started = std::chrono::steady_clock::now();
            continue;
        }
        if (event.kind == DisplayKind::TaskCreated) continue;
        if (event.kind == DisplayKind::TaskBackground) {
            view.background = std::move(event.text);
            std::string preview = event.host_summary + " · Ctrl+B 完整背景";
            const auto found = std::find_if(view.events.rbegin(), view.events.rend(),
                [](const DisplayEvent& item) { return item.kind == DisplayKind::TaskBackground; });
            if (found == view.events.rend())
                view.events.push_back({DisplayKind::TaskBackground, event.task_id,
                    std::move(preview)});
            else {
                found->text = std::move(preview);
                const auto index = static_cast<std::size_t>(std::distance(view.events.begin(), found.base()) - 1);
                if (index < view.cached_rows.size()) view.cached_rows[index].reset();
            }
            continue;
        }
        if (event.kind == DisplayKind::ToolCallPreview) {
            view.tool_preview = std::move(event.text);
            if (view.progress != "Preparing tool") {
                view.progress = "Preparing tool";
                view.progress_started = std::chrono::steady_clock::now();
            }
            continue;
        }
        if (event.kind == DisplayKind::Approval) {
            std::lock_guard lock(g_console.mutex);
            if (g_console.approval_task_id != event.task_id) continue;
            g_console.approval_visible = false;
            g_console.approval_prompt = event.text;
            g_console.approval_reason = std::move(event.approval_reason);
            g_console.approval_risk = std::move(event.approval_risk);
            g_console.approval_scroll = 0;
            g_console.approval_selected = false;
            g_console.approval_info = false;
            g_console.approval_info_scroll = 0;
            g_console.submit_task.reset();
            continue;
        }
        if (event.kind == DisplayKind::Question) {
            // An event wakes the view; the current task and call identity decide whether the question still exists.
            const auto task = get_task(event.task_id);
            if (task && task->question && task->question->tool_call_id == event.text) {
                const bool fresh = !view.question || view.question->tool_call_id != event.text;
                (void)question_editor(view, *task->question);
                TaskId approval;
                { std::lock_guard lock(g_console.mutex); approval = g_console.approval_task_id; }
                if (event.task_id == viewed_task() && g_console.panel == Panel::None && !approval)
                    open_panel(Panel::Question);
                else if (fresh) show_notice(std::format("#{} 有待答问题，切换后 Ctrl+R 回答", event.task_id));
            } else if ((!task || !task->question) && view.question && view.question->tool_call_id == event.text) {
                view.question.reset();
                if (event.task_id == viewed_task() && g_console.panel == Panel::Question) g_console.panel = Panel::None;
            }
            continue;
        }
        if (event.kind == DisplayKind::Plan) {
            const auto task = get_task(event.task_id);
            if (!task) continue;
            if (!task->proposed_plan) {
                if (task->status != TaskStatus::Running && task->status != TaskStatus::AwaitingUser) continue;
                const std::string message = task->phase == TaskPhase::Disposal ?
                    "待审方案已撤下，讨论后需重新提交完整方案；处置动作仍暂停，调查、采集与复核可继续。" :
                    "待审方案已撤下，讨论后需重新提交完整方案，才能审计批准。";
                view.events.push_back({DisplayKind::Notice, event.task_id, message});
                show_notice(std::format("#{} 待审方案已撤下；讨论后需重新提交", event.task_id));
                continue;
            }
            if (task->proposed_plan->tool_call_id != event.text) continue;
            TaskId approval;
            { std::lock_guard lock(g_console.mutex); approval = g_console.approval_task_id; }
            if (event.task_id == viewed_task() && g_console.panel == Panel::None && !approval)
                open_panel(Panel::Plan);
            else show_notice(std::format("#{} 有待审方案，返回该任务后 Ctrl+P 审计", event.task_id));
            continue;
        }
        if (event.kind == DisplayKind::AssistantChunk) {
            view.progress.clear();
            if (!view.stream_event) {
                view.events.push_back({DisplayKind::AssistantText, event.task_id, {}});
                view.stream_event = view.events.size() - 1;
            }
            view.events[*view.stream_event].text += event.text;
            if (*view.stream_event < view.cached_rows.size()) view.cached_rows[*view.stream_event].reset();
            continue;
        }
        if (event.kind == DisplayKind::AssistantEnd) {
            view.stream_event.reset();
            view.reasoning_event.reset();
            view.progress.clear();
            view.tool_preview.clear();
            trim_history(view);
            continue;
        }
        if (event.kind == DisplayKind::Reasoning) {
            if (!view.reasoning_event) {
                view.events.push_back({DisplayKind::Reasoning, event.task_id, {}});
                view.reasoning_event = view.events.size() - 1;
            }
            view.events[*view.reasoning_event].text += event.text;
            if (*view.reasoning_event < view.cached_rows.size()) view.cached_rows[*view.reasoning_event].reset();
            continue;
        }
        if (event.kind == DisplayKind::ToolStart) {
            view.tool_preview.clear();
            view.progress = event.text;
            view.progress_started = std::chrono::steady_clock::now();
            view.events.push_back(std::move(event));
            view.tool_event = view.events.size() - 1;
            continue;
        }
        if (event.kind == DisplayKind::AssistantText || event.kind == DisplayKind::ToolDone ||
            event.kind == DisplayKind::TaskEnded || event.kind == DisplayKind::Error) {
            view.progress.clear();
            view.tool_preview.clear();
        }
        if (event.kind == DisplayKind::ToolDone && view.tool_event) {
            view.events[*view.tool_event] = std::move(event);
            if (*view.tool_event < view.cached_rows.size()) view.cached_rows[*view.tool_event].reset();
            view.tool_event.reset();
            trim_history(view);
            continue;
        }
        view.events.push_back(std::move(event));
        trim_history(view);
    }
}

void request_interrupt(TaskId id) {
    const auto task = get_task(id);
    if (!task || (task->status != TaskStatus::Running && !task->question && !task->proposed_plan)) {
        show_notice("当前任务未运行，无需打断");
        return;
    }
    interrupt_task(id);
    show_notice(std::format("已请求打断 #{}", id));
}

void send_input() {
    const TaskId id = viewed_task();
    auto& view = g_console.views[id];
    if (view.draft.text.empty()) return;
    const auto text = to_utf8(view.draft.text);
    if (text == "/exit") cancel_run();
    else if (text == "/finish") {
        if (!finish_review(id)) {
            show_notice("请先交付报告并处理剩余任务与消息，等待回复后再结束；立即中止可用 /exit");
            return;
        }
        show_notice("审阅已结束，正在清理本次运行；实际未完成步骤保持原结果");
    }
    else if (text == "/interrupt") request_interrupt(id);
    else if (text == "/tasks") open_panel(Panel::Tasks);
    else if (text == "/background") open_panel(Panel::Background);
    else if (text == "/question") open_panel(Panel::Question);
    else if (text == "/plan" || text == "/approve") open_panel(Panel::Plan);
    else if (text == "/help") open_panel(Panel::Help);
    else if (text.starts_with("/view ")) {
        const std::string_view number(text.data() + 6, text.size() - 6);
        TaskId chosen = 0;
        const auto [end, error] = std::from_chars(number.data(), number.data() + number.size(), chosen);
        if (error != std::errc{} || end != number.data() + number.size()) {
            show_notice("用法：/view <任务ID>，0表示主流程"); return;
        } else if (chosen && !get_task(chosen)) { show_notice("任务不存在"); return; }
        else { g_console.view_task_id = chosen; g_console.notice.clear(); }
    } else {
        if (!post_user_message(id, text)) { show_notice("任务只读；Ctrl+F 返回主流程"); return; }
        view.events.push_back({DisplayKind::UserMessage, id, text});
        view.sent.push_back(view.draft.text);
        view.scroll = 0;
        view.anchor.reset();
        show_notice("消息已接收，等待任务读取");
    }
    view.history = view.sent.size();
    view.unsent_draft.clear(); view.unsent_caret = 0;
    view.draft.text.clear(); view.draft.caret = 0;
    view.draft.undo.clear(); view.draft.redo.clear(); view.draft.edit_kind = EditKind::None;
    view.draft.desired_column.reset();
}

void remember_edit(Draft& draft, EditKind kind) {
    const auto now = std::chrono::steady_clock::now();
    if (kind == EditKind::Other || kind != draft.edit_kind || now - draft.edited_at > std::chrono::milliseconds(500)) {
        if (draft.undo.size() == 32) draft.undo.erase(draft.undo.begin());
        draft.undo.push_back({draft.text, draft.caret});
    }
    draft.redo.clear(); draft.edit_kind = kind; draft.edited_at = now;
    draft.desired_column.reset();
}

void insert_text(Draft& draft, std::wstring_view text, EditKind kind = EditKind::Typing) {
    g_console.submit_task.reset();
    remember_edit(draft, kind);
    draft.text.insert(draft.caret, text); draft.caret += text.size();
}

void complete_command(View& view, const CommandHint& hint) {
    g_console.submit_task.reset();
    remember_edit(view.draft, EditKind::Other);
    view.draft.text = hint.name;
    if (hint.name == L"/view") view.draft.text += L' ';
    view.draft.caret = view.draft.text.size();
    view.command_query = view.draft.text;
    view.command_choice = 0;
    view.command_hints_hidden = true;
}

std::size_t line_start(const Draft& draft) {
    if (!draft.caret) return 0;
    const auto found = draft.text.rfind(L'\n', draft.caret - 1);
    return found == draft.text.npos ? 0 : found + 1;
}

std::size_t line_end(const Draft& draft) {
    const auto found = draft.text.find(L'\n', draft.caret);
    return found == draft.text.npos ? draft.text.size() : found;
}

std::size_t word_edge(std::wstring_view text, std::size_t caret, bool forward) {
    if (forward) {
        while (caret < text.size() && std::iswspace(text[caret])) caret = next_character(text, caret);
        if (caret == text.size()) return caret;
        const bool word = std::iswalnum(text[caret]) || text[caret] == L'_';
        do { caret = next_character(text, caret); }
        while (caret < text.size() && !std::iswspace(text[caret]) &&
            (std::iswalnum(text[caret]) != 0 || text[caret] == L'_') == word);
    } else {
        while (caret && std::iswspace(text[previous_character(text, caret)])) caret = previous_character(text, caret);
        if (!caret) return caret;
        const auto at = previous_character(text, caret);
        const bool word = std::iswalnum(text[at]) || text[at] == L'_';
        do { caret = previous_character(text, caret); }
        while (caret && !std::iswspace(text[previous_character(text, caret)]) &&
            (std::iswalnum(text[previous_character(text, caret)]) != 0 || text[previous_character(text, caret)] == L'_') == word);
    }
    return caret;
}

void recall_history(View& view, bool older) {
    if (older && view.history) {
        if (view.history == view.sent.size()) { view.unsent_draft = view.draft.text; view.unsent_caret = view.draft.caret; }
        view.draft.text = view.sent[--view.history]; view.draft.caret = view.draft.text.size();
    } else if (!older && view.history < view.sent.size()) {
        ++view.history;
        view.draft.text = view.history == view.sent.size() ? view.unsent_draft : view.sent[view.history];
        view.draft.caret = view.history == view.sent.size() ? view.unsent_caret : view.draft.text.size();
    }
    view.draft.edit_kind = EditKind::None; view.draft.desired_column.reset();
}

void undo_edit(Draft& draft, bool redo) {
    auto& from = redo ? draft.redo : draft.undo;
    auto& to = redo ? draft.undo : draft.redo;
    if (from.empty()) return;
    to.push_back({draft.text, draft.caret});
    auto edit = std::move(from.back()); from.pop_back();
    draft.text = std::move(edit.text); draft.caret = edit.caret;
    draft.edit_kind = EditKind::None; draft.desired_column.reset();
}

void paste_clipboard(Draft& draft) {
    if (!OpenClipboard(nullptr)) { show_notice("无法读取剪贴板，请使用终端粘贴"); return; }
    const HANDLE handle = GetClipboardData(CF_UNICODETEXT);
    const auto data = handle ? static_cast<const wchar_t*>(GlobalLock(handle)) : nullptr;
    if (!data) { CloseClipboard(); show_notice("剪贴板没有可读取的文字"); return; }
    std::wstring text;
    try {
        const auto size = GlobalSize(handle) / sizeof(wchar_t);
        text.assign(data, std::find(data, data + size, L'\0'));
    } catch (...) { GlobalUnlock(handle); CloseClipboard(); throw; }
    GlobalUnlock(handle); CloseClipboard();
    std::wstring normalized;
    for (std::size_t at = 0; at < text.size(); ++at) {
        if (text[at] == L'\r') {
            normalized += L'\n';
            if (at + 1 < text.size() && text[at + 1] == L'\n') ++at;
        } else normalized += text[at];
    }
    if (!normalized.empty()) insert_text(draft, safe_text(to_utf8(normalized)), EditKind::Other);
    g_console.submit_task.reset(); g_console.paste_burst = false; g_console.rapid_chars = 0;
    g_console.last_text_key = {};
}

enum class DraftAction { None, Submit, UpBoundary, DownBoundary };

DraftAction edit_draft(Draft& draft, const KEY_EVENT_RECORD& key, int width,
                       bool follows_cr, bool repeated_enter) {
    const bool ctrl = (key.dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0;
    const bool alt = (key.dwControlKeyState & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) != 0;
    const bool shift = (key.dwControlKeyState & SHIFT_PRESSED) != 0;
    const bool plain = !ctrl && !alt && !shift;
    const auto now = std::chrono::steady_clock::now();
    if (key.uChar.UnicodeChar == L'\n' && !alt) {
        if (!follows_cr || g_console.submit_task) insert_text(draft, L"\n");
        g_console.submit_task.reset();
        g_console.paste_burst = true;
        g_console.last_text_key = now;
        return DraftAction::None;
    }
    if ((ctrl && !alt && key.wVirtualKeyCode == 'V') ||
        (shift && !ctrl && !alt && key.wVirtualKeyCode == VK_INSERT)) {
        paste_clipboard(draft); return DraftAction::None;
    }
    if (ctrl && !alt && (key.wVirtualKeyCode == 'Z' || key.wVirtualKeyCode == 'Y')) {
        undo_edit(draft, key.wVirtualKeyCode == 'Y'); return DraftAction::None;
    }
    if (key.wVirtualKeyCode == VK_RETURN) {
        g_console.last_text_key = now;
        if (plain && g_console.paste_burst)
            insert_text(draft, std::wstring(std::max<unsigned>(1, key.wRepeatCount), L'\n'));
        else if (!repeated_enter) {
            if (shift && !ctrl && !alt) insert_text(draft, L"\n", EditKind::Other);
            else if (plain) return DraftAction::Submit;
        }
        return DraftAction::None;
    }
    if (key.wVirtualKeyCode == VK_LEFT || key.wVirtualKeyCode == VK_RIGHT) {
        if (key.wVirtualKeyCode == VK_LEFT)
            draft.caret = ctrl ? word_edge(draft.text, draft.caret, false) : previous_character(draft.text, draft.caret);
        else draft.caret = ctrl ? word_edge(draft.text, draft.caret, true) : next_character(draft.text, draft.caret);
        draft.edit_kind = EditKind::None; draft.desired_column.reset();
        return DraftAction::None;
    }
    if (key.wVirtualKeyCode == VK_HOME || (ctrl && !alt && key.wVirtualKeyCode == 'A')) {
        draft.caret = ctrl && key.wVirtualKeyCode == VK_HOME ? 0 : line_start(draft);
        draft.edit_kind = EditKind::None; draft.desired_column.reset();
        return DraftAction::None;
    }
    if (key.wVirtualKeyCode == VK_END || (ctrl && !alt && key.wVirtualKeyCode == 'E')) {
        draft.caret = ctrl && key.wVirtualKeyCode == VK_END ? draft.text.size() : line_end(draft);
        draft.edit_kind = EditKind::None; draft.desired_column.reset();
        return DraftAction::None;
    }
    if (key.wVirtualKeyCode == VK_BACK || key.wVirtualKeyCode == VK_DELETE ||
        (ctrl && !alt && (key.wVirtualKeyCode == 'W' || key.wVirtualKeyCode == 'U' || key.wVirtualKeyCode == 'K'))) {
        auto begin = draft.caret, end = draft.caret;
        if (ctrl && key.wVirtualKeyCode == 'U') begin = line_start(draft);
        else if (ctrl && key.wVirtualKeyCode == 'K') end = line_end(draft);
        else if (key.wVirtualKeyCode == VK_DELETE)
            end = ctrl ? word_edge(draft.text, draft.caret, true) : next_character(draft.text, draft.caret);
        else begin = ctrl ? word_edge(draft.text, draft.caret, false) : previous_character(draft.text, draft.caret);
        if (begin != end) {
            remember_edit(draft, EditKind::Erasing);
            draft.text.erase(begin, end - begin); draft.caret = begin;
        }
        return DraftAction::None;
    }
    if (plain && (key.wVirtualKeyCode == VK_UP || key.wVirtualKeyCode == VK_DOWN)) {
        const auto lines = draft_lines(draft.text, width);
        const auto line = draft_line_at(lines, draft.caret);
        if ((key.wVirtualKeyCode == VK_UP && !line) ||
            (key.wVirtualKeyCode == VK_DOWN && line + 1 == lines.size()))
            return key.wVirtualKeyCode == VK_UP ? DraftAction::UpBoundary : DraftAction::DownBoundary;
        if (!draft.desired_column)
            draft.desired_column = text_cells(std::wstring_view(draft.text).substr(lines[line].start, draft.caret - lines[line].start));
        const auto& next = lines[key.wVirtualKeyCode == VK_UP ? line - 1 : line + 1];
        draft.caret = next.start;
        int column = 0;
        while (draft.caret < next.end) {
            const auto end = next_character(draft.text, draft.caret);
            const int size = text_cells(std::wstring_view(draft.text).substr(draft.caret, end - draft.caret));
            if (column + size > *draft.desired_column) break;
            column += size; draft.caret = end;
        }
        draft.edit_kind = EditKind::None;
        return DraftAction::None;
    }
    if (!ctrl && !alt && (key.uChar.UnicodeChar >= L' ' || key.wVirtualKeyCode == VK_TAB)) {
        if (g_console.submit_task) {
            // Text immediately after Enter identifies a paste: restore the newline instead of sending the draft.
            insert_text(draft, L"\n"); g_console.paste_burst = true;
        }
        if (now - g_console.last_text_key <= std::chrono::milliseconds(8) && key.wRepeatCount == 1)
            ++g_console.rapid_chars;
        else g_console.rapid_chars = 1;
        if (g_console.rapid_chars >= 4) g_console.paste_burst = true;
        g_console.last_text_key = now;
        if (key.wVirtualKeyCode == VK_TAB) insert_text(draft, L"    ");
        else insert_text(draft, std::wstring(std::max<unsigned>(1, key.wRepeatCount), key.uChar.UnicodeChar));
    }
    return DraftAction::None;
}

void send_answer(TaskId id, std::string_view call_id) {
    const auto task = get_task(id);
    auto& view = g_console.views[id];
    if (!task || !task->question || task->question->tool_call_id != call_id ||
        !view.question || view.question->tool_call_id != call_id || view.question->submitted) return;
    auto& editor = *view.question;
    const auto& question = *task->question;
    UserAnswer answer;
    const bool deferred = editor.options && editor.choice == question.options.size() + 1;
    if (!deferred) {
        if (editor.choice < question.options.size()) answer.option = static_cast<std::uint32_t>(editor.choice);
        answer.text = to_utf8(editor.draft.text);
        if (!answer.option && answer.text.find_first_not_of(" \t\r\n") == std::string::npos) {
            show_notice("请输入回复、选择候选项或暂不回答");
            editor.options = false;
            return;
        }
    }
    std::string shown = deferred ? "暂不回答" : "";
    if (answer.option) shown = question.options[*answer.option].label;
    if (!answer.text.empty()) shown += (shown.empty() ? "" : "\n") + answer.text;
    if (!post_user_answer(id, call_id, std::move(answer))) {
        show_notice("问题已结束或回答已提交");
        return;
    }
    editor.submitted = true;
    view.events.push_back({DisplayKind::UserMessage, id, std::move(shown)});
    trim_history(view);
}

void flush_submission() {
    // Deferred Enter stays bound to its original task/question; focus changes cannot redirect it.
    if (!g_console.submit_task || std::chrono::steady_clock::now() < g_console.submit_after) return;
    const auto target = *g_console.submit_task;
    g_console.submit_task.reset();
    TaskId approval;
    { std::lock_guard lock(g_console.mutex); approval = g_console.approval_task_id; }
    if (approval || target != viewed_task() || g_console.paste_burst) return;
    if (!g_console.submit_question_id.empty()) {
        auto& view = g_console.views[target];
        if (g_console.panel == Panel::Question && view.question && view.question->visible &&
            view.question->tool_call_id == g_console.submit_question_id)
            send_answer(target, g_console.submit_question_id);
    } else if (g_console.panel == Panel::None) {
        auto& view = g_console.views[target];
        const auto commands = command_matches(view);
        if (!commands.empty()) {
            const auto& hint = *commands[view.command_choice];
            if (view.draft.text != hint.name || hint.name == L"/view") {
                complete_command(view, hint);
                return;
            }
        }
        send_input();
    }
}

void handle_question_key(const KEY_EVENT_RECORD& key, TaskId target, View& view,
                         bool follows_cr, bool repeated_enter) {
    const bool ctrl = (key.dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0;
    const bool alt = (key.dwControlKeyState & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) != 0;
    const bool shift = (key.dwControlKeyState & SHIFT_PRESSED) != 0;
    const bool plain = !ctrl && !alt && !shift;
    if (plain && key.wVirtualKeyCode == VK_ESCAPE) {
        g_console.submit_task.reset(); g_console.panel = Panel::None; return;
    }
    if (ctrl && !alt && key.wVirtualKeyCode == 'C') { request_interrupt(target); return; }
    if (ctrl && !alt && key.wVirtualKeyCode == 'Q') { cancel_run(); return; }
    const auto task = get_task(target);
    if (!task || !task->question) { g_console.panel = Panel::None; return; }
    auto& editor = question_editor(view, *task->question);
    if (!editor.visible || editor.submitted) return;
    const auto count = task->question->options.size();
    if (plain && key.wVirtualKeyCode == VK_TAB && !g_console.paste_burst) {
        g_console.submit_task.reset();
        editor.options = !editor.options;
        if (!editor.options && editor.choice > count) editor.choice = count;
        editor.follow_choice = editor.options;
        return;
    }
    if (plain && (key.wVirtualKeyCode == VK_PRIOR || key.wVirtualKeyCode == VK_NEXT)) {
        editor.scroll = key.wVirtualKeyCode == VK_PRIOR ? editor.scroll > 5 ? editor.scroll - 5 : 0 : editor.scroll + 5;
        return;
    }
    if (editor.options && plain && (key.wVirtualKeyCode == VK_UP || key.wVirtualKeyCode == VK_DOWN)) {
        if (key.wVirtualKeyCode == VK_UP && editor.choice) --editor.choice;
        else if (key.wVirtualKeyCode == VK_DOWN && editor.choice < count + 1) ++editor.choice;
        editor.follow_choice = true;
        return;
    }
    if (key.wVirtualKeyCode != VK_RETURN && (key.uChar.UnicodeChar || ctrl ||
        key.wVirtualKeyCode == VK_BACK || key.wVirtualKeyCode == VK_DELETE ||
        key.wVirtualKeyCode == VK_LEFT || key.wVirtualKeyCode == VK_RIGHT ||
        key.wVirtualKeyCode == VK_HOME || key.wVirtualKeyCode == VK_END || key.wVirtualKeyCode == VK_TAB)) {
        editor.options = false;
        if (editor.choice > count) editor.choice = count;
    }
    if (edit_draft(editor.draft, key, std::max(1, g_console.screen_width - 3), follows_cr, repeated_enter) == DraftAction::Submit) {
        g_console.submit_task = target;
        g_console.submit_question_id = task->question->tool_call_id;
        g_console.submit_after = std::chrono::steady_clock::now() + std::chrono::milliseconds(70);
    }
}

void handle_key(const KEY_EVENT_RECORD& key) {
    // Track key-up across panel changes so a held key cannot confirm a newly displayed request.
    const bool repeated_f2 = key.wVirtualKeyCode == VK_F2 && (g_console.f2_down || key.wRepeatCount != 1);
    if (key.wVirtualKeyCode == VK_F2) g_console.f2_down = key.bKeyDown != FALSE;
    const bool repeated_enter = key.wVirtualKeyCode == VK_RETURN &&
        (g_console.enter_down || key.wRepeatCount != 1);
    if (key.wVirtualKeyCode == VK_RETURN) g_console.enter_down = key.bKeyDown != FALSE;
    if (!key.bKeyDown) return;
    const bool ctrl = (key.dwControlKeyState & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0;
    const bool alt = (key.dwControlKeyState & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) != 0;
    const bool shift = (key.dwControlKeyState & SHIFT_PRESSED) != 0;
    const bool plain = !ctrl && !alt && !shift;
    const auto now = std::chrono::steady_clock::now();
    const bool modifier_key = key.wVirtualKeyCode == VK_SHIFT || key.wVirtualKeyCode == VK_CONTROL ||
        key.wVirtualKeyCode == VK_MENU || (key.wVirtualKeyCode >= VK_LSHIFT && key.wVirtualKeyCode <= VK_RMENU);
    const bool line_feed = key.uChar.UnicodeChar == L'\n' && !alt;
    const bool follows_cr = line_feed && g_console.last_was_cr &&
        now - g_console.last_text_key <= std::chrono::milliseconds(120);
    if (!modifier_key) g_console.last_was_cr = key.uChar.UnicodeChar == L'\r';
    if (now - g_console.last_text_key > std::chrono::milliseconds(120)) {
        g_console.paste_burst = false; g_console.rapid_chars = 0;
    }
    const bool text_key = line_feed || (!ctrl && !alt && (key.uChar.UnicodeChar >= L' ' ||
        key.wVirtualKeyCode == VK_TAB || key.wVirtualKeyCode == VK_RETURN));
    if (!text_key && !modifier_key) g_console.submit_task.reset();
    TaskId approval;
    {
        std::lock_guard lock(g_console.mutex);
        approval = g_console.approval_task_id;
        if (approval && !g_console.approval_visible) return;
        if (approval && plain && key.uChar.UnicodeChar >= L' ') {
            g_console.paste_burst = true;
            g_console.last_text_key = now;
        }
        if (approval && plain && !g_console.paste_burst && key.wVirtualKeyCode == VK_RETURN && !repeated_enter &&
            !g_console.approval_result.has_value()) {
            g_console.approval_result = g_console.approval_selected;
            SetEvent(g_console.approval_event);
        }
    }
    if (approval) {
        auto& scroll = g_console.approval_info ? g_console.approval_info_scroll : g_console.approval_scroll;
        if ((plain && key.wVirtualKeyCode == VK_ESCAPE) || (ctrl && !alt && key.wVirtualKeyCode == 'C'))
            interrupt_task(approval);
        else if (plain) {
            if (key.wVirtualKeyCode == VK_UP) g_console.approval_selected = true;
            else if (key.wVirtualKeyCode == VK_DOWN) g_console.approval_selected = false;
            else if (key.wVirtualKeyCode == VK_PRIOR) scroll = scroll > 5 ? scroll - 5 : 0;
            else if (key.wVirtualKeyCode == VK_NEXT) scroll += 5;
            else if (key.wVirtualKeyCode == VK_HOME) scroll = 0;
            else if (key.wVirtualKeyCode == VK_END) scroll = std::numeric_limits<std::size_t>::max();
            else if (key.wVirtualKeyCode == VK_TAB) g_console.approval_info = !g_console.approval_info;
        }
        return;
    }
    const TaskId target = viewed_task();
    auto& view = g_console.views[target];
    if (plain && key.wVirtualKeyCode == VK_F1) { open_panel(Panel::Help); return; }
    if (ctrl && !alt) {
        if (key.wVirtualKeyCode == 'R') { open_panel(Panel::Question); return; }
        if (key.wVirtualKeyCode == 'B') { open_panel(Panel::Background); return; }
        if (key.wVirtualKeyCode == 'P') { open_panel(Panel::Plan); return; }
        if (key.wVirtualKeyCode == 'T') { open_panel(Panel::Tasks); return; }
        if (key.wVirtualKeyCode == 'O') { open_panel(Panel::Detail); return; }
        if (key.wVirtualKeyCode == 'F') {
            g_console.submit_task.reset();
            g_console.panel = Panel::None;
            g_console.view_task_id = 0;
            g_console.notice.clear();
            return;
        }
    }
    if (g_console.panel != Panel::None && g_console.panel != Panel::Question) {
        if (plain && key.wVirtualKeyCode == VK_ESCAPE) { g_console.panel = Panel::None; return; }
        if (g_console.panel == Panel::Help) {
            if (key.uChar.UnicodeChar == L'?') { g_console.panel = Panel::None; return; }
        }
        if (!plain) return;
        if (g_console.panel == Panel::Plan && key.wVirtualKeyCode == VK_RETURN && !repeated_enter && !g_console.paste_burst) {
            const auto task = get_task(target);
            if (!task || !can_request_disposal_plan(*task)) return;
            const std::string request = task->phase == TaskPhase::Investigation ?
                "请根据当前调查事实、报告及我们的讨论，整理并提交一份完整的待审处置方案，供我审计批准。" :
                "请根据当前批准方案、已发生的处置结果及我们的讨论，整理并提交完整的待审处置方案；保留已执行动作与结果，批准前不实施新的处置动作。";
            if (!post_user_message(target, request)) { show_notice("当前任务不能接收消息，请返回主流程"); return; }
            view.events.push_back({DisplayKind::UserMessage, target, request});
            view.scroll = 0;
            view.anchor.reset();
            g_console.displayed_plan.reset();
            g_console.panel = Panel::None;
            show_notice("已请求整理待审方案；提交后会自动打开审计");
            return;
        }
        if (g_console.panel == Panel::Plan && key.wVirtualKeyCode == VK_F2 && !repeated_f2 && !g_console.paste_burst) {
            const auto displayed = g_console.displayed_plan;
            if (g_console.displayed_plan_task_id != target || !displayed) return;
            const bool approved = approve_disposal_plan(target, *displayed);
            g_console.displayed_plan.reset();
            g_console.panel = Panel::None;
            show_notice(approved ? "处置方案已批准" : "未批准：方案已撤下、任务已停止或当前不允许处置；请重新查看");
            return;
        }
        if (g_console.panel == Panel::Tasks) {
            const auto tasks = list_tasks();
            const auto tree = task_tree(tasks);
            auto selected = std::ranges::find_if(tree, [](const TaskEntry& entry) {
                return entry.task->task_id == g_console.selected_task_id;
            });
            if (selected == tree.end()) return;
            if (key.wVirtualKeyCode == VK_UP && selected != tree.begin())
                g_console.selected_task_id = (selected - 1)->task->task_id;
            else if (key.wVirtualKeyCode == VK_DOWN && selected + 1 != tree.end())
                g_console.selected_task_id = (selected + 1)->task->task_id;
            else if (key.wVirtualKeyCode == VK_RETURN && !repeated_enter) {
                g_console.view_task_id = selected->task->task_id;
                g_console.panel = Panel::None;
                g_console.notice.clear();
            }
            return;
        }
        if (g_console.panel == Panel::Detail && view.detail_event &&
            (key.wVirtualKeyCode == VK_LEFT || key.wVirtualKeyCode == VK_RIGHT)) {
            auto index = *view.detail_event;
            while (key.wVirtualKeyCode == VK_LEFT ? index > 0 : index + 1 < view.events.size()) {
                if (key.wVirtualKeyCode == VK_LEFT) --index; else ++index;
                if (has_detail(view.events[index])) { view.detail_event = index; view.detail_scroll = 0; break; }
            }
            return;
        }
        auto& scroll = g_console.panel == Panel::Background ? view.background_scroll :
            g_console.panel == Panel::Help ? g_console.help_scroll :
            g_console.panel == Panel::Plan ? view.plan_scroll : view.detail_scroll;
        if (key.wVirtualKeyCode == VK_PRIOR || key.wVirtualKeyCode == VK_UP)
            scroll = scroll > (key.wVirtualKeyCode == VK_UP ? 1u : 10u) ?
                scroll - (key.wVirtualKeyCode == VK_UP ? 1u : 10u) : 0;
        else if (key.wVirtualKeyCode == VK_NEXT || key.wVirtualKeyCode == VK_DOWN)
            scroll += key.wVirtualKeyCode == VK_DOWN ? 1 : 10;
        else if (key.wVirtualKeyCode == VK_HOME) scroll = 0;
        else if (key.wVirtualKeyCode == VK_END) scroll = std::numeric_limits<std::size_t>::max();
        return;
    }
    if (g_console.panel == Panel::Question) {
        handle_question_key(key, target, view, follows_cr, repeated_enter); return;
    }
    const auto commands = command_matches(view);
    if (plain && !g_console.paste_burst && !commands.empty()) {
        if (key.wVirtualKeyCode == VK_ESCAPE) {
            g_console.submit_task.reset();
            view.command_hints_hidden = true;
            return;
        }
        if (key.wVirtualKeyCode == VK_UP || key.wVirtualKeyCode == VK_DOWN) {
            if (key.wVirtualKeyCode == VK_UP && view.command_choice) --view.command_choice;
            else if (key.wVirtualKeyCode == VK_DOWN && view.command_choice + 1 < commands.size()) ++view.command_choice;
            return;
        }
        const auto& hint = *commands[view.command_choice];
        if (key.wVirtualKeyCode == VK_TAB && !g_console.submit_task) {
            complete_command(view, hint);
            g_console.last_text_key = now;
            return;
        }
    }
    if ((ctrl && !alt && key.wVirtualKeyCode == 'C') || (plain && key.wVirtualKeyCode == VK_ESCAPE)) {
        request_interrupt(target); return;
    }
    if (key.wVirtualKeyCode == VK_PRIOR) { view.anchor.reset(); view.scroll += 10; return; }
    if (key.wVirtualKeyCode == VK_NEXT) { view.anchor.reset(); view.scroll = view.scroll > 10 ? view.scroll - 10 : 0; return; }
    if ((ctrl && !alt && key.wVirtualKeyCode == 'L') ||
        (plain && key.wVirtualKeyCode == VK_END && view.draft.text.empty())) {
        view.scroll = 0; view.anchor.reset(); return;
    }
    if (alt && !ctrl && (key.wVirtualKeyCode == VK_UP || key.wVirtualKeyCode == VK_DOWN)) {
        recall_history(view, key.wVirtualKeyCode == VK_UP); return;
    }
    if (key.uChar.UnicodeChar == L'?' && view.draft.text.empty()) { open_panel(Panel::Help); return; }
    const auto task = get_task(target);
    const bool read_only = task && task->status != TaskStatus::Running && task->status != TaskStatus::AwaitingUser;
    const auto width = std::max(1, g_console.screen_width - text_cells(input_prefix(target, read_only)) - 3);
    switch (edit_draft(view.draft, key, width, follows_cr, repeated_enter)) {
    case DraftAction::None: break;
    case DraftAction::Submit:
        g_console.submit_task = target;
        g_console.submit_question_id.clear();
        g_console.submit_after = now + std::chrono::milliseconds(70);
        break;
    case DraftAction::UpBoundary: recall_history(view, true); break;
    case DraftAction::DownBoundary: recall_history(view, false); break;
    }
}

void handle_mouse(const MOUSE_EVENT_RECORD& mouse) {
    if (mouse.dwEventFlags != MOUSE_WHEELED) return;
    TaskId approval = 0;
    {
        std::lock_guard lock(g_console.mutex);
        approval = g_console.approval_task_id;
    }
    const int delta = static_cast<SHORT>(HIWORD(mouse.dwButtonState));
    if (!delta) return;
    const auto lines = static_cast<std::size_t>(std::max(1, (delta < 0 ? -delta : delta) / WHEEL_DELTA) * 3);
    if (approval) {
        auto& scroll = g_console.approval_info ? g_console.approval_info_scroll : g_console.approval_scroll;
        scroll = delta > 0 ? scroll > lines ? scroll - lines : 0 : scroll + lines;
        return;
    }
    if (g_console.panel == Panel::Tasks) return;
    auto& view = g_console.views[viewed_task()];
    if (g_console.panel == Panel::Question) {
        if (view.question) view.question->scroll = delta > 0 ? view.question->scroll > lines ? view.question->scroll - lines : 0 : view.question->scroll + lines;
    } else if (g_console.panel != Panel::None) {
        auto& scroll = g_console.panel == Panel::Background ? view.background_scroll :
            g_console.panel == Panel::Help ? g_console.help_scroll :
            g_console.panel == Panel::Plan ? view.plan_scroll : view.detail_scroll;
        scroll = delta > 0 ? scroll > lines ? scroll - lines : 0 : scroll + lines;
    } else {
        view.anchor.reset();
        view.scroll = delta > 0 ? view.scroll + lines : view.scroll > lines ? view.scroll - lines : 0;
    }
}

void console_loop() {
    write_raw(L"\x1b[?1049h\x1b[?7l\x1b[?1000h\x1b[?1006h\x1b[?25l");
    render();
    HANDLE handles[]{g_console.stop_event, g_console.wake_event, g_console.input};
    auto next_frame = std::chrono::steady_clock::now();
    bool frame_pending = false;
    for (;;) {
        DWORD timeout = 1000;
        if (frame_pending) {
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
                next_frame - std::chrono::steady_clock::now()).count();
            timeout = static_cast<DWORD>(std::clamp<std::int64_t>(remaining, 0, 1000));
        }
        if (g_console.submit_task) {
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                g_console.submit_after - std::chrono::steady_clock::now()).count();
            timeout = std::min(timeout, static_cast<DWORD>(std::clamp<std::int64_t>(remaining, 1, 1000)));
        }
        const DWORD ready = WaitForMultipleObjects(3, handles, FALSE, timeout);
        if (ready == WAIT_OBJECT_0) break;
        apply_events();
        if (ready == WAIT_OBJECT_0 + 2) {
            INPUT_RECORD records[64]{};
            DWORD count = 0;
            if (!ReadConsoleInputW(g_console.input, records, 64, &count) || !count) break;
            for (DWORD i = 0; i < count; ++i) {
                if (records[i].EventType == KEY_EVENT) handle_key(records[i].Event.KeyEvent);
                else if (records[i].EventType == MOUSE_EVENT) handle_mouse(records[i].Event.MouseEvent);
            }
        } else if (ready != WAIT_TIMEOUT && ready != WAIT_OBJECT_0 + 1) break;
        flush_submission();
        const auto now = std::chrono::steady_clock::now();
        frame_pending = now < next_frame;
        if (!frame_pending) {
            render();
            next_frame = std::chrono::steady_clock::now() + std::chrono::microseconds(8334);
        }
    }
    if (WaitForSingleObject(g_console.stop_event, 0) != WAIT_OBJECT_0) cancel_run();
    apply_events();
    write_raw(L"\x1b[0m\x1b[?1006l\x1b[?1000l\x1b[?25h\x1b[?1049l");
}

} // namespace

bool start_console() {
    auto& state = g_console;
    state.input = GetStdHandle(STD_INPUT_HANDLE);
    state.output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!state.input || !state.output || !GetConsoleMode(state.input, &state.input_mode) ||
        !GetConsoleMode(state.output, &state.output_mode)) {
        std::cerr << "Investigator requires an interactive Windows console.\n";
        return false;
    }
    state.wake_event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    state.stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    state.approval_event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    state.approval_available = CreateEventW(nullptr, TRUE, TRUE, nullptr);
    auto fail = [&] {
        SetConsoleMode(state.input, state.input_mode);
        SetConsoleMode(state.output, state.output_mode);
        if (state.wake_event) CloseHandle(state.wake_event);
        if (state.stop_event) CloseHandle(state.stop_event);
        if (state.approval_event) CloseHandle(state.approval_event);
        if (state.approval_available) CloseHandle(state.approval_available);
        return false;
    };
    if (!state.wake_event || !state.stop_event || !state.approval_event || !state.approval_available) return fail();
    if (!SetConsoleMode(state.input, (state.input_mode | ENABLE_WINDOW_INPUT |
        ENABLE_MOUSE_INPUT | ENABLE_EXTENDED_FLAGS) &
        ~(ENABLE_QUICK_EDIT_MODE | ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT)) ||
        !SetConsoleMode(state.output, state.output_mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING))
        return fail();
    state.running = true;
    try { state.thread = std::thread(console_loop); }
    catch (...) { state.running = false; return fail(); }
    return true;
}

void stop_console() {
    if (!g_console.running) return;
    SetEvent(g_console.stop_event);
    if (g_console.thread.joinable()) g_console.thread.join();
    SetConsoleMode(g_console.input, g_console.input_mode);
    SetConsoleMode(g_console.output, g_console.output_mode);
    CloseHandle(g_console.wake_event);
    CloseHandle(g_console.stop_event);
    CloseHandle(g_console.approval_event);
    CloseHandle(g_console.approval_available);
    g_console.running = false;
}

void post_display(DisplayEvent event) {
    std::lock_guard lock(g_console.mutex);
    if (!g_console.running) return;
    if ((event.kind == DisplayKind::AssistantChunk || event.kind == DisplayKind::Reasoning) &&
        !g_console.pending.empty() && g_console.pending.back().kind == event.kind &&
        g_console.pending.back().task_id == event.task_id)
        g_console.pending.back().text += event.text;
    else if (event.kind == DisplayKind::ToolCallPreview && !g_console.pending.empty() &&
             g_console.pending.back().kind == event.kind &&
             g_console.pending.back().task_id == event.task_id)
        g_console.pending.back().text = std::move(event.text);
    else g_console.pending.push_back(std::move(event));
    SetEvent(g_console.wake_event);
}

std::optional<bool> request_script_approval(Task& task, std::string_view script_path,
    std::string_view content, std::string_view reason, std::string_view risk_assessment) {
    const TaskId task_id = task.info.task_id;
    auto prompt = std::format("{}\n{}", script_path, content);
    HANDLE available[]{task.cancel_event, task.interrupt_event, g_console.stop_event,
        g_console.approval_available};
    std::unique_lock lock(g_console.mutex, std::defer_lock);
    for (;;) {
        if (WaitForMultipleObjects(4, available, FALSE, INFINITE) != WAIT_OBJECT_0 + 3) return std::nullopt;
        lock.lock();
        if (!g_console.running || WaitForSingleObject(task.cancel_event, 0) == WAIT_OBJECT_0 ||
            WaitForSingleObject(task.interrupt_event, 0) == WAIT_OBJECT_0) return std::nullopt;
        if (g_console.approval_task_id == 0) break;
        lock.unlock();
    }
    // Availability is only a wake-up hint; reserve the single slot under mutex after rechecking its owner.
    ResetEvent(g_console.approval_available);
    g_console.approval_task_id = task_id;
    g_console.approval_visible = false;
    std::optional<bool> approval;
    try {
        ResetEvent(g_console.approval_event);
        g_console.approval_result.reset();
        DisplayEvent event{DisplayKind::Approval, task_id,
            std::move(prompt), std::nullopt, std::string(reason)};
        event.approval_risk = risk_assessment;
        g_console.pending.push_back(std::move(event));
        SetEvent(g_console.wake_event);
        HANDLE events[]{task.cancel_event, task.interrupt_event, g_console.stop_event, g_console.approval_event};
        // The UI needs the same mutex to publish a decision; never retain it across this wait.
        lock.unlock();
        const DWORD result = WaitForMultipleObjects(4, events, FALSE, INFINITE);
        lock.lock();
        const bool decided = result == WAIT_OBJECT_0 + 3 &&
            WaitForSingleObject(task.cancel_event, 0) != WAIT_OBJECT_0 &&
            WaitForSingleObject(task.interrupt_event, 0) != WAIT_OBJECT_0;
        if (decided) approval = g_console.approval_result;
    } catch (...) {
        if (!lock.owns_lock()) lock.lock();
        g_console.approval_task_id = 0;
        g_console.approval_result.reset();
        SetEvent(g_console.approval_available);
        SetEvent(g_console.wake_event);
        throw;
    }
    g_console.approval_task_id = 0;
    g_console.approval_result.reset();
    SetEvent(g_console.approval_available);
    SetEvent(g_console.wake_event);
    return approval;
}

} // namespace investigator
