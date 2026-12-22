// Include the collector to install deterministic in-memory snapshots without a production test API.
#include "../src/data/process.cpp"
#include "agent.h"
#include "tools/process.h"

#include <array>
#include <iostream>
#include <iterator>
#include <set>
#include <stdexcept>

using namespace investigator;
namespace {
void check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}
using Table = std::vector<std::vector<std::string_view>>;
Table table_rows(std::string_view text, std::string_view header) {
    Table rows;
    const auto columns = static_cast<std::size_t>(std::count(header.begin(), header.end(), '\t')) + 1;
    bool reading = false;
    while (!text.empty()) {
        const auto end = text.find('\n');
        auto line = text.substr(0, end);
        text.remove_prefix(end == text.npos ? text.size() : end + 1);
        if (line == header) { reading = true; continue; }
        if (!reading) continue;
        std::vector<std::string_view> cells;
        for (;;) {
            const auto tab = line.find('\t');
            cells.push_back(line.substr(0, tab));
            if (tab == line.npos) break;
            line.remove_prefix(tab + 1);
        }
        if (cells.size() != columns) { reading = false; continue; }
        rows.push_back(std::move(cells));
    }
    return rows;
}
bool has_cell(const Table& rows, std::size_t column, std::string_view value) {
    return std::ranges::any_of(rows, [&](const auto& row) { return row[column] == value; });
}
std::set<std::string_view> flags(std::string_view value) {
    std::set<std::string_view> result;
    while (!value.empty() && value != "-") {
        const auto comma = value.find(',');
        result.insert(value.substr(0, comma));
        value.remove_prefix(comma == value.npos ? value.size() : comma + 1);
    }
    return result;
}
constexpr std::string_view kMemoryHeader = "base\tsize\tprotect\ttype\tmapped_file\tthread_ids\tflags";
constexpr std::string_view kTreeHeader = "pid\tparent_pid\tdepth\tname\tuser";
constexpr std::string_view kFlatHeader = "pid\tparent_pid\tname\tpath\tuser\tcreated_at";
void snapshot(std::vector<ProcessRecord> records, ProcessGaps gaps = {}) {
    std::sort(records.begin(), records.end(), [](const auto& a, const auto& b) { return a.pid < b.pid; });
    std::unique_lock lock(g_process.snapshot_mutex);
    g_process.snapshot = ProcessSnapshot{now_utc(), std::move(records), std::move(gaps)};
}
ProcessRecord record(std::uint32_t pid, std::optional<std::uint32_t> parent, std::string name) {
    ProcessRecord value{};
    value.pid = pid;
    value.parent_pid = parent;
    value.name = std::move(name);
    value.image_path = to_utf8(program_path().wstring());
    value.command_line = value.name;
    return value;
}
struct QueryOutput { std::string text; std::size_t windows = 0; ToolStatus status = ToolStatus::Ok; };
QueryOutput query(Task& task, LlmClient& llm, const ToolArguments& args) {
    std::shared_ptr<void> page;
    QueryOutput output;
    for (;;) {
        ToolInvocation invocation{task, args, page, llm, "process-test"};
        const auto result = process_query_tool.execute(invocation);
        output.text += result.content;
        output.status = result.status;
        check(result.status != ToolStatus::Failed, "process query failed");
        ++output.windows;
        check(output.windows < 100, "query pagination did not finish");
        if (!result.has_more) return output;
    }
}
struct Child {
    UniqueHandle process;
    DWORD pid = 0;
    explicit Child(std::wstring_view dll) {
        static unsigned sequence = 0;
        const auto event_name = std::format(L"Local\\InvestigatorProcessTest_{}_{}", GetCurrentProcessId(), sequence++);
        UniqueHandle ready(CreateEventW(nullptr, TRUE, FALSE, event_name.c_str()));
        auto command = quote_windows_argument(program_path().wstring()) + L" --child " +
            quote_windows_argument(dll) + L" " + quote_windows_argument(event_name);
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION info{};
        check(CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &info) != FALSE,
            "create fixture process");
        process.reset(info.hProcess);
        CloseHandle(info.hThread);
        pid = info.dwProcessId;
        check(WaitForSingleObject(ready.get(), 10000) == WAIT_OBJECT_0, "fixture process readiness");
    }
    ~Child() {
        if (process) {
            TerminateProcess(process.get(), 0);
            WaitForSingleObject(process.get(), 5000);
        }
    }
    ProcessRecord identity(std::optional<std::uint32_t> parent, std::string name) const {
        auto value = record(pid, parent, std::move(name));
        FILETIME created{}, exited{}, kernel{}, user{};
        check(GetProcessTimes(process.get(), &created, &exited, &kernel, &user) != FALSE, "fixture creation time");
        value.created_at = filetime_to_utc(created);
        return value;
    }
};
void test_gaps() {
    ProcessGaps gaps;
    gaps[ProcessPart::Endpoints].insert("endpoint table unavailable");
    auto value = record(4242, {}, "gap.exe");
    value.gaps[ProcessPart::Modules].insert("unrequested module failure");
    value.gaps[ProcessPart::Basic].insert("requested basic failure");
    snapshot({value}, gaps);
    auto basic = investigator::query_processes();
    check(basic.data.has_value(), "basic query data");
    check(basic.gap.contains("requested basic failure"), "basic gap delivery");
    check(!basic.gap.contains("endpoint table unavailable") && !basic.gap.contains("unrequested module failure"),
        "unrequested gaps must not leak");
    ProcessQuery endpoints;
    endpoints.endpoints = true;
    const auto network = investigator::query_processes(endpoints);
    check(network.gap.contains("endpoint table unavailable"), "requested endpoint gap delivery");
    ProcessQuery empty;
    empty.pids.emplace();
    check(investigator::query_processes(empty).data->records.empty(), "empty candidate scope must stay empty");
    std::cout << "PASS scoped gaps\n";
}
void test_memory(Task& task, LlmClient& llm) {
    auto value = record(4242, {}, "partial.exe");
    value.modules.push_back({"C:\\module.dll", 0x1000, 0x1000, {}, {}, {}, {}});
    value.regions.push_back({0x3000, 0x1000, 5, MEM_IMAGE, "C:\\outside.dll"});
    value.threads.push_back({77, 0x3000});
    value.modules_read_at = value.memory_read_at = now_utc();
    check(!process_thread_outside_module(value, 0x3000), "partial module ranges cannot prove an outside thread");
    snapshot({value});
    const auto args = ToolArguments{{"pid",4242},{"sections",{"memory"}}};
    auto partial = query(task, llm, args);
    check(partial.text.find("module_ranges_complete\tfalse") != std::string::npos, "incomplete range coverage is visible");
    const auto partial_rows = table_rows(partial.text, kMemoryHeader);
    check(partial_rows.size() == 1, "partial memory fact row is present");
    const auto partial_flags = flags(partial_rows.front().back());
    check(partial_flags.empty(), "RX permissions alone do not generate memory flags");
    check(partial.text.find("thread_outside_module_assessment\tnot_evaluated_module_ranges_incomplete") != std::string::npos,
        "incomplete thread assessment remains explicitly unknown");
    value.module_ranges_complete = true;
    value.gaps[ProcessPart::Modules].insert("disk timestamp unavailable");
    snapshot({value});
    const auto complete = query(task, llm, args);
    const auto complete_rows = table_rows(complete.text, kMemoryHeader);
    check(complete_rows.size() == 1, "complete memory fact row is present");
    const auto complete_flags = flags(complete_rows.front().back());
    check(complete_flags.contains("thread_outside_module"), "complete module ranges permit outside flag");
    check(complete_flags.contains("image_outside_windows"), "complete module ranges permit unmapped image flag");
    check(process_thread_outside_module(value, 0x3000), "disk metadata failure does not invalidate module ranges");
    check(!process_thread_outside_module(value, 0) && !process_thread_outside_module(value, 0x1001), "unknown and in-module starts");
    std::cout << "PASS module completeness and memory flags\n";
}
void test_trees(Task& task, LlmClient& llm) {
    snapshot({record(200,100,"orphan.exe")});
    const auto orphan = query(task,llm,{{"parent_pid",100}});
    check(has_cell(table_rows(orphan.text, kTreeHeader), 3, "orphan.exe"), "missing root retains child");
    const auto dll = program_path().parent_path() / L"investigator_process_marker.dll";
    Child root(L"-"), middle(L"-"), leaf(dll.wstring());
    snapshot({root.identity({},"root-fixture.exe"), middle.identity(root.pid,"middle-fixture.exe"),
        leaf.identity(middle.pid,"leaf-fixture.exe")});
    const ToolArguments args{{"parent_pid",root.pid},{"module_path",to_utf8(dll.wstring())}};
    const auto tree = query(task,llm,args);
    const auto tree_rows = table_rows(tree.text, kTreeHeader);
    check(has_cell(tree_rows, 3, "root-fixture.exe") && has_cell(tree_rows, 3, "middle-fixture.exe") &&
        has_cell(tree_rows, 3, "leaf-fixture.exe"), "module filter preserves the ancestor chain");
    check(tree.text.find("confirmed_matches\t1\n") != std::string::npos &&
        tree.text.find("ancestor_context\t2\n") != std::string::npos,
        "ancestor context does not increase the confirmed match count");
    auto flat_args = args;
    flat_args["flat"] = true;
    const auto flat = query(task,llm,flat_args);
    const auto flat_rows = table_rows(flat.text, kFlatHeader);
    check(has_cell(flat_rows, 2, "leaf-fixture.exe") && !has_cell(flat_rows, 2, "middle-fixture.exe") &&
        !has_cell(flat_rows, 2, "root-fixture.exe"), "flat output only includes module matches");
    snapshot({root.identity({},"root-fixture.exe"), middle.identity(root.pid,"middle-fixture.exe"),
        leaf.identity(middle.pid,"leaf-fixture.exe")});
    flat_args["name"] = "leaf-fixture";
    const auto combined = query(task,llm,flat_args);
    check(has_cell(table_rows(combined.text, kFlatHeader), 2, "leaf-fixture.exe"), "name and module filters combine");
    auto view = read_snapshot();
    const auto first = find_pid(view.get()->processes, root.pid);
    const auto second = find_pid(view.get()->processes, middle.pid);
    check(!first->modules_read_at && !second->modules_read_at, "module reads only visit filtered candidates");
    check(find_pid(view.get()->processes, leaf.pid)->module_ranges_complete, "collector records complete module ranges");
    std::cout << "PASS subtree and combined module filtering\n";
}
void test_endpoints(Task& task, LlmClient& llm) {
    auto value = record(4242,{},"network-fixture.exe");
    for (std::uint16_t port = 1; port <= 230; ++port)
        value.endpoints.push_back({"tcp","192.0.2.1",port,"198.51.100.42",port,"ESTABLISHED"});
    auto other = record(4243,{},"other.exe");
    other.endpoints.push_back({"udp","0.0.0.0",53,"*",0,"LISTEN"});
    other.gaps[ProcessPart::Basic].insert("unselected process gap");
    snapshot({value,other});
    const auto output = query(task,llm,{{"name","network-fixture"},{"sections",{"endpoints"}},{"flat",true}});
    check(output.windows > 1, "endpoint rows paginate");
    check(output.status == ToolStatus::Ok && output.text.find("unselected process gap") == std::string::npos,
        "unselected process gaps do not affect status");
    const auto rows = table_rows(output.text,
        "pid\timage_path\tprotocol\tlocal_address\tlocal_ports\tremote_address\tremote_port\tstate");
    check(rows.size() == 230, "all endpoint fact rows delivered once across pages");
    std::set<std::string_view> ports;
    for (const auto& row : rows) {
        check(row[5] == "198.51.100.42", "collection endpoint facts identify the selected remote");
        check(ports.insert(row[6]).second, "each endpoint port fact delivered once");
    }
    for (unsigned port = 1; port <= 230; ++port)
        check(ports.contains(std::to_string(port)), "every fixture endpoint port is present");
    const std::vector<NetworkEndpoint> grouped{{"tcp","192.0.2.1",100,"198.51.100.42",443,"ESTABLISHED"},
        {"tcp","192.0.2.1",101,"198.51.100.42",443,"ESTABLISHED"}};
    const auto groups = group_network_endpoints(grouped);
    check(groups.size() == 1 && groups[0].local_ports == "100,101" && groups[0].count == 2, "endpoint port grouping");
    std::cout << "PASS endpoint filtering, grouping and pagination\n";
}
void test_paths_and_dump() {
    wchar_t windows[MAX_PATH]{};
    check(GetWindowsDirectoryW(windows,MAX_PATH) != 0, "Windows directory");
    check(path_in_windows(to_utf8((std::filesystem::path(windows)/L"System32/module.dll").wstring())), "real Windows module");
    check(!path_in_windows("C:\\Users\\Alice\\Windows\\module.dll"), "nested Windows directory is not the system directory");
    check(!path_in_windows(to_utf8((std::filesystem::path(windows).wstring()+L"Other\\module.dll"))), "Windows directory boundary");
    const std::array<char,8> bytes{'e','v','i','d','e','n','c','e'};
    auto first = dump_memory(GetCurrentProcessId(),reinterpret_cast<std::uint64_t>(bytes.data()),bytes.size());
    auto second = dump_memory(GetCurrentProcessId(),reinterpret_cast<std::uint64_t>(bytes.data()),bytes.size());
    check(first.data && second.data && first.data->path != second.data->path, "repeated dumps have distinct paths");
    for (const auto* dump : {&*first.data,&*second.data}) {
        std::ifstream input(std::filesystem::path(to_utf16(dump->path)),std::ios::binary);
        const std::string content{std::istreambuf_iterator<char>(input),std::istreambuf_iterator<char>()};
        check(content == "evidence" && dump->bytes_written == bytes.size(), "both dumps retain their bytes");
        input.close();
        std::filesystem::remove(std::filesystem::path(to_utf16(dump->path)));
    }
    std::cout << "PASS Windows path boundaries and repeated dumps\n";
}
}
int wmain(int argc, wchar_t** argv) {
    if (argc == 4 && std::wstring_view(argv[1]) == L"--child") {
        if (std::wstring_view(argv[2]) != L"-" && !LoadLibraryW(argv[2])) return 2;
        UniqueHandle ready(OpenEventW(EVENT_MODIFY_STATE,FALSE,argv[3]));
        if (!ready || !SetEvent(ready.get())) return 3;
        Sleep(INFINITE);
        return 0;
    }
    try {
        check(bind_system_functions(), "bind native APIs");
        TaskInfo info{};
        info.task_id = 1;
        Task task(std::move(info));
        LlmClient llm(1);
        test_gaps();
        test_memory(task,llm);
        test_trees(task,llm);
        test_endpoints(task,llm);
        test_paths_and_dump();
        std::cout << "All process regression checks passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
