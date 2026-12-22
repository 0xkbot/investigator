# 公共类型与平台封装

## 职责

| 项目 | 归属 |
|---|---|
| 声明 | `src/common.h` |
| 实现 | 纯 C++：`src/common.cpp`；Windows：`src/platform_win32.cpp` |
| 类型 | UTC 时间、Result/Gap、工具结果、任务公共类型、系统句柄 |
| 基础函数 | 错误格式化、编码、名称比较、缓冲、系统绑定、路径、SID、来源时间换算 |
| 依赖 / 读者 | 不依赖其它项目模块；供全部模块使用 |
| 全局规范 | [README 编码、异常与资源](../README.md#编码规范) |

## 接口

### 时间

```cpp
// 内部统一的 UTC 时间，精度 100 纳秒。来源模块识别哨兵值、检查可表示范围后换算为它；换算口径见本文的来源时间换算。
using UtcTicks = std::chrono::duration<std::int64_t, std::ratio<1, 10'000'000>>;
using UtcTime = std::chrono::sys_time<UtcTicks>;

UtcTime now_utc();                             // 当前绝对时刻，供比较和时间差计算
std::string format_time(UtcTime time);         // 受调查电脑本地时间，向下取整到秒：2026-11-05T09:03:30
std::string format_time_precise(UtcTime time); // 本地时间，7 位小数：2026-11-05T09:03:30.0000000
std::string format_time_argument(UtcTime time); // 查询参数：本地时间、7 位小数；真实夏令时歧义时附加 ISO 数字偏移，精确保留绝对边界
std::string format_time_compact(UtcTime time); // 本地时间，用于文件名：20261105T090330
std::string format_time_directory(UtcTime time); // 本地时间，运行目录：2026-11-05-09-03
// ISO 8601 日期时间，支持 1 至 7 位小数、数字偏移或 Z；无偏移按受调查电脑本地时区。
// 非法日期、格式、无偏移的夏令时歧义或不存在的本地时间返回 nullopt。
std::optional<UtcTime> parse_time(std::string_view text);

```

| 时间用途 | 规则 |
|---|---|
| 目录、文件名、日志、归档、投影、回执、报告 | 受调查电脑 `std::chrono::current_zone()`；按输出时刻换算，含历史夏令时，无时区后缀 |
| 内部排序、窗口、超时、持续时间 | UtcTime 绝对时刻，不做本地钟面加减 |
| 原始 EVTX、数据库、载荷字段 | 保持原文及来源语义；模型在脚本/报告中转换为主机本地时间 |
| 可重放查询参数 | format_time_argument 生成精确本地 ISO 时间，真实夏令时歧义时附加数字偏移，避免歧义和整秒裁切；不改变事实展示 |
| 事件 XPath | eventlog 按来源协议私有生成精确 UTC 文字 |
| 禁止替代 | 不用开发服务器、浏览器、模型时区，不固定加八小时 |

### 查询结果

```cpp
// 本次所求事实未取得的英文说明；容器操作只保存数据，不记录日志。
struct Gap : std::set<std::string> {
    using std::set<std::string>::set;
    // 合并缺口而不修改来源；不同于 std::set::merge 的节点转移。
    void merge(const Gap& other);
};

// 用于需要交代采集完整性的事实查询。
// 未取得时 gap 非空；取得且无缺口时 gap 为空，取得但有缺口时保留可用数据。
// 调用方需要区分的业务结局放进 T 本身；T 内 optional 的缺席语义由所属接口定义。
template <class T>
struct Result {
    std::optional<T> data; // 缺席表示本次未取得；空容器表示取得但无条目
    Gap gap;               // 所求事实未取得的说明；不代替 T 内的业务完整性结局
};

// 用于不返回业务数据、仍需交代完成情况与采集缺口的操作。
template <>
struct Result<void> {
    bool succeeded; // false 时 gap 非空；true 时仍可存在部分缺口
    Gap gap;        // 未完成范围的说明，不代替 succeeded 表达操作是否完成
};
```

| 查询结果 | 含义 |
|---|---|
| `Result<T>.data` 缺席 | 本次所求事实未取得 |
| `Result<T>.data` 有值 | 交付所属接口定义的业务结局；不统一解释 T 内 optional |
| 对象存在性查询的内层 optional 缺席 | 仅在接口如此约定时表示确认对象不存在，如 [query_value](data/registry.md#接口) |
| 其它内层 optional 缺席 | 按接口解释，如 [expand_system_variables](#路径) 表示仍有未解析变量，不表示路径不存在 |
| 完整性、未知状态 | 由领域字段表达，不从 gap.empty()、数量或英文内容推导 |

**缺口写法**：每个 Gap 元素为一句可独立理解的英文限制。

| 必要内容 / 行为 | 约束 |
|---|---|
| 范围 | 约定范围内哪些事实未取得、原因、补查所需来源与对象归属 |
| 合并 | 仅相同来源、范围、原因；不跨来源丢归属；批量损失按对象汇总 |
| 数量 | 去重后不以 `One` 暗示损失数；不逐个缺片扩展说明 |
| 原因 | 足以选择是否改变查询/访问条件；不承诺重查必成功 |
| 正常结果 | 确认不存在、零匹配、筛选、折叠、分页不写成失败 |
| 日志 | 发现失败的实现[记录现场一次](store.md#系统日志)；Gap 构造、插入、复制、合并无日志副作用 |
| 未知 | 优先用对应 optional 或已有状态，不伪装成不存在、正常空值或默认配置 |

缺口传递流程：

```text
来源失败 → 所属查询保留来源/对象/范围
  → 调用方按本次实际使用的事实与筛选依赖选择
  → 正文已有状态足以表达？是：不重复技术诊断
  → 影响所求事实、筛选范围或下一步查询？是：首窗有界说明一次
  → 工具 / 投影分别按所属交付契约输出
```

| 使用点 | 约束 |
|---|---|
| 只需要单值 | 直接查该值，不继承整对象未使用属性失败 |
| 辅助分类、排序、显示、可选属性失败 | 系统日志保留；不自动降低整次状态、提高调查优先级或要求补查 |
| 枚举/记录/身份完整性 | 各按领域结局判断；Gap 不代替状态 |
| 缓存 | 同事实保存未知与完整性，命中缓存不改变结局 |
| 续窗 | 不为诊断建立续窗；见[公共分页](tools/tools.md#分页) |

### 错误码格式化

```cpp
// 只格式化，供缺口或没有缺口的启动故障使用。参数为对应错误域的原始值。
// 返回“数值 (系统消息)”，系统消息使用系统语言并去掉末尾空白，查不到时仅返回数值。
// Win32 数值为十进制；NTSTATUS 与 HRESULT 为 0x 加八位小写十六进制。
std::string win32_failure(std::uint32_t error);
std::string nt_failure(std::uint32_t status);     // 消息查找包含 ntdll.dll 消息表
std::string hresult_failure(std::uint32_t result);
```

### 工具执行结果

```cpp
enum class ToolStatus {
    Ok,      // 按工具契约完成操作；查询确认无条目也属于完成
    Limited, // 有可用结果，但本次所求事实或操作部分未完成；附带属性未知不自动触发
    Failed   // 未取得符合工具契约的可用结果，或操作未执行
};

// 一次调用交付一个窗口，分发入口将 status、details 与正文装配为模型回执。
struct ToolExecution {
    ToolStatus status;     // 本次执行的完整性结局；分页不改变它
    std::string details;   // 影响本次请求的必要执行反馈或事实范围限制；首窗有界交代，正文已表达或续窗时可为空
    std::string content;   // 当前窗口的业务正文；确认无条目时有说明，failed 时为空
    bool has_more = false; // 仍有已取得窗口待交付，供分发入口生成续窗标记
};
```

### 任务公共类型

```cpp
using TaskId = std::uint32_t; // agent 分配的运行内任务标识；0 表示尚无前台任务

enum class TaskPhase {
    Investigation, // 取得证据并提交调查报告
    Disposal       // 执行处置与复核
};

// 状态转换和终态处理由 agent 模块定义。
enum class TaskStatus {
    Running,      // 正在执行任务，也包括等待模型、工具或子任务
    AwaitingUser, // 暂停推进，等待分析员消息
    Completed,    // 已完成的业务终态，不表示执行线程已经退出
    Failed,       // 失败的业务终态，原因保存在 TaskInfo.end_reason
    Cancel        // 取消的业务终态，原因保存在 TaskInfo.end_reason
};

// 供任务记录和终端共用的稳定状态名称：running、awaiting_user、completed、failed、cancel。
const char* task_status_name(TaskStatus status);
```

### 系统句柄

```cpp
// 调用 CloseHandle；只用于以 nullptr 表示无效的内核对象句柄。返回 INVALID_HANDLE_VALUE 的 API 在包装前先把它转成 nullptr。
struct HandleCloser { void operator()(void* handle) const noexcept; };
using UniqueHandle = std::unique_ptr<void, HandleCloser>;
```

### 文本编码

```cpp
// 孤立 UTF-16 代理项输出为可见的 \uXXXX，不静默抹掉证据中的名字；该结果不作为可逆身份编码。
std::string to_utf8(std::wstring_view text);

// 输入须为合法 UTF-8，不解释文字中的 \uXXXX 转义。
std::wstring to_utf16(std::string_view text);

// 无效 UTF-8 序列替换为 U+FFFD，仅用于生成合法文本；原始字节由来源模块保留。
std::string to_valid_utf8(std::string_view bytes);

// 输入为合法 UTF-8；返回不超过 max_bytes 且不切断字符的最长前缀字节数。
// 工具分页与首轮摘录共用，避免截断后的模型输入无法序列化。
std::size_t utf8_prefix_size(std::string_view text, std::size_t max_bytes);
```

### 名称比较

```cpp
// 忽略大小写比较，不受当前区域设置影响。Windows 名称保持 UTF-16。
bool equals_ignore_case(std::wstring_view left, std::wstring_view right);
bool starts_with_ignore_case(std::wstring_view text, std::wstring_view prefix);

// 普通查表键与子串匹配用不变区域的大写形式；比较的两侧须采用同一折叠形式。
// 路径和其它对象身份按来源契约判断。
std::wstring fold_case(std::wstring_view text);
```

### 系统函数

```cpp
// ntdll 中没有导入库或需要按运行期绑定的函数，启动时一次绑定，之后各模块直接调用。
// 信息类参数按 ULONG 传递，状态返回 LONG（与 NTSTATUS 同一类型），版本结构使用 OSVERSIONINFOW。
// 公共头只包含 Windows 基础声明；NT 内部结构由实际读取它们的实现包含 winternl.h，补充结构留在使用处。
struct SystemFunctions {
    LONG (NTAPI* query_system_information)(ULONG info_class, PVOID buffer, ULONG length, PULONG return_length);
    LONG (NTAPI* query_information_process)(HANDLE process, ULONG info_class, PVOID buffer, ULONG length, PULONG return_length);
    LONG (NTAPI* query_virtual_memory)(HANDLE process, PVOID base, ULONG info_class, PVOID buffer, SIZE_T length, PSIZE_T return_length);
    LONG (NTAPI* query_object)(HANDLE handle, ULONG info_class, PVOID buffer, ULONG length, PULONG return_length);
    LONG (NTAPI* read_virtual_memory)(HANDLE process, PVOID base, PVOID buffer, SIZE_T length, PSIZE_T bytes_read);
    LONG (NTAPI* get_version)(OSVERSIONINFOW* version);
    LONG (NTAPI* decompress_buffer_ex)(USHORT format, PUCHAR uncompressed, ULONG uncompressed_size, PUCHAR compressed, ULONG compressed_size, PULONG final_size, PVOID workspace);
    LONG (NTAPI* get_compression_workspace_size)(USHORT format, PULONG buffer_workspace_size, PULONG fragment_workspace_size);
};

// 启动时取得并保存 ntdll.dll 模块句柄，再绑定全部函数。失败时写一条系统日志并返回 false，由启动流程结束运行。
bool bind_system_functions();
```

### 路径

以下接口在 Windows 处理中使用 UTF-16；`path_in_windows` 接收业务事实的 UTF-8 路径并在内部转换。编码边界见 [README](../README.md#c-写法与文字)。

```cpp
// 只展开与运行用户无关的系统变量；含其它 %…% 时 data 为 nullopt，系统调用失败时 data 缺席。
Result<std::optional<std::wstring>> expand_system_variables(const std::wstring& raw);

struct SplitCommandLine {
    std::wstring executable; // 第一段，已去掉外层引号
    std::wstring arguments;  // 其余原文
};
// 只按文字拆分，不读盘。
SplitCommandLine split_command_line(const std::wstring& command_line);

// 按 equals_ignore_case 比较目录前缀并检查分隔符边界，不换算命名空间、不查询文件系统；direct_only 为真时只匹配直接子项。
bool path_under(std::wstring_view path, std::wstring_view directory, bool direct_only);

// UTF-8 来源路径经 device_path_to_dos 规范化后，与实际 Windows 系统目录比较。
// 仅目录本身或其边界内路径返回 true；相对、无法换算或系统目录未取得时返回 false。
// 供各工具与投影共用，不以任意同名 Windows 路径组件判断系统目录。
bool path_in_windows(std::string_view path);

struct DevicePathMappings {
    bool initialized = false;
    std::vector<std::pair<std::wstring, std::wstring>> prefixes; // 设备前缀与可访问挂载前缀
};
// 将来源路径换成可查询的磁盘路径并消除可消除的点段、统一分隔符。
// 支持绝对盘符路径、UNC、\??\ 与 \\?\ 前缀、SystemRoot 以及可映射的设备路径；
// 相对路径或无法映射的设备路径返回缺席，调用方保留原始身份。
// 设备卷本身映射到盘符时保留根目录斜杠，返回 C:\ 而非盘符相对路径 C:。
// mappings 由一次批量采集持有，首次实际设备路径时取得映射并在本次调用内复用；不在调用之间缓存。
// 缺席时仅为当前路径取得映射。盘符、UNC 等可直接处理的路径不触发设备枚举。
std::optional<std::wstring> device_path_to_dos(std::wstring_view path, DevicePathMappings* mappings = nullptr);

// 仅判断回环，覆盖 127.0.0.0/8、::1 与 IPv4-mapped IPv6 回环地址。
bool is_loopback_address(const std::wstring& address);

// 判断地址是否属于回环或私有范围。IPv4-mapped IPv6（::ffff:a.b.c.d）先归一为 IPv4 再判断，
// 因此双栈套接字上的 127.0.0.1 与 10.x 会与 IPv4 形式得到同一结论。输入须为合法地址文字。
bool is_private_or_loopback(const std::wstring& address);
```

### SID

```cpp
std::optional<std::wstring> sid_to_string(PSID sid); // 调用方传入有效 SID；系统转换失败时缺席
```

### 来源时间换算

来源时间统一换成 `UtcTime`，换算使用 `<chrono>`；0 或超出范围的哨兵值按事实缺席处理。本地时区取 `std::chrono::current_zone()`。

| 编码 | 出现在 | 换算 |
|---|---|---|
| FILETIME | 文件、注册表键、Prefetch、BAM、UserAssist、登录会话、TaskCache | `file_clock` 经 `clock_cast` |
| Unix 秒 | `NetUserGetInfo` 的时间、`InstallDate` | `sys_seconds` |
| Chromium 微秒 | 浏览器下载库 | `sys_days{1601y/1/1}` 加微秒 |
| OLE `DATE` | 任务计划程序 COM | `local_days{1899y/12/30}` 加天数，按本地时区换成 UTC |
| ISO 8601 文字 | 任务触发器 `StartBoundary` | 公共 `parse_time`；不带偏移的按本地时区 |

## 实现要点

| 能力 | 实现 / 约束 |
|---|---|
| 名称比较 | `CompareStringOrdinal` 忽略大小写；fold_case 用不变区域大写，不依赖线程区域 |
| 错误消息 | `FormatMessageW`，`FORMAT_MESSAGE_FROM_SYSTEM \| FORMAT_MESSAGE_IGNORE_INSERTS`；NTSTATUS 先查 ntdll，再退系统表 |
| 时间 | UtcTicks 与 FILETIME 单位一致，file_clock 用 clock_cast；不手算 offset；zoned_time + format，普通截秒、精确保留 100ns |
| UTF-16 | 孤立代理项先换为字面 `\uXXXX`，再整段 WideCharToMultiByte；UTF-8 转宽用 MultiByteToWideChar |
| 无效 UTF-8 | `MultiByteToWideChar(CP_UTF8, 0)` 替换为 U+FFFD 后转回；不另写解码器 |
| 系统变量 | `ExpandEnvironmentStringsForUserW(NULL)`，只用系统环境，不依赖运行用户 |
| 系统目录归属 | GetWindowsDirectoryW + 公共路径归一 + 目录边界；无法判断不作阳性，不固定盘符，不把用户目录 Windows 或 WindowsOther 判为系统目录 |
| 程序位置 | 内部 program_path 首次取得完整绝对路径后只读保存；提权用全路径，配置/随包程序用 parent_path() |
| 程序位置失败 | 抛 system_error，由现有配置/工具/启动边界处理；不以相对路径替代、不另设目录查询 |

### 命令行拆分

| 输入形态 | 第一段选择 |
|---|---|
| 带引号 | CommandLineToArgvW |
| 不带引号的裸程序名 | 首个空白处结束 |
| 未引用且含空格路径 | 首个 `.exe/.com/.bat/.cmd/.scr/.ps1/.dll` 后接空白或结尾的位置 |
| 无上述扩展名边界 | 首个空格处断开 |

DLL 规则供自启动签名与目录归组共用，避免在 Program Files 的空格处截断。

### 路径归一

```text
识别命名空间 / 绝对路径
  → 去掉 \??\ 或 \\?\ 盘符前缀
  → 命名空间 UNC 转标准 UNC；卷 GUID 保留可访问扩展形式
  → \SystemRoot\ 按真实 Windows 目录换算
  → 统一分隔符、消除可消除点段
设备路径 → 当前批次 DevicePathMappings → 最长设备前缀 + 路径边界替换
无法归一 / 相对路径 → 缺席，消费者保留来源原文
```

| 细节 | 约束 |
|---|---|
| 比较 / 有序键 | equals_ignore_case / fold_case |
| 设备映射 | QueryDosDeviceW 列 DOS 设备、盘符及卷 GUID 设备路径，再取挂载路径 |
| 多挂载点 | 优先盘符，否则最短挂载路径 |
| 批次复用 | 仅首次实际设备路径取映射；盘符/UNC 不触发枚举；不跨调用缓存 |
| 卷根 | 保留 `C:\`，不变成盘符相对路径 `C:` |
| 使用者 | 自启动目标、驱动磁盘事实、目录分组、事件路径关联共用 |

### 系统绑定

| 当前控制位置 | 事件 / 守卫 | 动作 | 后继 |
|---|---|---|---|
| 未绑定 | 启动调用 | GetModuleHandleW 一次取得 ntdll，保存到 g_platform；GetProcAddress 绑定导出 | 绑定导出 |
| 绑定导出 | 全部函数取得 | 发布整组 SystemFunctions，之后只读 | 可用 |
| 绑定导出 | 任一函数缺失 | 记录一次系统日志，返回 false | 启动失败 |
| 已可用 | NTSTATUS 消息查询 / 系统调用 | 共用模块句柄和函数表 | 不变 |

模块句柄由加载器持有，不 FreeLibrary；不支持部分绑定。

## 模块状态

```cpp
struct PlatformState {
    HMODULE ntdll_module = nullptr; // bind_system_functions 写，之后只读；借用，不释放
    SystemFunctions system{};      // bind_system_functions 写，之后只读
};
extern PlatformState g_platform;
```

静态初始化不执行系统操作；没有清理步骤。

## 范围之外

不封装具体来源的读取，不做跨来源合并与排序，不做调查判断，不提供通用序列化或反射框架。
