# 进程与内核对象

## 职责

| 项目 | 归属 |
|---|---|
| 实现 | `src/data/process.h`、`src/data/process.cpp` |
| 本模块 | 进程快照、令牌、模块、内存区域、句柄、端点、驱动路径与内存转储；NT 缓冲和错误结局 |
| 调用方 | [startup](../runtime/startup.md)、业务领域工具 |
| 依赖 | [common 系统函数](../common.md#系统函数)、[exec 自身判定](../runtime/exec.md)、[startup 设备借用](../runtime/startup.md)、[store 日志](../store.md#系统日志) |
| 上层加工 | 驱动路径归一、磁盘事实与加载事件关联归[进程工具](../tools/process.md#已加载驱动) |

## 接口

### 快照

```cpp
struct ProcessModule {
    std::string path;                             // 用户态路径，无法取得时为空
    std::uint64_t base;                           // 映像基址
    std::uint64_t size;                           // 内存中 PE 头的 SizeOfImage
    std::optional<std::uint32_t> image_timestamp; // 内存中 PE 头的 TimeDateStamp
    std::optional<bool> on_disk;                   // 确认存在／不存在；路径未知或元数据读取失败时缺席
    std::optional<std::uint32_t> disk_timestamp;  // 磁盘文件 PE 头的 TimeDateStamp
    std::optional<UtcTime> disk_modified;         // 磁盘文件修改时间
};

struct ProcessThread {
    std::uint32_t thread_id;
    std::uint64_t start_address;       // 同次扩展线程记录的 Win32StartAddress；零时未知
};
// 线程不单独交付给模型，只用于判断起始地址落在哪个模块或内存区域（thread_outside_module）。

struct HandleRecord {
    std::string type_name;        // 对象类型名
    std::string object_name;      // 已取得的非空目标名称；设备路径经 device_path_to_dos 换成 DOS 路径，换算不了时保留原样
};

struct MemoryRegion {
    std::uint64_t base;           // 初始分配地址，即 AllocationBase
    std::uint64_t size;           // 该次分配的总大小；同一分配内因保护变化被拆开的区间已合并
    std::uint32_t protect;        // 该分配内已提交区间出现过的保护属性并集，按固定顺序置位；各权限可来自不同子区间
    std::uint32_t type;           // MEM_IMAGE、MEM_PRIVATE 或 MEM_MAPPED
    std::optional<std::string> mapped_file; // 映像或映射文件的路径，取得不到时缺席
};

struct NetworkEndpoint {
    std::string protocol;         // tcp、tcp6、udp、udp6
    std::string local_address;
    std::uint16_t local_port;
    std::string remote_address;   // 监听端点为 *
    std::uint16_t remote_port;
    std::string state;            // LISTEN、ESTABLISHED 等
};

enum class ProcessBitness { X86, X64 };
std::string_view process_bitness_name(ProcessBitness value); // x86 / x64

enum class ProcessPart { List, Basic, Threads, Modules, Memory, Handles, Endpoints };
// 属性归属统一表达；所属快照表示全机范围，所属 ProcessRecord 表示该 PID。
struct ProcessGaps : std::map<ProcessPart, Gap> {
    void merge(const ProcessGaps& other);
    Gap select(std::initializer_list<ProcessPart> parts) const;
    Gap all() const;
};
struct ProcessRecord {
    std::uint32_t pid;
    std::optional<std::uint32_t> parent_pid;
    std::optional<UtcTime> created_at;
    std::string name;                      // 系统枚举 ImageName 优先；已枚举PID0且来源名称为空时使用System Idle Process。其它缺失名称从已取得映像路径补齐，仍未知为空
    std::optional<ProcessBitness> bitness; // IsWow64Process2 的目标机器类型；查询失败、策略跳过或非 x86/x64 时缺席
    std::string image_path;                // 完整路径，保护判定前取得；打不开进程时为空
    std::string command_line;              // 随每轮快照取得；打不开进程或确认受保护后按策略跳过时为空
    std::string user_sid;                  // 进程令牌的用户 SID，随每轮快照取得；打不开进程或确认受保护后按策略跳过时为空
    std::vector<ProcessModule> modules;
    bool module_ranges_complete = false; // 仅表示模块地址范围枚举完整，不受磁盘元数据或签名失败影响
    std::vector<ProcessThread> threads;    // 普通进程随快照取得，在 threads 或 memory 请求中交付；受保护系统进程不组装，不单独采集
    bool threads_complete = false;       // 线程身份表完整；起始地址为零仍按未知属性表达
    std::vector<MemoryRegion> regions;     // 按初始分配地址升序；已列在 modules 中的映像区块不重复交付
    bool memory_ranges_complete = false; // 仅在虚拟地址空间正常扫描结束时为真；映射名未知不改变范围完整性
    std::vector<HandleRecord> handles;
    bool handles_complete = false; // 所求有名目标的源表、类型及逐项名称读取完成
    std::vector<NetworkEndpoint> endpoints;
    bool endpoints_complete = false; // 当前四种协议表全部取得；沿用旧端点不使其成为 true
    std::optional<UtcTime> modules_read_at; // 对应交付观察的时刻；无观察时可为首次尝试时刻，缺席表示从未读取
    std::optional<UtcTime> memory_read_at;
    std::optional<UtcTime> handles_read_at;
    bool protected_system_process = false; // 仅实际 Windows 目录内，经保护级别或 IsSecureProcess 阳性确认；false 不证明未受保护
    ProcessGaps gaps; // Basic、Threads、Modules、Memory、Handles 按属性保存，与事实一同复用
};

struct ProcessSnapshot {
    UtcTime taken_at;
    std::vector<ProcessRecord> processes;  // 按 PID 升序
    ProcessGaps gaps; // List 是进程清单范围缺口，Endpoints 是共享端点表缺口
    bool identities_complete = true; // 本次清单是否完整枚举；不由 Gap 推断
    bool endpoints_complete = false;
};

// 采集进程清单、扩展线程、端点与基本事实，锁外读取、独占发布；不采集详情。
// 完整范围可删除旧身份；部分失败按下文快照转换表保留旧事实。
// stop 在查询重试及逐进程边界检查；停止不发布半成品，保留旧快照。
Result<void> refresh_snapshot(StopEvents stop = {});

// 只读视图持有 snapshot_mutex 的共享锁；get 返回最近一次成功快照，尚未采集时为 nullptr。
// 调用方只在视图存续期间使用该指针，不跨线程转交，不在持有视图时调用会刷新快照或写入详情的接口。
class SnapshotRead {
public:
    const ProcessSnapshot* get() const;
    SnapshotRead(SnapshotRead&&) = default;
    SnapshotRead& operator=(SnapshotRead&&) = default;
    SnapshotRead(const SnapshotRead&) = delete;
    SnapshotRead& operator=(const SnapshotRead&) = delete;
private:
    friend SnapshotRead read_snapshot();
    SnapshotRead(std::shared_lock<std::shared_mutex> lock, const ProcessSnapshot* snapshot);
    std::shared_lock<std::shared_mutex> lock_;
    const ProcessSnapshot* snapshot_ = nullptr;
};
SnapshotRead read_snapshot();
```

### 按需查询

```cpp
struct ProcessQuery {
    std::optional<std::uint32_t> pid;
    std::optional<std::vector<std::uint32_t>> pids; // 调用方确定的候选 PID 集合；显式空集合不匹配任何进程
    std::optional<std::string> image_path;
    std::optional<std::string> module_path;
    bool modules = false;
    bool threads = false; // 复制已有线程快照供入口检查；memory 隐式包含，不触发区域枚举
    bool memory = false;
    bool handles = false;
    bool endpoints = false; // 仅在请求时复制端点及 Endpoints 缺口；不重新读网络表
};
struct ProcessQueryResult {
    std::optional<UtcTime> snapshot_at;          // 选择本次进程范围的快照时刻；快照外 PID 的现场基本读取缺席
    bool identities_complete = true;
    bool endpoints_complete = false;
    std::vector<ProcessRecord> records; // 所有筛选条件确认匹配
    std::vector<ProcessRecord> unresolved_records; // 已知来源或请求的 PID，筛选字段或现场身份尚未确认
    ProcessGaps gaps; // 本次请求及筛选依赖的缺口，保留属性归属供投影分节消费
};
// 三组详情按各自读取时刻判断可复用期限，具体依赖见“详情依赖”。
inline constexpr std::uint32_t kProcessDetailsTtlSeconds = 45;

// 纯匹配：已知条件不匹配时 false；所有条件已知匹配时 true。
// 没有已知不匹配但筛选字段未知时 data 缺席，gap 只说明该 PID 的筛选依赖。
Result<bool> match_process(const ProcessRecord& record,
    std::optional<std::string_view> image_path = {}, std::optional<std::string_view> name = {});

// 默认只复制基本事实；仅交付请求/依赖组及其缺口，缓存命中不改变完整性。
// 详情不按展示数截断；失败/停止保留部分，尚未开始时 data 缺席。
// stop 借用至返回，在模块/区域/句柄对象边界检查；中断详情不写回缓存。
Result<ProcessQueryResult> query_processes(const ProcessQuery& query = {}, StopEvents stop = {});

struct DriverPaths {
    std::vector<std::string> paths; // 已加载驱动映像路径，保留系统原文，按路径升序
    bool complete = true;          // 某驱动路径未取得时为 false；供进程领域判断驱动身份清单完整性
};
// 驱动清单枚举失败时 data 缺席；单个路径未取得时保留其它路径，complete=false 并写缺口。
// 不查询磁盘或事件，不展开路径；调用方在进程领域归一并关联。
// stop 在驱动身份边界检查；停止交部分路径并令 complete=false，未开始时 data 缺席。
Result<DriverPaths> query_driver_paths(StopEvents stop = {});

struct NeighborEntry {
    std::string family;    // ipv4 或 ipv6
    std::string address;
    std::string mac;
    std::string state;     // reachable、stale、permanent 等原值文字
};

// 本机邻居缓存，用于看近期直接通信过的地址。
Result<std::vector<NeighborEntry>> query_neighbors();

struct MemoryDump {
    std::string path;   // 相对工作目录的转储路径，位于 dumps/
    std::uint64_t bytes_written;
};
// 把 [base, base + size) 写出为转储文件。范围不可读时按实际可读长度交付并写缺口；
// 大小超过 kMemoryDumpLimitBytes 时 data 缺席并写缺口，不截断写出。
inline constexpr std::uint64_t kMemoryDumpLimitBytes = 512ull * 1024 * 1024;
Result<MemoryDump> dump_memory(std::uint32_t pid, std::uint64_t base, std::uint64_t size);

```

## 实现要点

### 查询选择

`query_processes` 的范围与交付见本表，未知筛选见[筛选与覆盖](#筛选与覆盖)，组间读取与 TTL 见[详情依赖](#详情依赖)及[状态转换](#快照与详情状态转换)。

| 输入 / 范围 | 行为 |
|---|---|
| 默认 | 仅复制基本信息，不打开目标进程；不采集模块、区域、句柄 |
| pid / pids / image_path / module_path | 按与组合；显式空 pids 不匹配任何进程 |
| 路径相等 | device_path_to_dos 词法归一后，完整路径忽略大小写比较；不要求文件仍存在 |
| 快照外 PID | 现场读取基本身份；详情/端点不伪装取得，module_path 可现场读模块筛选 |
| 无法核实请求 PID | 保留为 unresolved_records，身份覆盖未知并交 Basic 缺口 |
| 空路径/空名称 | 不能证明 PID 不存在；有无谓词均不丢请求身份 |
| 详情完整范围 | 模块按系统长度，内存至地址空间终点，句柄遍历系统表；不按展示数裁剪 |
| 详情停止 | 对象边界响应，保留已读，不写回中断详情；尚未开始则 data 缺席 |

### 快照与详情状态转换

表中控制位置与缓存条件由已有字段表达，不增加状态枚举。

| 当前条件 | 事件 / 守卫 | 动作 | 后继条件 |
|---|---|---|---|
| 无快照或旧快照 | 刷新请求 | 锁外取得进程清单、线程、四种端点表及基本事实 | 待发布 |
| 待发布 | stop 已置位 | 丢弃半成品，保留旧快照 | 原快照 |
| 待发布 | 未停止 | 独占锁发布；按范围完整性合并旧身份 | 新快照 |
| 旧进程未再出现 | 本次身份范围完整 | 删除旧进程 | 已移除 |
| 旧进程未再出现 | 本次身份范围不完整 | 保留旧事实，旧线程/端点不算本次完整观察 | 保留、不完整 |
| PID、创建时间相同且本轮未确认受保护 | 刷新发布 | 沿用详情、各组时刻与属性缺口；本次基本/线程替换旧值 | 新清单、原详情 |
| PID、创建时间相同且本轮确认受保护 | 刷新发布 | 不沿用模块/内存/句柄明细，不组装线程；保留身份、路径及共享端点 | 新清单、保护限制 |
| 某协议表读取失败 | 同 PID、同创建时间 | 仅保留该协议旧端点；成功协议替换 | 端点不完整 |
| 未确认受保护且详情组完整、TTL 内 | 请求该组，无额外强制依赖 | 复用事实、时刻与完整性 | 不变 |
| 详情组过期或不完整 | 请求该组 | 锁外读取 | 待写回 |
| 待写回 | stop 已置位 | 交付已取得部分，不写回中断详情 | 原缓存 |
| 待写回 | PID、创建时间仍匹配 | 独占锁按组更新事实、完整性、缺口与读取时刻，不覆盖其它组 | 新观察 |
| 待写回 | 身份已变化 | 不覆盖新快照 | 原缓存 |
| 重读全空失败 | 有旧事实 | 保留旧集合、旧时刻；完整性 false | 旧观察、不完整 |
| 重读取得部分新成员 | 可交付 | 使用本次成员，不混入另一时刻成员 | 本次部分观察 |

| 操作 | 锁内 | 锁外 |
|---|---|---|
| 刷新 | 独占发布 | 所有系统采集 |
| `SnapshotRead` | 共享读取，引用仅在视图期间有效 | 不转交线程；不持视图调用刷新或详情写入 |
| 详情查询 | 取身份；写回时独占复核 PID + 创建时间 | 系统查询、模型输出 |

### 受保护系统进程

| 规则 | 行为 |
|---|---|
| 保护级别 | [GetProcessInformation(ProcessProtectionLevelInfo)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocessinformation) 成功且不是 PROTECTION_LEVEL_NONE 时确认受保护 |
| 安全进程 | 按[微软扩展基本信息布局](https://learn.microsoft.com/en-us/windows/win32/procthread/isolated-user-mode--ium--processes)查询 NtQueryInformationProcess 的 ProcessBasicInformation，检查 IsSecureProcess |
| 判定范围 | 仅已取得完整映像路径且 path_in_windows 为真的对象；不按进程名、拒绝访问或路径未知推断保护 |
| 保留事实 | PID、创建时间、系统枚举名称、已取得映像路径及共享端点仍保留；线程用于用户态入口与模块或区域关联，确认受保护后不组装；保护结果不改变身份清单完整性 |
| 策略跳过 | 保护阳性是对象事实，不证明某个读取 API 实际失败。程序据此不读取位数、命令行、令牌用户、模块、内存、句柄；不派生 Basic 失败，明确请求的详情范围以所属 ProcessPart 说明 skipped，不记运行故障，不把未读取集合当确认空集合 |
| 快照刷新 | 每轮重新判定；确认受保护时不沿用旧模块/内存/句柄明细；共享网络表仍按原规则更新 |
| 失败 | 查询未成功不标记受保护；预期访问拒绝不记运行故障，其它意外 API 失败照常记录 |

protected_system_process 表达受保护系统进程的统一阳性事实，不区分 PP、PPL 与 secure 的原始等级。基本采集、快照复用和详情读取据此执行跳过策略，首轮据此归入专节并排除网络端点；保护事实不代表具体读取曾经失败。

### 详情依赖

| 请求 / 条件 | 实际读取 | 约束 |
|---|---|---|
| modules | 模块 | 与区域共用一次有查询/内存读取权限的打开 |
| threads 或 memory | 快照中已取得的用户态线程入口及 Threads 缺口 | 不单独重读线程；仅 threads 不枚举区域 |
| memory 需重读 | 同句柄先模块、后区域 | 区域过期或模块观察更新均触发两组重读 |
| handles | 系统句柄表、类型表及驱动名称 | 不打开目标进程；组被请求且过期/不完整时两张表各取一次 |
| endpoints | 快照中已取得端点 | 不重读网络表 |
| module_path | 在 pid / pids / image_path 候选内现场读模块；已确认受保护时按策略跳过 | 跳过者保留 unresolved 并交代未评价，不按空模块集合判不匹配；不以缓存作阴性判断，不读取区域或句柄 |
| 未请求、无依赖的组 | 不读取、不复制、不写回 | 不继承其缺口 |

### 来源与记录布局

| 来源 | 必须遵守的布局 / 边界 |
|---|---|
| SDK / NT | `winternl.h` 仅在读取实现包含；补充结构不经公共头传播 |
| 进程清单 | `SystemExtendedProcessInformation=57`；STATUS_INFO_LENGTH_MISMATCH 时扩容；校验实际长度、NextEntryOffset 和线程表容量；末条以返回范围结尾为界 |
| x64 进程前缀 | 与 [phnt 原始结构](https://github.com/winsiderss/phnt/blob/master/ntexapi.h) 核对；共同偏移与 SDK 静态核对 |
| 扩展线程 | SDK 完整进程头之后定位；记录长 `0x88`，Win32StartAddress 偏移 `0x60`，静态核对；其它扩展字段只维持布局 |
| PID 0 名称 | 仅本次已解码身份存在且 ImageName 长度为零时取 `System Idle Process`；不覆盖非空名或掩盖损坏名称 |
| 位数 | IsWow64Process2：process machine 为 UNKNOWN 时用 native machine；I386=x86，AMD64=x64，其它缺席 |

位数来源见 [IsWow64Process2](https://learn.microsoft.com/en-us/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process2)。
不另读普通进程表拼接线程入口；详情时刻可以早于快照 `taken_at`。

### 单进程取得流程

```text
按 PID 打开 → GetProcessTimes 核验创建时间
    已知创建时间不符 / 无法核验 → 停止该句柄采集，记录缺口
    创建时间未知 → 补齐后继续
核验通过 → 取得完整映像路径
    路径在本机实际 Windows 目录（含子目录） → 查询 ProcessProtectionLevelInfo 与扩展基本信息的 IsSecureProcess
        任一阳性 → protected_system_process=true；保留身份和路径，不组装线程，按策略跳过位数、命令行、令牌及后续模块/区域/句柄读取
        未确认 → 按普通进程继续采集
    其它路径或路径未知 → 不作保护判定，按普通进程继续采集
    单字段失败 → 仅该字段未知，保留进程身份
```

| 事实 | 来源 / 结果规则 |
|---|---|
| 路径 | `QueryFullProcessImageNameW` |
| 命令行 | `NtQueryInformationProcess(ProcessCommandLineInformation)` |
| 用户 | `OpenProcessToken`、`GetTokenInformation(TokenUser)` |
| 位数失败 | 字段缺席，现场只入系统日志，不新增逐 PID 缺口 |
| 基本/模块/内存失败 | 日志保留 PID、API、原始错误码；写对应属性缺口 |
| 自身进程 | 刷新及快照外 PID 均调用 exec `is_harness_process`；仅正面确认时排除 |

### 模块

| 操作 / 条件 | 记录动作 |
|---|---|
| 原生及 WOW64 枚举 | `EnumProcessModulesEx(LIST_MODULES_ALL)`，按所需长度扩容至模块上限 |
| 地址范围 | `GetModuleInformation` 取基址与映像大小 |
| 实际文件路径 | `GetMappedFileNameW` → `device_path_to_dos`；避免 WOW64 逻辑 System32 指向另一架构文件 |
| 枚举、数量截断或基址/大小失败 | 保留部分，`module_ranges_complete=false`，写缺口 |
| 全部地址范围取得 | `module_ranges_complete=true`；路径、磁盘元数据、签名失败不改它 |
| 路径不能转换 | 路径空，写缺口 |
| 磁盘确认不存在 | `on_disk=false`，保留模块，不写缺口 |
| 磁盘元数据失败 | on_disk 缺席，写缺口 |
| 磁盘存在但内容不可读 | `on_disk=true`，仅缺磁盘 PE 信息 |
| PE 事实 | 内存/磁盘仅取公共头 TimeDateStamp，另取文件修改时间；不比较文件长度与映像大小 |

模块由加载器映射，不另记区域类型。PE 时间戳不同是映像替换迹象；缺口始终带 PID。

### 线程

```text
start_address = 同条扩展线程记录的 Win32StartAddress
                零则未知
```

消费者共用上述用户态入口；其它线程入口字段不参与选择。
不逐线程打开句柄，不额外调用 `NtQueryInformationThread`。

### 句柄

| 操作 | 来源 / 规则 |
|---|---|
| 设备 | 仅借用 startup 设备；不可用时不采集，不回退用户态复制 |
| 系统表 | 一次 `SystemExtendedHandleInformation` 取 PID、句柄、对象地址、类型索引 |
| 类型表 | 一次 `ObjectTypesInformation`；Windows 8.1+ TypeIndex 布局：x64 头 104 字节，TypeIndex 偏移 90 |
| 对齐 | 字符串与后继类型按指针大小对齐；校验缓冲边界 |
| 名称 | 仅 `DeviceIoControl(0x83350048)`；对象地址取本次系统表以核对身份 |
| 输出 | 4 字节 flags + NUL 结尾 UTF-16；校验长度、对齐、终止符 |
| 路径 | `device_path_to_dos`；无法换算保留原样 |
| 表/驱动/缓冲失败或上限 | 保留已取得非空名称，写 Handles 缺口 |
| 确认空名称 | 正常跳过；最终空集合不证明无句柄 |

32 字节请求布局：

| 字段 | 类型 | 偏移 | 值 |
|---|---|---:|---|
| pid | ULONG | 0 | 目标 PID |
| padding | ULONG | 4 | 填充 |
| object | void* | 8 | 本次对象地址 |
| file_object | ULONG | 16 | File 类型为 1，其它为 0 |
| padding | ULONG | 20 | 填充 |
| value | HANDLE | 24 | 目标句柄值 |

不打开目标进程，不复制目标句柄；失败长度校验的名称跳过。

### 端点与其它来源

| 事实 | 来源 / 规则 |
|---|---|
| 端点 | `GetExtendedTcpTable` / `GetExtendedUdpTable`，AF_INET / AF_INET6，TCP_TABLE_OWNER_PID_ALL；按 PID 归属，无法归属不交付 |
| TCP 状态 | CLOSED、LISTEN、SYN_SENT、SYN_RCVD、ESTABLISHED、FIN_WAIT1、FIN_WAIT2、CLOSE_WAIT、CLOSING、LAST_ACK、TIME_WAIT、DELETE_TCB；未知值保留十进制 |
| UDP 状态 | LISTEN；协议与状态过滤由消费者完成 |
| 已加载驱动 | `EnumDeviceDrivers`、`GetDeviceDriverFileNameW`；保留系统路径，后续关联归进程工具 |
| 邻居 | `GetIpNetTable2`，IPv4 / IPv6；保留 MIB_IPNET_ROW2.State 原值文字 |
| 转储 | `NtReadVirtualMemory` 按页读；文件名含时刻、采集 PID、运行序号、目标 PID、地址、大小；独占新建，保留此前转储 |

### 内存区域扫描

| 当前控制位置 | 事件 / 守卫 | 动作 | 下一控制位置 / 完整性 |
|---|---|---|---|
| 地址 0 或下一区间 | `NtQueryVirtualMemory(MemoryBasicInformation)` 成功 | 按 AllocationBase 合并，推进地址 | 继续 |
| 超过目标可用范围 | STATUS_INVALID_PARAMETER | 正常结束 | `memory_ranges_complete=true` |
| 任一地址 | 回退、溢出或其它 NT 错误 | 保留部分；日志含 PID、地址、NTSTATUS | 不完整结束 |

| 记录处理 | 规则 |
|---|---|
| 分配 | size 取跨度，protect 取已提交区间权限并集；不证明同页 RWX |
| 类型 | 跳过 MEM_FREE，保留 MEM_RESERVE |
| 已知模块 | 仅扣除模块清单已有基址的映像，其余 MEM_IMAGE 保留 |
| 映射路径 | `MemoryMappedFilenameInformation`；未知不改变范围完整性 |
| 缓存 | 区域事实随 regions 及 memory_read_at 复用、替换；memory_ranges_complete 仅表示地址覆盖 |

### 筛选与覆盖

| 条件 | 判定 | 交付 |
|---|---|---|
| 任一已知条件不匹配 | false 优先 | 排除，不传播对象无关缺口 |
| 所有条件已知匹配 | true | records |
| 无已知不匹配，身份/路径/模块依赖未知 | 未判定 | unresolved_records，筛选范围限制归 List |
| module_path 任一已知规范路径命中 | 匹配 | 其它模块未知不使其失格 |
| module_path 无命中，范围完整、全部路径非空且可比较 | 不匹配 | 排除 |
| module_path 请求路径不可规范比较或模块覆盖未知 | 未判定 | unresolved_records |
| module_path 强制重读仅能沿用旧模块 | 旧命中不算本次匹配 | 未判定候选 |

| 完整性 / 缺口 | 使用规则 |
|---|---|
| 线程、句柄、端点领域结局 | 采集显式写入，与事实和时刻一起缓存；请求该组时消费 |
| 区域完整性 | 随区域缓存复用、清空、更新；仅正常地址空间终点置真 |
| 缓存缺口 | 按属性替换，不累积旧错误；停止不继承旧完整性冒充成功 |
| query Result.gap | 汇总本次范围、请求属性与筛选依赖；ProcessGaps 保留归属 |
| 工具 / 投影 | 工具输出 Gap 文本协议；投影按属性选择分节 |
| 后续列表筛选 | 只合并选中记录基本缺口及尚未判定的筛选范围 |
| 刷新结果 | 仅本次基本、线程和全机范围缺口，不混入沿用详情旧缺口 |
| 共同匹配 | 数据层路径过滤与工具名称/路径组合共用 match_process |

所有结局由字段判定，不解析 Gap 文字、数量或空集。

## 模块状态

```cpp
struct ProcessState {
    std::shared_mutex snapshot_mutex;        // 保护 snapshot；读者持共享锁，刷新与详情写回持独占锁
    std::optional<ProcessSnapshot> snapshot; // 唯一的运行级进程快照；refresh_snapshot 发布，详情查询按身份核对后更新
};
```

## 范围之外

不做内核内存与物理内存读取，不采集线程栈，不做句柄权限修改、注入检测判定与进程结束；模块 PE 仅读取现有时间戳事实，签名归[签名](signature.md)。
