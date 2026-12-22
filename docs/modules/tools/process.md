# 进程工具

## 职责

按模型发起的查询交付进程面事实：进程树、单个进程的详情（含注入、模块镂空与 DLL 劫持迹象）、网络端点与内存转储。查询组织与展示选择归本工具，读取归[进程](../data/process.md)。

- 声明与实现在 `src/tools/process.h`、`src/tools/process.cpp`。
- 读者是[agent](../agent.md#react-调度)与复用端点展示分组的[进程首轮投影](projection/process.md)；依赖[进程](../data/process.md)、[签名](../data/signature.md)与 [overview](overview.md)。
- 加载驱动的文件／事件归一由本领域直接提供给进程查询和自启动首轮工具。

## 领域接口

### 已加载驱动

```cpp
struct DriverRecord {
    std::string source_path;               // 系统枚举交付的原始路径，始终保留来源身份
    std::optional<std::string> disk_path;   // 可用于文件查询的路径，无法换算时缺席
    std::optional<bool> on_disk;            // 确认存在／不存在；路径未换算或元数据读取失败时缺席
    std::optional<UtcTime> disk_modified;   // 文件元数据未取得或确认不存在时缺席
    std::optional<UtcTime> loaded_at;       // 保留历史内最新匹配的 Sysmon 加载事件时刻；未取得时缺席
};
struct DriverCollection {
    std::vector<DriverRecord> records;
    bool identities_complete = true; // 加载驱动身份枚举完整；不受磁盘、签名或加载时间失败影响
};
// 归一 data/process 的加载路径、文件元数据和 Sysmon 6 号事件，按 source_path 升序。
// 枚举未取得时 data 缺席；确认无驱动时交付空集合。身份枚举或整条身份交付损失写缺口。
// 磁盘路径、属性及可选加载时间未取得时保留对应缺席值，不外传辅助读取的技术 Gap。
// 两个消费者均需要加载时间；读取冻结截止时刻前保留的全部 Sysmon 6 历史，不设时间下界。
Result<DriverCollection> collect_drivers(StopEvents stop = {});
```

驱动批量路径与加载事件路径换算共用本次调用的 DevicePathMappings，不逐路径重新枚举设备映射，不建立永久缓存。

- 驱动路径统一复用公共 `device_path_to_dos`，包括 `\??\C:\ProgramData\…`、扩展 DOS／UNC、SystemRoot 和设备路径；路径先换算再读取磁盘事实。
- 事件中的路径按同一规则归一后匹配，保留原始路径回退，取保留历史内最新的匹配事件时间。
- 对象内部保留原始身份与磁盘路径，投影仅显示按目录分组的 disk_path；disk_path 缺席时用 source_path 并特别标注。
- 签名与目录判定只使用已确定的磁盘路径，文件缺失仅由 `on_disk == false` 表达。
- 路径无法换算时保留 source_path、disk_path 缺席；不据此推断文件已删除或位于 Windows 目录外，不增加模型缺口。
- Sysmon 用于本次响应期间核查处置残留与复发，默认不具备响应前历史；若实际保留更早事件则按实际范围使用。可选来源不可用或保留历史中无匹配时 loaded_at 缺席；技术错误由读取处记系统日志，消费者说明来源范围，不提升为驱动身份缺口。

已确认的受保护系统进程仍可按 PID 查询身份和映像路径；数据层根据 protected_system_process 阳性事实按策略跳过线程组装及位数、命令行、令牌、模块、内存和句柄读取，不将保护事实解释成读取失败。工具的来源端点查询不套用首轮受保护系统进程排除规则。

## 工具

```json
{
  "name": "process__query",
  "description": "Read processes from the current snapshot: the whole tree, a filtered set, or one process with named detail sections.",
  "parameters_schema": {
    "type": "object",
    "properties": {
      "pid": {
        "type": "integer",
        "description": "Read only this process, with the requested detail sections."
      },
      "parent_pid": {
        "type": "integer",
        "description": "Only processes under this PID."
      },
      "name": {
        "type": "string",
        "description": "Only processes whose image name contains this text, case-insensitive."
      },
      "image_path": {
        "type": "string",
        "description": "Only processes whose image path equals this path, case-insensitive."
      },
      "module_path": {
        "type": "string",
        "description": "Only processes that loaded a module with this exact path; use it to find who loaded a given DLL."
      },
      "sections": {
        "type": "array",
        "items": {
          "type": "string",
          "enum": [
            "modules",
            "memory",
            "handles",
            "endpoints",
            "signature",
            "drivers",
            "neighbors"
          ]
        },
        "description": "Detail sections. modules, memory, handles and signature apply to pid; memory also shows which threads start in each region. endpoints works with or without pid and follows the process filters; collection rows include pid and image_path. drivers and neighbors are machine-wide and are returned only when named, with or without pid. When pid is given and sections is omitted, all five per-process sections are requested. A call that names only drivers or neighbors returns those sections and no process list."
      },
      "refresh": {
        "type": "boolean",
        "description": "Refresh the snapshot when starting a new query that reads processes; defaults to false. Ignored for machine-only sections and while continuing an existing query; omitting or changing it does not restart pagination."
      },
      "flat": {
        "type": "boolean",
        "description": "Return a table instead of a tree; defaults to false."
      }
    },
    "additionalProperties": false
  }
}
```

```json
{
  "name": "process__dump",
  "description": "Write a range of a process's memory to a file in dumps/ and return its path.",
  "parameters_schema": {
    "type": "object",
    "properties": {
      "pid": {
        "type": "integer",
        "description": "Target process ID."
      },
      "base": {
        "type": "integer",
        "description": "Start address in the process address space."
      },
      "size": {
        "type": "integer",
        "description": "Number of bytes to write, up to the dump limit of 512 MiB."
      }
    },
    "required": [
      "pid",
      "base",
      "size"
    ],
    "additionalProperties": false
  }
}
```

```cpp
// 输出窗口；窗口大小只决定每窗交付多少行，不改变 status 与查询范围。
// 单次转储上限由进程数据访问定义（kMemoryDumpLimitBytes），这里不重复定义。
inline constexpr std::size_t kTreeRowsPerWindow = 400;
inline constexpr std::size_t kTsvRowsPerWindow = 200;

ToolExecution query_processes(ToolInvocation& invocation);
ToolExecution dump_memory(ToolInvocation& invocation);

// 首轮投影与详情工具共用；只比较已取得的事实，不读取文件或验证签名。
// 返回 module_file_missing、image_mismatch 的阳性标记。
std::vector<std::string_view> process_module_flags(const ProcessModule& module);

struct ProcessFileSignature {
    std::string path;
    SignatureInfo signature;
    bool module; // 主映像及路径词法归一、忽略大小写后与主映像相同的条目为 false，不参与模块间关联
    std::vector<std::string_view> flags; // unsigned_module、unsigned_sideload；主映像为空
};
struct ProcessSignatures {
    bool complete = true;
    std::vector<ProcessFileSignature> files; // 非空主映像路径在前，随后按模块顺序；空路径不验证
};
// 直接验证当前磁盘文件；工具默认包含系统模块。首轮可显式传 false 跳过系统模块；主映像不跳过。
// 验证未取得时保留 Unchecked、complete=false；技术诊断由签名模块记录，模块枚举完整性由调用方处理。
ProcessSignatures check_process_signatures(const ProcessRecord& process, StopEvents stop = {},
    bool include_windows_modules = true);
// 模块范围不完整或起点未知时返回 false；与磁盘属性读取缺口无关。
bool process_thread_outside_module(const ProcessRecord& process, std::uint64_t start_address);

// 工具回执与进程首轮投影共用的端点展示分组；仅在同一进程内调用。
struct NetworkEndpointGroup {
    std::string protocol;
    std::string local_address;
    std::string local_ports; // 数值升序、去重，以逗号连接
    std::string remote_address;
    std::uint16_t remote_port;
    std::string state;
    std::size_t count; // 本组原始端点数，用于连接数与投影折叠计数
};
// 按远端地址、协议、状态、本地地址、远端端口升序分组；监听与无远端的端点仍逐条返回。
std::vector<NetworkEndpointGroup> group_network_endpoints(std::span<const NetworkEndpoint> endpoints);
```

## 查询组织

#### query

| 选择 | 返回／格式 |
|---|---|
| pid 给定 | 该进程与请求详情；flat 忽略 |
| pid 给定、sections 省略 | modules、memory、handles、endpoints、signature 五节；线程仅作 memory 归属信息 |
| pid 缺席 | 进程列表；parent_pid 限定该进程及子树，name 忽略大小写子串 |
| 层级列表 | `pid parent_pid depth name user` TSV，深度优先、同级 PID ↑；无缩进树 |
| flat 列表 | `pid parent_pid name path user created_at` TSV，PID ↑ |
| drivers／neighbors | 机器级，仅点名时返回；只请求它们且无 pid 时不返回进程列表 |

| 请求节 | 必要取得组／排序 |
|---|---|
| modules | 模块；已有阳性标记数优先，路径、基址打平 |
| memory | 模块、区域、快照线程；执行／模块外线程标记优先，分配初始地址打平 |
| handles | 仅句柄；同进程按 type_name/object_name 去重并升序 |
| endpoints | 快照端点，不触发详情读取；按下文共享分组 |
| signature | 主映像与模块签名，范围见下文 |

| 观察／生命周期 | 约束 |
|---|---|
| 模块、内存、句柄 | 按各组 read_at 在 `kProcessDetailsTtlSeconds` 内独立复用 |
| 端点、线程起点 | 每次快照刷新；refresh 不重置有效详情 TTL |
| 每节 | 固定节名；首窗有界交代实际所求范围限制，不生成诊断续窗 |
| handles | 只交已取得非空目标名；同类型同名一次，不区分对象实例，不交句柄值／数量／内核地址 |
| 句柄分页 | 按去重目标分页；空表不证明没打开目标 |
| 用户 | 统一[账号显示](overview.md#账号显示) |

#### dump

- 把 `[base, base + size)` 写入 `dumps/` 下独立命名的转储文件，回执给出相对路径 `path` 与 `bytes_written`；实际可读长度不足时按已读范围交付，`details` 写明已写入的区间。
- `size` 超过 `kMemoryDumpLimitBytes` 时 `failed`，不截断写出。
signature 节现场说明 `unsigned_sideload` 只表示同目录混合签名，不能确认侧加载技术。这项限制随工具节交付，不依赖首轮材料。

#### 注入、镂空与劫持检查

| 节／标记 | 必要事实／阳性条件 | 判断边界 |
|---|---|---|
| modules 原始事实 | 路径、基址、内存 SizeOfImage、内存／磁盘 PE TimeDateStamp、on_disk、disk_modified | 未列入模块映射从 memory 追查 |
| module_file_missing | on_disk 已知为 false | 属性未知不产生标记 |
| image_mismatch | 内存与磁盘 PE TimeDateStamp 均取得且不同 | 属性未知不产生标记 |
| image_outside_windows | 模块范围完整，剩余映像映射文件不在真实 Windows 目录 | 范围不完整只保留区域事实，不生成依赖排除的阳性 |
| thread_outside_module | module_ranges_complete=true，已知线程起点位于区域内、全部模块范围外 | 起点未知不推断；模块内起点线程不展示 |
| unsigned_module | 模块当前 Authenticode 状态为 Unsigned／Invalid | Unchecked 不产生签名异常标记 |
| unsigned_sideload | 上述异常模块的同目录另有 Valid 模块 | 仅混合签名线索，不确认 DLL 加载方式 |

- modules、memory、signature 在各自事实行给 flags；需要跨窗口选择核对范围时由首窗条件概览汇总，不另交尾部重复指标计数。
- 仅实际交付 modules 时读取一次配置文件并构造落地目录，全部模块共用；不探测目录存在，其他节不增加这项采集。
- memory 已扣除模块清单映像；保留 MEM_PRIVATE／MEM_IMAGE／MEM_MAPPED 类型。
- thread_ids 为区域内已知起点线程 ID，以竖线连接，无则 `-`。
- signature 直接验证当前磁盘文件；工具不跳过系统模块，投影可显式收窄 Windows 模块范围。
- 主映像不参与模块间签名关联；目录词法归一并忽略大小写。
- ACL 启发式与混合签名限制随对应工具节交付，不依赖首轮材料。
- 无标记仅表示已取得事实未产生阳性，不代表所有对象／检查均已排除；覆盖不足另说明不能评价。

#### 集合端点查询

- 未指定 PID 时可用 `sections=["endpoints"]` 获取进程集合端点，支持 parent_pid、name、image_path、module_path 与 flat 的组合。
- 端点只属于实际匹配进程，不因树形祖先上下文扩大范围。
- 端点表列为 `pid image_path protocol local_address local_ports remote_address remote_port state`，沿用分组和分页规则。
- modules、memory、handles、signature 仍需 PID，缺席时明确拒绝，不静默忽略。

#### drivers / neighbors

- 机器级事实，只在 `sections` 点名时返回，可与 `pid` 一起也可单独；只点名它们而不给 `pid` 的调用不返回进程列表。
- `drivers` 通过[驱动加工](process.md#已加载驱动)取得，每行给来源路径、可访问路径、`on_disk`、文件修改时间与加载时间；只有确认物理文件不存在才记 `driver_file_missing`，未知事实写 `-`。节前说明 loaded_at 来自 Sysmon 6 保留历史的最新匹配，`-` 仅表示未取得匹配时间，不能证明从未加载；并说明 Sysmon 用于响应期间的处置残留与复发核查，默认不具备响应前历史。零匹配不构成采集缺口。
- `neighbors` 每行给地址族、地址、MAC 与状态。

- 列表默认只取基本信息，点名 endpoints 时增加端点；PID 详情按 sections 请求事实组：modules 与 signature 需要模块，memory 需要模块和区域，handles 只需要句柄，endpoints 不触发任何详情读取。
- 模块筛选仍现场读取候选模块，不顺带读区域或句柄。
- 工具先从未筛选的进程范围建立父子关系，再确定子树、名称和映像候选，最后只读取候选的模块作筛选。
- 树形输出从同次基础记录补齐祖先上下文，平铺只交付匹配记录；根进程缺席时仍展示其在场子进程。
- 名称过滤、树形、平铺及 PID 详情统一使用数据层的 ProcessRecord.name，不再从 image_path 推导另一份名称；轻量树记录保留 name。
- 未知名称不确认匹配 name 条件，保留身份为待确定候选，输出时明确标为未知，不把占位文字参与过滤。
- 名称与路径组合过滤共用数据模块 match_process：任一已知条件不匹配即正常排除；没有已知不匹配但筛选字段未知时保留该 PID 对本次筛选的覆盖限制，不继承其未使用属性失败。

- 模块事实标记与签名关联分别由 process_module_flags、check_process_signatures 生成，供详情工具逐文件展示及首轮投影按进程去重汇总。
- 前者只使用调用方传入的落地目录候选，不增加采集；后者只在请求 signature 或生成首轮投影时调用。
- 只请求 modules 不验证签名。
- 检查结果是调用期间的局部值，不写回进程快照，不另设缓存。
- 逐文件验签间检查 stop，停止时保留已取得结果并交代未检查的后续文件；文件存在性和时间戳未知不产生缺失或不一致标记，缺少标记不证明检查完成。

- 定点详情只交付实际影响所求范围的限制：模块/内存范围未完整取得、线程观察缺失或明确请求的句柄范围未取得；可选基本属性、磁盘辅助属性及已由Unchecked表达的逐文件失败不重复上浮。
- 请求的签名验证未完成仍使结果为limited，其状态由签名事实表达。
- 受保护系统进程显式请求 modules、memory 或 handles 时为 limited；signature 仍验证已取得的主映像磁盘文件，但模块集合未采集，因此请求完整签名范围也为 limited。只请求 endpoints 时按实际端点来源完整性定状态，不因策略跳过可选基本字段而降级。统一基本上下文说明跳过策略，已取得的端点、磁盘签名及其真实限制各自交付。
- 模块和内存范围完整性继续参与内部判定，并在对应请求的事实中保持原义。

## 输出与分页

- `refresh` 是可选的首窗执行控制，不参与续窗匹配。
- 其余参数一致且旧查询仍有续窗时，省略 `refresh` 或在 true/false 间切换都继续读取原有集合，不重复刷新快照。
- 全部事实窗口交付结束后，再次调用才建立新查询，并按这次的 `refresh` 决定是否刷新；其它查询参数改变仍按公共契约释放旧游标。

查询另受公共 64 KiB 窗口约束，表头、上下文和围栏计入；超长行按 UTF-8 分片，窗口可在行数上限前结束。列表和 PID 详情都仅在 sections 点名 endpoints 时请求端点；指定 PID 且省略 sections 时沿用默认五节。

- 网络连接在同一进程内，按协议、状态、本地 IP、远端 IP 与远端端口合并，本地端口在 `local_ports` 列用逗号列全；不同远端端口分行。
- 监听与无远端的端点不合并。
- 工具与首轮投影共用 `group_network_endpoints`，分组按该接口归一，工具优先展示 LISTEN 组，组内端口仍按该接口的数值序展示；分页以组为单位，不拆开端口列表。
- 树形列表每窗 `kTreeRowsPerWindow` 条，平铺列表与详情 TSV 每窗合计 `kTsvRowsPerWindow` 条；组合请求采用各请求节行数上限中的最小值；判断单节是否过量时使用该次实际窗口额度。
- 标题、列头和必要范围说明不占条数；不交付只用于核对分页进度的本窗计数。
- 树形续窗保留 parent_pid 与 depth 定位关系，重写当前节标题与列头，不重发整条祖先链。
- 详情节按整节交付：一个节放不下时，窗口边界落在节内两行之间，续窗重新写出节标题与列头；快照和读取时刻等小定位信息每窗重复；其它身份和完整命令行只交付一次，超长项分片续读。工具不折叠记录。
- 带标记的节在 TSV 末列给 `flags`，多个标记用逗号分隔。

- 进程树与全表只继承实际身份清单范围损失、请求的端点范围损失及筛选依赖未取得限制。
- 可选路径、账号等基础属性未知由原字段表达，不把Basic失败逐条上浮；祖先只交付已有关系上下文，不继承未用于本次筛选的属性失败。
- 目录分类、软件登记等辅助加工失败留系统日志，不影响实际模块、内存或端点事实。
- 涉及进程范围的每个窗口用简短上下文说明快照时刻及本次是否成功刷新，供模型判断事实时刻及是否需要重采；不复制查询参数或重复进程名称、路径。
- 进程查询经同一数据接口取得本次范围及其快照时间；仅请求 drivers 或 neighbors 且未指定 PID 时直接取得现场数据，不附无关快照时间。
- 快照外 PID 的现场基本信息在快照上下文写 not in snapshot。

| 定点详情覆盖信息 | 交付边界 |
|---|---|
| 模块／内存／句柄读取时刻 | 仅实际请求或依赖组，供区分缓存观察时刻 |
| 模块／内存／线程／句柄范围限制 | 类型化完整性继续参与状态及判断；只在首窗必要反馈中说明实际未取得范围，不输出正常完整性布尔表 |
| 内部详情缺口 | 随各组缓存，回执仅交实际所求事实／判断限制；字段已表达的未知不重复诊断 |

- 完整进程事实通过本工具的查询和正常分页交付。
- 已有全表后应围绕具体 PID、模块或端点继续核查，而非重复获取相同快照全表。

- 身份作为独立 field/value TSV 只交付一次；快照和请求详情的 read_at 作为每窗小定位信息；身份字段为 pid、parent_pid、name、bitness、image_path、user、created_at（bitness 为 x86 / x64，未取得写 -）。
- 普通进程的 command_line 保留完整原文，另以独立围栏交付；受保护系统进程在同一基本上下文位置只说明一次详细采集已按策略跳过，不输出空命令行正文、未读取的 bitness/user 身份项或未执行分析的空表、零计数、覆盖布尔及指标。
- 转储结果也用 field/value TSV 交代 path 与 bytes_written。
- 详情表列序如下，缺口与标记规则见上文：

| 节 | 列序 |
|---|---|
| modules | `path base size_of_image image_timestamp disk_timestamp on_disk disk_modified flags` |
| memory | `base size protect type mapped_file thread_ids flags` |
| signature | `path state signer flags` |
| endpoints | `protocol local_address local_ports remote_address remote_port state` |
| handles | `type object_name` |
| drivers | `source_path disk_path on_disk disk_modified loaded_at flags` |

## 查询概览与筛选

- 查询缓存本次取得集合，同参续窗不重采。
- 首窗交付快照上下文和实际请求范围的必要限制；单 PID 交付身份及其请求节，查询参数已在调用中保留，不复制为正文 JSON。
- 待确定候选用独立分节交付；筛选进程树的祖先只是关系上下文，在名称后标注 ancestor context，不输出重复总量。
- 祖先只用于表达父子关系，不进入匹配分母或端点范围；待确定候选在独立分节完整交付，即使同一 PID 已作为祖先出现在树中，也仍在候选节列出。
- 未知条件保留为 unresolved，不能把占位文字用于匹配。

- 仅当可比较的事实集合按正常条数或字节预算需要续窗时生成概览；单条长命令、单个转储结果不因此生成分布。
- 过量探测与真实分窗共用同一无概览事实字节额度：先扣除实际 snapshot/read_times/PID 定位前缀与固定反馈预留，再判断各节及整次查询是否需续窗；生成概览后再从首窗事实额度扣除概览实际字节。
- PID 详情以整次事实窗口判断过量。
- 整次事实需要续窗时，对具有多个已观察成员的请求节给已有条件简表，避免前一节正常事实挡住后一节阳性；高基数映像和端点构成仅在该节实际过量时展开。
- 单项长 command_line 不生成单项分布。
- 概览遵守[公共有界概览](tools.md#分布与覆盖)的一次性交付与独立预算，统计不占事实行数；完整明细保持既有优先级、关系与正常分页。

各节统计只使用已经请求并取得的事实，不额外验签、读内存或扩大查询：

| 范围 | 概览内容与计数单位 | 读者动作 |
|---|---|---|
| 进程集合 | 确认匹配进程的映像路径分布；未知路径单列，待确定身份在自己的事实分节交付 | 保留原过滤条件，再用 image_path 选同映像子集，或以 PID 核对个体 |
| modules | 取得模块数；已有条件的 eligible、matching、unknown，单位 modules；module_file_missing 依赖已知 on_disk，image_mismatch 依赖内存与磁盘时间戳均取得 | 以 PID 及 modules 节核对；路径作为证据身份，不能声称当前 schema 能按模块路径筛选该 PID 内的行 |
| memory | 已有执行标记及模块外线程标记的命中分配数，单位 allocations；实际范围损失由必要反馈交代 | 使用已取得 base/size 作 process__dump 定点读取，参数直接由原始整数序列化 |
| signature | 每个已请求文件验证观察的签名状态，单位 file_observations；只统计明确请求的范围 | PID 加 signature 节核对实际磁盘文件 |
| endpoints | PID 与协议、远端地址、远端端口关系；给出每个关系内已观察的原始端点数，监听或无远端是独立形态 | PID 加 endpoints 节核对；没有远端过滤参数时不伪称按远端选出整组 |
| drivers | 已取得驱动数与已知文件缺失条件；未知 on_disk 单列，单位 loaded_drivers | 请求 drivers 节核对，不能生成不存在的驱动路径筛选 |

进程身份范围损失只在必要反馈中说明，概览始终以本次已取得事实为范围。确认匹配进程的映像分布由节标题说明集合，表内只保留 image_path、processes 两列，不逐行重复同一个集合标签。

- 多标签条件的 matching 不相加成对象总数。
- 每个条件的 eligible 只包括其所需事实可用的对象，unknown 是已观察对象中不能评估者；未知不写成 none_observed。
- 线程身份完整性仍用于内部状态；模块外判断只使用已观察的已知起点，并在 memory 节说明这一边界。不能把 allocations 当线程分母，也不输出固定 unknown 总量或重复的起点计数。
- 按 `thread_outside_module` 标记计数时，单位是包含至少一个该类已观察线程的 allocations，不能与线程数互换。
- 模块范围不完整时，该条件为不能评估，不生成依赖完整排除关系的阳性。

- 概览中的集合组先展示已有明确条件，再交替选频数头部和尾部，重复组只保留一次，并以身份键稳定打平；低频本身不提高恶意程度。
- 实际未展开的完整已知组与成员量用一句范围说明交代；字段未知另计，未知完整组的基数不制造精确值。
- 句柄类型、位数和父目录的孤立频数不默认输出；不能推动核对或范围选择的统计不保留。
- 来源未完整取得时使用 observed，整体总量与总体比例未知，不以 Gap 数量推导覆盖。

- 可执行后续调用用 intent、tool、arguments 三列 TSV，arguments 是完整 JSON。
- intent 为 select_subset 或 evidence_check，前者保留原过滤并加可执行的收紧条件，后者只核对明确身份、不宣称复算整个统计组；最多交付三条。
- 没有有效收紧条件时不强行生成建议。
- 已指定 PID 且实际只请求一个节时，不把相同参数的续窗调用标为 evidence_check；只有原请求含多个不同节、选择其中一节确实减少请求内容时，才生成 PID 加单节的核对入口。
- 重复节名不构成不同请求节。
- 参数改变遵守公共游标契约，是新的查询；不能声称回到旧参数即可找回原取得集合。

- name/image_path/module_path 按已知不匹配优先组合；未知项以独立 unresolved candidates 交付并说明依赖条件，不计确认匹配，status 为 limited。
- 进程树保留父子关系和祖先上下文；同级子树及平铺列表按PID稳定排序，不因可选属性未知提高优先级。

状态显式按请求范围身份、必要的模块/内存/线程/句柄/端点枚举及请求的验签结局确定；辅助磁盘属性与时间未知由对应字段表达。ProcessSignatures.complete 表示实际所需文件检查已完成，不以 Gap 推断。

只请求 drivers/neighbors 时不刷新未使用的进程快照；refresh 仅作用于实际返回进程事实的查询。

详情刷新未取得新成员时可以保留旧观察：原 read_at 不更新，对应领域完整性为 false。module_path 强制重读只能回退旧模块时，旧路径命中也归 unresolved，不作为本次确认命中。

## 实现要点

驱动的身份覆盖、辅助事实未知与缺口边界统一见[已加载驱动](#已加载驱动)。

驱动接口在来源、身份及文件处理边界检查 stop；单次同步 API 返回后响应。停止保留已取得记录和真实未读身份范围，身份枚举或整条身份交付未完成时 identities_complete=false；没有可用来源事实时 data 缺席。驱动事实不跨调用缓存，也不以 Gap 是否为空判断身份覆盖。

## 示例

以下均为合成数据。`process__query` 参数 `{"parent_pid":5432}` 的进程树正文片段如下；省略首窗必要范围、快照时间与公共外层围栏。树关系由 parent_pid/depth 表达：

```text
pid	parent_pid	depth	name	user
5432	5380	0	explorer.exe	HOST\\alice
7712	5432	1	cmd.exe	HOST\\alice
8120	7712	2	powershell.exe	HOST\\alice
8344	8120	3	rundll32.exe	HOST\\alice
```

`process__dump` 参数 `{"pid":8120,"base":268435456,"size":4096}`，成功写出全部请求字节时的完整回执：

````text
# status: ok
```text
field	value
path	dumps/20261127T093000_4200_0_8120_0x10000000_0x1000.bin
bytes_written	4096
```
````

转储路径仅示意本次产物身份，实际名称由[进程数据访问](../data/process.md)生成；部分可读时保持已写出的路径和字节数，并以 `limited` 交代实际未读取范围。

## 范围之外

不做进程信誉判断与恶意判定：注入、镂空与劫持只给命中标记，是否构成攻击由模型结合其它事实判断；不结束或挂起进程，不向回执交付原始内存内容；转储请求只写文件并交付路径与实际写出字节数。
