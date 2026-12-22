# 首轮投影：自启动

## 职责

为调查主任务生成自启动方向首轮候选：持久化位置与加载的驱动。安全配置、共享、SMB 会话与 RDP 连出属于主机基线，见[主机基线固定投影](host_baseline.md)。路径处理、公共判定、预算和渲染使用 [overview 的公共机制](../overview.md)。

- 声明在 `src/tools/projection/autoruns.h`，实现在 `src/tools/projection/autoruns.cpp`。

| 依赖 | 用途 |
|---|---|
| [agent](../../agent.md#首轮装配) | 首轮消费者 |
| [自启动领域](../autoruns.md) | 归一来源与实际载体 |
| [进程领域](../process.md#已加载驱动) | 已加载驱动 |
| [注册表](../../data/registry.md)、[进程](../../data/process.md) | 来源事实 |
| [签名](../../data/signature.md)、[WMI](../../data/wmi.md) | 验签与订阅 |


## 接口

```cpp
// 在本次构建中取得并组织注册表启动点、启动文件夹、服务、任务、WMI 订阅与加载驱动，返回固定子项与候选，尚不选择展示预算。
// 来源与候选按本方向契约交代；正常空候选保留固定子项，停止返回空集合；由主任务一次公共渲染。
std::vector<ProjectionSection> project_autoruns(StopEvents stop = {});
```

公共接口行为见 [overview](../overview.md#首轮接口行为)，下文只定义本方向的来源与输出。

## 子项与顺序

主任务分节标题为 `## Persistence`，由 agent 装配提供。

- 六类自启动来源遍历[自启动领域的显式映射](../autoruns.md#自启动项)，仅 `AutorunCategory::StartupFolder` 归启动文件夹，其余归注册表启动点，不依赖枚举序号。
- 子项按持久化的大类划分，每个类别只出现一次；先执行下述共同签名过滤，再按各类已定义的排序键组织候选。
- 签名规则决定是否保留，保留条目按身份稳定排序，不再按路径、时间、账号或命令特征累计条件。
- 六个子项保留上述展示顺序和各自业务排序，预算选择使用[公共字节软份额与共享回流](../overview.md#预算)，让各有候选子项先获得选择机会；不设置固定展示条数或不可借用的方向／分节额度。

| 顺序 | 子项标题 | 覆盖的类别 | 排序键 |
|---|---|---|---|
| 1 | `### Registry startup points` | `run_key`、`run_once`、`ifeo`、`winlogon`、`com_hijack`，按固定来源根分组；COM 根内按软件目录归组 | 来源根忽略大小写升序，COM 软件目录忽略大小写升序；组内 `location` 升序 |
| 2 | `### Startup folders` | `startup_folder`，按快捷方式所在启动文件夹分组 | 组按目录忽略大小写升序；组内路径升序 |
| 3 | `### Services` | 非驱动类型的服务记录（`collect_services` 中未设置 `SERVICE_DRIVER` 类型位的条目），按配置运行账号、待加载文件所在目录分组 | 组按原始运行账号、目录忽略大小写升序，未知账号或目录单列；组内服务名升序 |
| 4 | `### Scheduled tasks` | 计划任务记录（`collect_scheduled_tasks`），按配置运行主体、任务计划程序文件夹分组 | 组按原始运行主体、任务文件夹忽略大小写升序；组内任务路径升序 |
| 5 | `### WMI subscriptions` | `wmi_subscription` | 预算按原始 filter_name 升序；并列依次按 trigger_condition、consumer_name、consumer_class、typed consumer_fields、binding_path 原始事实升序；展示按 consumer_class 升序，同类恢复原次序 |
| 6 | `### Drivers` | 已加载的内核驱动，按共同签名规则过滤后按磁盘目录分组，补充服务配置之外的实际加载事实 | 组按目录忽略大小写升序，未知目录单列；组内路径升序 |

## 判定规则

- 计划任务先排除已确认仅在 TaskCache 注册表中发现、动作集合为空且动作未完整取得的条目；不读取其关联修改时间、不计入展示候选或预算 folded。按需查询仍交付这些来源事实。
- 注册表启动点、启动文件夹、服务和其余计划任务的签名过滤要求来源配置完整、实际载体集合非空且全部文件签名为 Valid；驱动先排除 dump_dumpfve.sys、dump_dumpstorport.sys、dump_stornvme.sys，再按当前可执行映像签名为 Valid 过滤。
- 确定的脚本文件适用同一规则，宿主签名不能替代脚本、DLL 或其它实际载荷。
- 时间、路径、账号和命令特征不增加过滤或排序条件；真实配置冲突、内联载体、无法完整理解的命令、未知或非 Valid 签名均保留。

- 目标解析使用自启动领域交付的 autorun_targets、service_targets 和 targets_complete，不在本投影重做命令解析。
- 注册表启动点、启动文件夹复用已取得目标签名；服务验证真实待加载文件，已识别 svchost 使用领域层按服务类型定位的 ServiceDll，用户服务实例从模板取得，规则见[自启动载体契约](../autoruns.md#签名与载体)；任务按原始顺序逐动作验证。
- Winlogon 的 Userinit／Shell 按完整目标列表判断，其余任务须动作完整、非空且每个动作实际载体均满足签名过滤条件；范围内的非执行动作、空动作或未取得动作均保留。
- WMI 订阅保留原始绑定及载荷，不推断文件目标或增加统一签名过滤。

签名、时间读取和目录分组使用 overview 的公共路径、显示与未知规则。命令未完整取得时保留来源原文和未知结局，不从已知片段猜测载荷。文件型条目的过滤先于分组和预算，驱动不因文件年龄改变签名规则；当前运行进程不能替代尚未执行的启动配置。

过滤不记采集缺口或预算 folded；固定来源由[主任务提示词](../../agent.md#模型可见文字)介绍，不输出 filtered_signed_entries 诊断计数。完整来源与首轮展示范围分别维护。

#### Services 与 Drivers 的分工

- Services 在解析目标、签名检查、分组、排序和预算计数前，按 SCM 原始 `service_type` 与 SDK 的 `SERVICE_DRIVER` 位掩码排除驱动类型，包含内核、文件系统与识别器驱动；不根据文件扩展名猜测类型。
- Drivers 展示已加载驱动的路径、磁盘状态、加载时间与签名，并遵守本节默认过滤规则。
- Drivers 不展示 dump_dumpfve.sys、dump_dumpstorport.sys、dump_stornvme.sys：从规范化磁盘路径（未知时为原始来源路径）取完整文件名，忽略大小写精确匹配；不把这些转储驱动的虚拟映像名称作为缺失磁盘文件的调查线索。不按 dump_ 前缀泛化，也不改变底层已加载驱动事实。
- 完整驱动服务配置仍通过 `autoruns__query categories=["service"]` 按身份查询。
- **安装时间估算**：注册表启动点、启动文件夹、服务与计划任务统一使用 `installed_at`，取该条目下列已取得修改时间的最早值，不再展示软件名称、发布者或卸载登记中的 InstallDate：
  - 注册表启动点：命令所在注册表键的最后写入时间、实际待加载文件的修改时间。值名允许包含反斜杠，按已知值名去掉后定位所属键。
  - 启动文件夹：启动文件（快捷方式或直接文件）、实际目标文件的修改时间。
  - 服务：`HKLM\SYSTEM\CurrentControlSet\Services\<name>` 键的最后写入时间、实际待加载文件的修改时间。
  - 计划任务：`TaskCache\Tree` 下该任务键、`%SystemRoot%\System32\Tasks` 下任务定义文件、所有可确定的执行动作目标文件的修改时间；不是仅首个动作。同一任务的动作行重复同一个估算值。
  - 这是当前关联对象修改时间的最小值，用作安装时间估算，不是历史最早修改记录或已证实的安装日期。Windows 注册表仅提供键级最后写入时间，不能将其说成单个值的写入时间。时间估算只定点读取这些对象的元数据，不遍历软件目录或注册表树；COM 归组所需的目录证据由公共软件目录解析取得，不参与日期计算。
  - 部分时间未取得时只保留已知最小值，全未取得时写 `-`，不追加逐行 incomplete 或失败说明；各子项统一说明时间来自本次已取得的关联对象。不能完整取得动作时保留来源时间，不猜测缺参命令的载荷时间。签名、文件时间和注册表时间读取失败不改变启动项身份覆盖。
  - 安装时间估算只用于事实展示，不限制候选范围、不改变排序；内部不保存时间是否齐全等排序状态。登记安装位置只用于 COM 软件目录分组。
- **命令原文**：自启动条目的 `command`、服务的 `image_path`（含参数）、任务的全部 `action`、WMI 消费者的命令都按原文完整写出，包括全部参数，不截断；放不下的完整条目按公共预算规则折叠。

## 输出

下列字段表按实际 TSV 列序排列。命令、参数、动作与 WMI 载荷完整交付，说明只在展示时追加，不进入目标解析或签名验证。表头和变化上下文的公共渲染规则见 [overview](../overview.md#标题与边界)。

### 分组与行组织

| 小节 | 从外到内的共享上下文 | 成员与计数 |
|---|---|---|
| Registry startup points | 实际读取的固定注册表根；COM 再按软件目录分组 | 每个注册条目一个成员，不按目录、DLL 或 CLSID 组数计数 |
| Startup folders | 启动文件实际所在目录，公共与各用户目录分别成组 | 每个启动文件一个成员；目录未知时 name 保留完整来源位置 |
| Services | service_targets 首个实际载体的直接父目录 | 每服务一个成员；不按安装根合并子目录，不读取目录内容 |
| Scheduled tasks | 完整任务路径的直接父文件夹，根为 `\` | 同一任务纳入范围的全部动作行构成一个成员，不按动作数计数 |
| WMI subscriptions | consumer_class；类别及适用表头一起交付 | 每个绑定一个成员；同过滤器可绑定多个消费者 |
| Drivers | 规范化磁盘路径的直接父目录 | 每个已加载驱动一个成员，不因同目录合并 |

- 位置上下文只输出值，不加 registry_root、directory、task_folder 标签或占位列；相邻组只输出变化层级，不重新拼接公共前缀。注册表根保留 HKLM/HKU 与原始 SID，不按账号显示名合并。
- COM 软件目录共用[安装目录匹配与推定](../overview.md#软件目录推定)：最长有效登记根 → 现有常见路径推定根 → 公共布局证据推定根 → 实际载体直接父目录。一次投影复用一个调用内解析实例，不在自启动投影维护框架规则或跨任务目录缓存；保留厂商级合并，结构命中不证明安装登记或可信，不改变候选范围、逐条命令、签名及原排序规则。
- 无法形成绝对目录、未展开变量或路径缺少文件名时归 `unknown`，不据此认定同属一个软件。目录计算和比较使用公共路径规则。

### Registry startup points / Startup folders

两节使用同一成员列序；name 的身份规则按来源区分。

| 字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| name | Run／RunOnce／Winlogon 为值名；IFEO 为映像子键名；COM 为 CLSID；Startup folders 为组内文件名 | 默认值名显示 `(Default)`；启动目录未知时保留完整位置 |
| command | 自启动领域交付的完整命令及参数 | 未完整取得在该值后注明；不得将已知目标当作完整无参命令 |
| signature | 实际载体的签名显示，使用下方[共同字段语义](#共同字段语义) | 不借宿主签名代替脚本或 DLL |
| running_pid | 实际载体关联到的运行 PID，去重后数值升序、逗号连接 | 未取得写 `-`；不证明该启动项启动了此进程 |
| installed_at | 本次已取得关联修改时间的最小值 | 估算来源与缺席规则见[共同字段语义](#共同字段语义) |

根与 name 可还原来源：Run／RunOnce／Winlogon 为根下值；IFEO 为 `<根>\<name>\Debugger`；COM 为 `<根>\<name>\InprocServer32\(Default)`。固定位置规则在节说明中交代，不逐行重复 category、server_key 或 value_name。

### Services

最外层上下文为配置运行账号，SID 按公共规则换名，其下为实际载体目录；账号未知写 `unknown`，不参与筛选或优先级。

| 字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| name | SCM／注册表取得的服务名 | 保留可定位身份 |
| service_type | SCM 原始类型的可读名称；本节已排除 SERVICE_DRIVER 类型位 | 不按文件后缀推断服务类型 |
| start_type | 来源启动类型的可读名称 | 未取得写 `-` |
| image_path | 配置中的完整命令及参数 | SCM／注册表冲突在该值后用 () 注明，不设独立冲突列 |
| actual_targets | 领域解析得到的实际载体路径，以 ` \| ` 连接；svchost 可指向 ServiceDll | 无目标写 `unresolved`；内联／远程脚本照实说明，不猜测 EXE |
| signature | actual_targets 的逐载体验签显示 | 见[共同字段语义](#共同字段语义) |
| state | 当前服务运行状态：`running`／`stopped` | 不证明当前配置导致过执行 |
| installed_at | 本次关联修改时间的最小值 | 见[共同字段语义](#共同字段语义) |

image_path 保留配置原文，actual_targets 交代实际载荷；服务签名验证和分组使用后者。

### Scheduled tasks

最外层上下文为配置运行主体 `run_as`，来源见[自启动领域](../autoruns.md#服务与计划任务)，其下为任务文件夹；主体 SID 按公共规则换名，仅输出已取得的主体与可拆分的任务文件夹，缺失的上下文层直接省略。纳入展示的任务每个已取得动作按原始顺序一行，不输出动作序号；无动作或动作未取得时仍保留一行。组头与 name 可还原完整任务路径；无法划分文件夹时 name 保留完整任务路径。

| 字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| name | 组内任务名 | 证实仅在 Task Scheduler 或 TaskCache 发现时就地括号说明；另一来源清单不完整时不宣称独有 |
| action | exec 为完整命令；com_handler 保留类型、ClassId 与 Data；其它动作保留真实类型及已知内容 | 区分无动作与动作未取得；动作未读全在该值后注明，不猜测非 exec 的文件目标 |
| signature | 本行动作实际载体的签名 | 非执行动作或无动作写 `-`；其它规则见[共同字段语义](#共同字段语义) |
| installed_at | 整个任务关联修改时间的最小值，同任务各动作行相同 | 包括全部可确定执行动作目标的时间，不只首个动作 |

### WMI subscriptions

各类仅交付适用列，不保留其它类别的恒空载荷列。以下表格按各类实际列序逐项定义；共同字段在本节只定义一次。

| 共同字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| filter_name | 绑定引用的过滤器名称 | 保留已知身份，不因引用不完整丢弃整条绑定 |
| trigger_condition | 订阅的事件触发条件 | 未取得不解释为无触发条件 |
| consumer_name | 绑定引用的消费者名称 | 保留已知身份 |
| binding_path | 原始绑定位置，位于各类最后一列 | 其它或未取得消费者类别时附载荷限制；绑定位置缺席时直接写限制说明，其余情况缺席写 `-` |

CommandLineEventConsumer 列序为 `filter_name trigger_condition consumer_name executable_path command_line_template working_directory binding_path`。

| 适用字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| executable_path | ExecutablePath，配置的可执行目标 | 保留来源原值，不从模板猜测 |
| command_line_template | CommandLineTemplate，完整命令模板与参数 | 不截断、不执行 |
| working_directory | WorkingDirectory，配置工作目录 | 已知空值与未取得分开表达 |

ActiveScriptEventConsumer 列序为 `filter_name trigger_condition consumer_name scripting_engine script_text script_file_name binding_path`。

| 适用字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| scripting_engine | ScriptingEngine，脚本引擎 | 不从正文猜测 |
| script_text | ScriptText，完整内联脚本 | 已知空值不等于未读取 |
| script_file_name | ScriptFileName，配置脚本文件名 | 不把空值解释为确认没有载荷 |

其它或未取得类别保留已知类别值和 `filter_name trigger_condition consumer_name binding_path`，必要载荷限制随 binding_path 交代。关键载荷属性有值但异常时就地 () 附注；只有未取得、null 或类型异常说明时直接写短文本，已知空值用 `-`。不输出 consumer_class 成员列或 field_states 正常状态清单。

类别表头由现有 group 随该类首个实际展示成员交付，section.header 不强制宽表，不新增渲染模式。rows 按[子项表](#子项与顺序)的原始事实排序参与预算，display_order 只恢复类别连续及类内原次序，不为已删除宽表维护状态文本。

identities_complete 表示绑定身份枚举与整记录交付完整；properties_complete 表示所需过滤器／消费者引用及属性完整。各类损失在节说明中交代一次；空 records 且身份不完整不交付确认零匹配，可选无关属性失败不升级为绑定范围损失。

### Drivers

| 字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| disk_path | 已加载驱动的磁盘路径，在已知目录内显示相对文件名 | 不能转换时归 unknown，使用完整 source_path 并注明未转为磁盘路径；文件确认不存在或状态未取得时附对应说明 |
| loaded_at | 冻结截止前 Sysmon 6 保留历史中最新匹配时间，无时间下界 | 未取得写 `-`，不等于从未加载，不增加来源缺口；节前说明 Sysmon 用于响应期间的处置残留与复发核查，默认不具备响应前历史 |
| signature | 当前磁盘文件签名 | 文件确认不存在写 `-`，不重复验签错误；验证未取得写 `Unchecked`；Invalid 与 Unchecked 的非空既有原因以括号附后 |

### 共同字段语义

| 字段 | 规则 |
|---|---|
| signature（启动项、服务、任务） | 实际脚本文件显示自身签名；内联／远程脚本写 `not applicable (inline or remote script)`，未知写 `Unchecked`。多个载体逐项带路径，以 `; ` 连接；原因遵守[自启动共用展示契约](../autoruns.md#工具)。不适用不构成采集失败 |
| installed_at | 来源与估算边界见[安装时间估算](#services-与-drivers-的分工)：部分未知仍交付已知最小值，全未知写 `-`，不增加逐条 incomplete 或时间完整性状态，不升级为启动项来源未取得 |

完整性、来源差异与文件状态只在所属事实旁必要注释，不设 command_complete、actions_complete、only_in 或 action_index 列。底层完整性仍用于阻止缺参命令推断和错误的有效签名过滤，不从显示注释反向恢复状态。

## 预算与折叠

- 六个子项遵守[公共机制](../overview.md#预算)，按默认过滤规则确定候选后，保留各节组序与组内排序；全部属于初始候选，先按方向及子项的字节软份额选材，再使用共享余量，不要求先穷尽前节才尝试后节。
- 大组可以只展开部分完整成员；预算未展示数量在内容开头简注，不另列 folded 行或工具提示。
- 已取得多少就显示多少；部分失败在相关事实旁简注，整来源失败在节开头简注。
- 空节中的“条件”包含类别与默认过滤，不是排序条件。
- 驱动子项在正文前说明加载时间的事件来源与回溯窗口。

## 实现要点

来源限制只交代启动项或范围未取得；签名与安装时间未知不升级为整节覆盖失败。快捷方式参数未取得时在已知 command 后追加括号说明，不把已知目标说成完整无参命令，也不据其执行有效签名默认过滤。

- 身份范围使用 AutorunCollection、ServiceCollection、ScheduledTaskCollection、DriverCollection 的 identities_complete；只有真实枚举、身份取得或集合截断影响此字段。
- 属性、签名、磁盘状态与加载时间未知不改变集合覆盖。

预算选择按各子项内保留候选的对象身份稳定顺序进行，选中后按各节上下文分组展示；服务与任务以运行账号为最外层，其下为目录或任务文件夹；分组不改变签名判定，也不增加目录、时间或账号条件。

SCM／注册表对照使用同一配置层的 Type；已证实的 REG_EXPAND_SZ 展开等价保留原文对照，不当作冲突或阻止过滤。StartupFolder 包含快捷方式和直接文件。

载体未解析或辅助事实未取得仅使其不能按已确认的有效签名排除，不为此增加排序条件或重复警告。运行账号按来源事实展示，不参与条件计数。安装时间缺席不生成逐项诊断，已知时间仍保留其原有估算语义。

## 完整投影示例

以下为合成数据，按实际顺序覆盖本方向全部 6 个固定小节、各成员表头与共享上下文；不是实机采集结果。共同 Host baseline 和 Task 属于[首轮装配](../../agent.md#首轮装配)，不在方向正文中重复。时间均为受调查主机本地时间。

````markdown
## Persistence

### Registry startup points

4 entries, all shown.

installed_at is the earliest obtained modification time among related source files, registry keys and actual target files. Registry times belong to keys, not individual values. This estimates installation from current metadata; it is not a recorded installation date. - means no related time was obtained. It does not affect selection or ordering.

Group lines show the registry root; COM adds the shared software directory. Run, RunOnce and Winlogon names are value names. IFEO names are image subkeys with Debugger; COM names are CLSIDs with InprocServer32 default value. running_pid does not prove this entry launched that process.

```text
HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run
name	command	signature	running_pid	installed_at
ExampleAgent	C:\\Users\\Analyst\\Downloads\\helper.exe --background	Unsigned	4120	2026-10-01T08:00:00
ExampleWorker	C:\\Users\\Public\\worker.exe --start	Unchecked (2 (The system cannot find the file specified.))	-	-

HKLM\\SOFTWARE\\Classes\\CLSID
C:\\Program Files\\ExampleA
{11111111-1111-4111-8111-111111111111}	C:\\Program Files\\ExampleA\\plugin.dll	Unsigned	-	2025-06-01T08:00:00

C:\\Program Files\\ExampleB
{22222222-2222-4222-8222-222222222222}	C:\\Program Files\\ExampleB\\plugin.dll	Unchecked	-	-
```

### Startup folders

1 entry, all shown.

Group lines show the shared startup-folder directory. Commands retain full known targets and arguments; missing shortcut arguments are not assumed empty.

```text
C:\\Users\\Analyst\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup
name	command	signature	running_pid	installed_at
Example.lnk	C:\\Users\\Analyst\\Downloads\\helper.exe --startup --profile Analyst	Unsigned	4120	2026-10-01T08:00:00
```

### Services

最外层上下文为配置运行账号，SID 按公共规则换名，其下为实际载体目录；账号未知写 `unknown`，不参与筛选或优先级。

2 entries, all shown.

image_path preserves configuration; actual_targets can identify a ServiceDll instead. A running service does not prove its current configuration caused execution.

```text
LocalSystem
C:\\Program Files\\Example
name	service_type	start_type	image_path	actual_targets	signature	state	installed_at
ExampleUpdater	win32_own_process	demand	"C:\\Program Files\\Example\\updater.exe" --service (SCM/registry differ)	C:\\Program Files\\Example\\updater.exe	Unchecked	stopped	-

C:\\Users\\Public
ExampleSvc	win32_share_process	auto	C:\\Windows\\System32\\svchost.exe -k ExampleGroup	C:\\Users\\Public\\service.dll	Unsigned	running	2026-10-01T08:00:00
```

### Scheduled tasks

1 entry, all shown.

Actions appear in their original order. Each task and all its actions form one display candidate.

```text
IR-DEMO\\Analyst
\\Example\\
name	action	signature	installed_at
Inventory	C:\\Users\\Analyst\\Downloads\\helper.exe --collect --output C:\\Users\\Public\\inventory.txt	Unsigned	2026-10-01T08:00:00
Inventory	com_handler: ClassId={33333333-3333-4333-8333-333333333333}; Data=inventory	-	2026-10-01T08:00:00
```

### WMI subscriptions

3 entries, all shown.

A binding does not prove it fired. Each consumer class has only its applicable payload columns; known empty fields differ from unread, null or unsupported values.

Some WMI filter or consumer properties could not be read.

```text
not obtained
filter_name	trigger_condition	consumer_name	binding_path
UnknownClassFilter	SELECT * FROM Win32_ProcessStartTrace	UnknownClassConsumer	__FilterToConsumerBinding.Consumer="__EventConsumer.Name=\\"UnknownClassConsumer\\"",Filter="__EventFilter.Name=\\"UnknownClassFilter\\"" (consumer class and payload not obtained)

ActiveScriptEventConsumer
filter_name	trigger_condition	consumer_name	scripting_engine	script_text	script_file_name	binding_path
ExampleScriptFilter	SELECT * FROM __InstanceCreationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_Process'	ExampleScriptConsumer	VBScript	WScript.Echo "inventory"	-	__FilterToConsumerBinding.Consumer="ActiveScriptEventConsumer.Name=\\"ExampleScriptConsumer\\"",Filter="__EventFilter.Name=\\"ExampleScriptFilter\\""

CommandLineEventConsumer
filter_name	trigger_condition	consumer_name	executable_path	command_line_template	working_directory	binding_path
ExampleFilter	SELECT * FROM __InstanceCreationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_Process'	ExampleConsumer	C:\\Users\\Analyst\\Downloads\\helper.exe	"C:\\Users\\Analyst\\Downloads\\helper.exe" --watch	not obtained	__FilterToConsumerBinding.Consumer="CommandLineEventConsumer.Name=\\"ExampleConsumer\\"",Filter="__EventFilter.Name=\\"ExampleFilter\\""
```

### Drivers

1 entry, all shown.

disk_path is relative to the shared directory. Unresolved paths remain under unknown with a parenthetical explanation. loaded_at is the latest matching Sysmon event 6 in retained history, not an installation time; - means no matching load time was obtained and does not mean the driver was never loaded. Sysmon is used to check for residual activity and recurrence during this response; history before the response is not assumed.

```text
C:\\Users\\Public
disk_path	loaded_at	signature
example.sys	2026-11-29T09:10:00	Unsigned
```
````

六节分别按注册条目、启动文件、服务、完整任务、WMI 绑定和已加载驱动计数。任务的两行动作仍为 1 个成员；WMI 两个已知类别及未知类别各用适用表头，working_directory 未取得直接在所属字段说明。

## 范围之外

不判断条目是否恶意、不判定可信发布者、不修改任何配置、不枚举整棵注册表树；候选范围限于上述自启动来源与已加载驱动，不扩展到主机基线配置。
