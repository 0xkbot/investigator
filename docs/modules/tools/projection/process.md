# 首轮投影：进程

## 职责

- 为调查主任务生成进程方向首轮候选：按软件目录归组、经过降噪筛选的运行进程名和命令行前 256 个字符（附组内近似安装时间）、受保护系统进程名单、按小时的历史执行活动分布、带进程映像的网络端点与独立邻居缓存表。
- 路径处理、公共判定、预算和渲染使用 [overview 的公共机制](../overview.md)。

- 声明在 `src/tools/projection/process.h`，实现在 `src/tools/projection/process.cpp`。
- 读者是 [agent](../../agent.md#首轮装配)；依赖[进程](../../data/process.md)、[签名](../../data/signature.md)、[命令领域](../command.md)与[主机基线的本机 DNS](host_baseline.md)与[进程工具的共享模块检查和端点分组](../process.md#工具)。

## 接口

```cpp
// 在本次构建中取得并组织进程、执行活动、映像、网络端点与邻居缓存，返回固定子项与候选，尚不选择展示预算。
// 来源与候选按本方向契约交代；正常空候选保留固定子项，停止返回空集合；由主任务一次公共渲染。
std::vector<ProjectionSection> project_processes(StopEvents stop = {});
```

公共接口行为与设计要求见 [overview](../overview.md#首轮投影设计规范)，下文只定义本方向的来源、确定性检查与输出。

## 子项与顺序

主任务分节标题为 `## Processes`，由 agent 装配提供。

| 顺序 | 子项标题 | 内容 | 排序键 |
|---|---|---|---|
| 1 | `### Running processes` | 排除固定系统进程及无 flags 且主映像签名为 Valid 的进程，其余按软件目录合并，组头给近似安装时间，每个进程平铺名称、命令行前 256 个字符与线索；不展示父子树 | 组按近似安装时间倒序（未知最后）、进程数降序、目录升序；组内 PID 升序；预算选择按 flags 数、创建时间倒序和 PID 升序 |
| 2 | `### Protected system processes (detailed collection skipped)` | Windows 目录内，经保护级别或 IsSecureProcess 确认且已跳过明细读取的进程 | PID 升序；每个 PID 一条，表头为 name、pid、image_path |
| 3 | `### Execution activity distribution` | 按来源和账号分别统计 4688 与 4104，使用公共频率模型选取调查区间，附代表小时样本与来源定位 | 预算使用公共跨序列轮转；展示按原始账号升序、来源固定序、代表小时倒序 |
| 4 | `### Network endpoints` | 对外端点与监听端点，带 PID 及进程完整映像路径 | 连接、监听固定序；各组内按 PID 数值升序，同 PID 按协议、本地 IP、原始远端 IP、片段文本升序 |
| 5 | `### Network neighbors` | 独立的邻居缓存表，不带进程字段 | 地址升序，MAC 与状态用于并列排序 |

## 运行进程平铺与归组

- Running processes 不展示 PID 0（System Idle Process）、PID 4（System）、映像名为 Secure System 或 Registry 的进程；名称按完整字符串忽略大小写匹配。其余进程按主映像签名和已取得事实支持的 flags 筛选，排除 flags 为 `-` 且主映像签名恰为 `Valid` 的进程。
- 线索标记或非 Valid 签名保留候选；模块检查未完成不单独保留候选、不提高优先级，也不增加逐进程完整性列或汇总计数。
- 已确认的受保护系统进程由数据层 protected_system_process 事实决定，不进入普通运行成员或网络端点；单列在紧随其后的 Protected system processes 节。名称或读取失败不构成保护类别确认。
- 内部地址范围完整性仍用于决定某个阳性标记是否有足够事实依据。
- 安装登记仅用于软件目录合并，不参与候选筛选。
- 固定系统进程排除同时用于 Running processes 和 Network endpoints；Valid 且无 flags 的降噪仅影响 Running processes，不改变进程快照、process__query 的完整查询范围或执行活动统计。

- 保留进程逐个交付名称和命令行前 256 个字符，不构造父子树；首轮按公共整体预算展开完整的逐进程记录，未展示成员、被过滤进程及完整命令行通过 process__query 获取，`flat=true` 可读全表。
- 公共 entries/shown/folded 只计过滤后的候选与预算取舍，合并为内容开头的简注；不重复交付 candidates、目录数、未知路径计数或过滤诊断数。固定来源由[主任务提示词](../../agent.md#模型可见文字)介绍，实际来源损失在节内交代。
- 分组和近似日期按保留候选计算，全被过滤的目录不产生空组；未知路径由实际记录表达。
- 同一映像的多个保留运行实例分别列出，PID 供后续定点查询，父 PID 由进程工具交付，不在正文生成层级。
- 复用本次安装软件采集；保留进程的可定位绝对映像路径通过 query_file_entry 按路径读取一次文件创建时间，用于组内近似日期。
- 近似日期只读取保留映像自身的创建时间；软件目录归组可按[公共软件目录推定](../overview.md#软件目录推定)定点检查必要标志文件及有界浅枚举，不将其它文件加入进程候选或日期计算。

映像优先按[公共安装目录匹配](../overview.md#安装目录关联)关联已登记的 install_location，不限标准安装位置；同一安装根下的主程序、bin、子组件目录合并，路径处理和最长根选择使用公共契约；同一安装根的多条软件登记不重复计进程。

未匹配到登记安装根时，与文件及自启动投影共用[软件目录推定](../overview.md#软件目录推定)：先保留常见路径结构和厂商级合并，再按公共契约核实非标准位置的软件布局。本次运行成员归组复用一个调用内解析实例及其必要目录事实，不共享跨任务缓存。结构推定不证明登记安装或可信，不新增进程筛选或优先级条件；取不到软件根时按映像实际父目录归组。路径缺失或无法形成绝对父目录的进程单列，组头为 `Process information could not be obtained for the following processes.`，不追加未知日期，不计入已知目录数。这只说明信息未取得；已确认受保护而主动跳过的采集由独立 Protected system processes 小节表达。进程工具保留完整映像路径，公共归组只读取推定所需目录证据，不扩大进程或文件候选范围。

- 目录上下文直接输出共同目录与括号近似安装日期这一单值行，不加 directory 字段名或 field/value 子表。
- 日期取组内运行映像文件 created 的最小已知值；全部未知时标 unknown。
- created 是文件创建时间，不是进程创建时间、修改时间、目录时间或软件登记 InstallDate。
- 日期用主机本地 YYYY-MM-DD 并加 ~ 表示近似；只反映已取得的运行映像事实，复制、恢复或后续更换均可能影响它，不代表确认的安装日期或软件可信。
- 不再单列软件名、版本、归组依据、映像数、时间覆盖数、近似时间字段或最早映像。

- 完整进程身份、命令行与所请求的详情通过 process__query 按 PID、映像或树范围获取并正常分页。
- 首轮不生成分组原始归档或完整候选文件。
- 近似日期可通过映像路径的文件工具复核；工具再次读取时现场可能已变化。

## 执行活动的统计输入与样本

- Execution activity distribution 使用 [overview 的公共频率统计](../overview.md#频率异常统计)，每个来源、原始账号 SID 为一个独立序列。
- 读取两个来源前冻结 until，不设时间下界或回溯天数；扫描各通道全部保留历史，仅 time < until 的记录参加统计。
- 4688 计进程创建记录，包括来源本来未记录命令行的记录；4104 计 ScriptBlockId 重组块，不计分片，时间取本次重组最后一个已取得分片的日志时间。
- 两种单位不相加成执行次数，PSReadLine 不参与。

- 通过 collect_command_activity 取得小时计数与有限样本，4104 先按完整标准参考识别结果去库。
- 去库后为零的已观察小时仍进入公共日历。
- 来源 first_seen 取 query_event_channel 的通道最早保留时刻，扫描遇到更早有效时间时前移；起点未知时保持缺席，不能用类型或账号首次命中替代。
- 通道起点未知，或身份枚举、整记录交付、块重组、正文工作内存、库参考不完整时，frequency_complete 为假；保留公共规则选择的最强无基准观察。
- 4688 本来未记录命令行不影响创建计数资格。

- 每个已知账号只与自身同来源历史比较；未知账号的记录按来源和小时汇总观察量，显示 unknown，不将其当成同一身份训练模型。
- 窗口、完整小时、非规则日、零基准、留块拟合、候选合并与排序全部使用公共契约，不再增加本方向的条数、倍率或关键词阈值。
- 未知账号、来源不完整、首尾小时和历史不足等限制在来源或统计说明中交代，不增加逐小时状态列。

每个有基准偏离区间只为代表小时展开 [命令领域聚合](../command.md#命令事件首轮聚合)交付的有限活动样本；无基准观察保留时间范围和数量，不冒充异常。样本的选择、预览长度与 UTF-8 边界使用命令领域聚合契约，不宣称覆盖整段区间。
- 同一完整4104活动指纹只有在相同预算单元内已交付正文，或其正文确已展示时才可用真实 ScriptBlockId 作重复内容引用；不得依赖预算可能折叠的首次候选。当前小时归属、活动数量及来源定位信息仍保留。
- 指纹由聚合层根据完整正文、来源、账号和上下文生成，不按预览或长度判等；不完整块、未知账号不据此合并。
- 去重后仍须让实际展示的异常带有所需预览；不能只留下指向未展示正文的引用，把已取得内容交回模型手动获取。

样本用于决定需要进一步核实的脚本、命令和相关进程／文件，不判定脚本本身异常，也不限制查询其它时段。小时数量与预期使用代表小时口径，区间边界单独给出，具体字段见下文。

## 判定规则

#### 进程内容

- 每个成员作为独立 ProjectionRow 写 `name pid bitness signature command_line flags` TSV。flags 沿用原有简短标记，含义与边界由节内简短注释说明；不逐项展开模块、内存分配、映射路径或线程地址。命令行按 Unicode 字符边界最多取原始前 256 个字符，再按公共 TSV 规则转义。
- 完整命令行通过 process__query 获取；无父子缩进。
- 同软件的不同映像及同映像的多个 PID 分别保留。
- group 只保存共同目录及其括号近似日期；header 保存一份成员表头。
- 成员不再单列完整映像路径，不重复已在组头交代的目录。
- 组头与成员在同一事实围栏内；计数按进程，公共展示数量在内容开头简注交代。
- 普通运行成员已取得的进程映像路径均验证当前磁盘文件；签名状态使用 overview 的公共显示与未知规则。

#### 线索标记

- 与主映像签名共同决定首轮候选保留，并推动后续核查。筛选、优先级和展示沿用原始标记；解释只作简短注释，不展开底层明细。

| flags | 来源／阳性条件 |
|---|---|
| command_feature | kCommandFeatures |
| unsigned | 主映像签名状态为 Unsigned／Invalid |
| thread_outside_module | module_ranges_complete=true，已知非零线程起点在全部模块范围之外 |
| 零起点 | 未知，不生成模块外阳性 |

- 缺口和标记与实际来源共同解释，不从单个标记推断恶意。

#### 线程异常是进程属性

- thread_outside_module 仅简短说明用户态线程入口位于已知模块范围外；首轮不枚举内存分配、映射路径及线程地址。

#### 模块线索提前检查

- 复用[进程工具的共享检查](../process.md#工具)，将 `module_file_missing`、`image_mismatch`、`unsigned_module`、`unsigned_sideload` 汇入所属进程的 flags；每种标记在每个进程只出现一次，以简短注释解释含义，不展开模块清单。
- 主映像 signature 列保持原义。
- 首轮现场说明 unsigned_sideload 只是同目录混合签名线索，不确认侧加载技术。
- 共享检查复用已采集的模块文件状态、内存及磁盘 PE 时间戳，模块签名取本次验证结果；侧加载的范围、判定与未知处理均遵守工具契约。
- 未知签名保持 Unchecked，不额外输出检查失败计数；Windows 内模块按共享检查契约跳过。
- 模块线索的必要依据是对命中含义的简短注释，不在 flags 后罗列模块路径、逐模块签名或 PE 时间戳明细。
- 模块线索与其它 flags 一起参与运行进程保留，不参与主 EXE 的 unsigned 判定。

#### 可执行文件线索

- 主映像签名状态为 `Unsigned`、`Invalid` 时记 `unsigned`，不要求先命中命令或线程条件；`Unchecked` 不产生签名阳性标记。
- **安装目录合并**：已登记的 `install_location` 仅供 Running processes 匹配共同软件目录；不生成 `installed_app`，不提供进程保留或降权依据；组内仍按 PID 升序。

#### 对外端点

- `state` 不是 `LISTEN`，且远端地址不是回环或私有地址（用 `is_private_or_loopback` 判定，IPv4-mapped IPv6 按 IPv4 处理）。
- 本地或远端任一地址为回环时不纳入本节，包括 `127.0.0.0/8`、`::1` 及 IPv4-mapped IPv6 回环地址。
- 非回环监听端点单独列出，监听范围直接由 `local_address` 表达，不再输出 binding。

#### 连接数与合并展示

- 排除 protected_system_process 为真的进程，以及 PID 0、PID 4、映像名为 Secure System 或 Registry 的进程及其端点，复用 Running processes 的同一身份判断；名称完整匹配、忽略大小写。

- 先用[进程工具共享分组](../process.md#工具)合并相同远端与状态下的本地端口，再在首轮投影内按类型（connection/listener）、PID、协议与本地 IP 合并成一行。
- 不同远端地址、端口或状态保留为 connections 单元格中的独立片段，不跨 PID、本地 IP 或协议合并。
- 记录计数与预算折叠计数按原始端点数求和；回环端点在投影计数与预算选择前排除；先按类型（connection、listener 固定序）、PID 数值、协议、本地 IP、原始远端 IP、片段文本升序排序，再合并展示，合并行优先级取其最先出现成员。
- 每行作为一个预算取舍单元。

#### 远端名称展示

- 读取本机 DNS 缓存，以 A/AAAA 地址与远端 IP 匹配；IPv6 的等价写法及 IPv4-mapped IPv6 按地址值匹配。
- 匹配到时在 `connections` 的远端地址位置展示缓存名称，多名称去重后按原文排序并以空格连接；没有匹配或缓存读取失败时直接保留原 IP，不输出逐地址失败或修复提示，不发起外部 DNS 查询。
- 名称只表示缓存关联，不证明连接实际使用了该域名；端点筛选、合并、计数和排序仍使用原始 IP，不因名称相同而合并不同地址。
- **邻居缓存**：只展示 `state` 为 `reachable` 或 `stale` 且地址非回环的条目，在 Network neighbors 中单独成表；其来源取得状态与缺口不影响 Network endpoints。

## 输出

下列字段表按实际 TSV 列序排列；分组上下文不占成员列。时间、签名与单元格注释遵守[公共编码规则](../overview.md#时间签名与文本编码)。

### Running processes

上下文为共同软件目录及括号近似日期，生成规则见[运行进程平铺与归组](#运行进程平铺与归组)。每个 PID 一行，不输出父子树。

| 字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| name | ProcessRecord.name，运行进程名称 | 未取得写 `<unreadable>` |
| pid | 快照中的进程 ID，关联其它小节的同一进程 | 保留原始数值 |
| bitness | ProcessRecord.bitness，进程位数 | 未知写 `unknown` |
| signature | 当前主映像磁盘文件的签名状态 | 未取得写 `Unchecked`；不表示模块或内存的签名 |
| command_line | 原始命令行的前 256 个 Unicode 字符 | 未取得写 `<unreadable>`；预览不表示完整命令 |
| flags | 已取得事实支持的[线索标记](#线索标记)，逗号连接 | 无标记写 `-`；命中含义由节说明简注，不展开底层明细 |

### Protected system processes (detailed collection skipped)

仅交付数据层已确认的受保护系统进程；节名统一说明受保护系统进程的明细已按策略跳过，note 不重复说明，成员不附逐条保护或失败注释。

| 字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| name | 系统枚举进程名 | 未取得写 `<unreadable>` |
| pid | 原始进程 ID | 每 PID 一个预算成员 |
| image_path | 已确认位于本机 Windows 目录的完整映像路径 | 必须已取得，否则不进入本节 |

### Execution activity distribution

上下文依次为账号显示名和来源（4688、4104）；未知账号写 `unknown`，不将其当作同一身份建模。每个区间的样本紧随统计，二者共同预算取舍。

统计列序为 `interval_start interval_end hour_start records expected_records`，逐字段语义见[公共频率输出字段](../overview.md#频率输出字段)。本节 records 的单位分别为 4688 创建记录、4104 重组块，不跨来源相加。样本列如下：

| 字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| records | 该样本代表的来源活动数量，沿用命令领域聚合口径 | 不代表整个区间的记录数，不额外计入 entries |
| evidence | 4688 的 `record_id:<记录号>`；4104 的 `script_block_id:<块号>`，块号缺席时回退来源记录号 | 定位信息缺席写 `-`；不是生成的表间编号 |
| preview | 命令领域交付的命令或脚本预览 | 按需附 `[image path only]`、`[text incomplete]`、`[partial script]`；不当作全文 |

观察截止时刻与各来源实际保留起点在来源说明中交代；起点未知或频率输入不完整时说明实际限制。正常 obtained/frequency_complete 布尔及 filtered_library_blocks 诊断数不进入材料。库过滤技术诊断留系统日志；未取得与已取得但无法建立基准分别表述。

区间与其样本使用同一 ProjectionRow 的 text/details，不在节末另汇总样本。不生成 id、hour_id、query 或工具调用模板。entries/shown/folded 按来源／账号的调查区间或无基准观察小时计算，样本不额外增加候选计数。

### Network endpoints

上下文按 `connection`、`listener` 顺序直接输出类型值，不加 endpoint_kind 标签，不逐行重复 type。空组不输出组头。每个合并行共同取舍，计数为其代表的原始端点数，组头不计 entries/shown。

| 字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| pid | 端点所属进程 ID | 保留原始数值 |
| image_path | 所属进程的完整映像路径 | 未取得写 `-`，不影响已取得端点交付 |
| protocol | 来源端点协议 | 同一行只合并同协议端点 |
| local_address | 本地 IP，不含端口 | 监听范围由该值表达，不另设 binding |
| connections | 同类型、PID、协议、本地 IP 下合并的端口／远端／状态片段 | 格式见下表；缓存名称仅表示本机 DNS 关联 |

| connections 片段 | 格式／示例 |
|---|---|
| 连接 | `local_ports -> remote_address:remote_port(state)` |
| 多片段 | 逗号连接，如 `51001,51002 -> example.com:443(ESTABLISHED),51003 -> 198.51.100.2:80(SYN_SENT)` |
| 未匹配域名 IPv6 | 方括号，如 `51004 -> [2001:db8::1]:443(ESTABLISHED)` |

- 同一合并行内完全相同的监听片段只展示一次，entries/shown 和预算折叠计数仍累加其代表的全部原始端点。
- 监听片段仅显示 `local_ports`，例如 `80,443`，监听类型由 listener 组头表达，不重复显示 LISTEN，也不显示箭头与远端占位。
- 连接列表先按原文拼接，再作为一个 TSV 单元格转义，不在单元格中插入真实制表符。
- 连接及监听的记录计数为合并行所代表的原始端点数之和，邻居每项计一条，筛选规则不变。

### Network neighbors

独立邻居缓存表，不带进程字段或端点占位列，每项计一条；来源覆盖及预算计数与 Network endpoints 分开。

| 字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| address | 邻居缓存中的非回环 IP | 不表示所属进程或实际通信 |
| mac | 缓存中的链路层地址 | 未取得写 `-` |
| state | 邻居缓存状态 | 仅保留 `reachable`、`stale` |

## 预算与折叠

- 预算与跨节去重遵守[公共机制](../overview.md#预算)。
- 五节与其它三方向共用一个整体字节硬上限；公共渲染先按方向及子项分配字节软份额，再共享余量，展示节序不让 Running processes 耗尽执行活动和网络子项的初始份额。运行进程以成员为取舍单位，不设全量豁免。
- Network endpoints 节仍保留 PID。
- 折叠数量合并到内容开头的简注，不附补查命令；实际来源和必要定位信息随已展示事实保留。

## 实现要点

- 本投影的进程查询明确请求模块、线程和端点；线程请求仅复制已有快照，不枚举内存区域。基本信息、线程与端点来自同次选择的快照；线程线索使用已取得的用户态入口和模块范围。
- 逐进程的基本信息与模块失败不自动展开，也不传给无关端点；详细故障写系统日志。
- 安装登记和映像日期未知按事实表达，不升级为来源覆盖损失。
- 进程或共享网络集合未取得时说明相应来源边界。
- 执行活动分布按实际频率输入完整性独立判定基准，完整来源信息通过对应工具获取。

- 来源边界按所求事实表达：小时频率使用 CommandSourceActivity.frequency_complete，不因4688未记录命令行或可选事件版本未知禁用创建计数。
- 进程模块/命令/账号的属性未知不逐PID展开错误，不传给无关网络端点。
- 主任务提示词解释标记表示取得的阳性事实；未知位数、路径与日期仍用空值表达。
- 整源未取得、统计输入不完整及查询范围损失另作局部说明。

4688／4104 的首轮流式读取、去库和小时聚合由命令领域的 collect_command_activity 完成，本投影按前述来源与账号组织统计序列，不另行重组或截断原始来源。

- Running processes先按已取得阳性flags条数降序、创建时间倒序、PID升序参与预算；选中后按软件目录及原PID顺序展示。
- 目录及近似日期只属于展示上下文，不先占预算压掉其他软件的强线索。
- 执行分布使用公共跨序列候选轮转，选中后恢复账号／来源／时间展示；端点及邻居按本方向明确的排序参与预算。

- 进程缺口统一按 ProcessPart 归属：List 影响进程范围，Endpoints 仅影响端点节；逐进程属性缺口不串入无关节。
- 模块范围不完整时保留已取得的模块事实，不生成依赖完整模块范围的线程标记。
- 网络端点保留 PID、映像路径和实际端点信息，不在首轮附补查参数。

首轮显式选择跳过真实 Windows 目录内的模块验签，工具显式查询不继承此降噪范围。运行进程的候选和排序依据是已取得的签名与线索事实，读取失败本身不作为调查线索；定点工具仍按实际请求交付所需事实。

首轮不统计或列出逐对象可选检查失败；未知签名按事实状态表达。端点范围说明由本轮端点表的领域结局决定，不从 Gap 是否非空推导。

## 完整投影示例

以下为合成数据，按实际顺序覆盖本方向全部 5 个固定小节、各成员表头与共享上下文；不是实机采集结果。共同 Host baseline 和 Task 属于[首轮装配](../../agent.md#首轮装配)，不在方向正文中重复。时间均为受调查主机本地时间。

````markdown
## Processes

### Running processes

4 of 5 entries shown; 1 not shown due to display budget.

Directory grouping establishes neither process relationships nor trust.

Command lines show at most 256 characters. Directory dates are the earliest known retained-image file creation dates, not confirmed installation dates. command_feature is a predefined text match; unsigned_module concerns a module, not the main image; image_mismatch compares memory/disk PE timestamps; unsigned_sideload indicates same-directory mixed signatures and does not establish a loading technique. Brief notes explain flag meanings; underlying module, allocation and address lists are not expanded.

```text
C:\\Users\\Analyst\\Downloads (~2026-11-29)
name	pid	bitness	signature	command_line	flags
helper.exe	4120	x64	Unsigned	C:\\Users\\Analyst\\Downloads\\helper.exe --check	unsigned
launcher.exe	4124	unknown	Unchecked	C:\\Users\\Analyst\\Downloads\\launcher.exe --shell powershell	command_feature

C:\\Program Files\\Example (~2025-06-01)
worker.exe	4216	x64	Valid	"C:\\Program Files\\Example\\worker.exe" --service	image_mismatch,module_file_missing,unsigned_module,unsigned_sideload

Process information could not be obtained for the following processes.
protected.exe	7001	unknown	Unchecked	<unreadable>	-
```

### Protected system processes (detailed collection skipped)

```text
name	pid	image_path
lsass.exe	740	C:\\Windows\\System32\\lsass.exe
```

### Execution activity distribution

2 entries, all shown.

Sources are not additive and counts are not independent executions.

interval_start is inclusive and interval_end exclusive. hour_start, records and expected_records describe the representative hour; a clipped observation may start after hour_start. Missing expected_records means no usable baseline. Samples are previews, not full text; evidence identifies original records or script blocks.

Observation cutoff (exclusive): 2026-11-30T10:05:00.

Both source channels have retained observations from 2026-10-01T08:00:00 to the stated cutoff.

```text
IR-DEMO\\Analyst
4688
interval_start	interval_end	hour_start	records	expected_records
2026-11-30T08:00:00	2026-11-30T10:00:00	2026-11-30T09:00:00	84	12.1

records	evidence	preview
1	record_id:12001	C:\\Users\\Analyst\\Downloads\\helper.exe --check

4104
2026-11-30T09:00:00	2026-11-30T10:00:00	2026-11-30T09:00:00	9	2.7

3	script_block_id:00000000-0000-4000-8000-000000000001	Write-Output 'inventory'
```

### Network endpoints

3 entries, all shown.

Remote names are local DNS-cache associations, not proof a connection used that domain. Rows merge by kind, PID, protocol and local IP; counts describe represented original endpoints.

```text
connection
pid	image_path	protocol	local_address	connections
4120	C:\\Users\\Analyst\\Downloads\\helper.exe	TCP	192.168.56.10	51001,51002 -> example.test:443(ESTABLISHED)

listener
4216	C:\\Program Files\\Example\\worker.exe	TCP	0.0.0.0	8080
```

### Network neighbors

1 entry, all shown.

Neighbor entries do not establish a process connection.

```text
address	mac	state
192.168.56.1	00-11-22-33-44-55	stale
```
````

运行进程按 PID 计数，端点示例的一行连接代表两个原始端点，加一条监听共计 3 条；邻居独立计数。两个活动区间各自紧随样本，样本不增加 entries。位数 unknown 与签名 Unchecked 各自保留原义。

## 范围之外

不做注入判定与信誉判断、不向模型交付原始内存内容、不推断进程意图、不用关键字删除命令记录；命令特征作为核查线索参与运行进程保留，不代表恶意判定。
