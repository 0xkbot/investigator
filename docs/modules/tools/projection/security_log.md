# 首轮投影：安全日志

## 职责

从本机当前保留日志的起点学习各关注事件类型的行为频率基线，自动交付偏离自身历史模式的时段、必要统计与来源事实，由 LLM 解释原因并关联其它证据。算法生成调查线索，不判定恶意；允许误报，不用严格显著性门槛阻止线索进入首轮。安全产品告警另行交付已知威胁、触发对象、处置动作与结果；Defender 当前配置由本方向按安全产品登记选择采集。

- 声明在 `src/tools/projection/security_log.h`，入口实现在 `src/tools/projection/security_log.cpp`；频率模型、日历、区间合并与候选轮转使用 [overview 的公共统计能力](../overview.md#频率异常统计)。
- Windows 来源依赖[事件日志](../../data/eventlog.md)、[注册表](../../data/registry.md)与 [WMI](../../data/wmi.md)，通过[日志工具](../log.md)补查；已登记安全卫士的攻击观察直接复用 [safe360 领域加工](../safe360.md#领域接口)，通过 safe360__query 补查。
- 公共路径、时间、事实编码与预算由 [overview](../overview.md) 定义。

## 接口

```cpp
// 支持的安全产品首轮告警共用的初始对象项数量；共同字节预算紧张时可减少，有余量时可继续增加。
inline constexpr std::size_t kSecurityAlertProjectionInitialLimit = 30;

// 借用本次主机基线登记，选择一个受支持产品；调用期间列表有效，360 工具登记已初始化。
// 来源与候选按本方向契约交代；正常空候选保留固定子项，停止返回空集合；由主任务一次公共渲染。
std::vector<ProjectionSection> project_security_log(std::span<const SecurityProduct> security_products, StopEvents stop = {});
```

Defender 与安全卫士的首轮告警直接共用 kSecurityAlertProjectionInitialLimit，不分别定义产品初始数量，也不增加配置项；合格对象全部保留为候选，不按此数量截断。

公共接口行为见 [overview](../overview.md#首轮接口行为)，下文只定义本方向的来源与输出。调查主任务首轮自动构建本方向候选，与其它三方向一次公共渲染；普通自主子任务不自动构建本方向。已启用的按需工具仍可调用。

## 子项与采集范围

主任务分节标题为 `## Event logs`，由 agent 装配提供。按下表选择来源；显示顺序为适用的 `Defender settings`、`Event activity`、`Security alerts — Defender`、`Security alerts — 360 Safe`。活动按通道、Provider、事件 ID 分类，类型内按代表小时倒序；产品告警各自按来源和时间展示。预算选择与显示顺序分开，见下文。

只消费本次 [security_products 登记事实](host_baseline.md#安全产品与投影选择)，先识别支持产品，再各自归并重复登记，最后选一个产品；不按全部登记先取最新，也不将不支持的产品作为排除 Defender 的条件。

| 产品识别 | 规则 |
|---|---|
| Defender | 复用主机基线的 [is_defender_registration](host_baseline.md#安全产品与投影选择)，不另建名称或路径规则 |
| 360安全卫士 | 完整名称精确为 360安全卫士；不按 360 子串识别浏览器或其它产品 |
| 其它登记 | 保留基线展示，不参与产品选择 |

同产品重复登记使用 [prefer_security_product_registration](host_baseline.md#主机基线) 选择一条。

| 支持产品候选 | 选择 |
|---|---|
| 只有一个产品 | 选择该产品，时间戳缺席也可选择 |
| Defender 与安全卫士时间戳均有效且不同 | 选择时间戳最新者 |
| 两者时间戳相同、任一缺失或无法比较 | 安全卫士优先，Defender 默认优先级最低；缺时间时简注不能完整比较新旧 |
| 没有支持产品，含登记来源失败且未取得匹配项 | 不生成产品专属材料，不默认回退 Defender |
| 列表部分取得但已有支持产品 | 仅从已取得登记选择；基线保留既有身份范围限制 |

| 本次选中产品 | 来源选择与展示 |
|---|---|
| Defender | 采集策略、偏好、实际状态及两个 Defender 通道（含元数据），生成 Defender settings 与 Security alerts — Defender；不读取或渲染 360 首轮材料 |
| 360安全卫士 | 交付本期支持的恶意检出及攻击对象防护上下文；不查询 Defender 配置、通道元数据或事件，不生成其分节 |
| 无 | 只保留公共事件方向材料 |

Security、System 公共事件始终保留；Event activity 简注实际选中的产品或没有匹配支持产品。主机基线仍展示全部已取得产品登记。productState、安装文件、进程状态与日志存在性不参与选择；选中产品定位或读取失败时保留已取得事实及真实缺口，不切换另一个产品。未选中不表示没有历史告警，按需工具不沿用此首轮筛选。

360 按需工具门控仍归 [safe360](../safe360.md#登记门控与来源定位)，仅由是否存在匹配登记决定；即使首轮选择 Defender，已启用的 safe360__query 仍可使用。

- 每次固定截止时刻 `until`，从各通道当前保留的最早记录开始扫描，不限定回溯天数。
- 调用 `query_event_channel` 取得真实通道起点；不能把某类型首次命中时间当作通道起点。
- 扫描读到因时钟变化而更早的记录时向前修正起点。
- 精确使用 `time < until`，不截断来源条数。
- 每个通道单次流式枚举，不保存原始事件全集或统计索引文件。

| 通道 | 关注事件 |
|---|---|
| Security | 4624、4625、4648、4672、4720、4722、4724、4728、4732、4756、5140、5145、5156、1102、4719 |
| System | 104 |
| Microsoft-Windows-Windows Defender/Operational | 限定 Defender Provider；5000、5001、5004、5007、5009、5010、5011、5012、5013，以及下面的检出／处置事件 |
| Microsoft-Windows-Windows Defender/WHC | 限定 Defender Provider；1116、1006、1117、1007、1118、1119、1008 |

- Defender Provider 为 `Microsoft-Windows-Windows Defender`。
- 事件类型身份是 `channel + provider + event_id`，不把同号不同来源的事件混为一类。
- 登录事件按下述本地登录规则筛选；不按账号或程序路径另设排除规则。
- 5156 仅表示 WFP 放行事件，计数不证明连接建立。
- 两个子项可以引用同一记录，计数不能跨节相加。

- 通道起点未知、身份记录损失或枚举不完整时，该来源不生成频率基线；保留每类型最强的已观察小时，基准写 `-`，实际来源损失用简短文字交代，不生成采集覆盖表。
- 登录事件与 `5007` 按已取得字段判断关注范围；通过筛选的事件不因其它可选属性或告警载荷不完整而停止计数。
- EventData 不完整的告警按记录独立保留，不凭部分字段关联 Detection ID 或断定上下文等价。
- 当前日志穷尽不证明历史审计持续开启或日志从未清除。

### 本地登录排除

仅对 Security 通道中 `Microsoft-Windows-Security-Auditing` 的以下登录事件，在事件类型建序列、小时计数和频率模型之前排除已识别的本地登录：

| 事件 | 排除规则 |
|---|---|
| `4624`、`4625` | `LogonType` 为 `0`（系统）、`2`（交互）、`4`（批处理）、`5`（服务）或 `11`（缓存交互）；`7`／`13`（解锁）仅在 `IpAddress` 明确为回环地址时排除 |
| `4648` | `TargetServerName` 明确为 `localhost`、`.` 或回环地址；按显式凭据使用的目标判断，不按发起方 `IpAddress` 判断 |
| `4672` | `SubjectLogonId` 对应本次 Security 前向枚举中已识别本地 `4624` 的 `TargetLogonId` |

- 回环地址须经 Windows 地址解析确认有效：IPv4 `127.0.0.0/8`、IPv6 `::1` 及 IPv4 映射的 `127.0.0.0/8`；不按字符串前缀将主机名或非法地址判为回环。
- 网络登录 `3`／`8`、出站新凭据 `9`、远程交互 `10`／`12` 及未识别类型保留；缺少 `IpAddress` 或值为 `-` 不构成本地登录依据。无法关联本地会话的 `4672` 保留。
- 仅在本次 Security 扫描中保留本地登录会话 ID 集合；同一 ID 的后续非本地 `4624` 移除旧归类。来源查询同时读取本 Provider 的 `4608`，遇到系统启动时清空集合；`4608` 只提供会话边界，不建立事件序列或参与计数。
- 筛选不改变通道观察起点、枚举完整性或来源记录；`log__query` 仍可查询被排除的原始登录事件。判定不要求 EventData 完整，不增加关联时间窗或持久索引。

### Defender 5007 核心配置范围

仅 `Microsoft-Windows-Windows Defender/Operational` 中 Defender Provider 的 `5007` 按下表筛选后进入 Event activity；其它事件沿用上表范围。

| 核心配置项 | 保留范围 |
|---|---|
| 防护开关 | `DisableAntiSpyware`、`DisableAntiVirus`、`Real-Time Protection\DisableRealtimeMonitoring`、`Real-Time Protection\DisableBehaviorMonitoring`、`Real-Time Protection\DisableIOAVProtection`、`Real-Time Protection\DisableScriptScanning` |
| 篡改保护 | `Features\TamperProtection` |
| 扫描排除 | `Exclusions\` 子树 |
| 威胁默认处置 | `Threats\ThreatIDDefaultAction\`、`Threats\ThreatSeverityDefaultAction\` 子树 |

- 从已取得的 `Old Value`、`New Value` 中读取 ` = ` 前的配置项；支持 `HKLM\SOFTWARE\Microsoft\Windows Defender\`、`HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\` 和 `Default\` 根，比较不区分大小写。
- 任一已取得字段指向核心项即保留；未识别到核心项则排除，不以字段缺失、重复或 EventData 不完整作为保留理由。
- 初始化／清理进度、提示开关、配置摘要、数据路径、内部功能试验开关及其它未知项均不进入小结。筛选发生在事件类型建序列、小时计数和频率模型之前，不改变通道观察起点、枚举完整性或来源记录；`log__query` 仍可查询原始事件。

## Defender 配置

仅在本次选中 Defender 时采集本节；不由配置偏好、禁用策略或产品登记反推当前防护状态。

| 配置 | 来源 | 交付边界 |
|---|---|---|
| DisableAntiSpyware | `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` | REG_DWORD；缺值 not configured，读取失败或类型异常 unknown |
| DisableRealtimeMonitoring 策略 | 上述键的 `Real-Time Protection` 子键 | 同上，与偏好来源分别交付 |
| Defender 配置偏好 | `root\Microsoft\Windows\Defender:MSFT_MpPreference` | 交付来源布尔值与排除数组 |
| Defender 实际状态 | 同命名空间的 `MSFT_MpComputerStatus` | 交付来源实际状态；篡改保护不据其它值推断 |

| MSFT_MpPreference 字段 | WQL 类型／交付 |
|---|---|
| DisableRealtimeMonitoring | 布尔 |
| ExclusionPath／ExclusionExtension／ExclusionProcess | 字符串数组，每个成员一行，保留来源顺序；完整空数组及未知按下表单独交代 |

| 排除数组／字段结局 | value | 解释／范围 |
|---|---|---|
| 完整空数组 | `-` | 确认无排除项 |
| 数组位于 incomplete_properties，取得部分成员 | 每个已取得成员为一行；节说明按字段名交代该类未完整取得 | 来源限制不随某个成员折叠，不说无排除项 |
| 不完整且部分集为空 | `incomplete: unknown` | 同上 |
| 缺席（含空值）或类型异常 | `unknown` | 不解释为 false／无排除项 |
| 整类配置来源未取得 | 一次来源限制 | 字段技术诊断留数据层日志 |

| MSFT_MpComputerStatus 字段 | WQL 类型 |
|---|---|
| RealTimeProtectionEnabled、AntivirusEnabled、AMServiceEnabled | 布尔 |
| BehaviorMonitorEnabled、IoavProtectionEnabled、IsTamperProtected | 布尔 |
| AMRunningMode | 非空字符串 |

- WQL 仅选择上述实际交付字段，查询使用本次任务停止事件。
- 实际状态字段缺席、空值、类型异常写 unknown；技术诊断留数据层日志。
- 无实例／整源未取得只写一次来源限制，不影响其它已取得字段。
- 配置与状态各保留来源类名；当前状态不作为历史日志是否采集的条件。
- 每项策略、偏好布尔值、运行状态及每个排除成员为独立完整候选；先按上述来源顺序交付策略与状态，再按排除类别及来源成员顺序参与预算，不将排除列表与全部短状态捆绑。

| 语义依据 | 来源 |
|---|---|
| Defender 策略兼容 | [DisableAntiSpyware](https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/security-malware-windows-defender-disableantispyware) |
| 篡改保护管理 | [Tamper protection](https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-windows-configure) |

## 统计输入与活动输出

- 每个 `channel + provider + event_id` 为一个独立序列，records 计通过上述关注范围筛选的来源事件记录，不将登录、特权、共享与网络放行等不同类型相加。
- 各类型使用所属通道的实际观察范围构造公共日历；通道起点、枚举穷尽和整记录完整性决定可用小时，不能以该类型首次命中时间缩短或补造范围。
- 登录与 `5007` 的关注资格分别按[本地登录排除](#本地登录排除)和[核心配置范围](#defender-5007-核心配置范围)判断；通过筛选的事件不因其它可选属性和告警载荷损失而停止计数。

- 将小时计数交给 [overview 的公共频率统计](../overview.md#频率异常统计)，使用其模型、训练资格、偏离判定、区间合并、无基准保留及跨序列轮转，不再定义本方向的异常阈值或拟合规则。
- 频率候选流与完整产品告警交错参与预算；最后按通道、Provider、事件 ID 升序分组，类型内按代表小时倒序展示。

来源损失和不可评价范围在 note 中按通道简述，不输出采集覆盖表。没有候选但仍有不可评价范围时保留限制，不能据此断言整机无异常。

## 安全告警

Defender 与安全卫士使用独立的来源事实和关联规则，共用预算；不把 360 包装为 EventRecord，不新增通用产品告警状态库。未接入产品的日志仍由[安全日志角色提示词](../../agent.md#模型可见文字)接续调查。

### Defender 告警

仅本次选中 Defender 时读取其历史事件和告警；安全卫士首轮分节与 Defender 互斥。

- 1116／1006 为检出，1117／1007 为采取动作，1118／1008 为处置失败，1119 为严重处置失败。
- 检出事件与对应的动作合在同一告警条目，不把“采取动作”写成威胁已清除；动作原值为 Allow／No action 时仍照实交付。
- 事件含义见[微软说明](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)。

- 关联键优先使用同一通道、Provider 与非空、非占位的原始 Detection ID；不受小时边界、事件 ID、动作与结果差异影响，允许 00:59 的检出关联到 01:00 的处置。
- Detection ID 仅用于内部关联，不重复交给首轮。
- 若同条记录中有相互矛盾的 Detection ID，不选择其中之一。

- 缺少有效 Detection ID 时，仅对同一通道、Provider、同小时、相同原始原因与相同完整触发对象合成上下文分组，不能据此断言是同一次检出；对象未知时按通道记录号各自保留。
- 不同 Detection ID 不关联成同次检出；后续可按完整文件路径合并展示统计，但不据此认定内容版本相同或建立跨 ID 的检出与处置配对。
- 关联键与 Detection ID 只在内部使用，原始记录通过 log__query 查询。

- 完成上述来源关联后构造展示对象项：只有载荷完整、能无歧义定位实际告警文件的普通文件项，才按规范化路径归并；通道与 Provider 边界保留。同路径统计不证明来源内容相同；无来源摘要时不补造内容身份。
- 同一原始 Detection ID 的关联项已经唯一确定普通文件时，其没有重复 target 的处置记录可整体跟入该文件的处理结果；不从其它 ID 或同路径统计补造缺失关联。
- 对明确的实际告警文件检查当前存在性及签名；存在且为 Valid 时跳过。不存在、已隔离、不可读、签名无效或未完成验证时保留，并在必要处简注。签名只解释当前文件，不把历史告警定性为误报。
- 多资源、命令、行为、归档成员或其它复杂触发保持完整对象项；不拆资源重复计数，不借宿主、容器或部分已识别文件的签名过滤整个项。只有全部实际文件均已完整明确、存在且当前签名为 Valid 时，才可整项省略；存在命令、行为、容器、未知载荷或任一未验证文件时保留。载荷不完整的记录继续独立保留，不凭部分字段验签排除、关联或归并。
- 同对象项保留不同威胁名称；同威胁重复检出累计次数，来源动作与结果组合去重后放在一个 handling_results 字段，不再按动作或结果拆行。失败、放行和成功均保留，不以最后一次结果覆盖。
- detections 只累计 1116／1006 检出记录；1117／1007／1118／1008／1119 处置记录不增加检出次数。只有处置记录的项照常保留，detections 写 `-`，不填 0 或推断缺失的检出。
- 每条展示归并行保留最近来源记录时间，不称首次检出；动作发生时间不替代检测时间，也不把较近动作与其它 Detection ID 的检出配对。
- 普通文件按父目录为共享上下文、成员显示相对文件名，优先 [常见落地目录](../overview.md#常见落地目录)；复杂对象保留完整触发内容。过滤、归并和排序后统一使用 kSecurityAlertProjectionInitialLimit，前 30 个为初始对象项，其余保留为可随共享余量展示的扩展候选；每项全部威胁及处理结果共同取舍。

- 告警不受频率基准是否足够或异常检验是否命中的限制。
- log__query 继续交付原始匹配记录；首轮验签、归并、目录选材及初始对象数量不改变来源读取与 Event activity 统计。
- 账号、进程、版本、Unused 及其它载荷通过 log__query 查询，不增加首轮告警字段。

### 安全卫士攻击观察

| 加工／选材 | 契约 |
|---|---|
| 入口 | 本次选中安全卫士后直接调用 collect_safe360_attacks，无下界、固定 until；不调用 query_safe360 handler 或解析工具回执 |
| 攻击范围 | 唯一规则归 [safe360](../safe360.md#采集与攻击范围)；消费明确恶意查杀及独立主防具名检出，并保留其对象的必要主防上下文；不在投影重新拆解详情 |
| 签名降噪 | 对可还原为实际文件的告警对象检查当前文件；存在且有效签名时跳过该文件及关联主防上下文。不存在、已隔离、不可读或签名无效／未检查时保留；归档成员、宿主和未知载荷不借用其它文件签名 |
| 候选单位 | 按规范化完整对象路径、检出来源类型与来源 MD5 归为文件项；同路径不同摘要分别保留，无 MD5 的主防检出与查杀文件项分开，不据同路径认定内容版本相同。文件项的全部威胁行与必要主防上下文共同取舍，不据归并认定同次攻击 |
| 重复与处置 | 查杀在同文件项、同威胁下累计物理来源记录数；动作与结果不作为拆行条件，来源动作及结果组合去重后放入一个处理结果字段，成功、失败和放行全部保留，不以最近结果覆盖。独立主防检出逐条保留，不合计不同原始记录的 occurrences |
| 时间与次数 | 查杀归并行保留最近扫描开始时间；独立主防检出使用源记录时间且 records 为 1，occurrences 保留该原始记录的合并次数。同文件项的关联上下文仅展示一次，不因重复检出倍乘；独立检出不再作为关联上下文重复出现，不进入 Event activity 频率模型 |
| 目录与优先级 | 以实际父目录为共享上下文，成员显示相对文件名；按 [常见落地目录](../overview.md#常见落地目录) 类别优先，同类目录按规范化路径稳定排序；目录内最近来源时间倒序，并以对象路径、来源类型、MD5 稳定打平。目录无法归一时保留原文，不将未知分类作为排除条件 |
| 初始数量 | 过滤、归并、排序后按共享 kSecurityAlertProjectionInitialLimit 标记前 30 个文件项，公共预算紧张时可减少，有共享余量时可继续展示后续项 |
| 本机噪声 | 不以一般未知程序提示、已阻止或自动处理作为攻击入口；不展开通用进程／下载历史 |
| 来源失败 | 查杀、主防独立取得；只有主防检出而无查杀时仍能形成分节。保留部分失败前已取得攻击块；Windows 通道全失败也不提前丢弃 360 材料；限制随实际来源说明 |
| 后续核查 | safe360__query 保留原始匹配记录与分页，不沿用首轮签名排除、归并或初始 30 项数量；首轮不输出查询模板、工具推荐或内部记录编号 |

签名只验证当前文件，不据此将历史告警定性为误报。每个归一对象路径在本次投影中检查一次，跨次投影不复用旧结局。已核对的具名主防检出只表达产品的检出与处置记录，不将调查自身测试程序的产品检出认定为真实攻击；不宣称注入、凭据窃取、漏洞利用等独立规则覆盖。可读取主防格式，不等于能从所有主防记录识别攻击。

## 输出与预算

Windows 活动以通道为外层单值上下文；Defender 告警保留通道与 Provider 来源边界，其下按实际对象父目录归组，明细不重复来源列。360 以实际对象父目录为共享上下文，块内保留实际日志来源，不伪造通道或事件 ID。各产品独立使用 ProjectionSection 的表头，复用现有 renderer，不增加多表状态；不输出采集覆盖表。上下文、表头、围栏与单元格编码使用 [overview](../overview.md#标题与边界)。字段表按实际列序排列。

### Defender settings

本节无 area 列，标题已明确所属产品；每项分别交付，偏好与实际状态通过 source 区分。排除数组成员逐条取舍，不重复同一类未完整取得的来源说明。

| 字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| name | 配置或实际状态的原字段名 | 两个来源同名仍分别保留 |
| value | 来源值 | 布尔 true／false；注册表 DWORD 数值；数组和未知语义见[配置契约](#defender-配置) |
| source | 注册表路径或 WMI 来源类名 | 不将策略、偏好、实际状态混同 |

### Event activity

内层上下文一次给出事件 ID、名称与 Provider，不加 event_type 标签或 field/value 子表。活动列序为 `interval_start interval_end hour_start records expected_records`，逐字段含义见[公共频率输出字段](../overview.md#频率输出字段)。

| 本节字段口径 | 来源与限制 |
|---|---|
| records | 代表小时中该 channel + provider + event_id 通过关注范围筛选的来源事件数；不同类型不相加，不代表整段区间总量 |
| expected_records | 同类型自身历史形成的代表小时预期；无基准只交付最强已观察小时及实际数量，不称为异常 |

时刻使用真实观察范围与公共秒级时间。不输出 query、工具调用模板或内部编号；来源损失在所属通道说明中交代。

### Security alerts — Defender

每个归并后的普通文件项或完整复杂项为一个不可拆的 ProjectionRow，全部威胁及处理结果一起保留或折叠。普通文件按通道、Provider、规范化路径汇总；同路径跨 Detection ID 只表达路径统计，不认定同内容或建立处置配对。复杂项保留其来源关联边界，内部按完整触发对象展示，不拆资源重复计数。列序为 `last_seen threat target handling_results detections`。

| 字段 | 来源与含义 | 适用行、缺席与注释 |
|---|---|---|
| last_seen | 该威胁、该触发对象归并行中最近来源事件时刻，公共秒级格式 | 可以来自处置记录，不称最近检出、首次检出或执行时间 |
| threat | Threat Name；缺名称时回退 `Threat ID: …`；不同名称或回退 ID 不静默覆盖 | 不重复 Category Name、Severity Name；名称与 ID 均未取得时写 `-` |
| target | 普通文件取共享父目录下文件名，可附文件缺失或验签不可用等必要注释；复杂项保留 Path、Target File Name、Resource Path、Resources 中解析出的完整触发对象或命令 | 未知写 `Unknown trigger`；载荷不完整时保留取得的原文与必要限制，不以已识别片段代替完整项 |
| handling_results | 来源 Action Name 与事件语义及有效结果描述组合去重后，以 `; ` 连接；失败、放行、成功或缺席结果照实保留 | 处置名缺席用 `Action taken`／`Action`；失败保留 `Failed`／`Critically failed` 及 Status Description、Error Description、Additional Actions String；未报告结果不补造成功，均缺席写 `-` |
| detections | 该威胁、该完整触发对象归并行中的 1116／1006 来源检出记录数 | 处置记录不增加次数；仅处置行写 `-`，不填 0，不表示独立攻击或执行次数 |

来源通道与 Provider 由外层上下文定位，普通文件目录为内层共享上下文；复杂项能完整确定共同父目录时可使用该目录，否则归入 unknown。内部关联键、Detection ID、对象引用、事件 ID、Status Code 和 Error Code 不进入告警行。

| target 的来源内容 | 保留／归一规则 |
|---|---|
| 文件与命令行包装 | 去掉已识别的 `file:_`、`CmdLine:_` 等包装；完整命令不按分号或管道拆开 |
| 资源列表 | 仅在分隔符后有已识别资源标记时分项，不同资源以 ` \| ` 连接 |
| webfile | 文件、来源 URL、进程上下文分别保留，相同文件路径只写一次 |
| 压缩包／成员／行为／进程 | 不因路径相似丢弃不同内容 |
| 无法可靠识别内容 | 保留原文 |

每条来源记录只进入一个完整触发对象行；多资源记录不拆分重复计数。普通文件项可在完成来源关联后按路径汇总；载荷不完整和复杂项不跨原有来源关联边界归并。主机文字与处理原值保留在事实围栏中，完整拼接后一次 TSV 转义。

Defender 检出与处置计数补充：

- 同文件、同威胁检出三次，后有 Quarantine 失败及 Remove 动作时，只展示一行、detections=3，handling_results 同时保留 `Quarantine: Failed; Access denied` 和 `Remove`，last_seen 为最近来源记录时刻。
- 只有 Remove 动作而没有对应检出记录时仍保留，detections 写 `-`；不凭 Remove 等动作断言威胁已清除。
- 不同原始 Detection ID 的文件统计可以累计检出次数、列举处理结果，但不据此认定处置覆盖了其它 ID 的检出；不重新生成检测与处置的配对关系。

### Security alerts — 360 Safe

每个文件项为一个不可拆的 ProjectionRow，包括该文件的全部查杀威胁归并行或逐条独立主防检出，以及一次必要主防上下文。父目录为共享上下文；无法归一的路径在 unknown 下保留原文。查杀归并行保留最近一次查杀的实际来源路径，主防检出保留实际主防来源路径，不逐行复制产品名或另造编号。列序为 `time reason target handling_results records occurrences`。

| 字段 | 来源与含义 | 缺席／适用限制 |
|---|---|---|
| time | 查杀行取同文件项、同威胁的最近 scan_started_at，并注 `scan start`；独立主防检出取 time，并注 `source record time`；关联主防行取来源记录时间 | 不称首次检出、末次行为或首次执行；主防时间不包装为扫描时间 |
| reason | 查杀行取完整威胁分类与名称；独立主防检出取来源威胁名称；关联主防行取操作名称 | 关联行的操作不是独立恶意分类 |
| target | 检出行取共享父目录下的文件名及实际取得的 MD5，可附文件缺失或验签不可用等必要注释；关联主防行取解释实际对象关系所需的来源详情 | 主防检出不补 MD5；无法归一时保留完整原文；不从归档成员推断宿主身份，不截短命令与关系 |
| handling_results | 查杀行将同文件项、同威胁的来源 action、result 组合去重，以 `; ` 连接；主防检出与关联行取原始处理动作，不补 result | 组合使用 `动作: 结果`，一方缺席只保留另一方，均缺席写 `-`；不以阻止／隔离动作补造成功，不以最近处置覆盖失败或放行 |
| records | 查杀行累计该文件项、该威胁的物理来源检出记录数；独立主防检出逐条为 1 | 关联主防行 `-`；不表示独立攻击数、执行次数或主防合并次数 |
| occurrences | 独立主防检出及关联行分别交付该原始主防记录的来源合并次数 | 查杀行 `-`；不在原始记录间求和，不因文件重复检出而累计或倍乘 |

独立主防检出已在领域选入，不在其 protection 列表重复交付。其它主防上下文从同文件项的一份完整关联列表展示一次，不按重复查杀或主防检出条数重复附加，也不按文字相同删除不同物理来源记录。不能把同一对象的常规活动铺成新的攻击告警；来源取舍和关联依据继续由 safe360 owner 定义。工具的完整原文与首轮必要事实分别组织，不为“统一格式”改写 Defender 的原有口径。

### 预算与计数

- 适用的配置、活动及选中产品告警分节与其它三方向共用公共整体字节硬上限；方向及子项先使用公共字节软份额，再共享余量，固定展示节序不让前节耗尽其它子项的初始份额。
- Defender 策略及状态逐项取舍，排除数组按成员取舍，未取得完整的排除类别在节说明中交代。活动继续使用公共跨序列轮转，产品攻击对象按既有业务顺序参与选择。
- Defender 与安全卫士直接共用 kSecurityAlertProjectionInitialLimit，前 30 个合格对象为初始候选，其后对象为扩展候选；共同字节预算紧张时可少于 30 个，有共享余量时可展示更多。全部合格对象参与计数，复杂项同样占一个对象项。
- 活动以一个调查区间／事件类型为预算单位；产品告警以一个完整对象项为预算单位，将其全部威胁、处理结果与必要关联上下文一起保留或折叠，避免只展示检出而漏掉处置失败。
- 两产品告警节的 entries／shown／folded 按全部合格对象项计数，不以初始 30 项冒充全部对象。Defender 的 detections 仅计检出事件，处置-only 行为 `-`；360 的检出 records 计物理来源记录、主防 occurrences 分别解释各原始记录的来源合并次数。不同单位不相加。
- 配置节的 entries／shown／folded 按独立策略、状态、排除成员或该类空／未知值计数，不再把整节算作一个配置块。
- 预算折叠数量合并在内容开头的简注中，不附工具推荐；不生成完整候选、原始记录或统计索引文件。

## 实现要点

活动继续使用公共候选轮转顺序。产品告警在来源关联后归并、按实际文件验签过滤，再按常见落地目录优先、目录内最近来源记录时间倒序及对象身份稳定排序，以共享 kSecurityAlertProjectionInitialLimit 标记前 30 项为初始候选，其余标记为扩展候选，不删除后续对象。selection_order 只表示各子项内的业务顺序，最终 display_order 恢复各自来源／目录分组；复用同一预算及停止回调。首轮处理结果及计数仅用于本次展示，不增加持久状态、工具参数、公共产品框架或跨次签名缓存。

## 完整投影示例

以下为合成数据，按实际顺序覆盖本方向选中 Defender 时的全部 3 个小节、各成员表头与共享上下文；不是实机采集结果。共同 Host baseline 和 Task 属于[首轮装配](../../agent.md#首轮装配)，不在方向正文中重复。时间均为受调查主机本地时间。

````markdown
## Event logs

### Defender settings

```text
name	value	source
DisableAntiSpyware	not configured	HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender
DisableRealtimeMonitoring	not configured	HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection
DisableRealtimeMonitoring	false	MSFT_MpPreference
RealTimeProtectionEnabled	true	MSFT_MpComputerStatus
AntivirusEnabled	true	MSFT_MpComputerStatus
AMServiceEnabled	true	MSFT_MpComputerStatus
AMRunningMode	Normal	MSFT_MpComputerStatus
BehaviorMonitorEnabled	true	MSFT_MpComputerStatus
IoavProtectionEnabled	true	MSFT_MpComputerStatus
IsTamperProtected	unknown	MSFT_MpComputerStatus
ExclusionPath	C:\\Evidence	MSFT_MpPreference
ExclusionPath	C:\\Build	MSFT_MpPreference
ExclusionExtension	-	MSFT_MpPreference
ExclusionProcess	-	MSFT_MpPreference
```

### Event activity

3 entries, all shown.

Defender was selected from the registered supported products; other product-specific material is omitted from this initial view.

Scored blocks do not train their own baseline. Frequency deviations are not maliciousness judgments. interval_start is inclusive and interval_end exclusive; hour_start, records and expected_records describe the representative hour. Missing expected_records means no usable baseline. Counts are captured log records, not confirmed executions or connections.

The retained-history scan stops before 2026-11-30T10:05:00. System retained-history start is unknown; its observed count has no usable baseline. Sustained activity may be absorbed into a learned baseline.

```text
Security
4625 Failed logon [Microsoft-Windows-Security-Auditing]
interval_start	interval_end	hour_start	records	expected_records
2026-11-30T08:00:00	2026-11-30T10:00:00	2026-11-30T09:00:00	18	1.2

5156 WFP connection permitted [Microsoft-Windows-Security-Auditing]
2026-11-30T09:00:00	2026-11-30T10:00:00	2026-11-30T09:00:00	46	3.8

System
104 Log cleared [Microsoft-Windows-Eventlog]
2026-11-29T18:00:00	2026-11-29T19:00:00	2026-11-29T18:00:00	1	no baseline: history start unknown
```

### Security alerts — Defender

2 entries, all shown.

Only currently valid signatures of actual alert payloads can justify omission. File summaries do not associate events across original alert identities or establish one attack or unchanged contents. last_seen is the latest source-event time; detections counts only 1116/1006 records, with - when no detection record was obtained. Recorded actions do not establish successful remediation. Each item's triggers and results are shown or folded together.

```text
Microsoft-Windows-Windows Defender/Operational
Microsoft-Windows-Windows Defender
C:\\USERS\\ANALYST\\DOWNLOADS
last_seen	threat	target	handling_results	detections
2026-11-29T09:10:00	Example:Win32/Sample	detached.exe	Remove	-
2026-11-29T09:07:00	Example:Win32/Sample	helper.exe	Quarantine: Failed; Access denied; Remove	3
```
````

活动的 records／expected_records 为代表小时口径；System 无基准观察不构成异常结论。Defender 的 helper.exe 项含三条检出与两条处置来源记录，detections 仍为 3，最近处置时刻为 last_seen；detached.exe 只有处置记录，detections 写 `-`。每个对象项共同取舍，Remove 且结果缺席不表示威胁已清除。

没有受支持产品登记时，只保留 Event activity；以下合成摘录不表示 Defender 没有历史事件：

````markdown
## Event logs

### Event activity

No supported security product was identified in the registrations obtained for this run; product-specific settings, events and alerts are omitted.

```text
Security
4625 Failed logon [Microsoft-Windows-Security-Auditing]
interval_start	interval_end	hour_start	records	expected_records
2026-11-30T08:00:00	2026-11-30T10:00:00	2026-11-30T09:00:00	18	1.2
```
````


本次从 security_products 选中安全卫士时，交付以下产品分节；即使某来源定位或读取失败也不取消其它已取得检出。以下仍为合成数据：同文件、同 MD5、同威胁的三次查杀归为一行，单个处理结果字段同时保留成功、失败和放行；同路径的无 MD5 主防检出是另一个文件项，不能据路径认定内容版本相同。`records` 与主防 `occurrences` 的口径不能互换：

````markdown
## Event logs

### Event activity

360 Safe was selected from the registered supported products; Defender settings, events and alerts are omitted from this initial view.

### Security alerts — 360 Safe

2 entries, all shown.

Files with currently valid signatures are omitted. Scan times are latest scan-start times; defense detection times are source-record times. Detection records count physical source records. Each defense record retains its own source-merged occurrences; related protection is shown once per file item. These counts do not reconstruct executions or prove successful remediation.

```text
C:\\EVIDENCE
time	reason	target	handling_results	records	occurrences
C:\\Users\\Analyst\\AppData\\Roaming\\360safe\\360ScanLog\\ScanLog_2026-11-30_15_57_49.txt
2026-11-30T15:57:49 (scan start)	木马-Example:Win32/Sample	payload.exe; MD5: 0123456789abcdef0123456789abcdef	删除文件: 处理失败; 已放行; 隔离文件: 处理成功	3	-

Related protection — C:\\Program Files (x86)\\360\\360Safe\\ipc\\galaxy.dat
2026-11-30T15:56:00	进程创建	详细描述：\n路径：C:\\Evidence\\payload.exe	已允许	-	2
C:\\Program Files (x86)\\360\\360Safe\\ipc\\galaxy.dat
2026-11-30T16:01:00 (source record time)	Example:Win32/Sample	payload.exe	已清除	1	2
```
````

## 范围之外

不展开其它事件载荷、不推断账号被攻陷、不做跨主机关联、不把统计偏离当恶意结论、不解析 EVTX 文件。RDP／WDigest 配置与会话归主机基线，4688／4104 的命令与脚本归[进程投影](process.md)。
