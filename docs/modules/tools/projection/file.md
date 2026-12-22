# 首轮投影：文件

## 职责

为调查主任务提供文件方向追查入口：选择需要核查的文件，展示其落地来源、执行使用和关键路径变化。批量软件数据活动通过目录内变化文件分布交代，不逐条堆叠普通数据文件或采集诊断。路径处理、公共判定、预算和渲染使用 [overview 的公共机制](../overview.md)。

- 声明在 `src/tools/projection/file.h`，实现在 `src/tools/projection/file.cpp`。
- 读者是 [agent](../../agent.md#首轮装配)；依赖[文件](../../data/file.md)、[签名](../../data/signature.md)、[账号](../../data/account.md)、[文件领域的执行痕迹](../file.md#执行痕迹)与 [overview 公共路径处理](../overview.md#路径与事实展示)。

## 接口

```cpp
// 在本次构建中取得并组织执行痕迹、文件变化、当前文件与下载，返回固定子项与候选，尚不选择展示预算。
// 来源与候选按本方向契约交代；正常空候选保留固定子项，停止返回空集合；由主任务一次公共渲染。
std::vector<ProjectionSection> project_files(StopEvents stop = {});
```

公共接口行为与设计要求见 [overview](../overview.md#首轮投影设计规范)，下文只定义本方向的来源、确定性排查与输出。

## 子项与顺序

主任务分节标题为 `## Files`，由 agent 装配提供。

| 顺序 | 子项标题 | 内容 | 预算选择顺序；选中后的展示顺序 |
|---|---|---|---|
| 1 | `### Recent executions` | 同一用户内按已知路径归并执行来源；保留仅有文件名的痕迹与未知用户 | 展示时刻倒序、来源证据身份升序；展示按原始用户身份、来源组合和实际目录升序，组内展示时刻倒序（Prefetch 取最早保留时刻，其它来源取最新时刻） |
| 2 | `### Recent file changes` | 变化文件分布与满足可执行后缀条件的完整追查链；初始选材按20个目录、每目录5个文件 | 按各目录最优文件确定初始目录；初始文件按执行／下载关联优先、最近关键事件倒序、路径及身份升序，扩容跨目录逐轮交错；展示按实际目录分组、目录路径升序 |
| 3 | `### Suspicious paths` | 常见落地位置的当前文件与签名，附目录文件分布 | 目录与目录内按已知签名异常、无登记安装根、修改时间和路径确定优先；档内先覆盖扩展名／形态，预算候选跨目录逐轮交错；展示按软件根／后备目录分组，成员恢复原优先顺序 |
| 4 | `### Recent downloads` | 执行文件、脚本、安装包和压缩包的来源；其它下载不进入首轮 | 开始时间倒序、来源身份升序；展示按原始账号、浏览器升序，组内开始时间倒序 |

## 判定规则

### 共同输入

| 项目 | 契约 |
|---|---|
| 历史范围 | 执行、下载和 USN 使用来源全部保留历史；当前文件不按修改时间截断；来源完整性不代表旧历史仍被保留 |
| 路径 | 本次一份环境目录映射，仅[展示缩写](../overview.md#路径展示)；身份／扫描／排序使用计算路径 |
| 类型／名称 | [overview 公共定义](../overview.md#类型名称与命令特征)，仅下载追加下列类型 |

### 执行记录

```text
来源记录
  → 尚未换算的 \Device\... 目标 → 保留，不套位置／类型筛选
  → 已知目标在账号配置文件／共同落地目录，或文件名命中 kExecutionNames → 保留
  → 已解析 Windows 系统目录目标 → 排除
  → 只有来源名称 → 取文件名部分，只保留 kExecutableExtensions／kExecutionNames
  → 先按原始用户 SID 分开，未记录用户的痕迹单列；Prefetch 按映像文件名忽略大小写归并；其它来源在同一用户内按已知完整目标路径归并，路径缺失按来源证据键独立保留
  → 用户 → sources 按 prefetch、bam、userassist 连接 → 实际父目录分组
```

| 内容 | 规则 |
|---|---|
| 非文件名身份 | GUID、注册表定位、未换算设备路径不冒充文件名 |
| 账号 | 原始 SID 决定最外层分组，换名只作展示；未知用户显示 `unknown`，不借用同路径的已知用户 |
| 时间 | Prefetch 取归并记录保留时刻的最早值，其它来源取同一用户、同一目标内的最新值；未知仍保留并说明年代未知 |
| Prefetch 次数 | 同名映像只显示一条，name 后追加 `xN`；N 为各 .pf 原生 RunCount 之和，不是行数或时刻槽数量。任一计数未取得写 `x?`；同名不证明同路径，最早保留时刻不代表首次执行 |
| 路径未知 | 保留用户和来源组头，不按同名合并文件 |

### 下载记录

| 筛选项 | 规则 |
|---|---|
| 载荷后缀 | kExecutableExtensions 加下表附加类型；命中目标路径或 URL 路径即保留 |
| URL 比较 | 只忽略 query／fragment；展示原文不改写 |
| 其它下载 | 不进入首轮，不保留仅用于正常诊断数量的派生计数，不读取当前文件／签名 |
| 分组／字段 | 账号、browser 依次作共同组头；完整 URL、目标路径、开始时间 |
| 时间未知 | 保留，不推定年代 |
| 当前状态 | present (Valid/Invalid/Unsigned/Unchecked)、missing、unknown |
| 证据边界 | missing 不证明曾删除／下载成功；同路径不证明内容相同 |

| 下载附加类型 | 后缀 |
|---|---|
| 安装包 | `.msi .msix .msixbundle .appx .appxbundle` |
| 压缩／磁盘映像 | `.zip .7z .rar .tar .gz .bz2 .xz .iso .img .cab .jar` |
| 链接／脚本包／帮助 | `.lnk .vbe .jse .wsf .wsh .chm .psm1` |

### 文件变化

```text
USN 范围读取（采集不按展示目录或明细上限截断，同卷日志批量复用）
  → 按卷序列号、日志实例、完整文件 ID 关联，USN 去重／排序
  → 统计全部已取得可定位非目录变化文件
  → 明细资格 = 有新建/删除/改名/移动事实
               AND 整条保留链至少一个名称命中 kExecutableExtensions
  → 若最新记录当前映射路径存在且签名 Valid，排除该文件明细
  → 执行/下载关联仅用于优先排序
  → 目录内按关联优先、最近关键事件 ↓、路径/文件身份 ↑ 排序
  → 按各目录最优文件的同一顺序确定前 20 个初始目录
  → 初始目录各前 5 个文件标为初始候选；其余合格文件均保留为扩容候选
  → 初始成员按文件业务优先排序；扩容成员跨目录逐轮交错
  → 公共整体预算先选初始、再用共享余量扩容 → 恢复目录分组展示
```

20个目录与每目录5个文件是初始选材数量，不是永久上限或最低展示保证。扩容时，初始目录第6个文件与额外目录第1个文件从同一轮开始，各目录每轮至多提供一个候选；按最优文件确定的目录次序打破并列。实际展示可因共享预算收缩，也可使用余量增加目录或目录内文件。

后缀条件检查整条保留链的名称；同一文件从 `.exe` 改名为 `.docx` 时，仍可保留完整变化链。

| 集合／路径 | 规则 |
|---|---|
| 目录分布 | 按最后已知路径实际父目录；全部取得可定位变化文件，包括仅修改的数据文件、Valid、普通 `.js` |
| 文件身份 | 同路径不同文件分别计数；分布不是磁盘目录库存 |
| 时间 | 不设下界；未知保留，不推定年代 |
| 无追查文件目录 | 不单独展开；含追查文件的批量目录保留完整分布，不用数据文件填明细额度 |
| 路径关联 | 检查整条链，不仅末路径；仅线索，不证明同路径内容相同 |
| 路径锚点 | 已有父目录映射；USN 最大的已知完整路径 |
| 无法定位目录 | 不进入首轮，不生成 unresolved／内部定位行 |
| 历史提示 | 当前父目录映射和历史提示均不证明事件时点路径 |
| 签名检查 | 同当前路径复用；较早路径／历史提示不借当前同路径签名 |
| 非 Valid 当前结果 | 不存在、未知、Unsigned、Invalid、Unchecked 均保留明细 |
| 签名过滤 | 只影响明细，不改变变化文件分布 |

USN 累积原因与改名的调用内转换：

| 当前观察 | 事件 | 动作／下一观察 |
|---|---|---|
| 同一打开周期 | 创建／删除原因首次新增 | 展示该动作，记入本周期已见原因 |
| 同一打开周期 | 重复累积原因 | 不重复生成动作 |
| 同一打开周期 | CLOSE | 不将汇总旧原因当新动作；下周期重新开始 |
| 同一改名端点 | 连续重复记录 | 折叠重复端点 |
| 同文件身份旧／新名双端 | 同目录 | renamed |
| 同文件身份旧／新名双端 | 跨目录 | moved |
| 仅取得一端 | 任意 | 只描述已知端点，不虚构另一端 |

- 关键事件按 USN 顺序以 ` -> ` 连接；同记录内新建 → 路径变化 → 删除。
- 时间是已取得痕迹时刻，不保证每项物理动作精确发生时间。
- 不展开原始记录数、修改次数或改名计数；目录括号交全部变化文件数和扩展名分布。
- 来源不完整只说明实际影响，不生成解析诊断表。

### 可疑路径

```text
共同落地目录递归扫描
  → 候选必须满足公共位置匹配
  → 可执行后缀 → 当前文件验签
  → 排除 Valid，保留 Invalid/Unsigned/Unchecked
  → 软件根 = 最长登记安装根，否则公共软件目录推定
  → 有软件根：同根跨子目录合一组；无根：按下述目录后备
  → 按签名异常、无登记根、修改时间 ↓、路径 ↑ 选择
  → 每软件根前 15 个标为初始候选，其余合格文件保留为扩容候选
  → 初始与扩容阶段各自跨目录逐轮交错 → 公共字节预算 → 按目录展示相对路径
```

| 候选／统计边界 | 规则 |
|---|---|
| 位置 | 使用[公共落地匹配](../overview.md#常见落地目录)；未签名脚本不能绕过位置条件 |
| 重叠位置 | 扫描仍覆盖软件子目录内另行登记 TEMP 等其它类别 |
| 独立视图 | 不改变文件变化、进程签名和定点工具范围 |
| 统计集合 | 已采集目录文件总数与扩展名分布，独立于候选扩展名、签名筛选 |
| 软件分组 | 公共[安装目录匹配／推定](../overview.md#软件目录推定)；本次候选复用一个调用内解析实例，保留常见路径和厂商级合并，再核实非标准位置的软件布局；推定不等于登记安装 |
| 安装优先级 | 仅真实匹配登记根才降低优先级，不新增对象标记 |
| 逐成员字段 | 相对路径、大小、修改时间、签名；不另列样本／旧同类候选分布 |

落地候选扫描与目录分布统计各自执行下述遍历，各有独立的100000条工作上限；两者不共用递减计数或目录缓存。统计可能覆盖软件根内超出落地候选位置的文件。工作上限不随展示扩容改变。

目录扫描与统计流程：

```text
计算路径归一/去重 → 待扫描目录栈
while 栈非空且未停止、未达 kFileProjectionScanLimit:
    目录已访问 → 复用结果，不重复枚举／消费预算
    打开或枚举失败 → 保留本路径覆盖缺口，继续其它目录
    成功 → 按阶段收集候选或缓存直接统计，将非重解析子目录入栈
统计阶段自底向上汇总；重叠展示根复用该阶段子树
失败／截断／上限的不完整性 → 传播祖先；保留已取得候选
```

| 扫描条件 | 覆盖／输出 |
|---|---|
| 规范化同路径或重叠根 | 本次每目录最多一次，不解析链接或合并不同挂载别名 |
| 已访问但失败 | 后续重叠根跳过不清除原缺口 |
| 预算用尽 | 仅尚未访问根标未扫描，不重复报告已扫描根未开始 |
| 目录统计浅枚举 | 将本次剩余统计条目额度传给数据访问，在原生枚举过程中截断；截断沿既有不完整统计规则传播 |
| 重解析子目录 | 不跟随 |
| 统计 | 文件总数、类型分布、全部 matching files；扩展名忽略大小写升序，无扩展名 no extension |
| 不完整统计 | partial statistics；技术诊断写系统日志，不丢候选 |
| 不取得的统计 | 文件内容、额外签名、总大小、最早修改时间、子目录数 |

无软件根的目录后备：

```text
实际父目录 → 从最深目录向上
当前目录尚未归组候选 > kActivityDetailLimit → 收拢目录分支
其余成员按实际父目录分组，保留各落地目录根边界
不按扩展名／签名／安装标记／自身痕迹拆组
```

每个软件根／后备目录的全候选差异排序：

1. 在原签名／安装优先级内，以修改时间和路径选各扩展名代表。
2. 覆盖文件名（忽略大小写）、大小与签名组合的不同形态。
3. 再按原优先顺序补齐该档的其余成员，随后处理下一签名／安装优先档。
4. 前15个标为初始候选，后续标为扩容候选；两阶段分别按目录内次序跨目录逐轮交错。实际展示数量随共享预算收缩或扩展，展示时仍恢复原签名、安装、时间和路径顺序。

目录摘要仅随首个实际展示成员输出，不计 entries/shown；差异选择不证明同形文件内容相同，完整成员通过 file__search 按目录查询。

## 输出

字段表按实际 TSV 列序排列。目录上下文直接写路径值，以尾反斜杠标明范围，不加 directory 标签或占位列；表头每节一次，变化上下文随首个实际展示成员交付并计入字节预算，不计 entries/shown。时间、签名、账号与 TSV 编码使用 [overview](../overview.md#时间签名与文本编码)。

### Recent executions

上下文依次为所属用户、sources 来源组合和已知实际父目录；Prefetch 无所属用户，以 unknown 单列并按映像文件名合并，其它路径未知痕迹不按同名合并。来源组合按 prefetch、bam、userassist 顺序连接。

| 字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| run_at | Prefetch 为同名组保留时刻的最早值；其它来源为同用户、同目标的最新值 | 未知写 `-`；Prefetch 不代表首次执行 |
| name | 已知路径相对于目录的文件名；仅有来源名称时取其文件名部分；Prefetch 附 `xN` 执行次数 | 无完整路径不冒充已定位文件 |

### Recent file changes

每个实际父目录一组，括号摘要给全部已取得可定位变化文件数及扩展名分布，不是当前目录库存。每个文件的完整事件链为一个预算成员，count=1。

| 字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| file | 变化链最后已知路径在组内的文件名 | 同路径不同文件身份仍分别保留 |
| events | 按 USN 顺序以 ` -> ` 连接的关键事件；每项含痕迹时刻、动作和已知路径 | 时间未知写 `-`；单端改名只描述已知端点，不补造另一端 |

文件名与事件链各占一个单元格，完整拼接后一次 TSV 转义；不截断事件链。

### Suspicious paths

上下文为软件根或目录后备，括号摘要给当前目录内容的文件总数、matching files 与扩展名分布；区别于上一节的 USN 变化文件分布。不完整统计在该目录注明 `partial statistics`，分布只随首个实际展示成员输出。

| 字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| path | 当前候选文件相对于共同目录的路径，保留子目录 | 与组头组合定位文件，不重复完整前缀 |
| size | 当前文件大小，单位为字节 | 未知写 `-`，不补零 |
| modified | 当前文件最后修改时间 | 未知写 `-`，不推定近期修改 |
| signature | 当前候选文件的签名验证状态 | 未取得写 `Unchecked`；Valid 已按本节规则过滤 |

### Recent downloads

上下文依次为所属账号和浏览器；同账号下切换浏览器时只写变化层级。未知账号显示 `unknown`，不推定为同一身份。

| 字段 | 来源与含义 | 缺席与注释 |
|---|---|---|
| started_at | 浏览器记录的下载开始时间 | 未知写 `-`，不推定年代 |
| url | 来源记录中的完整 URL，保留 query／fragment | 筛选时忽略 query／fragment 不改变展示原文 |
| target_path | 已转为可定位本地路径的下载目标，按公共规则缩写 | 不能转换写 `-`；不展示无法解析的 target_source 原值 |
| current_state | 当前目标状态：`present (Valid/Invalid/Unsigned/Unchecked)`、`missing`、`unknown` | 无可定位目标或无法判定状态写 `unknown`；missing 不证明曾删除或下载成功 |

所有节均不展示 flags、来源证据位置、内部枚举数或采集诊断表；分组不改变来源身份和各节筛选规则。

## 预算与折叠

```cpp
inline constexpr std::size_t kActivityDetailLimit = 10; // 无软件根时收拢目录分支的候选文件数界线
inline constexpr std::size_t kFileProjectionScanLimit = 100000; // 落地扫描与目录统计各自的工作条目上限
inline constexpr std::size_t kFileProjectionInitialChangesPerDirectory = 5;
inline constexpr std::size_t kFileProjectionInitialFilesPerSoftware = 15;
```

| 预算层级 | 规则 |
|---|---|
| 四节整体 | 与其它三方向共用[总字节硬上限](../overview.md#预算)，方向及有候选子项取得软字节份额，余量共享；初始候选优先于扩容候选，完整对象放不下可继续尝试后项 |
| 文件变化明细 | 初始20个有合格追查文件的目录、每目录5个；全部合格文件生成候选行，其余参与扩容；实际数量随共享预算调整，目录分布仍计全部已取得可定位变化文件 |
| 可疑路径明细 | 每软件根初始15个，其余参与扩容；无根用目录后备，扩展名／签名／子目录／活动类别不重置初始数量 |
| entries/shown | 全部合格候选文件／字节预算后实际展示文件，包括未进入初始数量的扩容候选；目录总体与 matching files 独立 |
| 完整事件链 | 不截断，放不下整条折叠 |
| kFileProjectionScanLimit | 仅约束首轮落地扫描与目录统计，不限制按需工具／来源加工；达到时交未扫描范围 |

条目总量、展示量和未展示量按需要合并为内容开头的简注，不设统计小结或尾部折叠行，也不附工具名、参数模板或补查命令。来源、目录和对象路径随事实保留；排序、选择和分组见[子项表](#子项与顺序)及[判定规则](#判定规则)，display_order 仅恢复展示顺序。

## 实现要点

| 输入／扫描结局 | 范围语义 |
|---|---|
| 配置文件 | 本投影读取一次；同时构造[共同落地候选](../overview.md#常见落地目录)和执行记录用户路径筛选 |
| 历史路径 | 用完整候选分类，不受当前目录存在性影响 |
| 磁盘扫描／USN | 仅确认存在目录；不存在候选正常跳过 |
| 存在性检查／打开／枚举真实失败 | 保留缺口，技术原因系统日志，首轮只补简短失败注释 |
| Access denied | 不能用 skip_permission_denied 伪装为空目录 |
| 内部 LandingScanResult.records | 已取得候选，目录失败仍保留其它目录结果 |
| 内部 LandingScanResult.complete | 实际目录枚举／数量上限完整性，供 Suspicious paths 说明；不从 Gap 推断 |
| 可选签名／安装关联未知 | 不改变扫描范围完整性，不展开逐目标技术诊断 |
| 软件目录证据 | 读取及调用内复用归公共解析实例，不将投影扫描／统计私有结构传入；结构命中不改变候选位置、签名规则或登记优先级 |
| 目录缓存／停止 | 本次统计复用同一缓存、传任务停止事件；扫描算法见[可疑路径](#可疑路径) |

| 未知事实／边界 | 交付 |
|---|---|
| 大小／属性／USN 时间未知 | 缺席，不补零／普通文件；目录数量只计已知文件类型 |
| 已知变化身份，时间未知 | 可作候选，时间 `-`，不推定年代 |
| 当前执行候选修改时间未知 | 保留，不认定近期修改 |
| 下载目标无法转本地路径 | target_path=`-`、current_state=unknown；仅 URL 自身命中载荷后缀才进入首轮 |
| 无法解析的下载目标原值 | target_source 留来源工具，不展示解析原文，不以它查磁盘存在性 |
| 已枚举普通文件，后续元数据失败 | 保留身份／候选、大小和时间未知；不宣告目录枚举损失 |
| 范围说明 | 来自领域结局；辅助属性未知不升级整来源失败 |
| 安装登记 | 只用于归组与选择，不输出安装标记 |

投影不保存原始归档；完整事实通过对应工具查询。

## 完整投影示例

以下为合成数据，按实际顺序覆盖本方向全部 4 个固定小节、各成员表头与共享上下文；不是实机采集结果。共同 Host baseline 和 Task 属于[首轮装配](../../agent.md#首轮装配)，不在方向正文中重复。时间均为受调查主机本地时间。

````markdown
## Files

### Recent executions

2 entries, all shown.

Known paths merge only within each original user identity; unresolved non-Prefetch traces remain source-specific. run_at is the earliest retained Prefetch run or the latest trace time for that user and target in other sources. Prefetch names are folded with native RunCount totals as xN; x? means a count was unavailable. A shared name does not establish one path, and the earliest retained time is not necessarily the first execution. Traces without a recorded user remain separate.

```text
unknown
prefetch
run_at	name
2025-02-01T13:20:00	powershell.exe x12

IR-DEMO\\Analyst
bam
%USERPROFILE%\\Downloads\\
2026-11-29T08:40:00	helper.exe
```

### Recent file changes

2 entries, all shown.

Directory distributions include captured changed files, including data-only updates. Detailed chains require at least one name with an executable extension. Initial selection uses 20 directories and 5 files per directory; shared display budget may reduce or expand these counts. Paths use captured parent mappings; timestamps describe recorded traces.

```text
%USERPROFILE%\\Downloads\\ (20 changed files; .db: 8, .dll: 1, .exe: 1, .log: 10)
file	events
helper.exe	2026-11-29T08:35:00 created %USERPROFILE%\\Downloads\\helper.tmp -> 2026-11-29T08:36:00 renamed from %USERPROFILE%\\Downloads\\helper.tmp to %USERPROFILE%\\Downloads\\helper.exe
stage.dll	2026-11-29T08:37:00 moved from %TEMP%\\stage.dll to %USERPROFILE%\\Downloads\\stage.dll
```

### Suspicious paths

3 entries, all shown.

Member paths are relative to the shared directory. Initial selection uses 15 matching files per software directory; shared display budget may reduce or expand this count. Directory distributions describe captured files by type.

```text
%USERPROFILE%\\Downloads\\ (8 files; 1 matching files; .exe: 1, .pdf: 7)
path	size	modified	signature
helper.exe	32768	2026-11-29T08:36:00	Unsigned

%TEMP%\\ (20 files; 2 matching files; .dll: 12, .exe: 3, .txt: 5)
stage.exe	8192	2026-11-29T08:30:00	Unsigned
component.dll	-	-	Unchecked
```

### Recent downloads

2 entries, all shown.

A missing target does not prove deletion or a successful download. current_state describes the present file, not historical contents.

```text
IR-DEMO\\Analyst
Edge
started_at	url	target_path	current_state
2026-11-29T08:30:00	https://example.test/helper.exe?source=demo	%USERPROFILE%\\Downloads\\helper.exe	present (Unsigned)

IR-DEMO\\Demo
Edge
2025-08-01T11:00:00	https://example.test/package.zip	C:\\Users\\Demo\\Downloads\\package.zip	missing
```
````

四节依次展示执行痕迹、完整事件链、当前文件与下载。目录总体数独立于合格候选；matching files 为该软件根／后备目录全部合格当前文件数，entries/shown 分别为全部合格候选与实际展示文件数。大小、时间未知用 -，missing 只描述当前下载目标状态。

## 范围之外

不读取文件内容、不计算哈希、不做内容搜索、不展开压缩包，不推断文件用途；不展示系统目录内的常规更新文件。
