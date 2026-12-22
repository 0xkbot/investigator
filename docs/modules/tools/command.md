# 命令历史工具

## 职责

按模型发起的查询交付命令执行痕迹：PSReadLine 历史、4688 进程创建事件与 4104 脚本块。本领域直接负责来源采集、脚本块重组、标准库识别、活动分组与首轮小时聚合，供普通查询和进程首轮工具直接使用。

- 公开声明在 `src/tools/command.h`；查询、来源采集与重组、活动识别与聚合分别在 `src/tools/command.cpp`、`src/tools/command_collect.cpp`、`src/tools/command_activity.cpp`。
- 读者是[agent](../agent.md#react-调度)；跨领域命令特征和频率模型使用 [overview](overview.md)；命令领域的记录与小时聚合由本文件定义。

## 领域接口

### 命令记录与来源覆盖

```cpp
struct CommandRecord {
    std::string source;                      // psreadline、4688 或 4104
    std::optional<UtcTime> time; // 4688事件、4104末片观察或PSReadLine文件修改时刻；PSReadLine可缺席，后两者非执行时间
    std::string text;                        // 本次命令原文，或已按 ScriptBlockId 重组的脚本块原文
    std::optional<std::string> user;        // 4688创建主体、4104日志上下文、PSReadLine配置所有者；取不到时缺席，不混作同一身份角色
    std::vector<std::uint64_t> record_ids;  // 4688 为单个事件号；4104 为同一脚本块的全部分片事件号；psreadline 为空
    std::optional<std::string> script_block_id; // 仅 4104 有值，用于定点查询重组后的完整脚本块
    std::optional<std::string> history_path; // 仅 psreadline 有值，为历史文件路径
    std::optional<std::uint32_t> history_line; // 仅 psreadline 有值，为命令起始行号，同刻时按此排序
    bool command_line_recorded = true; // 仅 4688 的 CommandLine 缺席或空时为假，text 此时仅为 NewProcessName；两者均未记录时 text 为空，但仍保留创建记录身份与计数，不倒推当前审计策略
    bool script_block_complete = true; // 仅 4104：分片齐全且元数据一致，供库代码筛选拒绝不完整块
    std::vector<std::pair<std::string, std::string>> event_context{}; // 按原字段顺序保留上下文及重复项；具名键EventData/<JSON原名>，未名键EventData#<未名序号>，System字段另有固定前缀
    std::optional<std::string> process_id{}; // 仅 4688 的 NewProcessId 原值；逐次身份，不用于同类命令分组
    bool text_complete = true; // 4688载荷字段已完整且唯一取得；4104与块完整性同步，供文字筛选区分未知与确认不匹配
};
// 每次出现各占一条，不按 text 合并；结果按 time 倒序、同刻按来源 psreadline、4688、4104，
// 再按事件号或 PSReadLine 文件路径与起始行号升序。4104 先按 ScriptBlockId 与 MessageNumber 重组，
// 每个脚本块作为一条记录并保留其全部分片事件号；缺片时交付已取得片段，按块汇总缺片数、声明总数及首个缺片号，不逐片生成缺口。
// since 缺席时不设下界；给出时对 4688、4104 按事件时间过滤，对 PSReadLine 按文件修改时间过滤，后者非执行时间。
// script_block_id 是由工具入口检查过的非空十六进制与连字符标识，给出时将 ID 条件下推给事件查询，完整扫描该ID；忽略 since和until，不读取其它来源。
// sources 为空时采集全部来源，否则只读取指定来源；script_block_id 给定时忽略 sources。筛选和过滤由工具层负责。
// PSReadLine完整读取时间范围匹配的历史文件；来源确认不存在不算失败，访问/解码损失反映在该来源覆盖。
// sources同时保存已完成、部分和未开始的请求来源，停止不把后续来源标完整；均未取得时data缺席。
// 4104无可确认ID时保留无script_block_id的片段对象，标为不完整，原始record_id可核对；不补造块身份。孤立片段保留全部已取得EventData原字段，不能套用普通块排除正文/分片元数据的上下文规则。
struct CommandSourceCoverage {
    std::string source; // psreadline、4688、4104；只为本次请求的来源建项
    bool obtained = false; // 已取得事实或确认完整空范围
    bool collection_complete = false; // 命名空间/来源枚举、读取、解码均完成，不从Gap推断
    bool reconstruction_complete = true; // 4104重组结局；其它来源不需重组
    std::optional<bool> profile_scope_complete; // 仅PSReadLine：配置文件范围与路径定位完整
};
struct CommandHistory {
    std::vector<CommandRecord> records;
    std::vector<CommandSourceCoverage> sources; // 固定psreadline、4688、4104次序，只含请求来源
};
Result<CommandHistory> collect_command_history(std::optional<UtcTime> since, std::optional<std::string> script_block_id = std::nullopt, std::span<const std::string> sources = {}, StopEvents stop = {}, std::optional<UtcTime> until = std::nullopt);
```

## 工具

```json
{
  "name": "command__query",
  "description": "List recorded commands and script blocks by priority with complete paginated text, or read one reassembled script block by ID. Time bounds use event time for 4688/4104 and the whole history file's modification time for PSReadLine; they cannot date individual history entries. Use text to narrow history content.",
  "parameters_schema": {
    "type": "object",
    "properties": {
      "within_hours": {
        "type": "integer",
        "description": "Hours before the effective until. With since, the later lower bound applies; omit both for all retained history. Ignored with script_block_id."
      },
      "sources": {
        "type": "array",
        "items": {
          "type": "string",
          "enum": [
            "psreadline",
            "4688",
            "4104"
          ]
        },
        "description": "Sources to include; all when omitted. Ignored with script_block_id."
      },
      "text": {
        "type": "string",
        "description": "Only entries whose text contains this substring, case-insensitive. Ignored with script_block_id."
      },
      "script_block_id": {
        "type": "string",
        "description": "Read the reassembled 4104 script block with this hexadecimal ScriptBlockId (hyphens accepted); ignores the other filters and limit."
      },
      "limit": {
        "type": "integer",
        "description": "Activity groups per display window; defaults to 200, up to 2000. Ignored with script_block_id."
      },
      "since": {
        "type": "string",
        "description": "Inclusive lower time bound (ISO 8601; no offset means host-local). With within_hours, the later lower bound applies. Ignored with script_block_id."
      },
      "until": {
        "type": "string",
        "description": "Exclusive upper time bound (ISO 8601, up to 7 fractional digits; no offset means host-local). Defaults to the first call time. Ignored with script_block_id."
      }
    },
    "additionalProperties": false
  }
}
```

```cpp
inline constexpr std::uint32_t kScriptBlockDisplayLimit = 8000; // script_block_id 定点全文的每窗字节数

struct CommandActivity {
    std::vector<const CommandRecord*> records; // 借用来源，按时间、来源身份升序；来源在全部使用期间须存活且地址稳定
};
// 在整个已选集合内按完整正文、来源、账号、上下文、完整性和历史文件身份归组，不先切时间窗。
// 未知账号或不完整脚本块保持单条；返回组按分组键升序，消费者自行排序。
std::vector<CommandActivity> group_command_activities(std::span<const CommandRecord* const> records);
ToolExecution query_commands(ToolInvocation& invocation);
```

## 查询组织

```text
普通首调用:
    检查 sources 非显式空数组；公共 query_time_range 解析精确半开时间范围
    anchor = 首次调用时刻
    until = 显式精确排他上界，或 anchor
    since = 显式 since 与 until - within_hours 的较晚者；两者均缺席则无下界
    下推 sources、已有下界及冻结的排他 until，取得完整来源记录
    应用 text → 标准库完整内容识别 → group_command_activities
    组排序：非标准库优先、命令特征数 ↓、最近时间 ↓、来源及原始身份稳定打平
    组内：原始时间及身份 ↑
    生成范围/来源覆盖/必要概览 → 保存内存集合 → 公共分页

script_block_id 首调用:
    下推 ID → 只读取该完整块范围 → 保留全部分片身份、完整性和取得正文
    绕过普通参数筛选、来源选择及标准库识别 → 定点字节分窗

同参续调用:
    复用已取得集合与字节位置；不重新读取现场
```

| 条件／材料 | 契约 |
|---|---|
| 普通时间范围 | 未给 since/within_hours 时读取保留历史，不设下界；within_hours 相对有效 until，同时提供 since 时取较晚下界；精确半开范围与解析语义见[日志](log.md#查询组织) |
| 范围交付 | 事件与 PSReadLine 复查已有下界及排他上界；按包含下界／排他上界的值行给精确时刻，无下界写 `-` |
| 缩紧来源补查 | 保留同一冻结范围；无下界时继续省略 since，有下界时回填可逆的精确本地 since；until 回填同一精确排他上界，移除 within_hours，仅缩紧 sources |
| text | 在完整重组对象上匹配；未知账号／不完整块不合并，逐次身份及正文保留 |
| limit | 每窗活动组上限，不截断来源事件、痕迹或匹配集合 |
| 库识别 | [完整内容比较](#标准库代码识别)只降低工具优先级；投影可用相同结果过滤 |
| 概览触发 | 可比较多记录集合且事实需续窗；单个长正文、定点块不强制生成分布 |
| 概览交付 | 遵守[公共契约](tools.md#分布与覆盖)：首窗一次、不占活动 limit、不分页列桶 |
| 来源构成 | 仅过量概览按来源给确认／待确定对象数；不统计展示组数 |
| 来源限制 | 类型化完整性只用于状态与必要反馈；不另输出正常状态表或加工计数 |
| 普通正文 | 全部逐次身份与完整共同正文正常分页／UTF-8 分片，不生成明细文件或抽样 |
| 定点块窗口 | `kScriptBlockDisplayLimit`；元数据与全文共用，首窗反馈／协议预留 2048 字节 |
| 定点块身份 | 块 ID、完整性、全部分片事件号仅完整交付一次，过长可分片；续窗不重复诊断 |
| 定点重组结局 | 事件采集与 4104 重组均完成才可确认请求已完成；重组被停止时交代未完成范围，未交付块不等于不存在 |
| 定点无可归属块 | 只说明未取得重组结果；读取失败／不完整片段不证明块不存在 |
| 缺片 | 交已取得部分，首窗说明完整性与受影响事实，原始事件由 log__query 核对 |
| PSReadLine | 按历史文件修改时间筛选，保留原行身份；不提供执行时间／活动频率，不按条数截断 |

首轮的有限样本与预览独立于普通查询，不借用普通查询分页集合。

## 输出

- 来源范围、冻结时间边界与必要筛选上下文只交付一次；真实未取得范围由首窗 details 说明。
- 来源完整性来自 CommandHistory.sources 的类型化结果，不从 Gap 内容、数量或是否为空判断，不输出正常取得状态、重复总体数量或本窗交付计数。
- 原始输入、重组对象与来源记录不建立额外数量账本；概览仅计算当前选择需要的来源构成、特征与库识别分布。
- 4688 账号上下文标 Creator subject，4104 标 Event logging account，PSReadLine 标 History profile owner；文件修改时间不表示逐条执行时间，仍由来源名和时间列名表达。

- 无法归块项text_kind=unassembled_fragment，不伪造ScriptBlockId。
- PSReadLine 所属 profile 不证明操作者或执行身份，4104 System/UserID 不替代脚本执行主体。
- 不生成跨来源账号或执行小时总频数。

- 概览对 4104 单列完整标准库识别量、其他或未识别量；对已取得的命令特征给 `source feature confirmed_objects`，同一对象的特征可重叠，不相加成对象总数。
- 特征只描述文字出现，不推断行为或恶意。
- 每节以自己的 source/cohort 为分母，unknown 与预算未展示的 other 分开。
- 下一步只保留 1–3 条可执行调用：缩紧 sources 或绝对时间时保留原 text；已有 text 时不能用另一关键词替换并称作交集。
- script_block_id 或原始 record_id 只标 evidence_check，不声称重放统计组。

- 活动共享来源、账号按值行交代；真实对象属性与来源上下文保留 field/value 表，不重复来源、时间范围、原文字节数和正常完整性证明。
- 正文未完整或脚本缺片时在所属活动简注；已确认空命令、未记录命令与 image_path 回退保持区别。
- PSReadLine 实例只给 evidence，文件修改时间作为共同上下文一次交付；4688 实例给 event_time、evidence、process_id；4104 实例给 event_time、evidence、script_block_id。各活动只输出适用列头，保留全部逐次身份。
- 所有事实单元格只由 tsv_row 编码一次，原文独立围栏。

- 不完整或孤立记录有多个已取得命令/脚本文字字段时，每个原值独立围栏并标字段次序，不拼成完整命令或脚本；正文仍说明来源不完整。
- 完整命令或脚本在 text 原文围栏内交付，不当作表格单元格、不截短。
- 独立活动以原文为自然边界，各自保留元数据与实例表头；相同 schema 的连续实例不重复表头。
- 4688完整来源确认未记录命令行时text_kind为image_path；映像也确认未记录时为unrecorded。
- 载荷读取不完整或同名命令字段重复时为unresolved_payload，不能解释成日志未记录；保留记录身份与已读字段，不能当作完整命令。
- 属性本来未记录不追加来源缺口；来源整记录损失、截断及脚本重建失败照常说明。
- 定点脚本块的 script_block_id、record_ids 使用 field/value TSV，缺片在所属正文简注，正文仍按原文分片。

过量判断使用尚未加入领域概览时的完整展示项（含scope元数据），并从真实首窗预算扣除必要范围、公共反馈围栏和协议空间；与实际take_text_page使用相同活动项数及剩余字节数，不以默认窗口预算忽略首窗前缀。

- 普通查询每窗至多 limit 个事实活动项，活动组算一项；同时受公共64 KiB字节预算约束，表头、围栏和片段说明计入预算并预留公共反馈空间。
- 游标保存下一项及项内UTF-8字节位置。
- 超长项使用公共 `text_fragment: item=<n> byte_offset=<n> total_bytes=<n> complete=<bool>` 标记，不切断字符。
- 范围与概览不占活动项数；首窗必要覆盖先于可能超长的 scope 原文，概览一次交付，余量明确。
- 完整 scope 可按公共事实窗口续读。
- 同参续窗交付同一集合，真实来源未取得范围另由覆盖说明。
- 定点脚本块窗口使用本页定义的 `kScriptBlockDisplayLimit`（8000 字节）。

命令特征表与计数由 [overview](overview.md#类型名称与命令特征) 完整定义；本工具据此排序，不删除匹配事实。首轮小时聚合和有限预览由本领域提供，频率判定交给 overview；两者均不建立运行级统计状态。

- 普通与定点查询共用 take_text_page；正文、一次性元数据、片段说明和围栏均纳入预算，公共反馈预留空间。
- 普通窗口至多 limit 个活动项，超长项用公共 text_fragment 的 item/byte_offset/total_bytes/complete 续读。
- 不重复长元数据，不重查现场；来源选择和库代码识别不改变。

- 存在 text 条件时，text_complete=false 的来源对象保留为待确定候选，不完整4104不确认拼接缺口两侧的人工子串命中；4688完整载荷中本来未记录命令行与载荷读取失败分开，后者不当作确认空命令。
- PSReadLine按同一冻结的文件修改时间范围筛选；since 缺席时无下界，不纳入排他上界之后的修改时间。

状态显式来自选中来源身份枚举、重建和本次文本筛选依赖；已知不匹配的局部文本缺失不影响查询，辅助库识别失败不改变状态。Gap 不决定业务结局。

PSReadLine 文件修改时间未取得时仍保留已读命令行，时间字段写 -；先排除已知文本不匹配的记录，其余未知时间记录作为时间范围待确定候选。

## 标准库代码识别

```text
普通查询：先完成文字/时间筛选，只为保留集合生成参考
完整 4104 标准 Cmdletization 形状 → 提取候选 ClassName
  → 本调用启动一个 Windows PowerShell 5.1 辅助进程（30 秒，harness 作业）
  → 只读系统 CDXML，ScriptWriter 生成标准包装
  → 输入正文与参考各自仅规范化 CRLF→LF、去首尾 ASCII 空白，再计算 SHA-256
  → 完整摘要相同：投影可过滤；普通工具保留并降低优先级
```

| 参考生成边界 | 规则 |
|---|---|
| 描述文件 | 仅候选 ClassName 对应文件；读取／验签／生成期间持只读共享句柄，阻止并发写入或替换 |
| 信任条件 | Authenticode 有效且签发给 Microsoft Windows／Microsoft Corporation |
| 模块清单 | 有效微软签名；受限数据模式读取 |
| DLL | 仅清单中同目录有效微软签名 DLL 加载到辅助进程，用于参数类型解析 |
| 禁止执行 | 不导入候选 CDXML、不执行主机脚本块、不运行脚本模块／导入钩子 |
| 模块名／生成版本 | 磁盘文件名及已验签清单 NestedModules 拼写；当前运行时；HelpXml 开／关均可匹配 |
| 比较 | 不删除中间代码、注释或字符串；额外动作／函数体改动不匹配，历史旧包装不一致也保留 |

| 调用内控制阶段 | 事件／条件 | 动作／交付 |
|---|---|---|
| 准备输入 | 创建辅助输入 | 仅 ClassName，`CREATE_NEW` 写入 `artifacts/`，关闭写句柄；原子计数器分配序号 |
| 运行辅助进程 | 正常返回标准摘要集合 | C++ 按完整输入摘要判断，不传待执行脚本 |
| 运行辅助进程 | 整体不可用／超时／停止／输出无效 | 不筛除任何记录 |
| 生成单个参考 | 描述文件签名无效或生成失败 | 跳过该参考，相关记录保留 |
| 任意返回路径 | 调用结束 | RAII 删除输入文件、释放调用内状态；任务停止事件借用至等待完成 |

| 来源／失败 | 消费规则 |
|---|---|
| PSReadLine、4688、Import-Module、未知自定义脚本、不完整块 | 不尝试此过滤 |
| 只有函数定义／微软命名空间 | 不作为过滤依据 |
| 无法关联外层脚本的谓词等片段 | 保留块身份，不推断执行关系 |
| 普通查询参考失败 | 只失去降优先级能力；技术日志记录，无模型提示／采集缺口 |
| 流式首轮参考失败 | 保留活动，按 frequency_complete、filter_note 交付计数限制 |
| 正常库过滤 | 非采集缺口；过滤后零条不代表主机查完 |
| 原始读取失败、缺片、原始事件上限 | 按来源正常交付缺口 |
| script_block_id 定点 | 完全绕过识别，交原始重组与分片缺口；log__query 可读原始分片 |

## 命令事件首轮聚合

```cpp
inline constexpr std::size_t kActivitySampleLimit = 3; // 每代表小时最多展开的命令活动样本数
inline constexpr std::size_t kCommandPreviewBytes = 1024; // 4104 首轮预览总字节数，包含省略标记
```

- collect_command_activity(until,stop) 从来源当前保留历史流式累计小时/来源/账号计数，冻结上界，不设回溯天数。
- 每个活动仅保存SHA256身份及计数，不保存全部命令或脚本正文；每小时最多 kActivitySampleLimit 条样本按时间倒序及原始身份确定性保留，不以命令关键词判断脚本异常，样本不宣称是最终频数最多的活动。
- 聚合结果保留样本完整性和来源身份，投影仅交付关联小时、活动数量、补查身份与带必要完整性标记的正文预览，输出字段见[进程投影](projection/process.md#输出)。
- 该聚合只交付事实计数与预览，不拟合或判定异常；序列构造和公共模型调用由投影公共层完成。

- 4104库比较复用共用的规范化、类名识别和SHA256；流式观察只保存类名及正文摘要，再对实际出现的类一次生成本机参考并比较。
- 任何重组不完整的块保持可见，不凭部分摘要去库；参考生成不可用时保留所有活动，说明限制并禁用该来源基准。
- 普通工具继续使用自己的limit及完整分页，不借用首轮统计缓存。

流式聚合公开结果（复用本领域 CommandRecord，不另存完整正文）：

```cpp
struct CommandActivitySample {
    CommandRecord record; // 仅保留有界正文预览；来源身份及完整性不变，原文由来源工具取得。
    std::size_t records = 0; // 该活动在所属小时的来源对象数
    std::string activity_key; // 已由完整正文、来源、账号与事件上下文计算的活动指纹；不从预览重建
};
struct CommandActivityHour {
    UtcTime start{}, end{}; // 已观察小时的实际绝对区间
    std::string user; // 原始账号 SID；未知为空串，不假定同一身份
    std::size_t records = 0; // 去库后的该小时来源对象数
    std::vector<CommandActivitySample> samples; // 有界未过滤活动样本，不代表全体
};
struct CommandSourceActivity {
    bool obtained = false; // 已取得来源或确认空范围；不由 hours 是否为空判断
    bool frequency_complete = false; // 通道起点已知、身份计数、所需重组与库参考均完整，允许建立基准
    std::optional<UtcTime> first_seen; // 通道最早保留时刻；扫描更早有效时间时前移，不能用该类型首条命中补造
    std::string filter_note; // 库参考不可用时影响计数解释的说明；正常或仅技术诊断时为空
    std::vector<CommandActivityHour> hours;
};
// 固定4688、4104次序，无时间下界地扫描保留日志，只统计 time < until；保留小时计数、指纹及有界样本。
// 停止保留已取得部分，由调用方阻止发送首轮；来源未取得与不完整由各项显式交代。
// 全部状态归本次同步调用，不保存原文全集、运行级缓存或归档；异常向任务边界传播。
std::array<CommandSourceActivity, 2> collect_command_activity(UtcTime until, StopEvents stop = {});
```

```text
每来源：query_event_channel → 真实通道起点或未知
    → scan_events 无下界、旧到新、time < until，不限制来源条数
    → 起点已知且读到更早有效时间：前移起点；未知起点保持未知
    → 4688 解析 / 4104 重组 → 小时计数、活动指纹、有界预览 → 完整参考去库
    → 通道起点、读取、重组、去库均完整才允许基线
进程投影：独立来源/账号序列 → 公共频率统计 → 区间、代表小时样本及原始补查入口
```

- 每小时至多保留 `4 * kActivitySampleLimit` 个不同活动的短预览候选，按最近时间及来源身份排序；完成库比较后交付其中最多 kActivitySampleLimit 个未过滤活动。
- 保留候选不是全部活动，库过滤后可能不足 kActivitySampleLimit 条或没有样本，但不影响完整小时计数和活动指纹计数。
- records 按对应来源的进程创建记录或重组脚本对象计数，不能解释为独立命令执行总数；过滤后为零的已观察小时仍保留，供基准比较。
- 样本交付聚合时已有的完整活动指纹供本次投影复用正文；不完整块或未知账号仍沿用各自来源身份，不合并。
- 4104 超长预览在 kCommandPreviewBytes 总字节内保留正文首尾，中间用明确省略标记连接；两端不切断 UTF-8 字符。
- 4688 仍取命令行前256字符。

| 全历史资源 | 随保留历史增长的工作量 |
|---|---|
| 读取 | 遍历全部匹配事件；不以日期或条数截断首轮输入 |
| 小时聚合 | 来源／账号小时桶、各桶不同活动指纹及有限预览 |
| 4104 重组 | 块身份、分片摘要及原 record_id 关系；未完成正文仍受既有 64 MiB 工作上限约束 |

## 实现要点

- **来源时钟**：PSReadLine 文件修改时间按 [common](../common.md#来源时间换算) 用 `clock_cast` 转绝对时刻后过滤，交付时使用公共本地时间格式。

#### 命令覆盖

- 4688 缺命令行的处理见 `CommandRecord`；缺命令行或映像路径属于来源未记录的属性，不追加全源缺口，创建次数仍保留。
- `CommandHistory.sources` 逐来源交代取得及完整性：事件枚举未穷尽、整记录损失、历史配置范围或文件读取失败、停止使 collection_complete=false；4104不能形成块或块未完整重组使 reconstruction_complete=false。

| 4688 上下文／身份 | 保存位置 |
|---|---|
| CommandLine、NewProcessId、SubjectUserSid 之外全部 EventData | event_context |
| System/Level、存在的 System/Security/@UserID 与 System/Keywords | event_context |
| 主体 SID | user |
| 新进程 PID 原值 | process_id |

- 上下文按原字段顺序保留重复项，具名键为 EventData/ 加 JSON 编码的完整原名，未具名键为 EventData# 加仅在未名元素内递增的序号；System字段独立追加。
- 来源身份不与展示别名混同，缺席与显式空值分开，不展开原文。

#### 脚本块重组

定点查询：`*[System[(EventID=4104)] and EventData[Data[@Name='ScriptBlockId']='<id>']]`；事件号与块 ID 位于同一事件谓词。

| 当前重组观察 | 输入／条件 | 动作／结局 |
|---|---|---|
| 无块身份 | ScriptBlockId 缺失／空 | 保留来源 record_id 的不完整片段，交付来源缺口，不伪造块 ID |
| 有块身份 | 有效 MessageNumber／MessageTotal | 按 ScriptBlockId 归组、序号拼接；只遍历实际取得片段 |
| 已有片段 | 重复同号相同正文 | 保留原来源关系；全文释放后仍用分片摘要识别重复 |
| 任意块 | 序号／总数无效、总数不一致、同号正文冲突、账号／上下文不一致 | 记录缺口，script_block_complete=false |
| 枚举结束 | 缺片 | 保留已得片段，说明缺片号，不将部分正文当完整块 |
| 流式工作材料 | 未完成正文总量超过 64 MiB | 继续读身份／分片摘要，说明重组损失，禁用来源频率基准 |
| 构建结束 | 完整片段齐全且元数据一致 | 完整块；同步观察器生成活动指纹／可选库摘要后释放正文 |

| 内容／资源 | 约束 |
|---|---|
| event_context | 除 ScriptBlockText／ScriptBlockId／MessageNumber／MessageTotal 外全部 EventData，及 System/Level、存在的 System/Keywords；重复字段与原顺序保留 |
| 孤立片段，一个 ScriptBlockText | 原值放 text |
| 孤立片段，多个 ScriptBlockText | 不拼接；逐原字段围栏及原 record_id，context 保留字段身份 |
| 未完成块 | 不按主机声明的超限片数循环，不凭部分摘要去库 |
| 共同加工 | 普通查询／首轮聚合复用 4688 解析、4104 重组、规范化和参考比较 |
| 同步观察器 | 完整正文暂时可用时计算摘要，交付身份／摘要／完整性；回调仅同步借用 |
| 普通查询 | 保存请求内完整正文，不受流式 64 MiB 工作材料上限约束 |
| frequency_complete | 通道起点未知、停止、枚举中止、整记录损失、重组失败、资源限制均置假，不将限制伪装为来源穷尽 |

PSReadLine 文件修改时间未取得时，仍读取可定位历史文件的全部正文并保留行号与来源路径，CommandRecord.time 缺席；不伪造执行时间、不将辅助时间失败提升为来源身份枚举损失。当前查询依赖该时间时由工具按所选记录判为待确定候选。

- 摘要使用本次调用持有的 SHA-256 provider，每次摘要使用独立 hash 句柄，调用结束释放；不跨线程共享、不缓存事实，也不为每条记录重复取得 provider。
- 摘要器、内部观察记录与库识别辅助函数仅供 command.cpp、command_collect.cpp、command_activity.cpp 协作，声明留在 command_internal.h，不作为其它领域调用的接口。

## 示例

- 以下为合成数据。
- `command__query` 参数为 `{"sources":["psreadline"],"text":"Get-Date"}`，一个活动的正文片段如下，省略范围与公共外层围栏。
- 这里的时间属于历史文件，不是这条命令的执行时间；原文中的反引号、反斜杠等不会按 TSV 再解码：

````text
Source:
psreadline
History profile owner:
HOST\\alice
field	value
text_kind	command
history_file_modified_at	2026-11-27T09:30:00.0000000

instances:
evidence
C:\\Evidence\\ConsoleHost_history.txt:12

text:
```text
Get-Date
```
````

4104 定点补查使用 `{"script_block_id":"6b1f0c3e-3a7d-4e5b-9a63-0b2c51c8d7f1"}`，忽略普通时间与文字筛选。缺片时展示已有正文和块完整性，不把观察到的片段称为完整脚本。

## 范围之外

不执行命令、不解析命令语义、不重建完整命令行树、不做跨主机关联；不读取 PSReadLine 之外的终端历史文件。
