# 事件日志工具

## 职责

- 按模型发起的查询交付事件日志事实：按 XPath 查询一个通道的事件。
- 表达式无效时 `failed` 并交付系统给出的说明。
- 通道最早保留记录供[安全日志](projection/security_log.md#子项与采集范围)与[进程](projection/process.md)投影确定时间覆盖。
- 读取归[事件日志](../data/eventlog.md)。

声明与实现在 `src/tools/log.h`、`src/tools/log.cpp`。读者是[agent](../agent.md#react-调度)。

## 工具

```json
{
  "name": "log__query",
  "description": "Query one event channel with an XPath filter in the requested direction, or read a single record by number.",
  "parameters_schema": {
    "type": "object",
    "properties": {
      "channel": {
        "type": "string",
        "description": "Full channel name, such as Security, Microsoft-Windows-Sysmon/Operational or Microsoft-Windows-Windows Defender/Operational."
      },
      "xpath": {
        "type": "string",
        "description": "Windows Event Log XPath subset without the Query element, such as *[System[(EventID=4624)]]. contains() and starts-with() are unsupported; select by event ID and time, use text for payload substring matching. Defaults to *."
      },
      "text": {
        "type": "string",
        "description": "Case-insensitive substring in one original EventData value or UserData XML, applied within the requested scope before grouping. Ignored with record_id."
      },
      "record_id": {
        "type": "integer",
        "description": "Record number to read one event; xpath, text, field_match, group_by, since, within_hours, until and order are ignored when given."
      },
      "since": {
        "type": "string",
        "description": "Inclusive lower time bound (ISO 8601; no offset means host-local). With within_hours, the later lower bound applies."
      },
      "within_hours": {
        "type": "integer",
        "description": "Hours before the effective until. With since, the later lower bound applies; omit both for all retained history."
      },
      "until": {
        "type": "string",
        "description": "Exclusive upper time bound (ISO 8601, up to 7 fractional digits; no offset means host-local). Defaults to the first query's current time; continuations retain that range."
      },
      "order": {
        "type": "string",
        "enum": [
          "priority",
          "newest_first",
          "oldest_first"
        ],
        "default": "priority",
        "description": "Activity ordering; defaults to priority. Use oldest_first to inspect earliest matching records. Ignored with record_id."
      },
      "limit": {
        "type": "integer",
        "description": "Activity groups per display window; defaults to 200, up to 5000."
      },
      "group_by": {
        "type": "array",
        "items": {
          "type": "string"
        },
        "description": "Original EventData Name attributes to group jointly, within separate provider/event_id/version cohorts. Complete facts remain paginated. Ignored with record_id."
      },
      "field_match": {
        "type": "array",
        "items": {
          "type": "object",
          "properties": {
            "field": {
              "type": "string",
              "description": "Original EventData Name attribute; exclusive with system."
            },
            "system": {
              "type": "string",
              "enum": [
                "provider",
                "event_id",
                "version"
              ],
              "description": "Parsed event identity; exclusive with field."
            },
            "values": {
              "type": "array",
              "items": {
                "type": "string"
              },
              "description": "Exact complete ordered value vector. Empty means the named EventData field is absent. SID fields accept the displayed account identity."
            }
          },
          "required": [
            "values"
          ],
          "additionalProperties": false
        },
        "description": "Exact conditions ANDed with the original XPath, text and time scope. Specify field or system in each condition. Ignored with record_id."
      }
    },
    "required": [
      "channel"
    ],
    "additionalProperties": false
  }
}
```

```cpp
ToolExecution query_events(ToolInvocation& invocation);
```

## 查询组织

#### query

- 空 xpath 按 * 执行。
- 时间范围由公共 [query_time_range](overview.md#时间签名与文本编码) 解析；within_hours 从有效 until 向前计算，同时提供 since 时取较晚下界，检查时长与减法范围。
- 两者均省略时不设时间下界，读取通道在截止时刻之前的全部保留历史；不以异常统计筛除匹配事实。
- 首次调用冻结可选下界及绝对上界（未给 until 时为首次调用时刻；显式 until 保留原精度，作为不包含的截止时刻），范围和 xpath 下推 scan_events，完整枚举所选范围。
- 续窗交付首次查询已捕获的结果，沿用冻结的时间范围，不重新按当前时刻计算截止。
- limit 为每窗活动组数（默认200，上限5000），不截断来源。
- record_id 定点读取忽略其它范围、分组和精确条件。
- group_by 只改变概览，不替代或去重完整事实。

#### 正文过滤

- text 在扫描回调内逐个完整取得的 EventData 值与可选 UserData XML 做不敏感子串匹配，不匹配跨字段拼接文字，不下推不支持的 XPath 函数。
- 任一完整值命中即可确认；无命中且 event_data_complete 与 user_data_complete 均为 true 才确认不匹配，否则保留为待确定候选。

#### 时间格式

- `since` 与 `until` 使用公共 `parse_time` 解析 ISO 8601 时间（最多 7 位小数；上下界均保留精度，范围为 [since,until)），默认使用不带偏移的受调查电脑本地时间，如 `2026-11-05T09:03:30`；显式数字偏移和来源 UTC 的 `Z` 仍可解析为绝对时刻。
- 夏令时歧义或不存在的本地时间需要显式偏移，解析失败时 `failed` 并给出期望格式。
- 回执始终按公共时间函数转换为受调查电脑本地时间。
- **账号字段**：遵守[账号显示](overview.md#账号显示)；`xpath` 原样下推，不改写其中的身份，按账号筛选时使用 `TargetUserName` 等名称字段。

### 精确条件与联合分组

- `group_by` 的元素只接受原始 EventData Name，不接受路径、XPath、表达式或统计函数；名称区分大小写，重复名称为参数错误。
- 显式空数组等同未请求。
- 每个字段的组键是该名称全部出现值的有序向量：`[]` 是已确认缺席，`[""]` 是单个空文本，`["-"]` 保留原占位值，`["a","b"]` 保留重复字段及其顺序。
- 未命名字段不以显示名 DataN 参与这些参数。
- 联合键总包含 provider、event_id、version（未知版本单独分组，不能当作 0）；只统计实际出现的联合键，不展开字段笛卡尔积。

- `field_match` 的每项必须恰有 field 或 system 之一，values 必须为字符串数组；同一字段或 System 身份出现重复条件为参数错误。
- field 取原始名称的完整有序向量，与 values 做精确相等比较。
- 比较 XML 解码后的文本，区分大小写，不去首尾空白，不归一数字、IP 或占位符。
- 成功读完的字段缺席可被 values=[] 精确选中；当 event_data_complete=false 时，字段向量相等不能确认，但已观察到不可能是目标向量子序列的值仍可确认不匹配。
- 所有条件与原 XPath、text、时间取 AND：任一已知不匹配即排除，其余有依赖未知则保留待确定候选，全部确认才计入 matched_records。

- system 只接受 provider、event_id、version，values 必须恰有一个值；provider 精确匹配已有身份文字，event_id 和 version 使用各自类型范围内的规范十进制字符串。
- 未知 version 使该条件待确定，不能用空向量或 0 代替。
- 精确条件在扫描回调内执行，不拼接 XPath；原 XPath/text 原文保留，含单双引号的值只由 JSON 承载。

- SID 命名字段沿用公共账号显示及逆向还原：分组键保留来源 SID，显示有效 SID 时转换为账号身份，field_match 输入还原后再比较。
- 非 SID 字段不做账号推断。
- 生成整组查询前必须检查显示值能够无歧义还原成原组键；无法还原、生成时间参数无法通过公共解析器精确回填、版本未知或完整参数超出概览额度时，只提供 record_id 证据核对，或明确标记为未限定版本的子范围查询，不能称为整组复算。

### 首窗概览

- 普通查询的完整事实超过项数或字节窗口时给有界概览；显式非空 group_by 也是定向统计请求，小结果仍交付请求的联合统计。
- 单记录或长正文不因分片自动产生频数分布。
- 概览遵守[公共预算与分页](tools.md#分布与覆盖)，完整放在首窗、不计事实 limit；原始事实随后仍完整分页。
- 首窗必要覆盖先于长scope；实际来源或记录范围损失有界说明一次，技术诊断不生成续窗。

- 概览标题明确只统计已取得的确认匹配事件。
- 默认构成按 provider/event_id/version 统计确认匹配的原始事件数，同时给 first_observed、last_observed、active_hours、peak_hour_start、peak_records 与 peak_share。
- 每个已展示类型核心行附一个实际代表 record_id；原始具名字段名称放在独立有界附件，不与核心构成行争用一个不可拆项。
- 附件按代表记录去重交付已观察字段名称；字段名独立成行，原名完整保留；仅在依赖未取得或名称因预算未展开时简注，正常状态与布局计数不另成字段。
- 附件自身放不下时不影响其它类型核心行；必要未展开量用所属内容的短说明表达。
- 它只说明代表记录已观察字段，不冒充该事件类型的完整模板，供模型选择下一次 group_by。
- 小时按绝对时刻分桶，输出按主机本地时间；夏令时回拨的重复标签不合并，必要的下钻边界使用显式 offset 或 Z 以消除歧义。
- 首尾不完整小时不能直接解释为可比小时率；peak_share 只是本次已观察到的时间集中度，没有历史基准时不评估统计异常。
- System/UserID 是日志上下文，不默认生成跨事件业务账号分布。

- 联合统计只使用 EventData 完整取得的确认匹配记录。

- 联合表前用一句话说明参与统计的记录数；存在分组依赖未知时补充其记录数，后者不计入已知组。
- 字段列名沿用 EventData/ 加 JSON 编码原始名称，保留空名称和特殊名称差异；各字段值使用完整 JSON 字符串数组，再由 tsv_row 编码一次，区分字段缺席、空串与重复向量。
- 联合行给 records 及 observed_share，比例分母为该类型参与联合统计的已取得记录数；不外推完整匹配集合。
- 联合表已经承载各字段的已知值形状，不另生成逐字段缺席／空串／重复／基数边际统计或正常覆盖状态表。
- 预算未展开的已知组及记录数仅在确有省略时短句交代，不输出正常布局计数。

- 可放下的分类全部交付；过量时交替选择记录数最多、最少的已知组，重复组只显示一次，同计数按完整身份和组键稳定打平，预算不足便停止。
- 未展示的已知组给精确组数及记录数。
- 显式联合分组在完整桶表可放入概览时保留已知值及数量；若全是单例且完整桶表放不下，只简注组数及没有压缩选择性，不挑选单例生成收紧入口。原始事实继续完整分页，超长值不截短后生成等值参数。

- 概览给至多三条带依据的后续调用，使用 intent、tool、arguments、reason 四列 TSV；tool 为 log__query，arguments 为完整 JSON，intent 区分 select_subset 与 evidence_check。
- select_subset 保留原 XPath/text、可选下界和冻结上界，再添加结构化精确条件；原查询无下界时继续省略 since，小时入口才增加该小时下界。
- 后续调用用公共 format_time_argument 精确回填原半开边界，不裁去亚秒；仅实际缩紧字段或小时范围，无下界时仍省略 since；不能把 text=A 替换成 B 声称收紧。
- 只读一条代表记录的 record_id 调用是 evidence_check。
- 改参数重新读取现场，不承诺复用上次取得集合；来源未读全时仅报告 observed 数量和比例，完整范围总量未知。

## 输出

- 普通列表在本次已取得集合内分组，独立活动以原文为自然边界。

| 共同 field/value TSV | 标签／内容 |
|---|---|
| 基本字段 | 身份、来源、版本、账号、Keywords、共同 EventData |
| 具名 EventData | `EventData/` + 原始 Name 的完整 JSON 字符串，如 `EventData/"CommandLine"` |
| 未命名 EventData | 仅按未名字段次序使用 `EventData/[unnamed:1]` 等标签 |
| 不撞名条件 | 具名字段始终保留 JSON 字符串边界 |

- 值由 tsv_row 转义一次。
- 同组实例以 record_id、time 及实际逐次变化字段组成动态列；字段名按完整有序来源形状集中在一份表头，每个事件一行。重复字段仍占各自列，空值写 `""`；无逐次变化字段时只给 record_id/time，不补空字段列。
- 单条事件使用 field/value TSV。
- ScriptBlockText、CommandLine 和 UserData XML 保留原始文本围栏，不转为表格单元格。
- 工具不抽样、缩短事件正文或生成原始明细归档；同参数正常分页交付完整已取得结果，record_id 可定点读取。
- limit 按展示活动组；必要分布按原始事件数计算，不输出本窗交付计数或重复总体匹配数。
- 首轮投影独立选择摘要与样本。

- 默认组键为通道、provider、事件 ID、System Version（含是否缺席）、级别、System 用户 SID、Keywords、完整 EventData（名称、值、顺序）和 UserData XML。
- Security 通道且 provider 为 `Microsoft-Windows-Security-Auditing` 时，只对下表实例字段允许值不同；字段名称、是否存在和顺序仍参与判定，其它字段全部保留在键中。
- 不同账号、来源、目标、操作结果及未知字段不会因实例字段白名单而混组。
- 配置变更活动另按下述规则表达成对旧／新值，不能描述成相同修改。

| 事件 ID | 实例字段 |
|---|---|
| 4672 | SubjectLogonId |
| 4624 | SubjectLogonId、TargetLogonId、TargetLinkedLogonId、LogonGuid、IpPort、ProcessId |
| 4625 | SubjectLogonId、IpPort、ProcessId |
| 4648 | SubjectLogonId、LogonGuid、TargetLogonGuid、ProcessId、IpPort |
| 5140、5145 | SubjectLogonId、IpPort |
| 5156 | Direction 为 %%14592 或 %%14593 时的 SourcePort；其余方向无实例字段 |

- Defender 规则仅接受两个 Windows Defender 通道、`Microsoft-Windows-Windows Defender` provider 与 Version 0。
- 5007 的 Old Value／New Value 各一次，二者按 `注册表配置项 = 值` 分解且配置项原文相同，才归为 DefenderConfiguration；配置项必须为 HKLM／HKCU 或完整 HKEY_LOCAL_MACHINE／HKEY_CURRENT_USER 根路径。
- 任一旧／新原文包含多个 ` = ` 分隔符时存在配置项与数据的边界歧义，退回完整载荷，不猜测分隔位置。
- 其它字段仍完整参与组键，旧、新完整原文作为成对实例保留。
- 工具完整分页保留全部逐次变更对。
- 配置项相同不代表修改相同，不以最后值替代历史。
- 解析失败或重复字段退回完整载荷分组。

DefenderOperation 仅下列已核对字段作为逐次实例：

| 事件 ID | 实例字段 |
|---|---|
| 1000 | Scan ID |
| 1001／1002 | Scan ID、Scan Time Hours／Minutes／Seconds |
| 1006／1007／1116／1117 | Detection ID、Detection Time |
| 1150／1151 | Last AV／AS security intelligence age、Last quick／full scan age |
| 1150／1151（续） | AV／AS security intelligence creation time、Last quick／full scan start time、end time |

- 产品与引擎版本、状态、威胁、目标路径、进程、用户、动作、错误、触发方式及其它字段继续区分。
- 重复字段或未知版本不应用实例规则。

- Windows PowerShell 通道、PowerShell provider、Version 0 的 400／403／600／601 才尝试 PowerShellContext。
- 恰有三个未命名 Data，按未命名字段次序展示为 Data1／Data2／Data3；真正 Name 为 Data1 等的字段不能冒充未命名模板。
- 第三个未命名字段只接受对应事件的十五个已核对单行键值上下文项，空行可忽略，未知键、重复键、无键值行及缺必需项均回退原始载荷。
- 400／403 的 NewEngineState、PreviousEngineState 与 Data1／Data2 一致；600／601 的 ProviderName、NewProviderState 与之对应。
- HostName、HostApplication、HostVersion、EngineVersion 等原值保留；SequenceNumber、HostId、RunspaceId、PipelineId 为实例字段。
- 600／601 的 Data1 与 Data3/ProviderName 作为成对实例，按共同主机上下文及 Provider 状态归组；所有组正常分页保留完整 Provider 对应关系。
- HostApplication 多行或格式无法明确解析时保留完整原文，不推断归属自身。
- 状态仍区分，Provider 差异保留在逐条实例中，计数是来源事件数，不称为脚本执行次数。

- Sysmon 目录活动仅接受 `Microsoft-Windows-Sysmon/Operational` 通道、`Microsoft-Windows-Sysmon` provider 的已核对版本：11/v2、23/v5、26/v5。
- 必需模板字段各出现一次，ProcessGuid 为大括号包裹的 38 字符非零 GUID，ProcessId、Image、User 有值，TargetFilename 可解析为绝对路径且有直接父目录时才归入目录活动；否则按完整载荷处理。
- 目标直接父目录代替 TargetFilename 的文件名参与组键；进程实例、账号、规则、IsExecutable、Archived 和其它非实例字段仍须相同。
- 已知模板之外的版本不套用该规则。
- 11 的逐条变化字段为 UtcTime、TargetFilename、CreationUtcTime；23/26 为 UtcTime、TargetFilename、Hashes。
- 字段仍保留名称、存在性和顺序。
- 目录活动交付全部逐次记录身份与目标路径；11 可能记录创建或覆盖，不能称为新建文件数。

载荷未完整取得的事件不应用依赖完整载荷相等的活动模板，按各记录身份保留已取得字段，避免将未知字段差异合并。

- 普通列表默认 priority：Critical/Error/Warning 级别优先、组内原始记录数倒序、最近时间及身份稳定排序；不为审计事件伪造级别。
- 显式 newest_first/oldest_first 按组时间排序，组内完整保留来源时间顺序。
- 每窗最多交付 limit 个完整活动项，正文、概览、scope 与自适应围栏合计不超过 kOutputPreviewBytes 字节；概览独立于活动项数，首窗事实预算扣除已交付概览的实际字节。
- 完整 scope 只交付一次，过长时作为独立项分片，但不能挤掉首窗必要覆盖。
- 活动组算一项；单项超过预算时按 UTF-8 字符边界分片，片头交代 item、byte_offset、total_bytes 与 complete，完整项目中保留 provider、事件 ID 与记录号。
- 分片仍按公共偏移与 complete 续读；原文均最终交付，不静默截断。
- 续窗使用保存的完整展示结果，不重新采集。
- System Keywords 存在时原样显示，保留审计成功／失败等结果差异。

- 首次交付实际生效的范围上下文与必要筛选值；record_id 模式仅给通道与记录身份，不为被忽略参数补占位列。原查询条件已在工具调用中保留，回执不复写整份参数 JSON。
- 时间边界表示来源层精确执行的绝对时刻，按受调查电脑本地时间展示（7 位小数）；无下界写 -；record_id 模式不输出被忽略的范围与排序项。
- start 只来自显式 since 或 within_hours；两者均省略时为 -，不添加默认下界。显式 until 就是精确排他 end；缺省 end 是首次调用时刻。
- 精确范围交给 eventlog 来源层执行：其内部保守下推整秒包络并在解析后统一裁边；工具回调不重复裁边，回执仍是原精确范围。
- 分页保持首次查询范围。
- 真实未取得范围与筛选依赖未知由首窗 details 和所属事实说明；类型化枚举／解析完整性只用于状态判定，不重复交付正常完整性字段、总数账本或本窗计数。
- exhausted 不代表解析无缺口或日志未被清除；分页 has_more 只表示已取得集合尚有未展示窗口。
- 工具用原始枚举结局及载荷读取结局生成覆盖信息，不解析缺口文字。
- EventData/UserData 未完整在所属记录旁简注，筛选待确定记录明确标为未确认；真实扫描范围损失在首窗说明，状态为 limited。
- 内部 records_complete 仅表示无整记录损失，EventData/UserData 的读取结局独立参与状态，不能把身份完整当作载荷完整。
- 概览只统计已确认匹配的取得记录；待确定候选、整记录损失与来源未穷尽不允许推断完整范围总量。

续窗采用公共文本项分片协议；每个完整活动项的共同元数据与实例表各有一次表头，不逐实例重复表头。

状态显式来自本次请求的身份枚举、保留事件载荷和筛选依赖；不通过 Gap 空与否推断完整性。正常分页与分组不会改变状态。

## 示例

- 以下为合成数据。
- `log__query` 参数 `{"channel":"Microsoft-Windows-PowerShell/Operational","record_id":90233}`，单事件正文片段如下，省略 scope、其它已取得字段与外层围栏。
- 原始 ScriptBlockText 独立成围栏；这里的 MessageTotal=2 仅是该事件的来源字段，单条事件读取不负责重组完整脚本：

````text
field	value
record_id	90233
time	2026-11-21T09:30:52.0000000
channel	Microsoft-Windows-PowerShell/Operational
provider	Microsoft-Windows-PowerShell
event_id	4104
level	Verbose
EventData/"MessageNumber"	1
EventData/"MessageTotal"	2
EventData/"ScriptBlockId"	6b1f0c3e-3a7d-4e5b-9a63-0b2c51c8d7f1
EventData/"Path"	C:\\Evidence\\u.ps1

EventData/"ScriptBlockText":
```text
$c=New-Object Net.WebClient;
```
````

联合分组示例（数字只用于说明单位与格式）：

```json
{"channel":"Security","since":"2026-11-27T02:00:00","until":"2026-11-27T02:59:59","group_by":["TargetUserName","IpAddress","LogonType"],"field_match":[{"system":"provider","values":["Microsoft-Windows-Security-Auditing"]},{"system":"event_id","values":["4625"]},{"system":"version","values":["0"]}]}
```

```text
EventData/"TargetUserName"	EventData/"IpAddress"	EventData/"LogonType"	records	observed_share
["alice"]	["192.0.2.10"]	["3"]	8000	88.89%
["admin"]	["198.51.100.8"]	["10"]	100	1.11%
["bob"]	["192.0.2.10"]	["3"]	900	10.00%
```

- 这里分母是同一 provider/event_id/version 下 EventData 完整取得的 9000 条确认匹配记录。
- 整组查询保留上次范围并加入对应 field_match，不能用一个 record_id 代替该组。
- 分组依赖未取得的记录数与预算未展开的已知组数／记录数分别简注。

## 范围之外

- 不做跨通道联合查询、跨事件关联或已采集范围之外的历史统计；目录活动只对已核对模板组织来源事实，不判断其是否正常。
- 只解析上述已核对的 Defender 配置载荷与 PowerShell 上下文，不解析其它非标准结构字段、不重组多分片脚本块（由[命令领域](command.md#命令记录与来源覆盖)完成）、不读取导出的 EVTX 文件（脚本可读）。
