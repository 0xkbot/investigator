# 事件日志

## 职责

| 项目 | 归属 |
|---|---|
| 实现 | `src/data/eventlog.h`、`src/data/eventlog.cpp` |
| 本模块 | 通道枚举、XPath 查询、XML 解析、启动副本导出 |
| 调用方 / 依赖 | [startup](../runtime/startup.md)、业务工具；[common 时间](../common.md#时间) |
| 输入信任 | 事件内容按[信任边界](../../README.md#信任边界)处理 |

## 接口

```cpp
// 只用 EvtRenderContextSystem 读取最早记录的 TimeCreated，不要求全文 XML 或无关 System 字段可解析。
// 读取失败时 data 缺席；成功空通道 data 存在且内层缺席；有记录时内层交付最早保留时间。
// 供安全日志投影确定历史起点。
Result<std::optional<UtcTime>> query_event_channel(std::string_view name);

struct EventField {
    std::optional<std::string> name; // 原始 Name 属性；无此属性保持缺席，空属性与缺席不同
    std::string value;              // XML 解码后的完整文本；空文本保留为空串
    auto operator<=>(const EventField&) const = default;
};
struct EventRecord {
    std::string channel;
    std::uint64_t record_id;
    UtcTime time_created;
    std::string provider;
    std::uint32_t event_id;
    std::uint8_t level;      // 事件级别原值
    std::optional<std::string> user_sid; // System/Security/@UserID；缺席时不补值
    std::vector<EventField> fields; // EventData/Data，按原始出现顺序；同名字段及未命名字段均不去重
    bool event_data_complete = true; // EventData 是否成功查明并完整读取；成功确认不存在也为 true
    std::optional<std::string> user_data_xml; // 存在 UserData 时保留该元素的 XML 片段，供日志工具原样展示
    bool user_data_complete = true; // UserData 是否成功查明并完整读取；成功确认不存在也为 true
    std::optional<std::string> keywords{}; // System/Keywords 原始文本；缺席时不补造，用于显示并区分审计成功／失败等事件属性
    std::optional<std::uint8_t> version{}; // System/Version 原值；缺席或非法时不补造，日志工具据此选择已核对的模板
};

// 单次查询最多返回的事件数；单条事件 XML 不超过 kEventXmlMaxBytes，EvtNext 每批取 kEventBatchSize 条。
inline constexpr std::uint32_t kEventQueryMax = 5000;
inline constexpr std::uint32_t kEventXmlMaxBytes = 4 * 1024 * 1024;
inline constexpr std::uint32_t kEventBatchSize = 64;

enum class EventQueryOrder { NewestFirst, OldestFirst };
struct EventQuery {
    std::string channel;
    std::string xpath;                 // 选择表达式，以 * 或 Event 开始，不含 Query 元素
    std::optional<std::uint64_t> record_id; // 给定时只按记录号定位，xpath 与时间范围不参与
    std::optional<UtcTime> start;      // 精确含下界，下推 XPath 的 System/TimeCreated/@SystemTime
    std::optional<UtcTime> end;        // 精确排他上界，不扩张到整秒
    std::uint32_t limit;               // 最多返回的事件数；超过 kEventQueryMax 时按 kEventQueryMax 处理
    EventQueryOrder order = EventQueryOrder::NewestFirst;
};
struct EventQueryResult {
    std::vector<EventRecord> records;
    bool exhausted = false; // 正常枚举结束
    bool records_complete = true; // XML/必需字段解析未造成整条记录丢弃；与是否枚举完独立
};

// 按 order 返回。XPath 无效、通道不可用或尚未取得记录就发生读取错误时 data 缺席并带问题说明；
// 已取得部分记录后发生错误时交付部分记录和缺口；仍有超出 limit 的未交付记录时写缺口。
// 通道不存在时返回数据缺席与通道错误，避免把来源不可用说成没有告警；record_id 无对应记录时返回空集合。
Result<EventQueryResult> query_events(const EventQuery& query, StopEvents stop = {});

struct EventScanResult {
    bool exhausted = false;
    bool records_complete = true;
};
// 同一查询句柄流式枚举，忽略 query.limit，不保存全集；顺序和时间规则同 query_events。
// visit 借用单条记录，仅回调期间有效；返回 false 停止枚举，exhausted 为 false。
// 查询打开失败时 data 缺席；中途失败交付读取结局与缺口。回调异常向调用方传播，全部事件句柄仍释放。
Result<EventScanResult> scan_events(const EventQuery& query, const std::function<bool(const EventRecord&)>& visit, StopEvents stop = {});

// 启动时把各通道导出为副本，返回各副本相对工作目录的路径；导出集合为至少有一条记录的通道，不论是否启用。
// 导出失败的通道写缺口并给出通道名与原因，不中断其余通道。只在改动主机之前调用一次，见 startup。
Result<std::vector<std::string>> export_channels();
```

## 实现要点

### 枚举状态转换

表中状态是本次查询的控制位置，不跨调用保存句柄。

| 当前位置 | 事件 / 守卫 | 动作 | 后继 / 结局 |
|---|---|---|---|
| 未打开 | EvtQuery 成功 | 按 order 选正向/反向 | 枚举 |
| 未打开 | 通道不可用 / XPath 无效 | 记录来源错误 | data 缺席 |
| 枚举 | EvtNext 返回记录 | 批量渲染并解析，至多 kEventBatchSize 条 | 继续 |
| 枚举 | ERROR_NO_MORE_ITEMS | 标记正常结束 | exhausted=true |
| 枚举 | 有限等待超时 | 检查 stop，继续轮询 | 不当作失败 |
| 枚举 | stop / 中途失败 / 达上限 | 保留可交付部分及限制 | exhausted=false |
| 单条记录 | 渲染或必需字段失败 | 丢弃该事件，写带通道的缺口 | records_complete=false |
| 单条记录 | 仅可选字段未知 | 保留事件身份及有效事实 | 不降低 records_complete |
| 回调 | visit 返回 false | 停止枚举 | exhausted=false |
| 回调 | 异常 | RAII 释放全部句柄，向调用方传播 | 结束 |

| 调用 | 枚举策略 |
|---|---|
| query_events | 钳制 limit 至 kEventQueryMax；精确时间裁边后多确认一条有效记录，确有额外范围内记录才写限额缺口 |
| scan_events | 忽略 limit，同句柄流式枚举，不保存全集；visit 仅借用当前记录 |
| 安全日志基准 | 同时要求 exhausted、records_complete；不能从正常结束推断更早日志未清除 |
| 停止边界 | 每批读取及每次回调前；同步 API/XML 解析返回后检查 |
| 投影停止 | 调用方不发送部分首轮 |

### XPath 与时间

```text
<QueryList><Query><Select Path="<通道名>">CALLER</Select></Query></QueryList>
CALLER = 调用方原文（不解析、改写运算符）
可选附加谓词：[System[TimeCreated[@SystemTime>='S' and @SystemTime<'E']]]
S = floor<seconds>(start)；E = ceil<seconds>(end)；仅用于保守来源筛选，缺席边界不生成条件
解析原始时间后在 read_events 唯一执行精确半开范围 [start,end)，再交付调用方
```

| 边界 | 规则 |
|---|---|
| 来源谓词 | Windows Event Log 的亚毫秒时间比较会损失精度；本模块私有生成整秒 UTC 包络，原始调用方 xpath 不改写 |
| 精确范围 | 解析原始 XML 的 100ns 时间后，仅在本来源层按 start 含、end 不含筛选；调用方不再次裁边 |
| end 示例 | `2026-11-05T01:03:30.1234567Z` 的来源候选筛到 `2026-11-05T01:03:31Z`，交付仍精确截止 `.1234567Z` |
| 限额与计数 | 精确裁边在 records、limit 和 visit 之前；只有额外的范围内有效事件才构成超限；已解析且精确范围外的事件不改变 exhausted 或完整性 |
| XML 文本 | `<` 编码为 `&lt;` |
| record_id | 直接按号定位，忽略 xpath 与时间 |
| 查询错误 | 交付 EvtQuery 原始错误、EvtGetExtendedStatus；15001 说明 Windows XPath 子集限制 |
| 日志 | 保留通道、实际 XPath、原始错误码 |
| 预检 | 不设属性白名单、不静默改条件；合法零命中不是错误 |

查询使用 `EvtQueryChannelPath`；渲染使用 `EvtRender(EvtRenderEventXml)`。

### XML 解析

| 项目 | 解析约束 |
|---|---|
| 解析器 | MSXML 6.0 DOMDocument60，`msxml6.h`、`msxml6.lib` |
| 全文 | 仅本次解析保留，提取记录声明字段后丢弃其余 XML |
| 前置校验 | 长度及元素边界；单条 XML 不超过 kEventXmlMaxBytes |
| 必需字段 | Provider/@Name、EventID、Level、TimeCreated/@SystemTime、EventRecordID；任一缺失则丢弃事件 |
| SystemTime | ISO 8601 UTC 逐字段校验，最多 7 位小数 → UtcTime |
| Keywords | 原文保留，不在数据层解释 |
| Version | 完整十进制 0..255 才保存；缺席/非法不补造，非法记诊断，不丢事件或降低记录计数完整性 |

### 载荷读取与保真

| 来源 / 事件 | 动作 | 完整性 |
|---|---|---|
| Name 属性确认为不存在 | name 缺席，保留未命名字段身份 | 完整 |
| Name 为空属性 | 有值空字符串，不等同缺席 | 完整 |
| Name 属性读取失败 | 不改成未命名，不用空串填失败字段 | event_data_complete=false |
| EventData 选择、枚举、名称或文本失败 | 保留完整取得字段，记录系统诊断 | event_data_complete=false |
| UserData 选择或全文读取失败 | 不伪造 XML | user_data_complete=false |
| 成功确认载荷节点不存在 | 保持正常缺席 | 对应 complete=true |
| 重复、空文本、缺席 | 原样保留 | 不算读取失败 |

| 消费者操作 | 限制 |
|---|---|
| 显示未命名字段 | 可按次序生成 Data1、Data2；原始匹配与模板识别须区分真正同名字段 |
| 载荷部分失败 | 不等同整事件丢失，与 records_complete 独立 |
| 继承缺口 | 仅实际选中记录、实际依赖载荷；不写全局扫描 Gap |
| 缺口去重 | 只表示发生该类损失，不暗示仅丢一条 |

### 导出

```text
预检 EvtQuery / EvtNext → 区分空通道与读取失败
至少一条记录的通道（不论启用状态）
  → EvtExportLog(EvtExportLogChannelPath)，绝对目标路径
  → 返回相对路径 evtx/<通道名>.evtx
```

| 条件 | 动作 |
|---|---|
| 非法文件名字符 | 换成 `_`；同名目标覆盖 |
| 导出失败 | 保存通道名、GetLastError 与原因；继续其它通道 |
| 调用时机 | startup 在改动主机之前仅调用一次 |
| 读取语义 | scan 与 query 共用解析、错误和句柄释放；领域含义与统计留消费者 |

## 模块状态

无运行级状态。导出路径与缺口供 [startup](../runtime/startup.md#状态与反馈) 当场报告导出数量与缺口数量，不另存启动状态或交付首轮。

## 范围之外

不写入或清除日志，不修改审计策略，不按事件 ID 解释字段含义（由工具与投影按事件 ID 处理），不重组多分片脚本块（归命令领域），不读取 EVTX 文件二进制格式。
