# 工具公共契约

## 职责

- 定义模型可调用工具的注册方式、参数边界、优先级与分页协议，以及自身痕迹的默认处理。
- 路径、账号显示、事实编码、时间窗换算、派生判定与统计等工具公共能力归 [overview](overview.md)；自动首轮工具位于本层的 projection 子目录，直接返回初始材料，不使用本文件的模型注册与回执分页协议。
- 查询工具围绕模型当次问题确定范围、优先交付调查线索并分页交付其余匹配事实；具体工具的业务契约归各自文档。

- 声明在 `src/tools/tools.h`，实现在 `src/tools/tools.cpp`。
- 读者是[agent](../agent.md#react-调度)与各工具；依赖 [common](../common.md#工具执行结果) 的 `ToolExecution`、[config](../config.md) 与各数据访问模块。

`file__preview` 调用随构建提供的[样本预览程序](../preview.md)；`JAVA_Jattch` 调用随包的 [Java 诊断客户端](java.md)。

## 接口

```cpp
using ToolArguments = nlohmann::json; // 已校验并补齐默认值的参数对象

class LlmClient;

struct ToolInvocation {
    Task& task;                 // 所属任务，工具从中取停止事件与显示事件；工作目录就是进程当前目录，见 store
    const ToolArguments& arguments;
    std::shared_ptr<void>& page; // 空表示首调用；非空续窗状态由创建它的 handler 解释
    LlmClient& llm;             // 当前任务的客户端；脚本工具用它做一次性判定，共用会话与调用号
    std::string_view tool_call_id; // 实际调用 ID，借用至 handler 返回；提问工具据此关联回答
};

struct Tool {
    std::string_view name;                    // 形如 process__query，前缀对应所属工具文档
    std::string_view description;             // 只说明功能、事实来源与覆盖边界
    std::string_view parameters_schema_json;  // 参数定义、类型、必填项、枚举选项与默认值
    ToolExecution (*execute)(ToolInvocation& invocation);
};

// 全部工具定义，按注册顺序；供启动早期校验名称与定义，不受产品登记影响。
std::span<const Tool* const> all_tools();
// 本次运行可用工具，保留定义目录中的相对顺序；产品登记初始化后、任务创建前确定。
// LLM 声明、请求记录与实际派发使用同一集合。
std::span<const Tool* const> available_tools();

// 不在本次可用集合时返回 nullptr，即使 all_tools 中存在该定义。
const Tool* find_tool(std::string_view name);

// 按 tool_parameters_schema 生成的当前任务声明检查根为对象、必填字段、未知字段与基础类型（数组逐项、对象按属性），
// 再按 default 补齐缺席字段；整数不接受负数，enum 逐项检查，不做隐式类型转换，显式错误值不被默认值覆盖；description 不参与检查。
// 失败时返回供模型修正参数的单行说明 invalid arguments: <字段路径>: <问题>; …，不写系统日志。
// 解析异常文字经 to_valid_utf8 转换后返回，避免诊断中的残缺字节进入模型历史与 JSON 记录。
// 请求声明与入口校验使用同一 schema；根任务与阶段等业务限制由 handler 检查。
nlohmann::json tool_parameters_schema(const Tool& tool);
std::expected<ToolArguments, std::string> parse_tool_arguments(const Tool& tool, std::string_view arguments_json);

// 从已校验参数读取整数；缺席时使用 fallback。先按 uint64 读取并检查 uint32 表示范围，越界抛 invalid_argument，由分发入口转成 failed 回执。
std::uint32_t uint32_argument(const ToolArguments& arguments, std::string_view name, std::optional<std::uint32_t> fallback = std::nullopt);
// 查询窗口、外部程序预览的字节预算与固定时限。
inline constexpr std::size_t kOutputPreviewBytes = 64 * 1024; // 查询窗口及外部双流预览的 UTF-8 字节预算
inline constexpr std::uint32_t kPreviewTimeoutSeconds = 60;
inline constexpr std::size_t kQueryOverviewBytes = 8 * 1024; // 首窗概览的独立 UTF-8 交付预算，包含数据围栏

struct OutputPreview {
    std::optional<std::uint64_t> bytes; // 输出文件总字节数；未取得时缺席，仅记录大小读取诊断
    std::size_t prefix_bytes = 0;      // 原文件中实际纳入预览的前缀字节数
    bool complete = false;           // 所分配前缀已取得；不以总大小是否已知推断
    std::string text;                 // 前缀的有效 UTF-8 文本，不保留末尾未完整的字符
};
// byte_limit 包含双层原文围栏；截短只是预览选择，完整文件保留。
// 大小未知不影响 complete；打开、读取失败或已知应读前缀短读时为 false。
Result<OutputPreview> read_output_preview(std::string_view path, std::size_t byte_limit);
std::string gap_details(const Gap& gap);
// gap 只含调用方按本次请求范围选择的事实限制，不接收未使用属性或辅助尝试的失败。
// 首窗只交付有界的必要范围说明，续窗不重复；技术诊断不参与分页。失败立即交付必要反馈。
ToolExecution tool_result(ToolStatus status, const Gap& limitations, std::string content, bool continuation = false);

```

首轮的命令小时样本额度由[命令领域](command.md#命令事件首轮聚合)定义，文件目录合并界线归[文件投影](projection/file.md#预算与折叠)；均不属于工具分页或来源采集上限。

### 本次可用工具

```text
启动早期 all_tools 定义校验
  → query_host_baseline
  → initialize_safe360(baseline.security_products)
  → 固定 available_tools
  → 创建任务 → 首次构造 LLM 工具声明 → 按同一集合派发
```

| 集合／阶段 | 规则 |
|---|---|
| all_tools | 拥有全部静态定义；包含条件工具，统一检查重名，不执行产品探测 |
| available_tools | 默认包含现有工具；只有已确认安全卫士登记时纳入 safe360__query；登记识别唯一归 [safe360](safe360.md#登记门控与来源定位) |
| find_tool | 只检索 available_tools；未启用工具按不可用工具处理，不进入参数解析或 handler |
| 模型与归档 | 使用同一可用集合及相同 schema；不发送未启用工具的名称、描述或参数 |
| 本次运行 | 创建任务前完成初始化，之后只读，不在请求时重探或热更新 |

可用性只控制本次功能暴露，不增加审批状态、通用插件注册框架或工具可用性回调。登记来源未取得与条件工具已启用后的日志读取失败分别遵守所属 owner。

### 数量重组与明细

- 查询工具以优先级与分页组织回执；首轮投影自动完成固定确定性排查，以降噪与合并交付异常观察及必要事实，设计规则归 [overview](overview.md#首轮投影设计规范)。
- 投影按方向规则组织统计和有限样本；被过滤、合并未展开或预算折叠的内容，仍可通过对应对象或来源工具定点查询。
- 工具返回全部已取得且符合参数选择的成员，沿 handler 保存的状态正常分页；超长正文分片交付，不能以样本替代完整字段。
- 不同文件、路径、事件与命令痕迹的数量分别按来源身份计算，不把组数或不同对象数的和当作全局对象数。
- PSReadLine 只有历史文件修改时间，不使用该时间生成命令执行频率。

- 查询结果在本次工具分页状态内保存，续窗复用同一已取得集合。
- 首轮与查询不生成原始记录、完整候选或统计索引的补读文件，也不把 file__read 作为完整查询结果的入口。
- 先执行参数规定的范围与匹配，再统计、排序和分页；展示项数不截断匹配集合。
- 文件索引的显式 limit/offset 仍是来源窗口，不能与展示分页混淆。
- 真实错误、停止或安全边界造成的未取得范围写缺口；改变参与续窗匹配的参数会重新读取现场，结果可能变化。

### 分布与覆盖

首窗交付实际生效的查询范围；所求事实未取得时，按来源说明实际限制。数量仅在支持当前范围选择、同类比较或解释聚合事实时交付；概览按请求目的触发：

| 请求目的 | 触发条件 |
|---|---|
| 自动过量概览 | 有可比较集合，且完整事实需要续窗；单对象或单条长原文不因分片强制生成分布 |
| 显式统计 | 按工具参数契约交付；[log__query 的非空 group_by](log.md#首窗概览)不以结果过量为前提 |

定点对象内部的模块等集合可以独立判断过量。两类统计都只使用本次请求已取得的事实，不因概览扩大采集或验签；预算及完整事实分页规则相同。

- 概览最多 `kQueryOverviewBytes`，包含自适应数据围栏，完整交付一次；它不加入事实展示项、不消耗事实 limit，也不建立第二套游标。
- 概览与首窗事实共用64 KiB回执总预算，事实预算扣除概览和协议说明。
- 领域提供选取规则和可执行入口：已有明确事实条件优先，构成表在预算内完整展示，超预算时依各工具声明的频数头尾稳定选取、去重，并交代其余已知组数和成员数。
- unknown 与已知但未展开的 other 分开；未知组的不同值总数不能伪称已知。
- 高基数统计不自行分页，不输出无选择价值的全单例桶表。

- 必要统计注明来源、范围和单位；确认匹配与依赖未知的候选分别表达，不把展示行、分组或样本当原始记录。数量与受影响范围说明合并为短句，不建立交付核对表。
- 同参续读由 `has_more` 决定，分片由 item、byte_offset、total_bytes 和 complete 定位；不维护每窗交付数量或专门的计数副本。
- 不同来源、角色、单位先分集合；多标签条件明确重叠，不相加成对象总数。
- 可评估分母只包括已取得所需依赖的对象。
- 未请求、不可适用、属性未知和已知未展开分别表达，缺标记不自动表示未命中。
- 只有观察量时标 observed，总体数量和总体占比未知；有序来源窗口不能当总体样本。
- 穷尽实际范围也不承诺现场原子快照或被清除前的历史。

- 后续入口使用 intent/tool/arguments TSV，arguments 是经 TSV 编码的完整 JSON。
- intent 为 select_subset 或 evidence_check；前者保留原查询所有条件并添加可执行交集，后者只核对一个身份，不能冒充整组重查。
- 无依据缩紧时说明选择性不足，不硬造入口。
- 高频、低频、单例、签名状态及文本特征本身不构成异常判定。
- 改参重查现场，携带原绝对时间范围也不代表复用旧集合。

公共实现只负责字节预算和事实分窗，领域统计及选择仍归工具：

```cpp
// text 是尚未加围栏的完整概览；addition 必须是不可截断的完整行或分节。
// 围栏后的候选文本加 reserved_bytes 不超过 kQueryOverviewBytes 才追加，否则保持 text 不变。
// reserve 用于调用方给精确 other/unknown 及下一步入口预留空间；不截断主机值。
bool append_query_overview(std::string& text, std::string_view addition, std::size_t reserved_bytes = 0);
// 以与真实分窗相同的项数、字节及 UTF-8 规则判断事实是否需续窗，不改变真实游标。
// 调用方还须判断是否存在可比较集合；单条长原文的 true 不是分布触发条件。
bool text_page_overflows(std::span<const TextPageItem> items, std::size_t item_limit,
                        std::size_t byte_limit = kOutputPreviewBytes - 2048);
```

### 分页

分页状态由所属任务线程在 `Task::pages` 中持有；handler 解释自己创建的 `std::shared_ptr<void>`。

| 当前续窗 | 事件／条件 | 动作 | 下一续窗 |
|---|---|---|---|
| 无 | 首次调用 | 传入空 `page`，按参数采集、匹配、排序 | 由当前窗口的 `has_more` 决定 |
| 有 | 工具名及规范化参数相同 | 复用原指针与已取得集合，从项／字节位置继续 | 有剩余则保留，否则结束 |
| 有 | 同工具参数键改变 | 释放旧状态，以空 `page` 重新采集 | 新查询首窗 |
| 已结束 | 再次同参调用 | 新一次执行，从第 0 窗开始 | 新查询首窗 |
| 任意 | 其它工具调用 | 保留本工具状态 | 原状态 |
| 任意 | 未预期异常 | 分发入口记录一次，清除本次游标，返回 failed | 无 |
| 任意 | 所属任务销毁 | 释放游标与保存的材料 | 无 |

- 状态键：工具名 + 规范化参数文本；`process__query.refresh` 仅在匹配键中移除，handler 仍接收原值。
- A→B→A 是三次查询，末次从第 0 窗开始。
- `has_more` 仅由待交付事实及其必要上下文决定；不要求模型读完，也不由技术诊断驱动。
- 每窗只交付当前窗口；`content`、`has_more` 与 `page` 位置由 handler 更新，正常分页不改变 `status`。

| 状态／材料 | 计算者 | 首窗 | 续窗 |
|---|---|---|---|
| ToolStatus | handler 根据所求事实、请求字段、筛选依赖的类型化结局 | 固定本次查询状态 | 沿用；不由 Gap 文字、数量或空与否推断 |
| 状态与反馈 | 按[回执装配](#回执装配)判断 | Ok 无限制说明；Limited 交付必要范围；Failed 有界说明、空 content、has_more=false | Limited 不重复泛化限制；Failed 无续窗 |
| overview | 领域生成 | 交付一次 | 不重复 |
| 技术诊断／可选未知 | 发现者／事实字段 | 技术现场写系统日志；字段足以表达时不再生成说明 | 不生成分页材料 |

| 窗口预算 | 规则 |
|---|---|
| 总额 | 展示项上限与 `kOutputPreviewBytes` 同时约束 |
| 反馈预留 | 2 KiB：说明及数据围栏最多 1536 字节，另留 512 字节供协议 |
| 必要范围说明 | 仅首窗；按来源／范围汇总，完整句放不下则整体略去并简述尚有请求事实未取得 |
| 定点脚本块 | 使用[命令工具的 kScriptBlockDisplayLimit](command.md#工具)，总额度 8000 字节 |
| 计费项 | 表头、上下文、围栏、片段说明、首窗概览及协议预留 |
| 游标 | 下一展示项与项内 UTF-8 字节位置；不用窗口号乘固定行数 |

进程、自启动、文件、注册表、日志与命令查询共用[文本分窗](#共用文本分窗)；各工具保留自身展示项上限和领域计数单位。

### 回执装配

| 层 | 输入 | 输出／责任 |
|---|---|---|
| handler | 参数、取得事实、类型化结局 | 填写 [ToolExecution](../common.md#工具执行结果)，显式计算状态并选择必要限制 |
| `tool_result` | 显式状态、首窗必要范围、正文 | 只格式化；不判断业务完整性 |
| [agent](../agent.md#回执与展示) | ToolExecution | 装配 `# status`、`# details`、`# has_more`；工具不生成或解析这些标记 |

| 本次请求的结局 | 状态 |
|---|---|
| 所求事实已取得或已确认不存在 | ok |
| 有可用结果，部分所求事实未取得 | limited |
| 无符合契约的可用结果或未执行 | failed |

- 正常分页、辅助显示名／排序／分类读取失败不自动改变状态。
- `details` 交付采集限制、执行结局或参数修正；可能包含主机原文，整块使用自适应数据围栏。
- 正文已表达的未知不重复到 details；定点所求属性未取得时说明对象、事实及可改变的访问条件。
- 脚本／外部预览正常退出只表明操作完成；正文的分析覆盖限制仍然有效。
- 事实使用 [TSV 与原文边界](overview.md#时间签名与文本编码)；控制协议保留独立边界。共享路径、来源和父对象属性只交代一次，成员表头只含成员事实；真正的单对象属性表可使用 field/value。
- TSV 单元格是模型阅读的显示文本，各字段均可附必要 () 注释；handler 的计算及工具参数使用原始事实，不从显示字符串中剥除括号或反向解析类型。
- 每窗保留定位上下文和同类事实表头。

`tools/log_audit.py` 按同一协议显示归档回执：独立的同形表可按字符串表格呈现；共享标量、不同表头及成员混排的文本保持原顺序，不把整个围栏推断成一张表，也不把正常混排标成缺列。原文与分片保留来源文字，不推断字段类型或补造表头。

### 排序

- 投影的降噪依据在工具回执侧用于优先级，不用于删除本次请求范围内的匹配事实。
- 例如首轮可省略的有效签名载体、标准库脚本或常规活动，在工具查询中仍可取得；已有事实决定其展示位置。
- 定点查询直接读取所指对象或来源，不要求该对象曾在投影或宽查询前几窗出现。
- 参数指定的范围与匹配条件仍决定查询集合，来源未取得范围仍按覆盖契约交代。

回执中的顺序必须确定性且可复算，同一输入与同一取得集合得到同一顺序：

- 默认按本次已请求或已取得的事实优先级排列，再以时间与身份键稳定打平。各工具 owner 定义比较键，不建立跨领域主观评分；不能为了排序隐式扩大查询或批量验签。
- 显式 order、批量输入次序和进程树关系保留；同一对象变化链按原始时间串联，链尾时间只用于对象间排序。
- 可比较对象或组按领域优先级排序，组内及并列按owner声明的时间、来源、路径、名称等身份键排序；无优先级事实时沿用这些稳定键，不伪造评分。
- 分页保持同一取得集合与顺序，续窗从上一窗末尾接续。首轮复用优先级事实，再独立降噪、合并及预算选材。

### 外部处理工具

`file__preview` 的输出是黑盒；只取得 stdout/stderr，不解析其格式。`JAVA_Jattch` 的归档、失败原文及目标执行边界归 [Java](java.md#执行停止与产物)。

| 项目 | 固定契约 |
|---|---|
| 程序／时限 | `redist\preview.exe`；`kPreviewTimeoutSeconds` 秒；不配置化 |
| 输入 | 文件路径作为唯一参数；不额外设置环境变量 |
| 执行 | [exec](../runtime/exec.md)，借用所属任务的两个停止事件；不人工审批 |
| 缺失／启动失败 | failed，说明分发包缺少程序或无法启动；其它工具不受影响 |

| 执行阶段 | 事件／条件 | 动作 | 交付结局 |
|---|---|---|---|
| 运行 | 正常退出且 exit=0 | stdout 作正文；非空 stderr 作 details | ok，保留正文覆盖限制 |
| 运行 | 明确 exit≠0 | 丢弃 stdout；stderr 作 details，无错误输出则据实说明 | failed，空正文 |
| 运行 | 超时／打断／取消 | 结束进程树，丢弃 stdout，details 说明结局 | failed，空正文 |
| 已停止 | 退出码未知，有可用 stdout | 保留 stdout，不伪称明确非零退出 | limited |
| 已停止 | 退出码未知，无可用正文 | 交付必要执行反馈 | failed |

| 产物 | 交付规则 |
|---|---|
| 双流预览 | 预览与元数据合计 ≤ `kOutputPreviewBytes`；截短不改变执行状态 |
| 超出预览的流 | 写入 `artifacts/`，交付全文路径 |
| 归档失败 | 技术日志记录；保留前缀，full_output 写 `-`，明确 limited；无可用正文才 failed |
| 失败反馈 | 只交 stderr 预览及其全文路径 |
| 字节元数据 | preview_utf8_bytes 为有效 UTF-8 展示前缀；total_bytes 为原始流字节数；预览不足全文时在前缀长度旁注明 |

明确失败、超时与停止的预览是不可用整体，不交付部分 stdout。

### 自身痕迹

默认处理，工具可自行加严但不得放宽：

- 进程类结果已由数据访问层排除 harness 进程，工具不再重复过滤。
- 文件、事件与注册表结果不排除本次运行的产物，但工作目录下 `artifacts/`、`dumps/`、`logs/`、`scripts/`、`evtx/` 中的对象在结果中标注为本次运行生成，供模型排除。
- 标记名为 `run_artifact`：TSV 写在 `flags` 列，层级或单对象表格在对应 `flags` 单元格写同名标记。
- 脚本与外部进程的输出如实交付，不做过滤。

## 共用文本分窗

```cpp
struct TextPageItem {
    std::string context, text;
    bool counts_toward_limit = true; // 身份、范围、表头等元数据为false；逻辑事实项为true
};
struct TextPagePosition { std::size_t item = 0, byte_offset = 0; };
struct TextPageWindow {
    std::string content;
    bool has_more = false;
};
TextPageWindow take_text_page(std::span<const TextPageItem> items, TextPagePosition& position,
    std::size_t item_limit, std::size_t byte_limit = kOutputPreviewBytes - 2048);
```

| 字段／阶段 | 规则 |
|---|---|
| context | 每窗开始／换节重写的小标题与表头；分片时放独立 `# fragment_context:` 围栏 |
| text | 完整编码事实或独立原文围栏；分片时 `# text_fragment` 后围栏只含本片正文 |
| counts_toward_limit | 只限制逻辑事实项；元数据不占事实 limit，仍计字节 |
| 分片头 | item、byte_offset、total_bytes、complete；UTF-8 字符不切断 |
| 字节预算 | 两个围栏、标签、上下文均计费；默认额度预留协议及反馈空间，首窗再扣概览 |

```text
while 有待交付项且当前窗仍有额度:
    完整项能放下 → 交付上下文与完整项；推进 item
    完整项放不下 → 按 UTF-8 边界切片；记录项内 byte_offset
    末片交付     → 推进 item；byte_offset 归零
has_more = 仍有未完成事实或必要上下文
```

- context 不计入正文 byte_offset／total_bytes。
- 接收方按同一查询的 item 和 byte_offset 拼接；下一片偏移或末片 total_bytes 确定原文字节长度。
- 闭合围栏额外补入的分隔换行不属于正文；全部拼完后再解码 TSV／内层原文边界，续片不独立解析为 TSV 行。
- 续窗不重采，不以分页改变状态。
- 显式状态与有界反馈见[分页](#分页)；限制说明不占事实项额度，也不产生分页材料。

## 实现要点

#### 名称与文档

- 工具名形如 `<前缀>__<动作>`，前缀与 `modules/tools/<前缀>.md` 对应；一组对象相关的多个前缀可以共用一个文档，文档在职责一节写明它拥有的前缀。
- `agent__` 前缀的契约归 [agent](../agent.md#指派通知与报告)，不要求同名工具文档；`JAVA_Jattch` 按明确指定的名称注册，契约归 [java](java.md)，不生成其它拼写的别名。
- 注册时检查重名，重名属于代码错误，启动期直接终止。
- **模型可见文字**：遵守 [README 的分层约定](../../README.md#模型可见接口)。
- **参数**：统一检查见接口注释；日期、地址、具体数值范围及组合由使用方处理，无法执行时给字段级反馈，不写系统故障日志。原始参数供协议记录，handler 使用补齐后的对象。
- **查询组织**：各领域工具、数据访问与首轮专用工具的职责边界见 [README](../../README.md#代码职责与主线)。
- **限额**：工具的采集上限写在自己文档里，达到时在 `details` 说明，不通过分页掩盖。
- **异常**：未预期异常由分发入口兜底为 `failed`，并清除本次查询游标；相同参数再次调用重新采集，不继续交付失败窗口的内部状态。日志与缺口遵守 [README](../../README.md#错误与异常) 和 [common](../common.md#查询结果)。

## 模块状态

| 状态／声明 | 所有者／写者 | 读者／同步 | 释放 |
|---|---|---|---|
| 分页游标 | agent 所属任务线程 | 仅任务线程访问 | 改参、异常、查询结束或任务销毁 |
| 全部工具定义 | 启动早期校验，之后只读 | all_tools；提供唯一 Tool 与 schema 定义 | 进程结束 |
| 本次可用工具集合 | 产品登记初始化后、任务创建前确定 | LLM wire、请求记录、find_tool；只保存定义指针，不复制 schema 或产品状态 | 全部任务结束后释放 |
| 身份显示映射 | [overview](overview.md#模块状态) | 本模块不持有 | 归 owner |

## 回执示例的阅读方式

- 各工具页的示例均为合成数据，不代表真实采集结果。
- 标为“完整回执”的代码块包含 agent 装配后的协议行与数据围栏；标为“正文片段”的块只展示指定节，省略的范围说明与外层围栏不表示实际输出缺席。
- TSV 的列间使用实际 tab；单元格内的反斜杠仍以 `\\` 编码，原文围栏里的反斜杠不编码。
- 时间按受调查主机本地时间显示。

参数错误的完整回执，例如 `file__read` 使用 `{"path":"C:\\Evidence\\a.txt","byte_count":0}`，不会执行读取，也没有正文与续窗：

````text
# status: failed
# details:
```text
invalid arguments: byte_count: expected 1 through 1024
```
````

正常续窗的尾部片段如下，取自 `registry__search` 的命中窗口；这里省略首窗概览与范围信息。只有已取得事实尚待展示才有 `# has_more`，状态仍为 `ok`：

````text
```text
path	kind	name
HKLM\\SOFTWARE\\Example	value	Start
```
# has_more: additional captured facts are available; use the same query arguments to continue when needed
````

同参数续窗的最后一窗不再包含 `# has_more`；采集不完整时，各窗仍保持 `limited`，即使所有已取得事实已经交付完，也不会变成 `ok`。带执行限制的完整示例见[脚本回执](script.md#回执)。

## 范围之外

脚本审批与权限限制归所属工具；本模块只管理已定义工具的本次可用集合，不定义具体工具的参数与输出；不缓存跨调用的查询结果（进程快照归其数据访问模块；文件验签每次读取当前文件）。
