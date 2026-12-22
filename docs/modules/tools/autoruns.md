# 自启动工具

## 职责

- 按模型发起的查询交付持久化事实：注册表与启动文件夹的自启动项、WMI 永久订阅、服务与计划任务。
- 本领域直接负责启动项、服务、任务的采集归一、实际载体解析及签名／进程关联，供查询和自启动首轮工具直接使用。
- 安全配置、共享、SMB 会话与 RDP 连出属于主机基线，见[主机基线固定投影](projection/host_baseline.md)，不注册按需模型工具。

- 公开声明在 `src/tools/autoruns.h`；查询、来源采集、实际载体解析分别在 `src/tools/autoruns.cpp`、`src/tools/autoruns_collect.cpp`、`src/tools/autoruns_targets.cpp`。
- 读者是[agent](../agent.md#react-调度)。

## 领域接口

### 自启动项

```cpp
// 注册表与启动文件夹的自启动来源；服务、计划任务与 WMI 永久订阅有各自的记录类型，不在这里重复交付。
enum class AutorunCategory { RunKey, RunOnce, StartupFolder, Ifeo, Winlogon, ComHijack };
struct AutorunSource {
    std::string_view name;
    AutorunCategory category;
};
// 工具名称与加工类别的唯一映射；顺序同时定义六类启动点的固定遍历顺序，不依赖枚举的数值。
inline constexpr std::array kAutorunSources{
    AutorunSource{"run_key", AutorunCategory::RunKey},
    AutorunSource{"run_once", AutorunCategory::RunOnce},
    AutorunSource{"startup_folder", AutorunCategory::StartupFolder},
    AutorunSource{"ifeo", AutorunCategory::Ifeo},
    AutorunSource{"winlogon", AutorunCategory::Winlogon},
    AutorunSource{"com_hijack", AutorunCategory::ComHijack}};

enum class AutorunTargetKind { Executable, Script, Unresolved };
struct AutorunTarget {
    std::string path; // 规范化的主要载体或显式文件引用；空串表示该目标未确定
    std::optional<SignatureInfo> signature;
    std::optional<std::uint32_t> running_pid;
    AutorunTargetKind kind = AutorunTargetKind::Unresolved; // 载体形态，不决定验签资格或可信度
};
// 条目不带类别字段：location 的键路径或文件路径已经表明它属于哪个启动点。
struct AutorunEntry {
    std::string name;                        // 值名或文件名
    std::string location;                    // 完整注册表路径或对象路径；startup_folder 类别是实际启动文件路径
    std::string command;                     // 来源原值，不展开变量；startup_folder 类别是直接文件路径或快捷方式目标与参数
    std::vector<AutorunTarget> targets;      // 各命令主要载体及文件引用；签名逐文件关联，PID仅关联主要直接程序
    bool command_complete = true;           // 来源配置是否完整
    bool targets_complete = false;          // 已理解完整配置指向的实际载体；不承诺运行时依赖
};
struct AutorunCollection {
    std::vector<AutorunEntry> records;
    bool identities_complete = true; // 只反映身份／启动点枚举损失；不受属性、参数或签名读取失败影响
};
// 从命令解析实际载体、种类与规范化路径；本函数不验签、不匹配PID。
// 未定位到可访问绝对目标时path为空，脚本载体仍保留Script种类；技术诊断不另作业务缺口。
struct AutorunTargets {
    std::vector<AutorunTarget> targets; // 主要载体在首位，其后为去重的独立 EXE/DLL 引用；引用不代表已执行
    bool complete = false;
};
AutorunTargets autorun_targets(std::string_view command);
void verify_autorun_targets(AutorunTargets& targets, StopEvents stop = {});
bool valid_signed_targets(const AutorunTargets& targets);
// 只读取 category 对应的启动点；调用方按需逐个类别调用，分节由调用方按调用的类别完成。
// include_signature 为真时验证确定路径的实际文件，包含脚本；脚本不匹配宿主PID。
// 实际文件无法读取或文件缺失保留Unchecked；running_pid仅按主要直接程序的映像路径匹配，附加引用不匹配。
// name 给定时按忽略大小写的精确身份下推，只读取对应值／快捷方式及其关联目标。
// command 给定时按原始命令作忽略大小写的子串选择，在目标解析、进程匹配与验签之前执行。
// 不完整命令仍保留并交代未知，不能据已知片段无匹配排除整项。
Result<AutorunCollection> collect_autoruns(AutorunCategory category, bool include_signature, std::optional<std::string> name = std::nullopt, std::optional<std::string> command = std::nullopt, StopEvents stop = {});
```

同次类别读取对规范目标路径仅验证一次签名，保留每个来源条目的独立身份与签名结果；验签直接使用签名模块的文件检查，不另作存在性元数据探测。命令筛选不改变来源枚举完整性，也不删除因缺参而无法判断是否匹配的条目。

### 服务与计划任务

```cpp
struct ServiceTextDifference {
    std::optional<std::string> scm;
    std::optional<std::string> registry;
    std::optional<bool> equivalent; // true=已证等价；false=双方具体值已证相斥；缺席=尚不能比较
};
struct ServiceNumberDifference {
    std::optional<std::uint32_t> scm;
    std::optional<std::uint32_t> registry;
};
struct ServiceRegistryDifferences {
    std::optional<ServiceTextDifference> image_path;
    std::optional<ServiceTextDifference> account;
    std::optional<ServiceNumberDifference> start_type;
    std::optional<ServiceNumberDifference> service_type;
};
// 两侧相同或任一侧未知时对应字段缺席；确认不存在与空字符串区分。数字保留 SCM / 注册表原始值。
// 这些对照值只表达来源事实，不包含标签、占位符、账号换名或最终展示句子。
std::string service_start_name(std::uint32_t value);
std::string service_type_name(std::uint32_t value);

struct ServiceRecord {
    std::string name;
    std::string display_name;
    std::string image_path;
    std::optional<std::uint32_t> start_type; // Missing when neither SCM configuration nor registry Start was obtained.
    std::uint32_t service_type;             // Original type bits returned by SCM enumeration.
    std::string account;
    bool running;
    std::optional<std::uint32_t> pid;
    ServiceRegistryDifferences registry_differences;
    bool image_path_known = false;
    std::optional<std::optional<std::string>> service_dll; // 外层缺席为未知，内层缺席为确认不存在；原值可为空字符串，来源见下文 ServiceDll 来源选择。
};
struct ServiceCollection {
    std::vector<ServiceRecord> records;
    bool identities_complete = true; // SCM 身份枚举完整性；配置及注册表字段失败不改变它
};
// 以 SCM 清单为准，类型取枚举，启动值、映像和账号取配置；注册表 Services 键补未取得的配置字段。
// 注册表逐项 query_value 读取实例自身的 ImagePath、ObjectName、Start、Type；未知或不能解码的值不参与对照。
// ServiceDll 按下文来源选择规则读取 Parameters\ServiceDll，用户服务实例读取模板配置。
// 两侧均已知（包括确认不存在）时才记录差异；SCM 未读取的配置不作为缺值与注册表比较。
// 两边都有时保留 SCM 值；类型差异仅比较本次读取的 QueryServiceConfig 配置值与注册表 Type，不混用运行枚举类型；该配置类型只在单次服务加工内保留，不写入公开 ServiceRecord。
// ImagePath 为 REG_EXPAND_SZ 时按系统环境展开完整配置后与 SCM 严格比较；仅此已证明等价的形式差异不构成冲突。
// 保留双方原始字符串；不统一参数大小写、空白或引号，不把 REG_SZ 自动当可展开值。
// ObjectName 空串与缺值保留原文差别，但均不提供明确账号，不视为冲突；非空账号按忽略大小写或已解析SID判断。
// SCM 及注册表均未取得映像时才交代主配置限制；辅助配置读取失败只影响对应值，诊断留系统日志。
// name 缺席时返回全部；给出时按服务名匹配，返回 0 或 1 条。
Result<ServiceCollection> collect_services(std::optional<std::string> name = std::nullopt, StopEvents stop = {});
AutorunTargets service_targets(const ServiceRecord& service);
bool service_configuration_conflict(const ServiceRecord& service);

struct ScheduledTaskAction {
    std::string type; // exec、com_handler、send_email、show_message 或 unknown:<原始类型值>
    std::string text; // exec 为保护 Path 边界后与原始 Arguments 组成的命令；COM 为 ClassId 与原始 Data；其他类型保留已取得属性
};
struct ScheduledTaskRecord {
    std::string task_path;                 // 任务计划程序中的完整路径
    std::vector<ScheduledTaskAction> actions;      // 每个动作一行，原样保留命令行
    std::vector<std::string> triggers;     // 触发器的类型与受调查电脑本地时间
    std::string run_as; // 配置运行主体：读取 Principal.UserId，为空时读取 GroupId；空串表示未取得主体
    std::optional<bool> enabled;          // 任务状态未取得或只有 TaskCache 来源时缺席
    std::optional<UtcTime> last_run;
    std::optional<std::uint32_t> running_pid;
    std::optional<std::string> only_in;    // task_scheduler 或 task_cache；两个来源都有时缺席。另一来源身份清单未完整读到时也缺席，不据此断言两边一致
    bool actions_complete = false;        // 完整识别动作类型并取得纳入范围的动作及所用路径／参数才为 true；TaskCache 独有及部分读取均为 false
};
struct ScheduledTaskCollection {
    std::vector<ScheduledTaskRecord> records;
    bool identities_complete = true; // Task Scheduler 与 TaskCache 两份身份清单均完整；不要求动作等属性完整
};
// 任务计划程序与 TaskCache 注册表清单的并集；只在一边出现的任务保留，用 only_in 标注来源。
// 排除已识别的 COM handler 动作及确认仅含此类动作的任务；其余未知动作不据此排除。
// task_path 缺席时返回范围内全部任务；给出时按任务计划程序中的完整路径匹配。
// 定点时仍读取两侧身份以核对来源，但只读取目标任务的动作、触发器及运行属性。
Result<ScheduledTaskCollection> collect_scheduled_tasks(std::optional<std::string> task_path = std::nullopt, StopEvents stop = {});
```

## 工具

```json
{
  "name": "autoruns__query",
  "description": "List persistence entries by category: registry and startup-folder autoruns, WMI subscriptions, services and scheduled tasks excluding COM handler actions, with their commands and matching running processes.",
  "parameters_schema": {
    "type": "object",
    "properties": {
      "categories": {
        "type": "array",
        "items": {
          "type": "string",
          "enum": [
            "run_key",
            "run_once",
            "startup_folder",
            "ifeo",
            "winlogon",
            "com_hijack",
            "wmi_subscription",
            "service",
            "scheduled_task"
          ]
        },
        "description": "Categories to include; all when omitted."
      },
      "name": {
        "type": "string",
        "description": "Exact identity of one entry, case-insensitive: value or file name, WMI filter name, service name, or full task path as in Task Scheduler. Returns the full record of each match."
      },
      "command": {
        "type": "string",
        "description": "Only entries whose command contains this text, case-insensitive: the autorun command, WMI consumer payload, service image path or ServiceDll, or any task action."
      },
      "include_signature": {
        "type": "boolean",
        "description": "Verify target-file signatures for registry/startup-folder entries, services and each file-based task action; defaults to false."
      }
    },
    "additionalProperties": false
  }
}
```

```cpp
inline constexpr std::size_t kAutorunsRowsPerWindow = 200; // 每窗条目数，计划任务按任务数计

ToolExecution query_autoruns(ToolInvocation& invocation);
```

工具与投影共用以下展示接口，不修改对象中的来源文本；Invalid 与 Unchecked 的非空既有 reason 以括号随签名值交付，使模型能够区分文件缺失、访问失败与验证不可用。详细验证诊断留系统日志，目标解析和筛选须使用原始字段：

```cpp
std::string autorun_command_display(const AutorunEntry& entry);
std::string autorun_signature_display(const AutorunEntry& entry);
std::string autorun_targets_signature_display(const AutorunTargets& targets);
std::string autorun_target_paths_display(const AutorunTargets& targets);
std::string autorun_running_pid_display(const AutorunEntry& entry);
std::string scheduled_task_name_display(std::string_view name, const ScheduledTaskRecord& task);
std::string scheduled_task_action_display(const ScheduledTaskAction* action, const ScheduledTaskRecord& task);
```

## 查询组织

#### 类别与来源

| 类别 | 来源接口 | 读取范围 |
|---|---|---|
| run_key 至 com_hijack | [显式映射](#自启动项)解析类别后逐个 collect_autoruns | categories 选中的来源 |
| wmi_subscription | [WMI](../data/wmi.md) query_event_subscriptions | 直接使用来源记录 |
| service | collect_services | 所选服务 |
| scheduled_task | collect_scheduled_tasks | 所选任务 |

未选来源不读取。

#### name

- 按各类别的身份字段做忽略大小写的完整匹配：自启动项是 `name`（下推为 `collect_autoruns` 的参数），WMI 是 `filter_name`，服务是服务名（下推为 `collect_services` 的参数），任务是完整任务路径（下推为 `collect_scheduled_tasks` 的参数）。
- 给出 `name` 时仍用同类别的带表头 TSV 交付完整记录；不同类别可能同名，都交付。

#### command

- 匹配字段见参数说明；注册表/启动文件夹在原命令已读后、目标解析和验签前过滤；命令不完整时不能因已知部分不命中而排除。
- 与 `name` 同时给出时按"与"组合。
- 任务动作未完整取得时，不能因已知动作文本未命中而排除任务身份，交付已知内容并标注 limited。

#### 自启动项

- Winlogon 目标列表逐实际目标关联签名和 PID；单目标沿用简明状态，多目标的 signature 逐目标带路径说明，running_pid 列列出已匹配且去重的 PID。
- 每条给 `name`、`location`、`command`、`signature`、`running_pid`。
- 命令未完整读取时直接在已知 command 后以括号说明，不能解释为完整无参数命令，不据此推导宿主载荷、签名或进程匹配。
- 签名原因遵守上述共用展示契约，辅助验证错误不在 details 重复。
- 显式请求验签且已确定文件的验证未完成时仍为 limited；未解析载体或不适用签名不当作一次验证失败。
- 实际脚本文件显示自身签名；内联或远程脚本的 signature 写 `not applicable (inline or remote script)`，不验证宿主签名，不因此标 limited；未知载体写 Unchecked，不能据宿主签名推断脚本或整项可信。

#### WMI 订阅

- 每项共享 filter_name、consumer_name、consumer_class、trigger_condition 与 binding_path；按实际 consumer_class 选择适用载荷列，不为另一类载荷补占位列或重复字段状态串。
- 已取得空字符串写 `""`，NULL、未取得与其它类型在所属值直接说明；ScriptText 独立原文围栏，身份及其余来源值只编码一次。
- 已知 NULL 与未取得字段不能混为一谈。
- 没有类别字段的消费者不猜载荷。

#### 服务

- 来源合并遵守[服务与计划任务](autoruns.md#服务与计划任务)。
- 列为 `name`、`display_name`、`start_type`、`service_type`、`image_path`、`service_dll`、`actual_targets`、`signature`、`account`、`running`。
- 启动值与类型位掩码在输出边界用共同名称函数显示，启动值未取得写 `-`，不以 boot 占位。
- 完整记录模式从对象的四类结构化来源对照值生成差异行，单独使用带表头的 name、field、scm、registry 四列 TSV；确认缺值的一侧写 `-`，明确空字符串写 `""`，两边一致或任一侧未知时不写差异。
- 路径值按公共路径显示，账号值按公共账号显示换名；差异中的 start_type 显示启动类型名称，service_type 显示类型名称及原始十六进制位值。
- 驱动类服务（含未加载的驱动）也在此类别中。
- include_signature 为真时按共同载体解析验证实际文件（含脚本），不使用解释器／宿主代替载荷。
- ServiceDll 的 unknown、not present 与原值分别表达所选配置来源的未取得、确认不存在和取得结果；用户服务实例的值来自对应模板，来源选择见[签名与载体](#签名与载体)。

#### 计划任务

- 任务路径和 trigger、run_as、last_run_at、enabled、running_pid 共享一次；动作成员表列为 `action actual_targets signature`，按来源顺序完整交付，不逐动作重复父属性。
- 没有取得动作时仍保留一行，action 用括号区分“无动作”与“动作未取得”；部分动作或参数读取失败时在已知动作后说明。
- 确认仅在任务计划程序或 TaskCache 中发现的任务在 path 后以括号说明；另一来源身份清单不完整时不宣称来源独有。
- 动作展示真实类型与已取得参数；COM handler 显示 ClassId 和 Data。
- include_signature 为真时仅对 type=exec 的动作按共同载体种类验证实际文件（含脚本）；内联或远程脚本显示不适用，非执行动作或没有动作时写 `-`。
- enabled 未取得时写 `-`，与已确认的 false 区分。

## 输出

- 完整性与来源差异用括号描述，不输出 command_complete、actions_complete、only_in/source 或 action_index 列。
- 展示说明不修改底层命令；command 子串按各个已取得原始动作判断，不匹配人为拼接的分隔符或说明文字。
- 一个任务纳入范围的全部动作是一个逻辑条目，超长时按 UTF-8 分片。

- 完整取得集合后跨类别按共同事实优先级排序；每段三级标题保留类别及 confirmed matches／unresolved candidates，上下文变化时重新输出对应TSV表头，单元格遵守[公共编码](overview.md#时间签名与文本编码)。
- 签名未验证（`include_signature` 为假）、类别不适用签名或没有对应运行进程时，该单元格写 `-`。
- 选中却没有取得确认匹配或待确定候选时仍保留该节及范围说明。

- 窗口至多 kAutorunsRowsPerWindow 个条目，另受公共 64 KiB 字节额度约束，表头、围栏和上下文均计入；计划任务按任务数计，不按动作行数计。
- 续窗重新写出当前节标题，类别仅作为优先级并列时的稳定键，不阻挡其它类别的强线索。
- 来源未穷尽或真实读取失败时交代未取得范围，不以条数删除已取得结果。

## 查询选择、分布与续读

- 投影的有效签名降噪在本工具侧体现为已知签名异常优先；有效签名项仍属于参数匹配集合，正常分页交付，也可用 categories 与 name 直接定位，不要求先在投影中展示。
- 实际脚本文件允许验签，内联脚本无文件不适用；宿主签名不代表载荷。

| name／command 条件 | 结果 |
|---|---|
| 任一已知不匹配 | 排除 |
| 无已知不匹配，存在未知依赖 | unresolved candidates，不计 confirmed matches |
| 全部所需条件已确认 | confirmed matches |

| command 比较来源 | 已取得原始载荷字段 |
|---|---|
| CommandLineEventConsumer | ExecutablePath、CommandLineTemplate、WorkingDirectory |
| ActiveScriptEventConsumer | ScriptingEngine、ScriptText、ScriptFileName |
| service | ImagePath、ServiceDll |


- 一次查询保存全部已取得匹配项，按可复算的现有事实优先级排序：确认匹配、配置冲突、已知签名异常、共享命令特征数，再以类别和身份键稳定排序；不为排序新增验签。
- 首窗交代实际筛选上下文；真实来源身份或所求属性损失由 details 说明，不输出正常身份覆盖表、重复总体数量或本窗交付数。
- 来源未穷尽时使用 observed，总体匹配数未知；停止后保留已得事实并报告未读范围。
- 统计覆盖只指本次取得集合，不承诺原子现场。

- 只有可比较的条目集合需要正常续窗时生成概览；单个条目或少量事实直接交完整身份和内容，单任务超长分片不强制生成分布。
- 概览遵守[公共有界概览](tools.md#分布与覆盖)，在首窗一次性交付，不占 kAutorunsRowsPerWindow；完整事实继续正常分页。
- 统计采用下列独立单位：

概览主表列为 `cohort observation value count unit`；cohort 为 confirmed 或 unresolved，observation 决定 value 和 count 的含义：

| observation | value 与 count 的含义 | unit |
|---|---|---|
| category | 类别与父条目数；每个父条目只计一次，任务不按动作行数计数 | entries |
| condition | configuration_conflict、contains_invalid_file_target、contains_unsigned_file_target，按父条目去重；多条件可重叠 | entries |
| file_target_signature | 仅 include_signature=true 时按已识别实际文件目标逐观察计数，同一路径出现在不同父条目或动作时可有多次观察，不称唯一文件数 | file_target_observations |
| non_file_payload | 内联/远程脚本与非执行动作类型，不借用宿主文件签名 | non_file_observations |

| 未展示量表 | 口径 |
|---|---|
| 列序 | `cohort observation groups members unit`；只列确实因预算未展开的观察 |
| 分母 | 各 cohort／observation 独立计数 |
| condition.members | entry_condition_memberships，条件可重叠，不能加成不同父条目 |
| 不可相加单位 | 条件成员、文件目标观察、非文件动作观察 |


- 一个任务含 Valid EXE 与 Unsigned 脚本时，分别贡献各自目标签名状态，并在父条目条件中贡献一次 contains_unsigned_file_target；不能把整个任务归为单一 Unsigned 签名桶。
- 实际脚本文件验得 Valid 即计入 Valid。
- 未请求验签表达 not_requested，非文件动作表达 not_applicable，已识别文件验证未完成为 Unchecked，未解析载体单列解析未知；这些状态不能互相替代，也不能与预算未展示的 other 混合。
- WMI 等当前未建立文件验证观察的来源不补造文件目标或签名观察。
- confirmed/unresolved 分别统计，不混用分母。

类别与有限条件表能装下时全部交付；仍需选取的高基数组先交已有明确条件，再交替列频数头尾并去重，以类别及身份稳定打平，准确给出 other_groups、other_members。来源未知或载荷未知独立交代，不能把缺事实当低频异常。概览不为填额度增加路径/账号等孤立频数。

- 后续调用用 intent、tool、arguments 三列 TSV，arguments 为完整 JSON，最多三条。
- select_subset 必须保留原 command、include_signature 与其它仍有效条件，再收紧 categories/name；只有原始命令确实含字面串时才可建议 command 条件。
- evidence_check 用明确类别和身份核对父条目，不宣称等于一个签名桶的全部成员。
- 没有当前 schema 可执行的整组过滤时只交证据核对，不新增隐式过滤器。
- 参数变化会重新取得现场，完整原集合仍仅由当前同参游标续读。

SCM/注册表差异跟随对应服务交付，不排到所有服务明细之后。跨类别优先级为确认匹配、配置冲突、已知签名异常、命令特征数，再以类别次序和身份稳定打平。

类别参数按集合选择，重复类别只读取一次；显式空类别数组为参数错误，避免无来源执行被误解为空结果。

- 可选签名、近似时间与辅助来源诊断不产生独立续窗；has_more 只表示已取得事实仍待交付。
- 没有可用结果时给有界失败说明；有事实时必要来源限制只在首窗交代一次。
- 字段未知由对应事实列或原文表达，不因目标未解析、WMI 可选字段未取得而提高优先级。
- WMI 主载荷的取得由 payload_complete 表达：两个主载荷字段中任一已取得非空内容，或两者均已知空／NULL；WorkingDirectory、ScriptingEngine 的可选未知不影响该结局。
- 只有当前请求的命令／动作或筛选依赖未取得、明确请求的文件验签未完成、真实来源身份损失影响本次结果状态。

工具显式按所选来源身份、当前命令筛选依赖及请求的验签结局确定状态，不按 Gap 的存在推导 limited。SCM 与注册表已证明配置等价的原文差异仍展示，并注明 equivalent configuration；不计配置冲突。

## 实现要点

- **注册表身份**：值名匹配采用忽略大小写的比较，与注册表 API 的身份规则一致。

#### 计划任务读取

- 任务计划程序与 TaskCache 各自在调用内维护身份清单完整性；只有任务／子文件夹枚举失败、任务路径或 TaskCache Id 未取得、身份值无法解码使对应清单不完整。
- TaskCache 用 `query_subkeys` 枚举子键、`query_value` 读取 Id，不读无关值或 last-write。
- 字段 getter 失败保留其它字段，详细诊断只记系统日志，不把未读取的 enabled 当作 false；动作、触发器、运行实例及日期属性失败不影响 `only_in` 对照。
- 触发器 StartBoundary 用公共 parse_time 解析，再用公共 format_time_precise 展示；空值写 -，格式非法或无偏移的本地时间有歧义时仍写 -，原值与诊断只记系统日志，不把未解析的时间伪标成本地时间。

#### 自启动项

- IFEO 仅访问机器根，不读取用户配置文件。
- 其它类别用 `query_subkeys(ProfileList)` 取得合法 SID，忽略非 SID 的备份键名；注册表类别只需 SID，不依赖 ProfileImagePath。
- RunKey／RunOnce 用 `query_value_names` 枚举值名后逐值读取；Winlogon 仅读 Shell、Userinit、Taskman、GinaDLL；IFEO／COM 用 `query_subkeys` 枚举身份后只读取 Debugger／默认值，不读取无关属性。
- 名字枚举的 complete 决定身份范围；已知名字的值未读取或不能解码时保留身份、空 command 与 `command_complete=false`，不当作没有条目。
- StartupFolder 枚举全部非目录文件，直接文件以自身路径为目标；.lnk 再解引用。
- 对各 SID 单值读取 ProfileImagePath 并展开，不能定位对应根时身份范围不完整。
- 用 `list_directory` 枚举启动文件夹，读取 entries 与 complete，`read_shortcut` 取 `.lnk` 目标与参数；location 为实际启动文件路径，command 为已取得的目标（按 Windows 参数规则引用）及已知非空参数。
- 参数或目标未取得时 `command_complete=false`，不在 command 拼占位文字，不以缺参命令推导宿主载荷、签名或进程匹配。
- 注册表 location 为含值名的完整键路径。

#### 命令解析

- 用 `split_command_line`、`expand_system_variables` 拆分及展开系统变量，再经公共 `device_path_to_dos` 转换 NT／扩展路径并归一磁盘路径，所得路径用于签名、安装时间、目录分组与进程匹配，不改写原始命令；含用户变量或无法拆出路径时 `signature` 缺席。

#### Winlogon 目标列表

- Userinit 与 Shell 按引号外逗号划分目标，允许末尾分隔符与空段；原始 command 不改写。
- 每段分别使用公共目标解析、路径规范化、当前进程匹配与可选验签；解析不了的非空段保留空目标，不能据其它目标的有效签名排除整项。
- 其他来源不删除命令中的逗号。

#### 任务动作

- EXEC 使用已有 Windows 参数引用函数保护 API 已交付的 Path 边界，再与原始 Arguments 拼接；不让后续载体解析重新猜测已知路径。
- COM handler 保留真实类型、ClassId 与 Data，不能当作普通 EXE 命令解析或使用占位文本。
- 其他动作保留实际类型及已取得字段，必要属性不完整时 actions_complete=false，不影响任务身份覆盖。

#### 签名与载体

```text
原始命令（完整保留）
  → 按执行器支持语法解析主要载体，置目标集合首位
  → 按全命令参数边界提取独立 EXE/DLL 引用
  → 系统变量展开、SearchPath、公共磁盘路径归一
  → 完整路径忽略大小写去重，无法定位的引用保留未解析
  → 已定位文件均可验签，即使载荷语义未完整解析
  → 交付目标集合、Executable/Script/Unresolved、解析完整性
```

| 载体／执行器 | 分类／解析边界 |
|---|---|
| 直接 `.exe .com .dll .sys .scr .cpl .ocx .drv` | 支持的 Executable 文件实体；参数非空不降低解析完整性，独立 EXE/DLL 引用仍须全部定位 |
| 直接 PowerShell／批处理／WSH／HTA／JavaScript／脚本包；经 PowerShell／pwsh、cmd、wscript／cscript、mshta 执行 | Script，确定文件可验签并参与 Valid 过滤 |
| PowerShell／pwsh -File；WSH／HTA 文件参数 | 可定位时保留脚本路径，不用宿主替代 |
| cmd /c、/k 后仅一个可定位 EXE／COM | 该程序为直接载荷 |
| cmd 后有未解释参数／内联命令 | 保持脚本／未解析结局 |
| 内联代码、URL、未确定脚本参数 | 不用宿主路径冒充载荷；无文件则不适用验签，不因此 limited |
| rundll32／regsvr32 已定位 DLL | Executable；载荷语义完整性另由 complete 表达 |
| rundll32 入口点后参数；regsvr32 非空 /i: | 不借 DLL 签名证明整体；明确脚本文件或 javascript:/vbscript: 为 Script，其它未解释内容 Unresolved |
| 缺 DLL／入口点／非文件目标 | 不回退宿主 EXE；不依赖特定 DLL 文件名 |
| 其它非脚本文件类型 | Unresolved，不猜测 |

| 独立文件引用提取 | 规则 |
|---|---|
| 范围 | 全命令主程序及所有独立 `.exe`、`.dll` 参数，不限已知宿主／首个文件参数 |
| 参数边界 | 引号内含空格路径为一个参数，后缀忽略大小写 |
| rundll32 载荷 `file.dll,EntryPoint` | 提取 DLL；普通参数不套用逗号截取 |
| 不提取 | 选项赋值片段、脚本正文子串、`.exe.config` 等其它后缀 |
| 不能定位 | 保留未解析，阻止完整结论 |
| 验签含义 | 只证明引用文件当前签名，不证明执行；全部提取文件都检查 |
| 任一非 Valid／未解析 | 阻止整项有效签名过滤 |

- 文件提取完整不等于载荷语义完整；目标加工不决定展示过滤。
- 只有载荷解析完整、实际文件集合非空且全部 Valid 才有整项过滤资格。
- 宿主签名不代表脚本／DLL；脚本原文由来源字段交付，调用方不自行推断载体。

- **匹配运行进程**：仅将每条命令的主要直接可执行载体与快照中进程的 `image_path` 做忽略大小写的完整路径比较；附加引用文件仅参与文件检查，不据此关联运行 PID；`rundll32` 一类宿主进程不按命令行匹配，`running_pid` 缺席。

- 实际载体加工不决定展示过滤。
- 来源配置完整、targets_complete=true、目标非空且每个实际目标都有确定文件路径并签名 Valid，投影才可整项过滤；宿主签名不代表脚本或 DLL 载荷。

| service_targets 输入 | 主要载体／结局 |
|---|---|
| 已识别 svchost | 已按服务类型取得的 service_dll；同时合并 ImagePath 的独立 EXE/DLL 引用 |
| 已知宿主参数 | 由服务上下文解释，引用文件须全部定位 |
| ServiceDll 缺失／未知 | 保留未解析主要载体，已定位引用仍检查 |
| 其它共享进程服务 | 不一概当作 svchost |

| ServiceDll 来源选择 | 读取范围／结局 |
|---|---|
| SCM 枚举的 service_type 含 SERVICE_USERSERVICE_INSTANCE，name 最后一个 `_` 前后均非空 | 取 `_` 前的模板名，直接读取 `Services\<模板名>\Parameters\ServiceDll` |
| 含实例标志，但名称不能按上述规则拆分 | service_dll 未知，保留未解析载体 |
| 不含实例标志 | 读取 `Services\<服务名>\Parameters\ServiceDll` |
| 所选来源读取失败或不能解码／确认不存在／取得字符串 | 分别保留未知／确认不存在／原值；明确空字符串不解释为缺值 |

- 用户服务实例直接使用模板配置，不以实例 ServiceDll 优先，也不在模板读取失败时改读实例；此来源选择只影响 ServiceDll，ImagePath、ObjectName、Start、Type 仍按实例自身作原始配置对照。

- SCM／注册表原文对照与配置冲突分开：仅双方具体值已证相斥才触发冲突；REG_EXPAND_SZ 展开后与 SCM 完整命令严格相等时 equivalent=true，展开未能确定时缺席；账号未显式指定或无法解析身份时仅保留中性对照。
- 只有 ImagePath 兼容性未能确定或真实配置冲突才阻止完整载体结论，辅助账号缺失不令已知载体未知；service_configuration_conflict 供工具排序和投影保留使用。
- valid_signed_targets 仅表达解析完整、非空实际文件集合全部签名 Valid，不推断可信或恶意。
- 服务读取补充按上述规则定位的 ServiceDll 原值与三态取得状态。
- 自启动、服务和任务不按对象条数截断；停止及真实来源错误仍保留完整性限制。

自启动载体解析和辅助验签不外传技术 Gap：解析不了的命令保留原文和未解析目标，签名未取得保留 Unchecked，既有原因按共用展示契约随值交付；详细展开与验证错误由底层日志记录。它们不改变已知条目的身份范围，也不单独提高排序优先级。

启动文件夹中属性未取得的已枚举条目保留 location/name，不臆断为普通文件并构造可执行命令；command 保持未知，后续查询只在实际需要时核实。

自启动、服务与任务的来源、身份、动作和目标验证边界检查同一 stop；单次同步 API 返回后响应。停止保留已取得事实及真实未读范围，身份清单未完成时 identities_complete=false，尚无可用事实时 data 缺席；不使用停止后的不完整清单证明任务来源独有。

## 示例

- 以下为合成数据。
- `autoruns__query` 参数为 `{"categories":["run_key"],"name":"ExampleUpdater","include_signature":false}`，确认命中的正文片段如下；省略首窗范围与公共外层围栏：

```text
### run_key confirmed matches
name	location	command	signature	running_pid
ExampleUpdater	HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\ExampleUpdater	C:\\Tools\\updater.exe	-	8120
```

- signature 为 `-` 表示本次未请求验签，不能据此判断无签名；running_pid 只按主要直接程序的规范化映像路径匹配，不表示核对过全部参数。
- 命令不完整且不能确认 command 条件时，条目进入 `unresolved candidates`，不计入确认匹配；已取得的原命令仍保留。

## 范围之外

不修改、删除、停止任何服务与任务，不读取安全配置（归主机基线）；不判断条目是否恶意；不枚举注册表整棵子树；不读取远程共享内容。
