# 安全卫士攻击事件工具

## 职责

| 项目 | 归属 |
|---|---|
| 实现位置／工具前缀 | `src/tools/safe360.h`、`src/tools/safe360.cpp`；`safe360__` |
| 目标 | 交付安全卫士记录的恶意检出、与攻击对象关联的防护行为及处置结果 |
| 共享加工 | 仅本领域识别攻击线索、按对象关联、组织必要上下文；专属工具和安全日志投影直接共用 |
| 来源格式 | [security_360](../data/security_360.md) |
| 首轮 | 调查根任务的[安全日志分节](projection/security_log.md#安全卫士攻击观察) |
| 公共协议 | [工具注册、参数与分页](tools.md)；不扩充 Windows `log__query` 的 Channel／EventID |

## 登记门控与来源定位

**启用只依据本次 HostBaseline.security_products 登记，不依据是否安装。** 登记读取与原始事实归[主机基线](projection/host_baseline.md#安全产品与投影选择)。

| 登记条件 | 360 信息与工具 |
|---|---|
| 已取得一条完整名称为 `360安全卫士` 的 SecurityProduct | 启用；名称按原值完整比较，不按 `360` 子串识别浏览器、杀毒或其它产品 |
| 产品列表部分取得，但已取得上述登记 | 启用，不要求其它产品身份完整 |
| 无匹配登记／来源失败且未确认匹配登记 | 不启用；不读取 360 文件或注册表定位来源，不生成 360 分节或日志缺口 |
| 已有匹配登记，产品路径缺席、主程序不在、服务未运行、日志不可读 | 仍启用；定位或读取失败按实际来源限制交付 |

`productState`、防护进程、服务状态、安装目录和主程序文件存在性均不参与启用判断。未确认匹配登记不能表述为“确认未安装”；登记来源失败由既有 Security products 缺口说明。其它产品登记如何排除 Defender，继续归[安全日志来源选择](projection/security_log.md#子项与采集范围)，不由本模块重写。

```cpp
// 任务启动前由运行装配调用一次，只消费已取得的 security_products，不重新查询 WMI。
// 匹配规则见本节；运行期间只读。调用时不得已有使用本模块的任务。
void initialize_safe360(std::span<const SecurityProduct> security_products);
// 只读上述登记结局；不探测文件、安装或运行状态。
bool safe360_enabled();
```

本模块仅私有保存 `std::optional<std::string> registered_product_path`：外层有值表示已确认匹配登记，内层空字符串表示该登记未取得路径。该事实供工具可用性、首轮选择和来源定位共用，不再复制 `has360`／`enabled` 或安装状态。

| 启用后的定位 | 操作 |
|---|---|
| 登记 path | 为可解析的 `safemon/360tray.exe` 路径时，从该路径取得产品根目录；不要求文件存在 |
| path 不足以定位主防来源 | 定点读 `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\360safe.exe` 的 Path，仅用于取得读取目录，不检查主程序是否存在来改变启用结局 |
| 用户查杀来源 | 用 [query_profiles](../data/account.md#接口) 取得用户配置目录，消费其目录范围 complete；枚举各目录下的 `AppData/Roaming/360safe/360ScanLog/ScanLog_*.txt`，不要求当前为登录用户 |
| 目录未知／日志缺失 | 保留可取得的其它来源；只交代本次实际需要且未取得的范围，不回退为未启用 |

登记事实在启动任务前完成写入，任务线程只读，线程创建提供可见性；结束时在任务全部 join 后释放。不在每个 Task 保存一份，不重探产品、不热更新工具声明。安装目录只在具体采集内定位和使用，不作为第二份启用状态。

## 领域接口

复用 [Safe360DetectionRecord／Safe360DefenseRecord](../data/security_360.md#接口) 和 [query_time_range](overview.md#时间签名与文本编码) 返回的半开时间范围，不新增时间范围类型。

```cpp
struct Safe360ProtectionEvidence {
    std::filesystem::path source; // 定位实际使用的主防来源，供原文核验
    Safe360DefenseRecord record;
};

struct Safe360DefenseDetection {
    UtcTime time;                 // 主防源记录时间，不是扫描开始或首次行为时间
    std::string target, threat, action;
    std::uint32_t occurrences;    // 本条主防源合并次数，不是独立攻击次数
};

struct Safe360AttackObservation {
    std::filesystem::path source; // 检出的实际文件，供原文核验和来源分组
    std::variant<Safe360DetectionRecord, Safe360DefenseDetection> detection;
    std::vector<Safe360ProtectionEvidence> protection; // 仅与本对象明确关联的必要上下文
};

struct Safe360AttackResult {
    std::vector<Safe360AttackObservation> observations;
    bool complete = true;         // 本次所需来源、对象筛选及关联范围均取得；不含展示预算
};

// 时间范围已由消费者固定；target 为已校验完整 Windows 路径或 MD5，缺席选择全部攻击种子。
// 未启用时不访问来源。来源全部未取得时 data 缺席；已取得的空攻击集合仍有 data。
Result<Safe360AttackResult> collect_safe360_attacks(std::optional<UtcTime> since, UtcTime until, std::optional<std::string_view> target = std::nullopt, StopEvents stop = {});

ToolExecution query_safe360(ToolInvocation& invocation);
extern const Tool safe360_query_tool;
```

| 保留的领域信息 | 消费者与当前必要贡献 | 删除损失／替代 |
|---|---|---|
| source | 工具交付实际源文件供原文读取；投影按来源解释时间与次数 | 对象路径不能定位其日志原文；不另造记录 ID |
| detection | 两种来源各自的攻击种子、目标筛选及检出／处置块；主防仅需 time、target、threat、action、occurrences | 查杀时间／MD5／结果不能替代主防事实；variant 区分实际存在的来源字段，不另存类型枚举或原文副本 |
| protection | 还原同对象的产品防护行为与必要命令上下文 | 不能从查杀结果推断该对象的全部防护行为 |
| complete | handler 确定本次状态，投影说明真实损失 | 不能从集合大小或 Gap 文本推导 |

攻击种子分别来自查杀恶意检出与主防[具名木马检出布局](../data/security_360.md#详情边界)。主防派生记录只保留该布局确认的时间、目标、威胁、动作与次数；不复制已拆出的原始 detail，不伪造 scan_started_at、MD5 或 result。

## 采集与攻击范围

```text
已确认的安全卫士登记
  → 独立读取按次查杀日志与 galaxy.dat → 各自产生已支持的明确恶意检出
  → 按各自源时间与 target 筛选
  → 有选中对象时再流式读取主防、补关联防护事实
  → 首轮独立选材／工具排序与分页
```

| 来源／事实 | 当前纳入条件 |
|---|---|
| 恶意查杀种子 | 已核对的结果行含明确恶意分类；当前已验证 `木马-<威胁名>`，不以“危险文件数”、隔离动作或未知软件提示替代恶意分类 |
| 具名主防种子 | operation 必须完整等于“发现木马：<名称>”，detail 必须完整符合“详细描述／木马名称／所在路径”两字段布局且名称一致；保留来源动作与源合并次数，不依据 code、auxiliary 或孤立关键词补分类；已识别布局缺失／冲突时说明该范围未确定 |
| 本条查杀处置 | 与该对象在同一来源结果行中的动作与结果整体保留；不拆成两条独立检出 |
| 主防行为 | 检出记录本身不再复制进 protection；其余记录在已核对文字／字段边界上，明确操作对象或进程路径与选中恶意对象相同；记录原始关系，不据同路径断言内容版本相同 |
| 普通配置、放行或通用拦截 | 单独不成为攻击种子；确与选中恶意对象直接关联时，原始允许、阻止和失败均可作为上下文保留 |

不从“已阻止”、“自动处理”、PowerShell 名称、未解释的 `AD/RD` 数字或单个命令关键词推导攻击。独立的注入、凭据窃取、漏洞利用、勒索等主防攻击规则尚无正样本核对，本期不宣称对应覆盖。

| 范围／关联 | 规则 |
|---|---|
| 按次查杀文件 | 只枚举 `ScanLog_*.txt`；`360safeScanLog.txt` 为最近一次重复，不额外采集或建立内容哈希去重 |
| 目标路径 | 使用已确认的完整对象路径，比较遵守公共 Windows 路径规则；不按文件名、父目录或命令子串扩大。已核对的完整字段只作精确匹配，不因两个不同合法路径存在前缀关系而关联或制造未确定范围 |
| MD5 | 主防具名记录没有来源摘要，其在所求 MD5 范围中的归属未知：complete 为 false，说明范围且不冒充命中。查杀与来源摘要不区分十六进制大小写精确比较；不为筛选重算当前文件摘要。摘要缺席且无法凭已取得事实排除时，筛选依赖未知，不当作确认不匹配；complete 为 false，说明未确定范围，不将该条冒充命中 |
| 主防来源／详情 | 仅读取 `ipc/galaxy.dat` 中范围内记录；不采集先赔模式及 `ipc/galaxy2.dat`，即使与恶意对象同路径也不关联。无法可靠分出完整对象时不关联；单行“进程”值末尾为空格加八位十六进制串时，不解释或剥除后缀，也不把整串确认为完整文件路径，即使它恰与检出目标相同；该限制属于对象关联范围，reader 仍保留原文并独立交付读取结局。不凭相近时间补造关系 |
| 关联时间 | 主防记录也须处于同一冻结时间范围；扫描时间与主防时间各自保留，不能重建源合并次数的历史分布 |
| 多次检出 | 查杀和主防分别保留各条来源检出，不因同路径、相近时间认定同次攻击；同一主防事实可作为不同检出的关联上下文，不跨攻击块合计 occurrences。首轮显示归并见 [安全卫士攻击观察](projection/security_log.md#安全卫士攻击观察) |
| 调查自身 | 依实际运行产物和身份处理；不把 `csc.exe`、`tar.exe`、PowerShell 等名称加入永久白名单，也不因工具被阻止直接报告攻击 |

数据 reader 逐条回调；领域不保存普通主防记录全集。galaxy.dat 的独立检出读取不依赖查杀日志是否存在或有种子；有选中对象且需关联上下文时在调用内第二遍读取该文件，跳过检出本身，只保留明确关联的其它事实。两次读取是活跃来源的独立有界读取，不承诺原子快照，不建缓存或归档。不接通用命令历史、全量下载、filelog.db 或隔离区能力。

## 模型工具

```json
{
  "name": "safe360__query",
  "description": "Query 360 Safe per-scan malware detections, named malware detections from active protection logs, recorded actions, and attack-object protection context.",
  "parameters_schema": {
    "type": "object",
    "properties": {
      "target": {
        "type": "string",
        "description": "One complete Windows file path or 32-digit MD5. Select attack leads concerning that target; ordinary parent or host process history is outside this query. Named active protection detections have no recorded MD5, so their membership in an MD5 query can remain unresolved."
      },
      "since": {
        "type": "string",
        "description": "Inclusive lower time bound (ISO 8601; no offset means host-local). With within_hours, the later lower bound applies."
      },
      "within_hours": {
        "type": "integer",
        "description": "Hours before the effective until. Omit this and since for all retained history."
      },
      "until": {
        "type": "string",
        "description": "Exclusive upper time bound (ISO 8601). Defaults to the first query time; continuations retain that range."
      },
      "limit": {
        "type": "integer",
        "default": 200,
        "description": "Attack observations per display window, from 1 through 5000; does not truncate source collection."
      }
    },
    "additionalProperties": false
  }
}
```

| 参数 | 当前必要操作 | 删除损失／替代 |
|---|---|---|
| target | 按首轮对象或已有摘要核查攻击记录 | 否则只能遍历全部种子；不再增加同义 path、md5 或泛 text |
| since／within_hours／until | 限定攻击时段、使用最近 N 小时及冻结截止 | 复用 query_time_range，不另造时间模式 |
| limit | 控制每窗交付的攻击观察数 | 不限制来源扫描；公共分页已足够，不另加页码或游标 |

### 查询与状态

- `target` 缺席表示所有已支持攻击种子；提供时只筛种子的受影响目标，不匹配父进程、宿主或任意命令子串。它不改变来源识别范围，也不要求分析员先证明对象恶意。
- 32 位十六进制字符串解释为 MD5；其它值须能无歧义还原为完整 Windows 文件路径。空串、文件名、相对路径或无效时间给参数错误。
- 时间范围复用公共半开范围；默认无下界。查杀按 scan_started_at 裁边，主防按自己的记录时间裁边，不借扫描时间补造精确检出时刻。
- 按各自真实源时间倒序（查杀开始时间／主防记录时间），完全并列按来源路径、来源分支、目标路径、来源 MD5、威胁文字稳定排序；同一观察内上下文按来源时间、来源路径、原始事实稳定排列。
- 复用 Task.pages、TextPageItem 与 take_text_page。同参续窗使用本次已取得集合；改参重读现场；正常分页不降低状态，不另写完整结果补读文件。
- 首轮的有效签名排除、重复归并、目录选材与初始对象数量只属于[投影](projection/security_log.md#安全卫士攻击观察)，本工具保留全部匹配的来源检出及处置结果，继续分页交付。

| 本次请求结局 | 状态 |
|---|---|
| 所需来源完整取得，已确认无匹配种子 | ok；仅表示支持来源中的查询结果为空 |
| 有可用事实或已完整检查的部分范围，但其它所求来源／筛选依赖未取得 | limited；保留可用事实及具体范围限制 |
| 全部主来源不可用，或格式均不支持且无可用事实 | failed；空正文，无续窗 |
| 已确认登记但定位或日志读取失败 | 按上述实际结局处理，不隐藏工具 |
| 仅非必要辅助字段未知 | 不自动降级；不扩大采集补齐 |

用户配置目录范围未取得完整时降低 complete；单个用户没有 360 查杀目录不单独制造缺口。查杀与主防均为本次所求独立来源：一个未取得时保留另一个已取得的检出或已检查空范围并返回 limited；两者全部未取得才 failed。全部用户均无可读查杀文件时不能把查杀范围当作完整空结果；主防文件缺失也不代表零检出。成功读取的空文件范围与来源不可用分别表达，损坏后缀保留有效前缀；技术诊断与完整性口径归数据 reader。

## 工具输出

一个检出及其必要主防上下文为一个逻辑展示项。来源路径作为表外上下文，同一表内不逐行重复；不同来源表分别交代时间口径。每个攻击块按实际检出分支重发来源和表头；超长块续窗附实际来源与所用表列序，详情按公共分片完整交付。

| 查杀表列序 | 来源与语义 |
|---|---|
| scan_started_at | 扫描开始时间，本机本地显示 |
| target | 来源检出对象 |
| md5 | 来源摘要；缺席 `-` |
| threat | 来源威胁分类与名称 |
| action | 来源动作；缺席 `-` |
| result | 来源记录的结果；缺席 `-`，不补造成功 |

| 主防具名检出表列序 | 来源与语义 |
|---|---|
| time | 主防源记录时间，本机本地显示 |
| target | 布局确认的来源目标 |
| threat | 与 operation 一致的来源木马名称 |
| action | 来源处置动作，不补造结果成功 |
| occurrences | 本条源合并次数，不展开或跨块相加 |

| 相关主防表列序 | 来源与语义 |
|---|---|
| time | 来源记录时间，不能称 first_seen |
| action | 来源处理动作文字 |
| operation | 来源行为名称 |
| occurrences | 该条源合并次数，不与其它来源相加 |
| detail | 完整取得的原始详情，按公共 TSV 单元格编码 |

以下是合成的正文片段，列间为实际 tab，不代表真实攻击关联已验收：

```text
C:\\Users\\Analyst\\AppData\\Roaming\\360safe\\360ScanLog\\ScanLog_2026-11-30_15_57_49.txt
scan_started_at	target	md5	threat	action	result
2026-11-30T15:57:49	C:\\Evidence\\payload.exe	0123456789abcdef0123456789abcdef	木马-Example:Win32/Sample	隔离文件	处理成功

Related protection — C:\\Program Files (x86)\\360\\360Safe\\ipc\\galaxy.dat
time	action	operation	occurrences	detail
2026-11-30T15:56:00	已允许	进程创建	2	详细描述：\n路径：C:\\Evidence\\payload.exe
```

下面是另一个合成的主防具名检出逻辑项。首行是 observation.source 对应的主防来源；time 为源记录时间，occurrences 为该条源合并次数。此来源没有 MD5、扫描开始时间或独立 result，表中不补这些列。

```text
C:\\Program Files (x86)\\360\\360Safe\\ipc\\galaxy.dat
time	target	threat	action	occurrences
2026-11-30T16:01:00	C:\\Evidence\\payload.exe	Example:Win32/Sample	已清除	3
```

来源文字置于事实围栏。回执中的成功仅是来源报告，不能代替当前对象复核；源详情已截短时不能说是完整执行命令。首窗及续窗协议归[工具公共契约](tools.md#回执装配)。

## 验证边界

| 已核对 | 当前覆盖 |
|---|---|
| Windows 11 23H2（22631）、安全卫士 14.0.1.1530 | galaxy 版本 2 的记录边界、UTF-16 文本与源合并次数 |
| 查杀文本 | 单个木马检出及来源“隔离文件／处理成功”行；该行解析已核对 |
| 主防样本 | 已核对注册表变更、进程创建防护、结束进程及具名木马检出布局；本次自行编译程序的产品记录仅证明格式与来源语义，不构成实际入侵证据 |
| 主防独立入口 | 直接从严格具名布局生成主防分支；无需查杀种子，MD5筛选依赖未知时交付受限范围，不伪造扫描字段 |
| 头计数与保留范围 | 读取完整性不再以产品追加计数与当前物理条数是否相等推断；按实际边界和必需字段解码交付 |

跨来源攻击关联、多威胁结果行、失败／放行查杀格式和其它主防攻击类型尚待实机验收；不能从二进制格式成功解析推断这些能力已经验证。不解析未知规则号，不为未知覆盖增加猜测分类。
