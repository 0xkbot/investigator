# 工具公共能力

## 职责

| 能力 | 实现／声明 | 消费者 |
|---|---|---|
| 路径、账号、时间、编码、名称与特征表 | `src/tools/overview.h/.cpp` | 普通查询、领域采集、首轮投影直接复用 |
| 安装目录关联与软件目录推定 | `src/tools/overview.h`、`src/tools/overview_software.cpp` | 进程、文件、COM 投影直接复用；不依赖投影扫描／展示结构 |
| 频率模型 | `src/tools/overview_frequency.h/.cpp` | 纯计数模型，可独立编译，不依赖 Windows／首轮采集 |
| 频率组织、投影预算与渲染 | `src/tools/overview.cpp` | 四个 project_* 生成候选；agent 一次装配与渲染 |
| 固定背景 | [主机基线](projection/host_baseline.md) | 共同调查背景；不参与四方向投影预算选材 |
| 分方向来源、统计对象／单位、业务筛查、输出事实与实际限制 | `src/tools/projection/` 及对应方向文档 | agent 首轮；接收任务停止事件，无 Tool schema／普通回执 |
| 工具注册、模型参数、分页 | [tools](tools.md) | 模型查询，不由本文重复定义 |

```text
来源事实 → 领域加工（对象身份、派生事实）
                  ├→ 按需工具：参数匹配 → 优先级 → 完整事实分页
                  └→ 首轮投影：方向筛选 → 合并 → 公共预算 → 初始材料
```

- 投影候选不限制工具可查询集合；过滤、合并未展开和预算折叠的事实仍可定点查询。
- 公共能力直接调用，不经任务中转；同一依据在查询侧只改变[优先级](tools.md#排序)。

## 路径与事实展示

公共层完成工具使用的路径归一、比较、目录关联与展示，调用方将来源路径交给它，不自行建立另一套规则。底层系统路径换算、编码和身份解析使用已有平台能力；这些依赖不改变本节定义的工具行为，也不增加只转发调用的包装接口。

### 路径归一与比较

```text
来源路径原文（保留）
  → 识别：绝对盘符／UNC／\??\／\\?\／SystemRoot／设备路径
  → 去可消除命名空间；扩展 UNC 转标准 UNC；卷 GUID 保留可访问形式
  → 设备路径按最长设备前缀 + 完整目录边界映射
  → 统一分隔符，消除可消除点段；去非卷根尾分隔符
  → 可定位绝对磁盘路径 → 忽略大小写的完整路径键
```

| 边界 | 规则 |
|---|---|
| 卷根 | 保留 `C:\`，不能变成盘符相对路径 `C:` |
| 同卷挂载点 | 优先盘符，否则最短挂载路径；设备映射仅本次批量调用复用 |
| 不可定位 | 相对路径、未展开 `%…%`、无法换算设备路径保留来源身份，由方向决定候选资格 |
| 目标存在性 | 不参与绝对路径确认，不枚举内容 |
| 别名 | 不解析符号／硬链接或 8.3 别名，不合并不同挂载别名 |
| 目录包含 | 完整组件边界；`C:\App` 不匹配 `C:\Application` |
| 去重／关联／排序 | 忽略大小写完整键；大小写、分隔符、点段、尾分隔符不拆组 |
| 展示 | 保留首次有效来源拼写；父目录、文件名、相对路径从计算路径派生 |
| 相对路径 | 仅对确实位于组根内的成员生成 |
| 系统目录 | 本机真实 Windows 目录；不固定盘符，不认任意同名组件 |

### 路径展示

```cpp
struct PathAlias {
    std::string variable; // 含百分号的变量名
    std::wstring directory; // 本次进程环境的绝对目录前缀；SystemDrive 可为 C:；不含尾分隔符
};
// 本次调用持有；不建立运行级可变缓存。目录变量缺席时跳过，不构成证据缺口。
std::vector<PathAlias> collect_path_aliases();
// 把路径中整段是 SID 的组成部分换成尖括号包住的显示名，如 HKU\S-1-5-21-…-1001\Software → HKU\<HOST\alice>\Software，
// C:\$Recycle.Bin\S-1-5-21-…-1001 → C:\$Recycle.Bin\<HOST\alice>。尖括号标出显示名的边界，
// 账号名里的反斜杠因此不会和路径分隔符混淆；未知账号直接写 <unresolved account N>，不再加一层尖括号。
// 无 aliases 时只做上述 SID 显示替换；传入 aliases 时先按最长目录边界前缀缩写，再做 SID 替换。
// 相同值按 collect_path_aliases 声明的稳定变量顺序优先，仅在缩短文本时替换。
std::string path_display(std::string_view path, std::span<const PathAlias> aliases = {});
// 只还原能在本次运行映射中对应到 SID 的 <…> 段，其余原样保留；再展开开头的已知目录变量。
// 后缀保持字面，不展开文件名内的百分号。
// 变量未解析时保留原文。工具路径参数在查询语法识别和数据访问之前调用。
std::string path_from_display(std::string_view path);
```

- 环境变量缩写仅用于方向明确选择缩写的路径列，当前由文件方向启用；不改变匹配、排序、去重或扫描范围。
- 本次构建读取一份环境目录映射，按最长完整目录前缀替换；同值别名按下表顺序，仅在缩短时替换。

| 同值别名优先级 | 变量 |
|---|---|
| 1–5 | TEMP、APPDATA、LOCALAPPDATA、USERPROFILE、PUBLIC |
| 6–10 | PROGRAMDATA、ProgramFiles、ProgramFiles(x86)、CommonProgramFiles、CommonProgramFiles(x86) |
| 11–13 | SystemRoot、SystemDrive、TMP |

- 排除未展开、非绝对、分号列表和非路径值；SystemDrive 可用 `C:` 表达其盘符前缀。
- 不能将其它账号的目录套用当前用户的 TEMP，不虚构 Downloads 变量，无法匹配时保留绝对路径。
- 工具接受显示路径时先还原前缀，再识别查询范围。

### 账号显示

结构化身份输出为账号名，内部仍以 SID 为身份键，只在模型输入输出边界转换。来源关联、统计与分组使用原始 SID；注册表来源根保留原始 hive/SID，不按显示名合并来源。

```cpp
// 把记录中的 SID 换成显示名 DOMAIN\name（本机账号的 DOMAIN 为本机名）。由账号数据模块的 resolve_sid_name 解析。
// 解析不到时返回 "<unresolved account N>"：N 在本次运行内按首次出现顺序编号，同一 SID 始终得到同一编号，
// 模型仍能分辨不同未知身份；名称解析失败不改变原始 SID，不据此推断账号被删除或恶意。
std::string account_display(std::string_view sid);
// account_display 的逆操作，用于把模型给出的账号名或 "<unresolved account N>" 换回 SID；对应不到时缺席。
std::optional<std::string> account_sid(std::string_view display);
```

#### 适用范围

- 工具回执、首轮投影与首轮装配中所有结构化 SID 字段（进程用户、服务与计划任务的运行账号、组成员、配置文件、BAM 与 UserAssist 的所属用户、事件里值为 SID 的字段如 `SubjectUserSid`、`TargetUserSid`、`System/Security/@UserID`），以及路径中整段为 SID 的组成部分。
- 原样交付的 `UserData` XML 片段不改写。
- **列名**：输出列写 `user`、`account`、`run_as`，不写 `sid`；同一条记录里已有账号名字段（如事件的 `TargetUserName`）时，SID 字段换成显示名后仍保留原字段名，方便和日志原文对照。
- **众所周知的 SID** 同样换成系统给出的名称，例如 `S-1-5-18` 为 `NT AUTHORITY\SYSTEM`、`S-1-5-32-544` 为 `BUILTIN\Administrators`。
- **输入方向**：工具参数里的账号名与路径先经 `account_sid`、`path_from_display` 还原。账号名无法反查时由相应工具报告无法定位该账号；路径中无法反查的尖括号段保留原文交给数据访问，再如实报告查询结局。
- **脚本与外部参数**：显示路径只在接受路径的原生查询工具输入端还原；script__run 源码和 JAVA_Jattch 参数不经过还原。调用方使用实际文件系统路径，按执行环境展开环境变量并还原账号路径段。
- **不改写的内容**：脚本与外部程序的输出是主机原文，如实交付；命令行、注册表值数据、文件名里恰好含有的 SID 文字属于主机文字，也不改写。

### 时间、签名与文本编码

```cpp
// 解析工具 since / within_hours / until 为精确半开范围；缺席 until 时冻结本次调用时刻。
// within_hours 从有效 until 向前计算；同时提供 since 时取较晚下界，均缺席则无下界。
// 格式、歧义、时长溢出或下界晚于上界时抛出点名参数的 invalid_argument。
std::pair<std::optional<UtcTime>, UtcTime> query_time_range(const nlohmann::json& arguments);

// 签名状态在所有工具与投影中使用同一显示名。
std::string_view signature_state_name(SignatureState state);
// 相对路径以当前工作目录展开，词法归一后忽略大小写检查完整目录边界。
// 路径位于本次运行的 artifacts/、dumps/、logs/、scripts/ 或 evtx/（含目录本身）时为真。
// 空路径或无法形成绝对路径时为 false；不探测目标存在性或读取内容。
bool run_artifact_path(std::string_view path);

// 组装一行 TSV（含末尾换行）：空单元格写 -，反斜杠、tab、CR、LF 分别编码为 \\, \t, \r, \n。
std::string tsv_row(std::initializer_list<std::string_view> cells);
// 数据文字使用长度大于内容中最长反引号串的围栏。
std::string fence_host_text(std::string_view text);
```

- 内部窗口、排序与小时边界使用绝对 UTC 时刻；展示按受调查电脑对该时刻的本地时区转换。
- 普通时间为 `YYYY-MM-DDTHH:MM:SS`，精确时间保留七位小数，均不附时区后缀；日期估算可按方向使用本地日期。
- 首轮投影由公共显示助手 `projection_time(UtcTime)` 将来源时刻格式化；调用方为各方向与首轮主机基线，避免显示歧义处理分散到业务。该助手只转换显示，不改变原始事实和统计输入。
- 首轮投影的时间统一显示到秒，格式为 `YYYY-MM-DDTHH:MM:SS`，不展示亚秒或普遍附加时区后缀。内部采集和统计仍使用来源真实时刻，不为展示舍入而改变计数或补齐整点。确有夏令时同名时刻歧义时，才在该时间后用 () 注明该时刻的历史 UTC 偏移；不新增重复 UTC 列，不要求展示值精确重放来源范围。
- 内部仍区分夏令时回拨后的两个同名小时；补查用精确绝对边界，不能只用钟面相同断言同一小时。
- 事件 XPath 按来源接口要求生成 UTC 时间条件，展示格式不改变查询时刻。
- 可重放工具参数使用 format_time_argument：本地精确 ISO 时间，真实同名时刻歧义时直接附 ISO 数字偏移；参数保留原范围，不能以事实显示的秒级值反推或裁切查询边界。

- 文件签名的基值为 `Valid`、`Unsigned`、`Invalid`、`Unchecked`；未取得验证结果为 Unchecked。显示时同样可在基值后附必要说明。
- 状态描述当前文件的验证事实，不能替代来源身份完整性，不证明进程内存、历史同路径内容或软件可信。
- 各方向分别决定是否筛除有效签名、是否将已知签名异常作为线索；宿主有效签名不代表脚本或 DLL 实际载荷。

- 本项目的 TSV 是面向 LLM 阅读的制表符文本：用表头集中说明字段，数据行保持列对应，可与共享上下文或不同列形状的事实混排。它不承担传统严格 TSV 的机器类型协议；数值、布尔、日期、路径、签名及其他字段的显示值都可按需附 () 注释，不要求含注释的单元格仍能直接按原始类型解析。
- 只有已有的有用数据需要解释时，才写成 `数据 (说明)`，正常字段不机械加注。独立说明不加括号；没有数据而只有失败或缺席原因时，直接给简短文本，无须给占位符套括号。无需解释的空或不适用值用 `-`，已有 unknown 等业务语义照常保留。
- 注释属于显示文本，随所属值一起编码和计入预算。采集、匹配、排序、统计、签名、查询或执行仍使用已有原始事实，不解析显示单元格，不通过删除括号恢复原值；来源原文本身的括号也不能被误当作程序注释剥除。
- 业务先将显示数据及必要注释组成单元格文本，再按行调用一次 `tsv_row`：反斜杠、tab、CR、LF 分别编码为 `\\`、`\t`、`\r`、`\n`，只解码一次。
- 原始命令、脚本及 XML 的独立原文块不按 TSV 解码。
- `fence_host_text` 的围栏长度大于内容中的最长反引号串；主机文字放在事实边界内，不拼成动态标题或围栏外的工具指令。

### 常见落地目录

```cpp
enum class LandingDirectoryKind { Temp, RoamingAppData, Public, ProgramData, Downloads };
struct LandingDirectory {
    std::wstring path; // 按本文路径规则归一的绝对目录，只用于匹配和扫描，不作为模型输出记录
    LandingDirectoryKind kind;
};
// 借用调用方本次已取得的配置文件，只构造候选，不探测目录存在性或枚举内容。
// 合并系统环境 TEMP、APPDATA、PUBLIC、PROGRAMDATA 与各配置文件下的 Temp、Roaming、Downloads；
// 候选按本文路径规则统一分隔符、命名空间和点段，去掉非根目录尾分隔符；无法归一或仍含变量的根不纳入。
// 按上述类别顺序、同类别路径升序排列，归一后的路径忽略大小写去重，重叠类别取最靠前者。
// complete 非空时交付候选可定位范围是否完整；已构造候选始终保留，来源诊断由读取处记录。
std::vector<LandingDirectory> landing_directories(std::span<const ProfileRecord> profiles, bool* complete = nullptr);
// 输入路径先按本文规则归一，再与上述规范化候选按目录边界匹配；无法归一时缺席。
// RoamingAppData、ProgramData 只匹配根目录直属文件，其余类别递归匹配。
// 重叠时取上述类别顺序最靠前者，无匹配时缺席。
std::optional<LandingDirectoryKind> landing_directory_kind(std::wstring_view path, std::span<const LandingDirectory> directories);
```

- 这是路径类别启发式，不读取或证明 ACL。
- Roaming 与 ProgramData 的子目录通常承载软件，只将直接位于根目录的文件作为路径线索，子目录内文件不因这两个上层目录命中；签名判断独立进行。
- 这些候选同时供文件方向作为递归来源根；执行与文件变化按各自范围取得事实，Suspicious paths 的候选须先通过上述位置匹配，不能以脚本未签名绕过。
- 文件投影自行筛选存在的扫描根，历史路径分类不受当前目录是否存在影响。
- 调用内共用一份候选，不建立运行级缓存。

候选完整性按所需业务类别和已知用户身份判断：单次展开失败由其它来源补足该类候选时不外传尝试诊断；最终没有可定位候选的类别、无法定位目录的已知用户分别说明，已取得目录继续使用。complete 在调用入口初始化，不从 Gap 是否为空推断；读取失败不作为可疑线索。

### 用户注册表来源边界

```cpp
// 只枚举 ProfileList 的直接子键名，保留系统可解析的合法 SID；不读 ProfileImagePath 或其它属性。
// RegistryNames 复用 data/registry 的定义，names 沿来源名称顺序，非 SID 和备份键名不作为身份。
// 来源未取得时 data 缺席，确认无合法 SID 时交付空集合；部分枚举／停止保留已知 SID、complete=false 与缺口。
// 借用 stop 至同步返回，按身份边界响应停止；不缓存身份或推断用户 hive 已挂载。
Result<RegistryNames> profile_sids(StopEvents stop = {});
// sid 为调用方已取得的合法原始 SID；仅检查 HKU\<SID> 根当前可读，不加载 hive，不枚举子树。
// 根可读返回 true；未挂载或不可读返回 false，并向 scope 加入该用户来源未评估的范围说明。
// 不清空已有 scope，不合并与本次来源无关的诊断；底层失败现场由数据访问记录，辅助接口不重复记录。
bool readable_user_hive(std::string_view sid, Gap& scope);
```

- 身份枚举与根可读性由自启动、主机基线 RDP 连出和安装目录采集共用。
- 只有根可读后，所属业务目标子键确认不存在才表示该来源无条目；不能把用户 hive 未挂载或不可访问解释成完整空范围。
- 调用方不从启动状态的错误文字推断这个结局。
- `RegistryNames` 的完整定义归[注册表数据访问](../data/registry.md#接口)。

### 安装目录关联

```cpp
// 只枚举机器与合法用户 SID 的 Uninstall 子键名，并单值读取非空文本 InstallLocation。
// 不读 ProfileImagePath、DisplayName、版本、发布者、安装日期或未使用的键属性。
// 仅交付经 device_path_to_dos 归一的有效绝对目录，去掉非卷根的尾分隔符；未展开变量或无法换算时不纳入。
// 忽略大小写去重，保留首次来源拼写，按根长度降序稳定排列；同长度沿用来源根及子键次序。
// 读者仅据此归组及区分登记根；没有可用目录时返回空集合，不补造软件身份或来源完整性结论。
// 读取失败的技术诊断在读取处记录；停止保留已取得目录，由调用方阻止发送未完成首轮。
std::vector<std::wstring> collect_installation_directories(StopEvents stop = {});

// roots 来自 collect_installation_directories，已归一并按最长根优先排列。
// 返回匹配根的借用视图；没有匹配或输入路径无法规范化时为空，使用期间 roots 保持有效。
std::wstring_view installed_for_path(std::string_view path, std::span<const std::wstring> roots);
```

- 进程与文件投影用此函数关联登记安装位置，自启动投影仅用于 COM 软件目录分组，安装时间另按条目文件／注册表键修改时间估算。
- 登记根由 collect_installation_directories 直接交付；待关联路径按本文件的路径归一与比较规则形成计算路径，再按目录边界返回最长匹配根。
- 路径无法换算、仍含未展开的 `%…%` 或没有匹配时不关联。
- 不探测目录、不解析链接、不按软件显示名合并不同位置，也不为目录建立额外的软件记录或指针索引。
- 各方向的无登记回退规则由各自契约定义。


### 软件目录推定

```cpp
class SoftwareDirectoryResolver {
public:
    // 一次业务操作持有一个实例；借用 stop 的句柄直至实例使用结束，不跨线程共享。
    explicit SoftwareDirectoryResolver(StopEvents stop = {});
    // installation 是 installed_for_path 对本路径返回的登记根或空；不重复登记匹配。
    // 返回登记根、常见路径根或经实际目录布局支持的软件根；无法推定／停止返回空串。
    std::string resolve(std::string_view path, std::wstring_view installation);
private:
    StopEvents stop_;
    DevicePathMappings mappings_;
    std::optional<std::vector<std::wstring>> profile_roots_;
    std::map<std::wstring, std::optional<std::uint32_t>> attributes_;
    std::set<std::wstring> listed_;
    std::size_t work_ = 0;
    std::optional<std::uint32_t> attributes(const std::wstring& path);
    bool file(const std::wstring& path);
    bool directory(const std::wstring& path);
    std::vector<std::wstring> children(const std::wstring& path);
};
```

- 三个当前消费者分别在本次投影内持有实例，按已有流式／集合流程调用，不建立批量中转或跨投影缓存。进程合并运行成员，文件合并跨子目录候选并显示相对路径，COM 在同一来源根内按目录合并。
- 根选择顺序：最长有效登记根 → 下表常见路径推定 → 本节目录布局证据。登记根与常见路径命中不为结构识别额外读盘；保留厂商目录下多个产品合并。
- 推定不产生 installed_app 标记，不证明登记、ACL 或可信，不补造软件名称／发布者。文件只有真实匹配登记根才沿用登记优先级；结构命中不能改变签名筛选或采集范围。

| 路径结构 | 推定根 |
|---|---|
| `…\AppData\Local\<目录>\…` 或 Roaming | Local / Roaming 下第一级目录 |
| `…\AppData\Local\Programs\<目录>\…`（Roaming 同规则） | Programs 下第一级目录，跳过容器 |
| `…\AppData\Local\Packages\<包目录>\…`（Roaming 同规则） | Packages 下的包目录，各包独立 |
| `…\Program Files\<目录>\…` 或 Program Files (x86) | 对应根下第一级目录，不限定盘符 |
| `…\ProgramData\<目录>\…` | ProgramData 下第一级目录，不限定盘符 |
| `…\Program Files\WindowsApps\<包目录>\…` | WindowsApps 下的包目录，各包独立 |


- 路径与登记根沿用公共归一规则；非绝对路径、没有文件名、仍有未展开变量或无法换算时返回空。按完整组件忽略大小写识别锚点，保留归一后输入拼写，不解析链接／挂载别名。
- 常见路径的嵌套锚点仍取较外层；Temp 和 Common Files 清除内层路径猜测，但不抹掉外层软件根。容器内没有软件子目录时不按路径推定。这些文字回退条件不充当结构搜索的共享边界，软件内部同名目录不能截断向外的布局识别。

结构规则中的 R 均为输入载体的祖先目录；除注明的分支外，载体必须在 R 内。只有成组实际存在的普通文件／目录支持命中，不以目录名或单个 uninstall.exe、Update.exe、bin、lib、plugins、resources、current、版本号推定。

| 布局 | R 内必须取得的组合 | 载体范围／返回 |
|---|---|---|
| Squirrel.Windows | Update.exe、packages\RELEASES、app-<数字起始版本> 目录 | app-版本、packages 分支或根 Update.exe；返回 R |
| Velopack | Update.exe、current\sq.version | current 分支或根 Update.exe；返回 R |
| Inno Setup | 同编号 uninsNNN.exe、uninsNNN.dat | 返回配对文件所在 R；只覆盖默认同目录布局，不从任意卸载子目录反推父根 |
| install4j | .install4j\response.varfile | 返回 R |
| Qt Installer Framework | maintenancetool.exe、maintenancetool.ini、components.xml | 返回 R；覆盖默认名称 |
| InstallBuilder | uninstall.exe、uninstall.dat | 返回 R；覆盖默认名称 |
| PortableApps | App\AppInfo\appinfo.ini、根便携启动器 EXE | App、Data、Other 分支或根启动器；返回单个应用 R |
| Electron | resources\app.asar 或 resources\app\package.json，配根应用 EXE | 返回分发目录 R |
| Java jpackage | 根 <应用>.exe、app\<应用>.cfg、runtime 目录 | 返回 R |
| Unity | 根 <应用>.exe、同名 <应用>_Data 目录、UnityPlayer.dll | 返回 R |

```text
最近祖先向外检查：
    最近完整应用分发布局 → 暂留根
    最近完整安装／便携布局 → 使用该根并结束
检查结束仍没有安装布局 → 使用暂留的最近应用根
```

这使 Squirrel／Velopack 内嵌 Electron 等情形归到外层应用安装根，而不是无条件取最深或最外层目录。已经命中的近层安装根不再向外合并另一个安装根。

| 读取与生命周期 | 行为 |
|---|---|
| 底层事实 | 标志文件元数据与有界直接子项枚举依赖 data/file；用户共享边界依赖 data/account 的 query_profiles 所交付路径。规则和根选择留本模块，不消费签名、统计、预算或首轮私有记录 |
| 检查范围 | 从载体直接父目录向上最多 32 个祖先，不检查卷／共享根本身；固定标志定点查询，只有变名卸载器／启动器匹配需要浅枚举 |
| 限额 | 每目录至多枚举 512 个直接子项；一个实例至多执行／接收 32768 个元数据查询、枚举调用及枚举条目工作单位；元数据父链最多 64 层，未核实至卷根或下述命名空间边界即放弃该次探测 |
| 命名空间边界 | 已规范化 UNC 以 `\\server\share` 为边界，不查询 server／share 根的目录属性，不发现或枚举其它共享；边界以下每层照常核实。保留的 `\\?\Volume{…}` 单独识别为本机卷命名空间，亦不越出其根；普通盘符路径仍核实至本机卷根 |
| 结构共享边界 | 采用本进程环境给出的实际共享目录；Common Files 的文字补充只匹配本机卷根直接 Program Files／Program Files (x86) 下的位置，包括 GUID 卷根，不匹配软件内部同名分支 |
| 用户共享边界 | 首次进入结构分支时调用 query_profiles(stop)，实例只保存已取得且规范化的 profile 根，以其自身、直接 Downloads／Desktop 和 AppData\Local\Temp／AppData\Roaming\Temp 为边界；不按任意同名目录排除，不解析账号。未取得／部分取得只使用已知边界，不解释成完整无用户；不扩展安装登记采集的字段 |
| 重解析点 | 元数据查询前核实父链；待查标志自身、其父链或载体父链含重解析点则不继续相应结构探测；不跟随子目录枚举 |
| 事实复用 | attributes_ 以规范化忽略大小写路径保存实际属性或本次未取得结局；listed_ 防止重复枚举。只消费阳性存在事实，不用未见标志证明软件不存在 |
| 工作量 | work_ 只限制实际底层读取及返回条目，不参与软件身份、排序或展示；限额后仍可复用已有阳性事实；观察到停止立即放弃本次解析并返回空 |
| 失败 | 读取失败由数据访问记录现场；未取得或未覆盖不命中相应规则，继续使用已有根或消费者原后备，不宣称没有软件 |
| 清理 | 实例只由所属调用线程访问；调用结束释放 profile 根、属性、已枚举目录与工作计数；不持文件句柄、不设全局缓存 |

目录标志可被复制／伪造，规则仅提供归组推定。自定义文件名、缺失标志、限额以外或无固定布局的软件可无法推定；无根时消费者保持各自的原目录后备。

## 类型、名称与命令特征

```cpp
// 按文件名最后一个扩展名忽略大小写精确匹配；不读取或判断文件内容。
inline constexpr std::array<std::string_view, 11> kExecutableExtensions{
    ".exe", ".dll", ".scr", ".cpl", ".sys", ".com",
    ".bat", ".cmd", ".ps1", ".vbs", ".hta"};
// 按完整文件名忽略大小写精确匹配；不匹配目录名或命令中的任意子串。
inline constexpr std::array<std::string_view, 16> kExecutionNames{
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "schtasks.exe",
    "reg.exe", "net.exe", "net1.exe", "wmic.exe", "sc.exe"};
// 命令文字线索；每种特征按忽略大小写的子串出现至多计一次，-enc 两侧的空格用于限定参数边界。
inline constexpr std::array<std::string_view, 11> kCommandFeatures{
    "powershell", "mshta", "rundll32", "regsvr32", " -enc ", "frombase64string",
    "invoke-webrequest", "certutil", "bitsadmin", "-windowstyle hidden", "/c start"};
unsigned command_feature_count(std::string_view command);

```

| 公共资料 | 当前消费者与必要操作 | 边界 |
|---|---|---|
| kExecutableExtensions | 文件投影选择仅有名称的执行痕迹、文件变化追查对象、当前落地文件及下载载荷 | 后缀命中不证明文件实际可执行；`.js` 不在集合中；下载附加类型由文件方向选择 |
| kExecutionNames | 文件投影在用户目录之外或路径未知时保留宿主和系统管理工具的执行痕迹 | 已确定的系统目录排除仍由执行记录筛选决定；不构成异常或恶意判断 |
| kCommandFeatures 与 command_feature_count | 进程投影生成 command_feature 标记；命令工具及自启动工具排序 | 自启动投影不使用；频率基线、偏离判断与小时样本选择不使用命令关键词 |

这些资料直接推动候选保留、排序或有界展示；不增加分类结果缓存、逐对象类型标记或知识索引。自启动载体解析根据命令语义确定实际目标，不能拿这张后缀表代替载体解析。

## 频率异常统计

进程执行活动与安全事件共用本节算法。两者流式读取来源当前保留历史，不设固定回溯天数；各方向提供独立序列、小时计数及实际覆盖。算法不读取原文、不决定采集范围；不同来源、账号、事件类型分别学习。

### 输入与小时资格

```cpp
namespace frequency {
struct Day {
    std::int64_t date = 0; // 本地日历日期距 epoch 的天数，用于趋势与连续留块
    unsigned weekday = 0; // 周日=0，周六=6
    std::array<std::uint64_t, 24> counts{};
    std::uint32_t complete_hours = 0; // 低24位表示可训练和评价的小时；未知小时不能作零值
    bool regular = true; // 夏令时或偏移转换日为 false，整日不参加拟合与有基准评价
};
struct Assessment {
    std::size_t day = 0; // 调用方原始 Day 数组下标
    unsigned hour = 0;
    std::optional<double> expected_count; // 无可用留块模型时缺席，0 是已知零基准
    std::optional<double> score; // 预测上尾排序值；不向模型展示，不解释为风险概率
};
// 对一个独立序列的非零完整小时评价；days 按日期升序，每日期一项，counts 包含已覆盖零小时。
// 返回按原日期、小时升序；无可用基准的完整小时仍返回缺席值，非完整小时由来源桶保留观察量。
// 借用输入至返回，不保存状态；停止时返回空集合，调用方停止首轮，不把它当作没有候选。
std::vector<Assessment> assess(std::span<const Day> days, const std::function<bool()>& stopped = {});
}
```

| 小时／来源条件 | 可训练／评价 | 已观察量 |
|---|---|---|
| 已知观察范围内完整绝对 `[start,end)`；身份枚举、整记录交付、所需重组／过滤均完整 | 是；未命中可补零 | 保留 |
| 首尾截断、当前未结束或来源覆盖不足 | 否，不补零 | 按实际绝对边界保留 |
| 夏令时回拨、跳时或偏移转换日 | 整日不进入模型 | 重复钟面小时分别保存；不补不存在的小时 |
| 来源起点未知 | 否；不以账号／类型首次命中代替起点 | 保留 |
| 身份未知 | 不建立同身份历史序列 | 独立保留观察量 |

| 输入 | 必要作用 |
|---|---|
| Day.date／weekday | 时间模式、连续留块 |
| counts | 本序列拟合；同来源可共享覆盖日历，计数／拟合独立 |
| complete_hours | 阻止未知范围补零 |
| regular | 阻止重复小时挤入 24 小时数组 |
| 来源桶的绝对起止／观察量 | 无基准候选与补查；仅调用内持有，不落盘或增加运行级状态 |

来源起点和范围由方向提供，不从 Gap 字符串推断。

### 本机行为基线

```text
X_t ~ NB(mu_t, theta)
log(mu_t) = 基础水平 + 可选钟点类别 + 可选工作日/周末影响 + 可选线性日期趋势

有完整小时的日期 → 最多 8 个连续时间块
for 每个待评价块:
    训练 = 块外数据                    // 待测整日不进入自己的基准
    对 3 个可选项的 8 种组合:
        交替 Fisher scoring（均值）与一维似然优化（离散参数）
        均值更新回溯，保证似然不下降
        秩不足／不收敛 → 排除该组合，保留其它可用简单模型
    用相同训练记录的最大似然和 BIC 选择结构
    按正向 Pearson 残差降权，重拟合 3 轮
    评价待测块的非零完整小时
```

| 条件／参数 | 结局／边界 |
|---|---|
| 训练全零 | 零基准 |
| 已覆盖钟点／工作日类别始终为零 | 可给零基准；未观察类别仍未知 |
| 仅一个可用日期或无训练数据 | 基准未知 |
| 降权分界 2.58、迭代次数、数值容差 | 只控制拟合，不是正常频率／准入阈值 |
| 八块上限 | 控制拟合成本，不缩短扫描范围 |
| 预期次数、波动、时间影响 | 从本机该序列历史学习；不配置正常条数、固定倍率、最低活跃天数 |
| 评价含义 | 离线比较；不宣称当时可实时预测或已校准风险概率 |
| 持续新活动占历史多数 | 可能被学入基线，不能保证发现全部阶段变化 |

| 算法依据 | 来源 |
|---|---|
| 负二项模型／参数估计 | [MASS glm.nb](https://stat.ethz.ch/R-manual/R-devel/library/MASS/html/glm.nb.html) |
| 复杂度选择 | [BIC](https://stat.ethz.ch/R-manual/R-devel/library/stats/html/AIC.html) |
| 稳健降权 | [Farrington](https://surveillance.r-forge.r-project.org/pkgdown/reference/farringtonFlexible.html)，用于小时活动的工程适配 |


### 候选、区间与排序

| 小时条件 | 候选／数值 |
|---|---|
| 有基准、非零、完整且实际次数高于预期（除数值舍入误差） | 偏离候选；score=`-log10(负二项预测上尾)`，仅排序 |
| 已知零基准出现非零记录 | 保留，排在有限 score 前；不计算无限倍率 |
| 已知非偏离 | Assessment.score=0 |
| 无可用评价 | expected_count、score 均缺席 |

```text
单序列候选小时
  → 按绝对时间连接相邻候选；正常／零／未知小时或真实间隙断开
  → 每区间选代表小时：score ↓、记录数 ↓、绝对时间 ↓
  → 统计列使用代表小时；另交付真实观察区间的秒级范围
  → 再保留至多一个非零最强无基准小时：记录数 ↓、时间 ↓，不跨小时合并
  → 序列内：有基准偏离区间在前，无基准观察在后
  → 类内：score ↓、代表小时记录数 ↓、时间 ↓

跨序列：各序列最强候选确定轮次顺序，完全并列按原始身份 ↑
每轮各序列取下一强候选 → 可与独立产品告警交错 → 按方向分组／时间展示
```

- 不做 BY 校正，不设最低条数或固定倍率门槛；无基准观察不标频率异常。
- 区间总数不能与代表小时预期比较。
- 预算只选择完整候选，不反向改变统计输入或基准。

### 统计输出与样本

| 内容 | 交付／单位 |
|---|---|
| `interval_start interval_end` | 调查区间的包含下界和排他上界，按来源真实观察范围裁切，展示到秒 |
| `hour_start records expected_records` | 代表小时起点、实际观察量和预期数；未知预期可写 `-` 或直接给无基准原因，已知零为 `0`；无基准残小时不冒充完整小时量 |
| 来源与账号 | 真实来源、事件类别和账号作为共享分组，不逐行重复 |
| 不展示 | 生成的 id/hour_id、query、score、拟合参数、显著性概率、预测上界、倍率、正常内部状态与诊断计数 |
| 无基准原因 | 按实际来源／不可评价范围说明；正常完整小时不逐条展示 |
| entries/shown/folded | 每调查区间一项；无基准按一观察小时一项，不冒充来源记录数 |
| 样本 | 紧随所属区间，与候选一起选择／折叠；保留必要来源定位信息，不独立计数 |
| PSReadLine | 文件修改时间不提供执行频率 |

统计材料交付事实，不生成工具参数、查询表达式或调用模板。来源记录和脚本块的定位信息按业务语义保留，模型自主选择如何理解和使用。展示精度不用于改变内部小时桶或证明可重放首轮现场。

### 公共频率组织接口

```cpp
struct FrequencyHour {
    UtcTime start{}, end{}; // 实际绝对小时区间，重复钟面小时分别保留
    std::uint64_t records = 0; // 本序列在该小时已取得的来源对象数
};
struct FrequencyInterval {
    FrequencyHour peak; // 代表小时，供统计列和样本定位
    UtcTime start{}, end{}; // 完整候选区间，供交付异常时间范围；无基准观察为一个小时在本次观察范围内的部分
    std::optional<double> expected_count, score; // 无基准时均缺席；0预期与未知区分
};
// 返回 time 所属本地小时的实际绝对边界，records=0；不读取事实。
FrequencyHour frequency_hour(UtcTime time);
// 单序列输入按 start 升序，小时不重复；无记录的已覆盖小时可省略，由公共日历补零。
// since 为该来源已知观察起点，complete 表示本统计输入完整；任一不足则仅保留最强无基准观察。
// 返回偏离区间与至多一个最强无基准小时，按本节强弱顺序排列；停止返回空，由调用方终止首轮。
std::vector<FrequencyInterval> frequency_intervals(std::span<const FrequencyHour> hours, std::optional<UtcTime> since, UtcTime until, bool complete, StopEvents stop = {});
// series 已按原始序列身份升序，各候选列表为 frequency_intervals 的顺序。
// 返回跨序列轮转选择的 <序列下标,候选下标>，不保存调用方事实；停止返回空。
std::vector<std::pair<std::size_t, std::size_t>> frequency_selection_order(std::span<const std::vector<FrequencyInterval>> series, StopEvents stop = {});

```

- FrequencyHour 保留输入观察量与真实小时边界；FrequencyInterval 同时需要代表小时和调查区间，分别推动样本定位／预期比较与区间范围解释。
- 两种时间不能互相替代。
- 跨序列选择只返回已有候选下标，不复制事实或增加序列标识状态；来源身份仍由调用方持有。
- 日历、模型调用、候选合并、无基准选择、轮转和时间查询构造均由公共实现完成，两个方向不再各写一套。

## 首轮投影设计规范

投影的目标和职责边界见 [README](../../README.md#首轮投影构造任务的初始材料)。以下规则约束四方向首轮材料；业务来源、筛选、字段和计数单位仍归对应方向，不为统一布局新增业务状态或包装类型。

| 判断对象 | 设计要求 |
|---|---|
| 已完成排查 | 角色提示词介绍初始材料、来源、已完成检查与过滤条件；数据节保留当次事实、时间范围、缺口及必要字段语义；模型从主机事实出发分析 |
| 必要事实 | 异常观察带出理解它所需的对象、条件和简短注释；依据说明概括命中含义，沿用各节既有选材与降噪，不将底层模块、内存分配等明细展开到投影 |
| 字段与分节 | 逐项说明消费者、当前必要判断、删除损失和直接替代；重复表达或无必要贡献时同步清理采集、派生、存储、展示和文档 |
| 数量注释 | entries、shown、folded 等按原业务单位计算，合并成所属内容开头的一句独立短说明，不加括号；不设统计小结、列表项或字段表，不在末尾另写 folded 行 |
| 成员 TSV | 字段名集中在同一 schema 的一份表头，成员行给值及必要的 () 注释；所有字段均可注释，不施加机器类型解析要求；复杂事实转为可读文本或拆列，不嵌套 JSON |
| 稳定分组维度 | 来源、通道、账号、类别、目录等共同值按业务层级归组；4688、4104 是来源组，不作为每条统计的重复列 |
| 用户分组 | 各业务分节内，记录所属用户或配置运行账号为最外层上下文，其下再按来源、目录等归组；成员不重复 user、account、run_as 列。使用原始身份归组，换名只用于展示；未取得用户的记录单列，不据路径或其它账号的记录推定归属 |
| 共享标量 | 注册表根、目录等直接输出值行，可与成员 TSV 混排；不添加 registry_root、directory 等标签或 field/value 小表，不为对齐成员表头补占位列 |
| 少数异常 | 已有事实的少数异常在数据后用 () 注释；独立失败说明直接写短句，不加括号；正常条目无空异常列或“正常”注释，不逐条复制来源说明 |
| 原文与注释 | 注释仅用于展示，不进入原始命令、目标解析、签名输入或执行参数；原文完整性与已有预览规则按业务契约保留 |
| 模型可理解的字段 | 不暴露仅用于布局或表间连接而生成的 id、hour_id 等内部编号；必要的来源记录号、ScriptBlockId、PID 等真实定位信息按业务语义保留 |
| 异常统计与样本 | 直接给区间边界、必要统计和代表样本；区间与其样本紧邻且共同取舍，不在节末另汇总后要求模型连接内部编号；代表小时与整个区间的口径分别说明 |
| 自主使用材料 | 投影正文不推荐具体工具，不附 query、调用模板或 folded_hint；交付事实、来源和时间边界。任务交付等控制协议归 agent，不混入材料的使用说明 |
| 名称 | 标题和字段直接说明对象或内容，避免 identity 等模糊命名；不以标题暗示实际未限定的近期范围或已确认恶意 |
| 现有优化 | 保持共同前缀去重、变化层级、相对路径、必要来源关联和完整对象取舍；不能为新布局恢复重复字段、截断完整任务动作或拆开告警行为 |
| 取得与失败 | 能取得多少就显示多少；部分失败在受影响事实旁简注，整来源失败在节开头简注；不输出 obtained、完整性状态表或逐项完整性证明 |

本节规定业务模块应提供什么材料。公共渲染器只机械呈现这些输入，不推断异常意义、不生成业务 Summary，也不靠增加冗余字段弥补布局。

去重不得依赖未展示或可能被预算折叠的正文；实际展示的异常仍须带有所需预览或依据。来源失败或不能建立基准时简短说明，不输出 obtained、frequency_complete 等正常内部状态或过滤诊断计数。

### 频率输出字段

进程 Execution activity distribution 与安全日志 Event activity 共用下列统计列，按表中顺序输出；来源、账号或事件类型由各方向的分组上下文交代。这里定义显示协议，不新增采集字段或统计状态。

| 字段 | 含义与口径 | 缺席与注释 |
|---|---|---|
| interval_start | 调查区间的包含下界；无基准时为实际观察小时的已观察起点 | 按来源实际范围裁切，不为对齐整点扩大范围 |
| interval_end | 同一区间的排他上界 | 不把未观察时段补入区间 |
| hour_start | 区间中代表小时的桶起点，供定位样本及比较观察量与预期 | 残小时的桶起点可以早于 interval_start |
| records | 代表小时在实际观察范围内的数量；单位由方向定义 | 不是整个区间总量；残小时可就地注明 `partial hour` |
| expected_records | 代表小时的基线预期数量，与 records 同单位 | 无可用基准写 `-` 或必要的缺席原因，与已知零不同 |

三个时间字段均使用[公共秒级时间](#时间签名与文本编码)，真实同名时刻歧义才就地注明历史偏移。显示值与注释不改变内部时刻、统计数量或基准资格。

显示形式示例，数值与缺席值的必要说明直接附在对应字段中，不增加状态列：

```text
interval_start	interval_end	hour_start	records	expected_records
2026-11-30T09:15:00	2026-11-30T09:40:00	2026-11-30T09:00:00	18 (partial hour)	no usable baseline
```

## 首轮接口行为

| 构建阶段 | 事件／条件 | 动作 | 交付 |
|---|---|---|---|
| 各方向采集／统计／候选构建 | 完成 | 返回固定子项及候选，由 agent 合为四个方向组 | `vector<ProjectionSection>`，尚未选择展示预算 |
| 方向采集工作边界 | stop.requested() | 丢弃该方向未完成材料 | 空集合；编排保留其它已完成方向 |
| 方向采集 | 未预期异常 | 交给编排的方向工作边界记录 | 该方向材料不可用，不伪装成无候选 |
| 渲染 | 完整或预算内部分候选可容纳 | 四组一次预算选择，保留全部已完成方向的固定子项与实际覆盖说明 | 英文 Markdown，无工具状态头／分页游标／续窗 |
| 渲染 | 方向组的 sections 为空 | 保留方向标题及一句材料不可用说明 | 不解释为该方向无发现 |
| 渲染 | stop.requested() | 丢弃未完成渲染 | 空串；取消时编排阻止发送 |
| 渲染 | 最小覆盖说明及折叠计数也放不下 | 抛 length_error | 不交付缺失范围或超额正文 |

已获取的事实照常交付；部分失败在相关事实旁简注，整来源失败在节开头简注。正常空候选仍保留固定子项，不返回空集合、不另设取得状态字段。表中阶段是调用内控制位置，不增加持久状态。

公共渲染器按 agent 提供的方向名称、业务模块提供的分节说明、表头、分组与记录执行排版和预算取舍。各节用途、生成与过滤规则由业务模块说明；渲染器不据节名或候选数量生成业务小结。打断、等待恢复和取消的编排归 [agent](../agent.md#首轮构建流程)。

## 预算

```cpp
inline constexpr unsigned kProjectionContextPercent = 20; // 四方向合计占活跃上下文的预算百分比
inline constexpr unsigned kProjectionBytesPerToken = 3;   // 换算为 UTF-8 字节的系数
```

```text
projection_bytes = floor(g_config.llm.working_context_tokens × kProjectionContextPercent / 100
                         × kProjectionBytesPerToken)
```

- 800,000 tokens → 四方向合计最多 480,000 字节；这是展示量估算，不是精确 token 计数。该值是绝对上限，不因其它上下文尚有余量而增加。
- 主机基线、账号不计入；剩余上下文和 eviction_trigger_percent 不参与换算。

```cpp
struct ProjectionRow {
    std::string text; // 单次预算取舍的完整事实，可包含任务动作或告警的多行明细
    std::size_t count = 1; // 本行代表的事实数，不是物理文本行数或组数
    std::vector<std::string> group{}; // 从外到内、由业务编码的上下文文本；共享标量只写值，相邻组共享的外层只输出一次。
    std::size_t display_order = 0; // 同节展示顺序；rows 的现有业务优先级用于预算选择，等序按输入顺序稳定展示
    std::string details{}; // 可选关联样本，紧随本行展示并共同取舍，使用本节 details_header
    std::optional<std::size_t> selection_order{}; // 方向内可选跨节预算次序；缺省沿节序和 rows 顺序
    bool expansion = false; // 业务初始数量之外的合格候选；初始候选尝试完后才参与扩容
};
struct ProjectionSection {
    std::string title;
    std::vector<ProjectionRow> rows;
    std::string note{}; // 业务说明及必要的简短失败注释
    bool filtered = false; // 即使全部放下也保留开头的必要数量注释，不改变事实选择
    std::string header{}; // 本节实际事实列，只随首个实际展示成员输出一次，不附加展示类型或占位列
    std::string details_header{}; // 关联样本表头；随首个实际展示样本交付一次
};
struct ProjectionGroup {
    std::string title; // agent 提供的固定方向标题，不取自主机文字
    std::vector<ProjectionSection> sections; // 本次首轮候选；空集合表示该方向材料未完成或不可用
};
// 借用 groups 至返回；初始及扩容候选分阶段使用方向、子项软份额及共享余量。
// display_order 只控制已选项的分组展示顺序；停止返回空串。
// 全部覆盖说明连同折叠计数无法容纳时抛出 length_error，不返回缺失覆盖的正文。
std::string render_projection(std::span<const ProjectionGroup> groups, StopEvents stop = {});
```

```text
各方向采集 → 统计 → 保留全部合格候选 → 标明初始/扩容候选及方向内业务排序
agent 合为四个 ProjectionGroup → 一次公共渲染
if 四方向完整投影实际字节数 <= projection_bytes:
    完整交付
else:
    预留：全部方向标题、材料不可用说明、全部子项标题、实际覆盖、展示计数
    if 最小覆盖说明和折叠计数仍放不下: throw length_error
    各方向分别按 selection_order（缺省为节序、rows 业务次序）形成候选序列
    for 阶段 in 初始候选、扩容候选:
        剩余字节均分给有本阶段候选的方向，再均分给方向内有本阶段候选的子项
        第一遍：方向间逐候选轮转；每子项先在其字节软份额内选择
        第二遍：未用份额回流；按同一次序重试本阶段未选候选，共用全部剩余字节
        每次试算：完整记录 + 关联样本 + 变化上下文 + 表头 + 围栏 + 换行
                  + 计数/折叠计数变化 + 围栏因内容增长的额外字节
        能放下 → 选入；放不下 → 保持整条未选，继续尝试后续候选
    对已选项按 display_order 稳定恢复目录/通道分组
    交付全部节说明与已选事实
```

| 预算对象 | 约束 |
|---|---|
| 四方向合计 | 一个绝对字节上限；方向及有候选子项先用字节软份额，未用份额回流；无固定硬分区、豁免或首条超额放行 |
| 初始数量与 expansion | 业务数量参数只决定初始候选集合，不删除额外合格候选；每阶段软份额与回流均完成后才进入扩容阶段。完整候选全集能放下时全部交付。公共渲染器只读取 expansion，不解析业务分组或引用领域数量常量 |
| 对象身份／事件链／要求全文的命令 | 不截断；允许预览的内容先按方向规则形成预览，再整体取舍 |
| 大组 | 可展示部分完整成员；组头随首个实际展示成员出现，不单独选入 |
| count | 方向声明的事实数；不是组数、物理行数或不同单位之和 |
| selection_order | 仅比较同方向、同阶段候选；决定软份额内及共享回流时的尝试次序，不能占用其它子项尚未尝试的软份额；方向间不比较分数或次序值 |
| display_order | 仅决定已选项展示顺序；不以组名字母序决定候选资格 |
| note | 业务说明及简短失败注释；已有事实正常显示，不逐项交代完整性 |
| 无候选 | 固定子项仍保留，只说明已取得事实无展示候选，不断言完整范围不存在 |
| ProjectionGroup | 保存方向标题与本次候选，供公共渲染保留层级和方向间轮转；不持有任务、来源全集或持久状态 |

软份额只计算各阶段开始时的剩余字节，不重复预留已计费的固定说明；方向或子项没有本阶段候选时不占份额。份额向下取整，尾数字节一并回流。单条完整候选大于软份额时留待共享回流重试，不截断、不保证每节必有一条，也不为其突破总上限。初始候选即使仍因体积放不下，也不阻止扩容阶段尝试更小的完整候选。

各阶段份额和已选集合只存在于本次渲染，不新增配置或持久预算状态。完整布局尝试一旦超过总上限即转入预算选择，不先构造候选全集的完整正文副本。

不生成原始事件、完整候选或统计索引补读文件。未展示事实不从来源删除；现场重查可能与首轮时刻不同。模型依据材料及已声明能力自主决定调查，不在投影中提供工具推荐。

## 标题与边界

| 层级／内容 | 格式／边界 |
|---|---|
| 方向 | agent 提供固定 `## Processes`、`## Files`、`## Persistence`、`## Event logs`；不表示独立任务 |
| 子项 | 固定三级标题，方向定义顺序，不随数据变化 |
| 共享上下文 | `ProjectionRow.group`：由外到内的业务上下文文本，标量用 `tsv_row({值})`；只输出值，不加字段名、field/value 包装或明细占位列，可与成员 TSV 混排 |
| 明细表头 | `ProjectionSection.header`，每节首个实际展示成员前输出一次，不随分组切换重复；只含实际事实列 |
| 原文 | 自适应围栏长度大于主机内容的反引号串；不拼成标题／围栏外指令 |
| 异构关联样本 | `ProjectionRow.details` + `details_header`，与所属统计共同取舍、不独立计数 |
| 失败注释 | 部分失败在受影响事实旁简注，整来源失败在节开头简注；技术诊断留系统日志 |

```text
for 已选记录 in display_order:
    比较上一已显示 group 的共同外层
    输出变化层级及其内层上下文       // 预算跳过成员后仍带齐上下文
    首个实际展示成员前输出本节明细表头
    输出明细                         // 同组后续记录直接接续
    如本行带样本:
        本节首个实际展示样本前输出一次 details_header
        紧随本行输出所属样本
```

- 上下文、表头、明细同围栏；分组之间保留空行，上下文紧接表头或成员行；全部字节计预算，无成员不展示组头。
- 渲染器逐行原样交付变化的 group 文本，只补齐行尾换行，不解析业务字段；共享上下文行不受成员表头列数约束。真正的单对象属性表仍保留 field/value 结构。
- 同一 schema 的表头每节只输出一次；分组切换只输出变化的上下文。预算插入新的首个成员时，表头随首个实际展示成员移动，差分计入预算。
- 上下文不参与 entries/shown/folded；单一共享事实不重复进每条明细。
- TSV 转义／空值遵守[公共编码规则](#时间签名与文本编码)；不同记录类型混排时才加有实际意义的类型列。
- 公共渲染器不自动展开 Gap 或统计缺口；来源未取得、真实截断、历史不足由方向明确交代。
- 命令、脚本原文与说明保留各自边界。

## 排序

工具与投影按[工具排序契约](tools.md#排序)共享可复算的优先级事实；投影再独立降噪、合并及预算选材。排序键取自事实字段或本文定义的频率统计结果：命中特征数、签名状态、时间、路径类别、计数与预测尾部排序值，不使用主观评分或可疑度。

- 并列时按方向文档写明的次序键继续比较，最后以对象键升序收尾，保证同一输入输出稳定。
- 同一对象在多个子项出现时，以 PID、路径等身份键关联；后续子项只写该子项新增的事实。预算可能折叠前一子项，因此不得假定该对象已经在上文展开。
- 各方向先按自身契约确定合格候选及初始数量，节序和排序决定阶段内方向候选顺序，再由公共渲染按方向、子项软份额及共享回流使用合计预算；放不下的候选计入所属子项未展示数量。命令及脚本块的标准库识别与过滤消费方式由[命令工具](command.md#标准库代码识别)定义，原始记录仍可定点读取。预算不改变采集范围、统计输入或基准资格。

## 折叠

- 首轮数量参数是初始最大数量，规则归各方向契约：[文件](projection/file.md#预算与折叠)、[安全日志](projection/security_log.md#输出与预算)。全部合格候选参与公共预算；预算紧张时可少于初始数量，余量允许时可超过。其它方向不增加固定数量参数。
- 各方向按本身的业务单位生成候选；频率线索按本文合并调查区间，文件目录分支合并由文件方向定义。
- 工具分页不决定首轮如何重组，数量界线不替代整体字节预算。
- 未展示数量是候选总量减去实际展示量，可以包含中间放不下的长记录；按所属业务单位计算，和总量、展示量合并到内容开头的一句简注。
- 不另设折叠小结、统计字段表或尾部 folded 行，不附工具推荐。全部显示且数量确需交代时，只在开头简注总量及全部展示。

## 计数

数量只作内容开头的独立短说明，不加括号，交代必要的总量、展示量及未展示量。各节计数单位不同，不合并为全机总量，不增加独立统计小结。

- 有候选且数量确需交代时，在该节内容开头合并注释，例如 `3 of 4 entries shown; 1 not shown due to display budget.`；全部显示可简写 `2 entries, all shown.`，不重复写总量、展示量和零折叠字段。
- 数量注释不作为成员 TSV 数据、独立列表或尾部回执；来源、时间和统计事实由业务材料交代。
- 数量由原始事实和 ProjectionRow.count 计算，不从带注释的显示单元格反向解析；records、expected_records 等异常统计事实仍按业务表展示，不混同于展示数量说明。
- 空候选或来源失败由业务提供简短说明；公共渲染器不依赖 obtained 推断来源状态，不自动补完整性警告。部分失败不阻止显示已有事实；预算未展示数量仍合并在开头的简注。
- count 使用各子项明确声明的预算单位：运行进程按 PID、合并端点按所代表的原始端点数、频率活动按调查区间或无基准小时、产品告警按完整关联块。
- 分组上下文与关联样本不额外计数，不能把物理文本行或展示目录组数冒充原始对象数。
- 目录总体数与匹配数由实际身份集合统计，和进入预算的候选数分别交代。

## 停止

| 当前阶段 | 事件 | 动作／下一阶段 |
|---|---|---|
| 循环、递归目录、批量验签、统计工作边界 | `StopEvents.requested()` | 返回空候选集合 → 编排标明该方向材料未完成 |
| 渲染工作边界 | `StopEvents.requested()` | 返回空正文 → 取消时编排阻止发送 |
| 单次不可取消系统 API／排序 | 收到停止 | 等同步操作返回 → 检查停止 → 按所属采集／渲染接口返回 |

四个 project_* 均接收 `StopEvents stop={}`；停止返回空候选集合，正常无候选保留固定子项，二者不混同。根任务打断后如何保留已完成材料并等待恢复见 [agent](../agent.md#首轮构建流程)。

## 示例阅读

- 四个方向分别提供[进程](projection/process.md#完整投影示例)、[文件](projection/file.md#完整投影示例)、[自启动](projection/autoruns.md#完整投影示例)和[安全日志](projection/security_log.md#完整投影示例)的完整合成投影，覆盖各方向全部固定小节，供开发者核对字段与渲染边界；它们不是实机采集结果，也不是固定测试基线。
- 每份示例包含方向标题、全部固定子项、成员表头、共享上下文与必要业务说明；共同 Host baseline 和 Task 的装配契约及示例归 [agent](../agent.md#首轮装配)，不在四份方向示例中重复。
- 实际首轮按本文契约交付已完成方向的全部固定子项与实际覆盖说明；未完成或不可用方向保留标题和简注。

- 外层四反引号只用于在文档中展示包含事实围栏的 Markdown，不属于投影正文。
- 事实表使用真实制表符分列；单元格中的 `\\` 是经 TSV 编码后的路径反斜杠。
- 共享标量上下文直接输出值，与成员 TSV 混排；明细按各自表头保持固定列数，不将上下文补齐成明细列数。只有明细对应的原始计数单位参与 entries/shown/folded。
- 投影没有工具状态头、续窗标记或工具推荐；必要展示数量只在所属内容开头简短说明。

## 模块状态

| 状态 | 写者／必要操作 | 读者／同步 | 清理 |
|---|---|---|---|
| 未知账号编号与逆向索引 | account_display 解析失败后为首次 SID 分配运行内稳定编号 | account_sid、路径还原；不可变快照原子替换，读取无锁 | 进程结束 |
| SID 解析结局／已解析名称逆向缓存 | [账号数据访问](../data/account.md#模块状态) | overview 不复制缓存或自行解析编号 | 归 owner |
| 环境目录别名、安装根、来源计数、模型输入、预算候选 | 本次调用 | 调用内使用，不变成跨调用事实缓存 | 调用结束 |
| 软件目录用户共享边界、属性与已枚举范围、读取计数 | SoftwareDirectoryResolver 所属调用线程 | profile_roots_ 缺席为尚未读取，首次结构查询后保存已取得根；属性和浅枚举按实际路径复用，不跨线程／投影共享 | 实例销毁 |

具体领域不保存第二份未知账号编号。

## 范围之外

不生成主观可疑度、恶意或可信结论；统计排序值只用于确定性的频率候选选择，不展示为风险概率。不重试查询，不因缺口改变事实含义，不把主机原文作为模型指令。
