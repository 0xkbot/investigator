# 主机基线固定投影

## 职责

- 在首轮装配时自动组合主机身份、环境、账号、安全配置与网络，交给 agent 形成共同调查背景。
- 作为固定首轮投影，不参与四方向投影的共同预算选材，不注册模型 Tool schema，不提供按需重读入口；首轮的文字装配由 [agent](../../agent.md#首轮装配) 负责。

- 声明在 `src/tools/host_baseline.h`，实现在 `src/tools/host_baseline.cpp`。
- 读者是 agent 与需要本机 DNS 缓存的进程首轮工具；依赖数据访问与[工具公共能力](../overview.md)。

## 领域接口

### RDP 连出

```cpp
struct RdpClientRecord {
    std::string user_sid;
    std::string server;          // 连出的主机名或地址
    std::optional<std::string> username; // 该连接保存的登录名（Servers\<server> 的 UsernameHint），说明连出时用了哪个身份
};
```

- RDP 连出与共享由基线构建在模块内部采集，不另设公开采集入口。
- RDP 连出仅需 ProfileList 中合法 SID，不依赖用户配置目录是否可读；Servers 只枚举子键名，再单值读取 UsernameHint，不读取键时间或其他值。
- 主机版本、SecureBoot 与代理设置同样只读取实际交付的值，不继承未使用属性失败。

### 共享

```cpp
struct ShareRecord {
    std::string name;
    std::string path;
};
```

### 主机基线

```cpp
struct VolumeRecord {
    std::string root;              // 盘符或挂载路径
    std::string file_system;
    std::optional<UtcTime> usn_first_record; // 由 query_usn_start 取得的可回溯起点；没有 USN 日志时缺席
};

struct NetworkInterface {
    std::string name;
    std::string description;
    bool connected;
    std::vector<std::string> addresses;
};

struct HostsEntry {
    std::string address;
    std::vector<std::string> names;
};

struct DnsCacheEntry {
    std::string source_path; // WMI 实例身份，保留局部属性未知的已枚举记录
    std::optional<std::string> name; // MSFT_DNSClientCache.Entry；缺席不与空字符串混同
    std::optional<std::string> data; // Data 原值；缺席不删除记录或伪装空解析值
};

struct SecurityProduct {
    std::string name;
    std::string state;   // SecurityCenter2 的 productState 原值
    std::string path;    // 可执行文件路径，取不到时为空
    std::optional<UtcTime> timestamp; // SecurityCenter 时间戳；缺失或无法解析时缺席
};

struct SecuritySetting {
    std::string area;      // rdp、wdigest，按此固定序
    std::string name;
    std::string value;
    std::string source;    // 注册表路径
};

struct HostBaseline {
    std::string computer_name;
    std::string run_as_sid;
    std::string run_as_name;
    std::string os_version;          // 主版本与内部版本，如 10.0.22631
    std::string product_name;        // 版本显示名，如 Windows 11 家庭中文版
    std::string product_type;        // workstation、server 或 domain_controller
    std::optional<UtcTime> installed_at;
    std::optional<UtcTime> booted_at;
    std::string timezone;
    std::optional<bool> secure_boot_enabled;
    std::string domain;              // 工作组名或域 DNS 名
    std::vector<VolumeRecord> volumes;
    std::vector<NetworkInterface> interfaces; // 排除 IF_TYPE_SOFTWARE_LOOPBACK 接口
    std::vector<DnsCacheEntry> dns_cache; // 保留名称与解析值，由首轮装配按名称合并展示
    std::vector<HostsEntry> hosts_entries;     // hosts 文件的非注释行，按文件顺序
    std::optional<std::string> proxy_server;   // 当前用户的代理服务器
    std::optional<std::string> proxy_bypass;   // 代理例外列表
    std::vector<SecurityProduct> security_products; // SecurityCenter2 注册的杀毒产品
    std::vector<SecuritySetting> security_settings; // 仅 RDP、WDigest；Defender 归安全日志首轮投影
    std::vector<UserRecord> users;             // 本地账号，含所属本地组
    std::vector<GroupRecord> groups;           // 全部本地组及直接成员
    std::vector<ProfileRecord> profiles;       // 用户配置文件
    std::vector<LogonSession> logon_sessions;  // 调查开始时账号接口返回的登录会话，筛选范围归下方来源表
    std::vector<ShareRecord> shares;           // 本机对外共享
    std::vector<SmbSession> smb_sessions;      // 当前连接到本机共享的会话
    std::vector<RdpClientRecord> rdp_clients;  // 各用户 mstsc 连出记录
    std::map<std::string, Gap, std::less<>> section_gaps; // 仅保留来源、身份范围或全局时间解释的必要限制，供 agent 随该节事实交付
};
// 只根据登记名称或产品路径识别 Defender；不探测安装文件或当前防护状态。
bool is_defender_registration(const SecurityProduct& product);
// 同一产品的重复登记：有效且更新的时间戳优先；并列按折叠大小写后的名称、路径及原值稳定选择。
bool prefer_security_product_registration(const SecurityProduct& candidate, const SecurityProduct& current);
// 只读取本机 DNS 缓存，不发起外部解析；首轮主机背景与进程端点名称展示共用。
Result<std::vector<DnsCacheEntry>> query_dns_cache(StopEvents stop = {});
// 始终交付本次已取得的主机事实；必要来源限制仅保存在各节 section_gaps，异常向任务边界传播。
HostBaseline query_host_baseline();
```

基线只在首轮装配时组合一次，不提供重读工具。

## 输出

基线的分节、实际列序与逐字段注释唯一维护在 [agent 的首轮装配](../../agent.md#主机基线输出字段)，各节渲染见[完整主机基线示例](../../agent.md#完整主机基线示例)。本模块定义来源事实和取得边界，不在此复制模型可见输出结构。

## 实现要点

#### 主机基线

| 来源／范围 | 取得方式 | 交付边界 |
|---|---|---|
| HostBaseline | 首轮一次组合 | 不提供重读模型工具 |
| hosts | `%SystemRoot%\System32\drivers\etc\hosts` | 跳注释／空行，保留文件顺序 |
| 代理 | 当前用户自行配置的代理与例外 | 不交付自动检测地址 |
| 安全产品 | `root\SecurityCenter2:AntiVirusProduct` | 命名空间不存在写来源缺口 |
| 本地账号／组／配置文件 | query_users/query_groups/query_profiles | 接口返回的全量；输出[换名](../overview.md#账号显示) |
| 登录会话 | query_logon_sessions | 按[账号模块的会话范围](../../data/account.md#登录会话范围)取得，基线与首轮装配不另行筛选 |
| 卷 | 只列已装入介质卷 | 无介质光驱／可移动盘跳过，不记文件系统缺口 |
| 卷查询真实失败 | 保留盘符、缺席文件系统 | 错误码只写系统日志 |

| 完整性／未知 | 表达 |
|---|---|
| 整来源未取得、身份范围真实损失、影响全局时间解释的时区限制 | 对应 section_gaps；不另存整份基线缺口 |
| 可选主机属性、文件系统／USN 起点、接口地址格式化、代理属性失败 | 缺席值；技术日志，不新增整节警告 |
| 用户／组／SMB 身份范围 | 各自 identities_complete，不靠文字筛选 |
| 登录会话范围 | 枚举未取得由 data 缺席表达；接口正常排除不算身份范围损失，规则归[账号模块](../../data/account.md#登录会话范围) |
| 局部组成员／用户所属组未读全 | 跟随记录，不提升为整个账号列表失败 |

#### 安全产品与投影选择

安全产品列表保留本次已取得的全部登记，不存派生的第三方存在状态。WQL 选择 displayName、productState、pathToSignedProductExe、timestamp；不解码 productState 或推断实际防护状态。

`is_defender_registration` 供基线名称注释与安全日志产品选择共用，仅检查本次已取得的登记。

| Defender 识别 | 规则 |
|---|---|
| 名称 | 完整名称为 Windows Defender、Microsoft Defender、Windows Defender Antivirus、Microsoft Defender Antivirus、Windows Defender 防病毒或 Microsoft Defender 防病毒；不区分大小写，不按名称子串匹配 |
| 产品路径 | 等于 windowsdefender://；或转换为 DOS 路径后，等于 %ProgramFiles%\Windows Defender\MsMpEng.exe，或位于 %ProgramData%\Microsoft\Windows Defender\Platform 下且文件名为 MsMpEng.exe；变量取本机实际值，比较不区分大小写 |
| 结局 | 名称或路径任一命中即可；不凭其它位置的 MsMpEng.exe 文件名认定，不检查文件存在性 |

| 时间戳 | 处理 |
|---|---|
| 来源 | AntiVirusProduct.timestamp；表示 SecurityCenter 产品时间戳，不称安装时间或首次登记时间 |
| 解析 | RFC 1123 GMT 来源文字经 WinHttpTimeToSystemTime、SystemTimeToFileTime 转为 UTC；不将无时区文字解释成本机时间 |
| 缺失／类型异常／无法解析 | timestamp 缺席；保留登记身份、名称、状态与路径，技术诊断留系统日志 |
| 消费者 | 安全日志首轮选择产品；safe360 选择重复登记中的来源定位路径 |
| 重复登记 | prefer_security_product_registration 只比较同一产品：有效时间优先、有效时间倒序，并列按折叠大小写的名称和路径升序，再按原始名称、路径升序 |

列表由调查根任务构建闭包持有，安全日志采集工作借用到全部局部采集工作结束；不保留局部 HostBaseline 的引用，不新增全局选中产品状态。跨产品选择唯一归[安全日志投影](security_log.md#子项与采集范围)；基线名称的共存说明归 [agent 输出契约](../../agent.md#主机基线输出字段)，不改登记原值或产品选择。

同一列表在任务创建前交给 [safe360](../safe360.md#登记门控与来源定位)，决定其按需工具是否启用；首轮是否选中安全卫士不撤销已启用工具。来源定位不通过安装文件或进程状态修正登记结局。

#### 安全配置来源与缺值

| 配置 | 来源 | 交付边界 |
|---|---|---|
| RDP fDenyTSConnections | `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server` | 支持系统缺值按 1 |
| WDigest UseLogonCredential | `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest` | 支持系统缺值按 0 |

读取失败或值类型异常交付 unknown；不采集 Defender 策略、偏好、排除项与运行状态，所属来源与输出契约归[安全日志首轮投影](security_log.md#defender-配置)。

| 默认值依据 | 来源 |
|---|---|
| WDigest 支持系统缺值行为 | [Microsoft 安全公告](https://support.microsoft.com/en-gb/security/microsoft-security-advisory-update-to-improve-credentials-protection-and-management-may-13-2014) |
| RDP 默认拒绝连接 | [fDenyTSConnections](https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/microsoft-windows-terminalservices-localsessionmanager-fdenytsconnections) |

#### DNS 缓存

| 来源结局 | 记录／范围 |
|---|---|
| WMI 已枚举实例 | 保留 source_path |
| Entry／Data 缺席、非字符串或读取失败 | 对应 optional 缺席；不删记录、不伪装空字符串、不并到空名 |
| 来源枚举／身份交付真实损失 | 集合范围限制 |
| 名称关联 | 仅 name、data 均取得的记录参与 |

## 模块状态

无运行级事实缓存。基线只在首轮装配时组合一次；DNS 可在消费者本次操作中重新查询，不建立另一份权威状态。

## 范围之外

不提供模型调用入口、不追踪处置后的实时基线，不主动查询其它主机，不将配置或日志覆盖状态解释为历史行为结论。
