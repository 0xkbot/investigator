# 账号与登录会话

## 职责

| 项目 | 归属 |
|---|---|
| 实现 | `src/data/account.h`、`src/data/account.cpp` |
| 本模块 | LSA/NetAPI 本机账号、组、配置文件、会话、SID/名称解析 |
| 消费者 | [startup](../runtime/startup.md)、[主机基线](../tools/projection/host_baseline.md)、[账号显示](../tools/overview.md#账号显示)；无独立账号工具 |
| 依赖 | [common 时间](../common.md#时间)、[registry](registry.md) 的 ProfileList 读取 |
| 域边界 | 域身份只作为本机事实；单 SID 解析可访问域控，不枚举域账号或目录属性 |

## 接口

```cpp
struct UserRecord {
    std::string name;
    std::string sid;
    bool enabled;
    bool locked;
    std::optional<UtcTime> password_set_at;      // 由 usri3_password_age 换算；密码龄不可得时缺席
    std::optional<UtcTime> last_logon_at;        // usri3_last_logon；从未登录时缺席
    std::optional<std::uint32_t> logon_count;    // usri3_num_logons；不可得时缺席
    std::vector<std::string> local_group_sids;   // 所属本地组，含经域组间接加入的；按 SID 升序
    bool local_groups_complete = true;          // 所属组成员关系枚举完整；SID 补查未知不丢已知名称
    std::vector<std::string> unresolved_local_group_names; // 已知名称、SID 补查未取得
};

struct GroupMember {
    std::string sid;
    std::string kind;                           // local_account、domain_account、local_group、domain_group、well_known 或 other
    std::string name;                           // SID 未取得时仍保留来源成员名称
};

struct GroupRecord {
    std::string name;
    std::string sid;
    std::vector<GroupMember> members;           // 已取得直接成员，不展开嵌套组
    bool members_complete = true;              // 为真且 members 为空才表示确认空组
};

struct ProfileRecord {
    std::string sid;
    std::string name;                           // 配置文件目录名
    std::optional<std::string> profile_path;     // 未取得目录时保留 SID，路径缺席
};

struct LogonSession {
    std::uint64_t logon_id;                       // 完整 LUID，保留高 32 位
    std::string user;                           // 账号名，取不到时为空
    std::string domain;                         // 会话报告的身份域，本机账号为本机名称
    std::string sid;                            // 解析不到时为空
    std::optional<std::uint32_t> logon_type;  // LSA 原值；0 为 UndefinedLogonType，详情失败时缺席
    std::optional<UtcTime> logon_at;
    std::optional<std::uint32_t> session_id; // 0 是有效会话号；详情失败时缺席
};

struct UserCollection { std::vector<UserRecord> records; bool identities_complete = true; };
struct GroupCollection { std::vector<GroupRecord> records; bool identities_complete = true; };

// identities_complete 仅表示来源身份枚举；属性未知不改变它。
// 本地账号、组各按名称排序，返回当前集合的全量。
Result<UserCollection> query_users();
Result<GroupCollection> query_groups();
// 用户配置文件，按 SID 排序；来自 ProfileList 的合法 SID 子键。
// 合法 SID 的路径未知时仍保留该 SID，complete 表示目录范围，identities_complete 只表示 SID 枚举；非 SID 备份键跳过。
// 两个可选输出均在调用开始置 false；身份枚举、目录字段、环境展开失败或停止影响目录覆盖，
// 但只有身份枚举损失或停止影响 identities_complete；调用方不从 Gap 文字推导结局。
Result<std::vector<ProfileRecord>> query_profiles(StopEvents stop = {}, bool* complete = nullptr, bool* identities_complete = nullptr);
// 登录会话，按登录时间倒序；LSA 身份枚举失败时 data 缺席。
// 按下方登录会话范围排除固定背景和无身份的未定义类型记录；其余详情读取失败仍保留 LUID。
Result<std::vector<LogonSession>> query_logon_sessions();

// 把一个 SID 解析为 DOMAIN\name；解析不到时缺席。结果（含解析不到）按 SID 缓存到运行结束，
// 供工具层 account_display 把输出中的 SID 换成账号名。
// 可选显示名缺失不改变 SID 身份，不写覆盖缺口；首次失败记录系统日志，缓存命中返回相同事实。
std::optional<std::string> resolve_sid_name(std::string_view sid);
// resolve_sid_name 的逆操作，用于把模型给出的账号名还原成 SID；先查缓存，再用 LookupAccountNameW。
std::optional<std::string> resolve_account_sid(std::string_view name);

struct SmbSession {
    std::string client;            // 客户端地址或计算机名，原样保留
    std::string user;              // 来源完整用户名，保留其中的域前缀
};

// 当前连接到本机共享的会话；没有会话时返回空集合。
struct SmbSessionCollection { std::vector<SmbSession> records; bool identities_complete = true; };
Result<SmbSessionCollection> query_smb_sessions();
```

## 实现要点

### 来源与字段

| 事实 | 来源 | 规则 |
|---|---|---|
| 本地账号 | `NetUserEnum(level 3)` | 名称、标志、时间、计数 |
| 账号 SID | `NetUserGetInfo(level 4)` | 失败仍保留 level 3 事实，不伪造 SID |
| enabled / locked | UF_ACCOUNTDISABLE 取反 / UF_LOCKOUT | 不读登录失败计数 |
| 最后登录 / 次数 | usri3_last_logon / usri3_num_logons | 零时间或不可用时间缺席 |
| 密码设置时刻 | now_utc() - seconds(usri3_password_age) | 不可得时缺席 |
| 所属本地组 | `NetUserGetLocalGroups(level 0, LG_INCLUDE_INDIRECT)` | 含经全局组间接加入的本地组，LookupAccountNameW 补 SID |
| 管理员身份 | 消费者检查 S-1-5-32-544 | 不另存布尔字段 |
| 组与成员 | NetLocalGroupEnum / NetLocalGroupGetMembers | 保留直接成员与 SID_NAME_USE，不展开嵌套组 |
| 登录会话 | LsaEnumerateLogonSessions / LsaGetLogonSessionData | 按[登录会话范围](#登录会话范围)筛选，保留完整 64 位 LUID；其余详情失败仍交付身份，其余字段未知 |
| SMB 会话 | NetSessionEnum | 原样交付客户端与完整用户名，不反向解析；访问拒绝写缺口 |

SDK 使用 `ntsecapi.h`；不包含 `winternl.h` 或经公共依赖传入 NT 内部字符串结构。

### 登录会话范围

`query_logon_sessions` 唯一负责以下范围筛选；消费者直接使用返回集合，不再次按名称或登录类型过滤，也不维护排除计数。

| 来源事实 | 返回规则 |
|---|---|
| 完整 LUID 为 `0x00000000:0x000003e7` | LocalSystem 固定会话；在详情查询前跳过 |
| SID 为 `S-1-5-18`、`S-1-5-19`、`S-1-5-20` | 排除 SYSTEM、LOCAL SERVICE、NETWORK SERVICE 固定背景身份 |
| SID 属于 `S-1-5-90-*`、`S-1-5-96-*` | 排除 DWM 与 UMFD／Font Driver Host 身份；匹配含尾随分隔符的 SID 家族，不使用账号显示名 |
| 详情读取成功，SID 和用户名均为空，且类型为 `UndefinedLogonType`（0） | 排除；仅有域名不构成账号身份 |
| 详情读取失败 | 除已排除的固定 LocalSystem 会话外，保留完整 LUID，其余字段缺席并记录一次失败现场 |
| SID 或用户名任一已知，类型为 0 | 按固定 SID 规则处理，其余保留原值 0 |
| 其它会话 | 保留；类型 5、`NT SERVICE` 名称和终端会话号 0 均不单独构成排除依据 |

SID 使用本次 LSA 交付的规范化身份；不依赖名称解析、大小写或域名前缀。正常范围排除不记 Gap 或故障。排除只定义接口的返回范围，不判断这些身份相关的进程或活动是否安全。

LocalSystem 的特殊返回及类型零的定义见 [LsaGetLogonSessionData](https://learn.microsoft.com/en-us/windows/win32/api/ntsecapi/nf-ntsecapi-lsagetlogonsessiondata)、[SECURITY_LOGON_TYPE](https://learn.microsoft.com/en-us/windows/win32/api/ntsecapi/ne-ntsecapi-security_logon_type)；SID 家族定义见 [Windows SDK winnt.h](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/winnt.h)。

### 组成员类型

本机账号域 SID 从 LSA 读取一次。

| 判据 | kind |
|---|---|
| 账号 SID 类型 + 本机域归属 | local_account / domain_account |
| 组 SID 类型 + 本机域归属 | local_group / domain_group |
| S-1-5-32-* | local_group |
| SidTypeWellKnownGroup | well_known |
| 无法分类 | other；辅助分类失败仅记系统日志，不写分类缺口 |

成员读取失败：保留组身份和已读成员，members_complete=false；不能视为空组。

### 配置文件枚举

```text
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList
  → 仅合法 SID 子键名（跳过非 SID 备份键，不写缺口）
  → 逐 SID 读取 ProfileImagePath
  → REG_SZ / REG_EXPAND_SZ 非空可解码文本
  → 有系统变量时 expand_system_variables
  → 目录路径和目录名
```

| 当前控制位置 | 事件 / 守卫 | 动作 | 后继 / 覆盖 |
|---|---|---|---|
| 枚举 | 合法 SID 已取得 | 保留身份，不读取无用键时间或其它值 | 读取目录 |
| 读取目录 | 值缺失、空、类型错误或不能解码 | 保留 SID，路径缺席；日志保留现场 | 用户目录范围不完整 |
| 展开变量 | 无法展开 | 保留原值，写缺口；startup 不据此加载 | 目录范围不完整 |
| 子键 / SID 边界 | stop 已置位 | 保留已读记录，说明未读目录范围 | 未有记录时不交成功空集 |
| 单次系统调用 | stop 已置位 | 调用返回后响应 | 停止 |

身份枚举与目录覆盖独立，按接口的 complete / identities_complete 交付。

### SID 名称缓存

| 当前缓存条件 | 事件 / 守卫 | 动作 | 后继 |
|---|---|---|---|
| SID 未命中 | 解析请求 | LookupAccountSidW，拼 DOMAIN\name | 待发布结果 |
| 待发布结果 | 成功或失败（含 ERROR_NONE_MAPPED） | 缓存对应名称或缺席 | 本次运行固定结局 |
| 待发布失败 | 首次写入该 SID | 系统日志保留 SID、API、错误码与说明 | 不写覆盖缺口 |
| 并发未命中 | 已有调用发布同 SID | 复用已发布结局，不重复记日志 | 缓存命中 |
| SID 命中 | 后续查询 | 不重试，不再次等待域控 | 相同业务结局 |
| 名称反查 | fold_case 名称命中 | 返回对应 SID | 完成 |
| 名称反查 | 缓存无命中 | LookupAccountNameW；成功同时写缓存 | 完成或缺席 |

可选显示名解析失败不改变 SID 身份；缓存仅用于工具层显示换名与输入还原。

### 交付结局

| 条件 | 交付 / 日志 |
|---|---|
| 账号、组、配置文件确认不存在 | 完整空集合 |
| 登录类型或终端会话号为 0 | 保留明确原值；范围筛选见[登录会话范围](#登录会话范围) |
| 登录时间为零或不可转换 | logon_at 缺席，其余来源事实保留 |
| 固定背景及无身份的未定义类型会话 | 接口排除；不记缺口或故障 |
| 域会话字段 | 不触发目录查询 |
| 整来源访问拒绝或身份枚举失败 | 缺口 + 一次失败现场 |
| 登录会话详情读取失败 | 按[登录会话范围](#登录会话范围)保留 LUID 和缺席字段；记录一次失败现场 |
| 用户 hive 未加载 | 不是错误，不记系统日志 |
| 共享清单 | 归[主机基线](../tools/projection/host_baseline.md#共享) |

## 模块状态

```cpp
struct AccountNameCache {
    std::atomic<std::shared_ptr<const std::unordered_map<std::string, std::optional<std::string>>>> names;
    // SID → DOMAIN\name；读不可变快照，不加锁；缺席表示解析不到
};
```

进程内唯一，运行结束随进程销毁，不持久化。离线 hive 的加载状态归 [startup](../runtime/startup.md)。

## 范围之外

不读取域控日志或 Entra 租户，不修改账号、口令、组与特权，不计算密码强度或风险评分。
