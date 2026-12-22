# 注册表

## 职责

| 项目 | 归属 |
|---|---|
| 实现 | `src/data/registry.h`、`src/data/registry.cpp` |
| 本模块 | 在线键/值/名称/时间/搜索，离线 hive 加载卸载；变长缓冲与错误结局 |
| 调用方 / 依赖 | [startup](../runtime/startup.md)、业务工具；[common](../common.md) |
| 输入信任 | 注册表内容按[信任边界](../../README.md#信任边界)处理 |

## 接口

```cpp
struct RegistryValue {
    std::string name;             // 值名；默认值为空串
    std::optional<std::uint32_t> type;           // REG_* 原值，未识别的类型原样保留
    std::vector<std::byte> data;  // 原始数据，字符串类型保留 UTF-16 编码的字节
    std::optional<std::string> text; // REG_SZ、REG_EXPAND_SZ 的 UTF-8 原文，不展开变量；
                                     // REG_MULTI_SZ 各段以换行连接；其它类型或缺席数据时无值
    bool data_obtained = true; // false 时保留已知值名，空 data 不代表确认空字节
};

// 只打开键确认存在性，不读取属性、值或子键；确认不存在为 false，打开失败时 data 缺席。
Result<bool> registry_key_exists(std::string_view key_path);

// 只读取指定值；value_name 为空串时读取默认值，不读取键写入时间或枚举其它内容。
// 键或值确认不存在时 data 有值而其中为空；读取失败时 data 缺席。
// 字符串无法解码时保留全部原始字节、text缺席；解码诊断只记系统日志，不将完整hex交付算作采集失败。
Result<std::optional<RegistryValue>> query_value(std::string_view key_path, std::string_view value_name);

struct RegistryNames {
    std::vector<std::string> names; // 子键名或值名，按名称排序；默认值名为空串
    bool complete = true;          // 名称枚举未完成时为 false，保留已取得名称
};
// 只枚举直接子键，不读取键写入时间或值；供 TaskCache、COM 与 IFEO 的身份枚举使用。
// 键确认不存在时 data 有值而其中为空；无法打开键时 data 缺席。
// 枚举失败时交付已取得名称、complete=false 与缺口，不能据此确认未见身份不存在。
Result<std::optional<RegistryNames>> query_subkeys(std::string_view key_path, StopEvents stop = {});
// 只枚举值名，不读值数据或键写入时间；完整性与不存在的语义同 query_subkeys。
// 供 RunKey/RunOnce 先建立身份清单，再按名字 query_value；值内容未知不丢已知身份。
Result<std::optional<RegistryNames>> query_value_names(std::string_view key_path, StopEvents stop = {});

// 仅查询该键最后写入时间，不读取值或枚举子键；键不存在或时间为 0 时内层为空，读取失败时 data 缺席。
// 时间失败不影响调用方已经取得的键身份或其它属性。
Result<std::optional<UtcTime>> query_key_last_write_time(std::string_view key_path);

struct RegistryKey {
    std::optional<UtcTime> last_write_time; // 系统给出 0 时缺席
    std::vector<RegistryValue> values;      // 本键已枚举的值
    std::vector<std::string> subkeys;
    bool complete = true; // 请求的值与子键身份完整；辅助时间未知不改变它
};

// include_subkeys=false 时不读取子键名，未请求的子键不影响 complete。
// 一次打开返回该键的写入时间、值与所请求的直接子键名；键不存在时 data 有值而 std::optional 为空，
// 读取失败时 data 缺席；单值查询使用 query_value。
// 已枚举值读取失败时保留键与该值身份，data_obtained=false；确认该值不存在才省略该值。
// complete 表示所请求身份范围，值内容未知不改变身份完整性。
Result<std::optional<RegistryKey>> query_key(std::string_view key_path, StopEvents stop = {}, bool include_subkeys = true);

struct RegistryHit {
    std::string key_path;                  // 命中所在的完整键路径
    std::optional<std::string> value_name; // 命中值名；命中键名时缺席
};

struct RegistrySearchResult {
    std::vector<RegistryHit> hits;
    bool complete = true; // 子树及键/值名称完整枚举；停止和读取失败置假
};
// 完整搜索所选子树，不按键数、命中数或固定深度删除尾部；停止及真实失败交付已取得部分。
Result<std::optional<RegistrySearchResult>> search_tree(std::string_view root_path, std::string_view needle, StopEvents stop = {});
Result<void> load_hive(std::string_view hive_file, std::string_view mount_id);
Result<void> unload_hive(std::string_view mount_id);

struct ExecutionValue {
    std::string source;               // bam、userassist
    std::string name;                 // BAM 路径类条目取目标文件名；其他 BAM 与非路径 UserAssist 保留来源名称
    std::optional<std::string> path;  // BAM 为路径类值名（设备路径尽量转 DOS）；包族名及非路径 UserAssist 标签没有
    std::optional<UtcTime> last_run;
    std::string user_sid;             // 该值所属用户
    std::string source_key;           // 来源注册表值的完整键路径与值名，供逐次记录定位证据
};

// 读取 BAM 与 UserAssist 的执行痕迹：BAM 在 System 配置单元的
// Services\bam\State\UserSettings\<SID> 下，UserAssist 在各用户 hive 的
// ...\Explorer\UserAssist\<GUID>\Count 下。供文件领域逐条交付执行痕迹。
struct ExecutionValueCoverage {
    bool bam_obtained = false, bam_complete = false;
    bool userassist_obtained = false, userassist_complete = false;
};
// obtained 表示已取得来源身份或确认空范围；complete 表示对应根、用户、组和值名已完整枚举。
// 名称枚举失败、用户 hive 不可用及停止使受影响来源 complete=false，不影响另一来源结局。
// 已枚举值名即保留执行身份；值内容或布局未知仅令时间等属性缺席，不改变身份完整性。
// 确认来源不存在属于完整空范围；两处均未取得时data缺席，不能伪造成功空集合。
// coverage非空时开始重置，包括停止前尚未开始的来源；不解析Gap得到这些结局。
Result<std::vector<ExecutionValue>> query_execution_values(StopEvents stop = {}, ExecutionValueCoverage* coverage = nullptr);
```

## 实现要点

### 访问权限与视图

| 操作 | RegOpenKeyExW 权限 / 行为 |
|---|---|
| 存在性、值、值名、写入时间 | KEY_QUERY_VALUE；存在性取得句柄后直接关闭 |
| 子键名 | KEY_ENUMERATE_SUB_KEYS |
| 完整键、名称搜索 | 上述二者并集 |
| 名称枚举 | 直接枚举至 ERROR_NO_MORE_ITEMS，不额外查键属性决定缓冲或条数 |
| 视图 | 本进程 64 位，不用 KEY_WOW64_*；32 位键显式访问 WOW6432Node 路径 |
| 根前缀 | 五个根映射预定义句柄；HKU\S-1-5-… 直接交系统 |
| 注册表链接 | 由系统解析目标，不另处理 |

### 读取与停止转换

| 当前控制位置 | 事件 / 守卫 | 动作 | 后继 / 交付 |
|---|---|---|---|
| 打开 | ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND | 确认不存在，不写缺口 | 内层 optional 缺席 |
| 打开 / 读取 | 访问拒绝或其它失败 | 一次失败现场 + 实际范围缺口 | 缺席或部分 |
| 名称/整键/搜索循环 | stop / 中途失败 | 保留已取得部分，标不完整 | 返回 |
| 尚未开始 | stop | data 缺席，complete=false | 返回 |
| 已枚举值名 | 内容读取失败 | 保留身份，data_obtained=false | 内容未知 |
| 值读取成功 | 字符串无法解码 | 完整原字节保留，text 缺席，仅记诊断 | 不降低读取状态 |

停止不等同不存在；时间失败只影响对应属性，不表述为整键未读。

### 值与时间

| 项目 | 规则 |
|---|---|
| 字符串长度 | 系统不保证 NUL 结尾；按 lpcbData 截取，去掉一个末尾 NUL |
| text | 仅 REG_SZ / REG_EXPAND_SZ / REG_MULTI_SZ；不展开变量，多串按段换行 |
| 非文本或解码失败 | 完整原始字节；不因已交付 hex 再报采集失败 |
| 编码 | 复用 [common](../common.md#文本编码) |
| 写入时间 | RegQueryInfoKeyW::lpftLastWriteTime → [来源时间换算](../common.md#来源时间换算) |
| 子树匹配 | 双侧 fold_case 后子串匹配；完整搜树，不按深度、键数或命中数删尾部 |
| 缺口归属 | 键路径、值名、实际未取字段及原因 |

### 离线 hive

| 当前关系 | 事件 | 动作 | 后继 |
|---|---|---|---|
| 未由本次加载 | load_hive | RegLoadKeyW(HKEY_USERS, mount_id, file) | 成功或系统失败 |
| 本次已加载 | unload_hive | RegUnLoadKeyW，不预检其它读者 | 成功卸载或失败原样交付 |

本模块不保存挂载记录；取得与撤销所有权归 startup。
加载失败按文件不存在、占用、权限不足区分并交付缺口。

### 执行痕迹

| 来源 | 身份枚举 | 属性派生 |
|---|---|---|
| BAM | Services\bam\State\UserSettings\<SID> 子键和值名；跳过 Version、SequenceNumber | 二进制开头 FILETIME；路径类值名设备转 DOS，name 取文件名；包族名仅作 name |
| UserAssist | ProfileList 合法 SID → 确认 HKU\<SID> 可读 → 组与 Count 值名 | ROT13 解码名；绝对路径公共转换，name 取文件名；非路径/GUID 保留名；64 位布局 FILETIME |

| 条件 | 交付规则 |
|---|---|
| SID 校验 | ConvertStringSidToSidW，排除 _Classes 与非 SID 挂载名，不限制标识颁发机构 |
| hive 未挂载 | 不表示该用户无记录，影响 UserAssist 来源完整性 |
| 值身份已枚举、类型/布局/内容/时间未知 | 保留身份，属性缺席；只记诊断，不降低身份枚举完整性 |
| 原始定位 | source_key 保留原始未解码值名；BAM 原名与 UserAssist ROT13 原名均可回查 |
| stop 边界 | 用户、UserAssist 组、值；保留已读，说明各来源未读范围；无记录时 data 缺席 |
| 路径映射 | 单次 query_execution_values 持有局部 DevicePathMappings，BAM 复用；不跨调用缓存 |
| 无用属性 | 不查询键写入时间 |
| 覆盖 | BAM / UserAssist obtained、complete 独立，按接口重置与交付，不解析 Gap |

## 模块状态

无运行级状态。离线 hive 的挂载记录由 [startup](../runtime/startup.md) 持有，本模块只提供加载与卸载操作。

## 范围之外

不直接解析 regf 或读取 hive 文件，不写入、删除、改权限、事务或备份，不推断值含义；不读注册表虚拟化视图。变量与 WOW64 规则见上文。
