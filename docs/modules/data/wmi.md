# WMI

## 职责

| 项目 | 归属 |
|---|---|
| 实现 | `src/data/wmi.h`、`src/data/wmi.cpp` |
| 本模块 | 命名空间连接、WQL、永久订阅、VARIANT 转换 |
| 调用方 / 依赖 | [startup](../runtime/startup.md)、业务工具；[common 编码](../common.md#文本编码)及[名称比较](../common.md#名称比较) |
| 使用边界 | 仅无更底层接口时用 WMI；单实例用 __RELPATH 条件，不另设入口 |
| 输入信任 | 实例内容按[信任边界](../../README.md#信任边界)处理 |

## 接口

```cpp
using ComValue = std::variant<std::monostate, std::string, std::int64_t, std::uint64_t, bool, double, std::vector<std::byte>, std::vector<std::string>>;

struct WmiInstance {
    std::string path;                            // __RELPATH
    std::string class_name;                      // __CLASS
    std::map<std::string, ComValue> properties;  // 非系统属性；已知 NULL/EMPTY 保留为 monostate，未取得或转换失败的字段缺席；引用类型保留原始对象路径
    std::set<std::string> incomplete_properties; // 已交付但未读全的属性名；保留成功读取的数组成员
};
struct WmiQueryResult {
    std::vector<WmiInstance> records;
    bool identities_complete = true; // 枚举结束且没有实例因身份缺失被丢弃
};

// 每次取得下一对象的总等待上限，单位毫秒；内部用短等待检查停止事件。
inline constexpr std::uint32_t kWmiQueryTimeoutMs = 30000;

// 调用线程已初始化 COM，本模块不负责 CoInitialize。
// 执行时保证返回实例可定位；按列查询也必须交付 __RELPATH 与 __CLASS。
// 连接或查询失败时 data 缺席并写缺口；设置可定位标志后仍缺少身份字段的实例不交付。
// 结果按 __RELPATH 折叠大小写后升序，分页与分组沿用这一顺序。
Result<WmiQueryResult> query_instances(std::string_view wmi_namespace, std::string_view wql, StopEvents stop = {});

struct WmiSubscription {
    std::string filter_name;
    std::string trigger_condition; // __EventFilter 的 Query
    std::string consumer_name;
    std::string consumer_class;   // 例如 CommandLineEventConsumer
    std::string binding_path;     // __FilterToConsumerBinding 的 __RELPATH
    std::map<std::string, ComValue> consumer_fields; // 类别相关原值，包含已知 NULL
    bool filter_name_known = false;
    bool payload_complete = false;
};

struct WmiSubscriptionCollection {
    std::vector<WmiSubscription> records;
    bool identities_complete = true; // binding 身份清单完整
    bool properties_complete = true; // 已交付 binding 的引用、过滤条件和消费者载荷完整
};
// 枚举 root\subscription 下的永久事件订阅，按 filter 名称、binding 路径排序。
Result<WmiSubscriptionCollection> query_event_subscriptions(StopEvents stop = {});
```

## 实现要点

### 查询生命周期

初始位置为“未连接”，正常返回与已识别失败均经“返回”到“结束”；下列位置只描述单次调用。

| 当前控制位置 | 事件 / 守卫 | 动作 | 后继 / 结局 |
|---|---|---|---|
| 未连接 | 已初始化 COM，且创建 locator、ConnectServer、本机身份 CoSetProxyBlanket 成功 | 保存本次连接 | 已连接 |
| 未连接 | 上述任一步失败或已停止 | 必要时记失败与范围缺口；data 缺席 | 返回 |
| 已连接 | 开始 ExecQuery 前已停止 | 交代未读取范围；data 缺席 | 返回 |
| 已连接 | ExecQuery 成功返回 | 建立 data，identities_complete=false；启动本对象等待期限 | 取下一对象 |
| 已连接 | ExecQuery 失败 | 记失败与范围缺口；data 缺席 | 返回 |
| 取下一对象 | Next 成功且取得对象 | 读取 __RELPATH、__CLASS | 身份解析 |
| 取下一对象 | WBEM_S_FALSE，且没有对象 | 已知身份无损失时置 identities_complete=true，否则保持 false | 返回 |
| 取下一对象 | 短轮询超时、未达本对象总等待上限、未停止 | 保留同一期限，继续短等待 | 取下一对象 |
| 取下一对象 | 到 kWmiQueryTimeoutMs、枚举失败或未取得对象且未确认结束 | 保存已有 records 和限制；identities_complete=false | 返回 |
| 身份解析 | 身份有效 | 开始枚举非系统属性 | 属性解析 |
| 身份解析 | __RELPATH / __CLASS 缺失、为空或非字符串 | 丢弃本实例，记身份损失；重置下一对象期限 | 取下一对象 |
| 属性解析 | 取得下一属性 | 按值转换表保存值、缺席或部分成员；保留实例身份 | 属性解析 |
| 属性解析 | 属性读尽或属性枚举失败 | 保存实例及已得属性；失败时交代属性缺口；重置下一对象期限 | 取下一对象 |
| 取下一对象 / 身份解析 / 属性解析 | stop 已置位 | 保留有效记录与已取得身份；交代未完成范围，identities_complete=false | 返回 |
| 返回 | 正常、已识别失败或停止 | 有 data 时按 __RELPATH 排序；释放本次 COM 对象 | 结束 |
| 任一位置 | 未预期异常 | RAII 释放本次 COM 对象，异常向调用方传播 | 结束 |

停止守卫优先于继续读取；属性失败不记为身份损失，缺失身份的实例不会进入 records。

| 项目 | 约束 |
|---|---|
| ExecQuery 标志 | WBEM_FLAG_FORWARD_ONLY、WBEM_FLAG_RETURN_IMMEDIATELY、WBEM_FLAG_ENSURE_LOCATABLE |
| 按列查询 | ENSURE_LOCATABLE 补定位；无需额外选键或 SELECT *，见 [ExecQuery](https://learn.microsoft.com/en-us/windows/win32/api/wbemcli/nf-wbemcli-iwbemservices-execquery) |
| 停止边界 | 连接/查询返回后、对象及属性边界；停止后不打开后续订阅来源 |
| 缺口归属 | 命名空间、WQL；属性失败另带属性名与已取得身份 |
| 无实例结论 | 仅 identities_complete=true 的空集合支持；不解析 Gap |

### 值转换

| 来源值 / 事件 | ComValue / 动作 |
|---|---|
| CIM_STRING / BOOLEAN | string / bool |
| CIM_UINT8…UINT64、SINT8…SINT64 | uint64_t / int64_t |
| CIM_REAL32/64 | double |
| CIM_DATETIME / CIM_REFERENCE | 保留原始文字 / 对象路径 |
| 数组 | 对应 vector；正常空数组保持完整 |
| VT_NULL / VT_EMPTY | monostate，区分未知 |
| 不可表示类型 | 属性缺席，写缺口 |
| 数组边界或整体读取失败 | 不交付该属性，记录现场与属性缺口 |
| 字符串数组部分成员失败 | 保留成功成员，标 incomplete_properties，写属性缺口 |
| 全部数组成员失败 | 不解释为确认空数组 |
| 转换完成 | VariantClear |

### 订阅关联流程

```text
查询 binding 的 Filter / Consumer 引用
  → 完整空 binding：直接返回，不查未使用 filter/consumer
  → binding 失败：data 缺席
  → 查 __EventFilter（__RELPATH、Name、Query）
  → 查 __EventConsumer（__RELPATH、__CLASS、类别完整原始载荷）
  → 按引用路径配对，保留 binding 身份
```

| 关联条件 | 动作 / 完整性 |
|---|---|
| 引用归一 | 仅去引号外命名空间前缀；键值内冒号不作分隔符，保留原始身份 |
| 无法配对 | 保留 filter/consumer 已取得一侧及 binding，写受影响范围缺口 |
| filter / consumer 整类失败 | 仍按 binding 交付另一侧 |
| identities_complete | 只表示 binding 身份清单 |
| properties_complete | 已列 binding 所用引用、过滤条件和消费者载荷 |
| 未使用属性失败 | 仅记系统日志，不降低关联完整性 |
| 实际引用源不可用或引用身份未取 | 汇总一次领域限制，不继承无关源失败 |
| 三类查询与配对循环 | 共用 StopEvents |

### 订阅载荷判定

| consumer 类别 | 保留原值 |
|---|---|
| CommandLineEventConsumer | ExecutablePath、CommandLineTemplate、WorkingDirectory |
| ActiveScriptEventConsumer | ScriptingEngine、ScriptText、ScriptFileName |

| 主载荷条件 | payload_complete |
|---|---|
| 执行路径/命令模板，或脚本文件/内联正文，任一取得非空文本 | true |
| 一组替代字段均已知 NULL 或空文本 | true，表示确认无主载荷 |
| 主载荷替代字段未知，无法判定 | false |
| 仅 WorkingDirectory / ScriptingEngine 可选字段未知 | 不使其变 false |

filter_name_known、payload_complete 供工具区分确认不匹配与未判定。
未知身份保留待确定候选；载荷只存 consumer_fields，不合成命令或重复保存预览文本。

## 模块状态

无运行级状态。COM 由调用线程初始化，进程级安全由 [startup](../runtime/startup.md) 设置一次。

## 范围之外

不做远程 WMI 查询，不枚举 `root\subscription` 以外的订阅提供程序，不注册或删除订阅，不解析 `CIM_DATETIME` 以外的专有格式，不缓存查询结果。
