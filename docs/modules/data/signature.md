# 签名验证

## 职责

| 项目 | 归属 |
|---|---|
| 实现 | `src/data/signature.h`、`src/data/signature.cpp` |
| 本模块 | 当前文件 Authenticode 状态及签名者 |
| 调用方 / 依赖 | 各业务工具；[common Result 与时间](../common.md#查询结果) |
| 新鲜性 | 每次重验，不以路径、大小、修改时间复用旧结局 |

## 接口

```cpp
enum class SignatureState {
    Valid,     // 签名有效且信任链成立
    Invalid,   // 有签名但验证失败，且适用验证途径已完成、无有效候选
    Unsigned,  // 没有嵌入签名，也没有适用的目录签名
    Unchecked  // 未能完成验证：文件不可读、读取中断、验证服务不可用
};

struct SignatureInfo {
    SignatureState state;
    std::string signer;                 // 签名者主体名，取不到时为空
    std::string reason;                 // Invalid 与 Unchecked 的具体原因
};

// 验证单个文件，每次重新验证；文件不存在时为 Unchecked。批量由调用方循环。
Result<SignatureInfo> verify_file(std::string_view path);
```

## 实现要点

### 验证流程

| 当前控制位置 | 事件 / 守卫 | 动作 | 后继 / 结局 |
|---|---|---|---|
| 开始 | 当前文件可读 | WinVerifyTrust 文件验证 | 判定嵌入签名 |
| 嵌入验证 | 无签名，且 path_in_windows=true | 按 SHA256、SHA1 顺序计算目录成员摘要并枚举全部匹配目录 | 判定目录签名 |
| 嵌入验证 | 已有签名但验证失败或未完成 | 保留嵌入验证结局，不以目录回退覆盖 | Invalid / Unchecked |
| 目录枚举 | 命中目录 | 用 WINTRUST_CATALOG_INFO 验证该目录中的当前文件成员 | 成功立即 Valid；失败累计结局并继续 |
| 目录调用 | 上下文、摘要、目录信息或枚举发生实际 API 失败 | 立即保存错误，记录一次失败现场；保留未完成结局并继续其它候选或算法 | 后续成功可 Valid，否则 Unchecked |
| 目录枚举 | 返回空，错误为 ERROR_SUCCESS 或 ERROR_NOT_FOUND | 本算法正常结束，继续下一算法 | 全部结束后聚合 |
| 目录验证 | 两算法均结束且无成功 | 未完成优先于明确验证失败，明确失败优先于无签名 | Unchecked / Invalid / Unsigned |
| 两种途径 | 均无签名 | 正常结局，不记日志 | Unsigned |
| 验证 | S_OK | 取证书主体名 | Valid |
| 验证 | 提供程序/系统服务不可用或文件不能打开 | 记录系统失败 | Unchecked |
| 验证 | 其它明确验证失败 | reason 保存失败码；不记错误日志 | Invalid |
| 已持验证状态 | 验证结束 | WTD_STATEACTION_CLOSE | 状态释放 |

| 调用配置 | 值 / 约束 |
|---|---|
| WinVerifyTrust | WINTRUST_ACTION_GENERIC_VERIFY_V2；嵌入验证用 WINTRUST_FILE_INFO，目录验证用 WINTRUST_CATALOG_INFO 指向当前文件成员 |
| UI / 撤销 | WTD_UI_NONE，WTD_REVOKE_NONE，WTD_CACHE_ONLY_URL_RETRIEVAL；完全离线 |
| 无签名映射 | TRUST_E_NOSIGNATURE、TRUST_E_SUBJECT_FORM_UNKNOWN |
| catalog 资格 | 公共系统目录归一；等价命名空间、分隔符、点段不改变资格；实际读取仍用调用方路径 |
| catalog API | CryptCATAdminAcquireContext2、CryptCATAdminCalcHashFromFileHandle2 一次动态绑定；无旧版回退 |
| catalog 算法 | SHA256 后 SHA1；每算法用独立管理上下文与对应成员摘要，遍历匹配目录，任一成功立即结束；成员摘要算法不改变目录签名的信任策略 |
| catalog 摘要 | 尺寸查询和摘要计算均检查 BOOL；成功时忽略残留 LastError，失败时立即保存错误 |
| catalog 枚举 | 每次调用前清零 LastError，空结果后立即取错误；本项目将 ERROR_SUCCESS、ERROR_NOT_FOUND 按正常无匹配／耗尽处理，该约定已由 Windows 11 原生探针核对，SDK 未明示耗尽错误码；其它错误按未完成处理，不把成功调用的残留错误当作失败 |
| 签名者 | WTHelperProvDataFromStateData → WTHelperGetProvSignerFromChain → CertGetNameString；未知为空 |
| 结果缓存 | 不保留；等长替换、保留修改时间均不能沿用旧 Valid |
| Unchecked 日志 | 仅由系统调用失败造成时记录一次现场 |

### 目录验证资源

| 资源 | 所有权与释放 |
|---|---|
| 当前文件句柄 | verify_file 持有，覆盖两算法验证全过程 |
| HCATADMIN | 每算法取得并由该轮释放，晚于所属目录句柄释放 |
| HCATINFO | 当前候选由调用内 RAII 持有；继续枚举前将旧句柄所有权交给 API，不提前释放或再次释放；提前成功、退出或异常时释放仍持有的候选 |
| WinVerifyTrust 状态 | 每候选独立验证并执行 WTD_STATEACTION_CLOSE，签名者在关闭前提取 |

## 模块状态

不保存运行级签名结果；系统 API 函数地址可绑定一次。

## 范围之外

不做在线撤销检查与证书链下载；不维护可信发布者白名单（由工具按结果判断）；不验证内核驱动加载策略、不解析 PE 结构，不提供独立文件哈希采集；目录成员摘要仅用于签名验证。
