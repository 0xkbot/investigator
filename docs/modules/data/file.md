# 文件与目录

## 职责

| 项目 | 归属 |
|---|---|
| 实现 | `src/data/file.h`、`src/data/file.cpp` |
| 私有实现 | 360 库解密：`src/data/browser_360.cpp`、`src/data/browser_360_internal.h` |
| 本模块 | 文件元数据、字节范围、目录与流、USN、Everything、快捷方式、Prefetch、下载库 |
| 调用方 / 依赖 | [startup](../runtime/startup.md)、业务工具；[common 路径与时间](../common.md#路径)、[exec 子进程](../runtime/exec.md) |
| 输入信任 | 文件名、内容按[信任边界](../../README.md#信任边界)处理 |

## 接口

```cpp
struct FileEntry {
    std::string path;                    // DOS 路径
    std::optional<std::uint64_t> size;
    std::optional<std::uint32_t> attributes;
    std::optional<UtcTime> created;      // 文件系统给出 0 时缺席
    std::optional<UtcTime> modified;
};

// 读取单个路径的元数据，不读取内容；文件或父目录确认不存在时为 nullopt。
// 由 GetFileAttributesExW 读取单个字面路径的元数据，支持目录尾反斜杠与卷根；
// 符号链接返回链接自身的属性。API 没有可指定的共享模式参数。
Result<std::optional<FileEntry>> query_file_entry(std::string_view path);

struct FileReadRange {
    std::uint64_t file_size;             // 打开文件后取得的大小；不承诺内容是原子快照
    std::vector<std::byte> bytes;         // 从调用方指定的偏移开始，按文件顺序交付原始字节
};

// 单次范围读取的字节上限；工具参数检查与底层缓冲共用。
inline constexpr std::uint32_t kFileReadMaxBytes = 1024;

// byte_offset 不超过 INT64_MAX，byte_count 为 1 至 kFileReadMaxBytes，由调用方校验。
// 只读取普通文件或其显式指定的数据流，不跟随路径中的重解析点；不解码内容。
// 文件或父目录确认不存在时 data 有值而其中为 nullopt；空文件、偏移达到或超过 EOF 时交付空 bytes。
// 最多读取打开时 file_size 范围内的请求字节；正常 EOF 不写缺口。
// 目录、设备、重解析点或读取失败且没有内容时 data 缺席；途中失败或文件缩短时保留已取得字节并写缺口。
// 句柄在本次调用内取得并释放，不保留跨调用状态。
Result<std::optional<FileReadRange>> read_file_range(std::string_view path, std::uint64_t byte_offset, std::uint32_t byte_count);

struct DirectoryListing {
    std::vector<FileEntry> entries; // 已取得的直接子项，按名称排序，包含隐藏与系统项
    bool complete = true;          // 枚举失败、停止或限额截断时为 false，保留已取得条目
};
// 列出直接子项；目录确认不存在时为 nullopt，成功空目录交付 entries 为空的完整结果。
// 无法打开目录时 data 缺席；枚举途中失败或停止时交付部分结果，complete=false 并写缺口。
// 索引不可用或路径不在索引中时，工具层用它完成目录列举。
// max_entries 缺席时不限制条目数；有值时在原生枚举过程中最多保留该数量的非 . / .. 子项。
// 只对已取得部分按名称排序，受限结果不是全目录名称排序的前缀；最多额外观察一个非点项以确认截断。
// 确认还有子项未交付时 complete=false 并写目录范围缺口，不记录系统故障；恰好读尽仍为 complete=true。
// 上限为 0 时，空目录仍完整；非空目录交付空 entries、complete=false。
// stop 在条目边界检查；停止交付已枚举条目、complete=false 与范围缺口，未开始时 data 缺席。
Result<std::optional<DirectoryListing>> list_directory(std::string_view path, StopEvents stop = {}, std::optional<std::size_t> max_entries = std::nullopt);

struct AlternateStream {
    std::string name; // 流名，含 ":$DATA" 时原样保留
    std::uint64_t size;
};
// 列出路径的备用数据流；文件或父目录确认不存在时为 nullopt，没有备用流时返回空集合。
// 由文件工具在 include_streams 打开时调用。complete 区分确认不存在或成功读尽（true）
// 与首读、续读失败（false）；部分流名已取得时保留，不把失败空集合当成无备用流。
Result<std::optional<std::vector<AlternateStream>>> list_alternate_streams(std::string_view path, bool* complete = nullptr);

struct ShortcutTarget {
    std::string path;                    // 链接目标，可能含环境变量原文，不展开
    std::optional<std::string> arguments; // 缺席表示参数未取得；有值空串表示确认没有参数
};
// 读取 .lnk 的目标与参数；文件存在但不是有效快捷方式时为 nullopt。
// 目标已取得但参数读取失败时保留目标，arguments 缺席并写参数缺口。
// 调用线程须已初始化 COM；由调用方的任务线程在首次使用前调用 CoInitializeEx。
Result<std::optional<ShortcutTarget>> read_shortcut(std::string_view path);
```

### USN 变化

```cpp
struct UsnEvent {
    std::optional<UtcTime> timestamp;
    std::uint64_t usn;
    std::string file_name;      // 该记录中的名称，不含路径
    std::uint64_t parent_file_id;
    std::uint32_t reason_mask; // 完整原始原因位，名称转换归工具，不丢弃未识别位
    bool is_directory;
};

struct UsnFileChange {
    std::uint64_t file_id;
    std::optional<std::string> current_path; // 仅由当前目录地图与最大USN名称推定；已删除或只有历史映射时缺席
    std::vector<UsnEvent> events;            // 同一文件的记录，按时间正序串联
    std::uint64_t volume_serial = 0;
    std::uint64_t journal_id = 0;
    std::optional<std::string> last_parent_path; // 最新记录父目录的路径提示，不保证是事件发生时的路径
    bool parent_path_historical = false; // last_parent_path由保留目录边回溯取得，不是当前路径事实
};

struct UsnChangeQuery {
    std::string path;               // 目录或文件路径；目录默认只看直接子项
    bool recursive = false;         // 目录为真时覆盖当前子目录及保留USN目录边可关联的身份
    std::optional<UtcTime> since;   // 有值时只返回不早于该时刻的记录；缺席时查询全部保留历史
    std::optional<UtcTime> until; // 包含此绝对时刻；工具将排他上界转换为前一个UtcTick
};

// 卷当前可读的最早记录时间；确认没有 USN 日志或日志为空时内层缺席，读取失败时 data 缺席并交付缺口。供主机基线说明时间线能回溯多远。
// volume 取主机基线的 VolumeRecord.root 形式：盘符加反斜杠（C:\）或挂载路径；本函数内部换算为设备路径后打开该卷。
Result<std::optional<UtcTime>> query_usn_start(std::string_view volume, StopEvents stop = {});

struct UsnQueryCoverage {
    bool obtained = false;              // 包括完整空范围；当前目标不存在、无法匹配历史或来源失败时为 false
    bool journal_complete = false;      // 本次日志读取与记录解析完整；历史起点另见 earliest_available
    bool directories_complete = true;  // 递归定位目录时没有枚举或身份取得损失
    std::optional<UtcTime> earliest_available; // 本次实际读到的最早日志记录时间
};

// 每路径交付匹配文件的完整时间窗链；定位、排序及失败交付见“USN 解析与关联”。
// 空 queries 或至少一路取得结果时交付 data；coverage 非空时开始重置，与 queries 同序等长（含失败路径）。
Result<std::vector<UsnFileChange>> query_usn_changes_batch(std::span<const UsnChangeQuery> queries, StopEvents stop = {}, std::vector<UsnQueryCoverage>* coverage = nullptr);
```

### 文件检索

```cpp
struct FileSearchResult {
    std::vector<FileEntry> entries; // 真实命中，完整路径升序；文件与目录均保留
    bool truncated = false;         // 额外取得命中后，按 limit 截断
    bool complete = true;          // 本次来源窗解码、读取和索引卷覆盖完整；truncated另表后续来源窗
};

// 等待文件索引就绪的上限，秒。
inline constexpr std::uint32_t kEverythingReadyWaitSeconds = 60;

// 启动随程序携带的文件索引实例并等待索引可用；缺席表示就绪，有值为不可用的原因，供 startup 当场报告结果。
// 只纳入启动时存在且可读取 USN 日志的卷；内部保留未纳入卷的身份；search_files 的 scope_volume 仅由调用方在能证明查询限于该卷时传入，只对实际相交的未纳入卷说明范围损失。未指定时按全索引范围判断。
// 已就绪时不重复启动；等待上限为 kEverythingReadyWaitSeconds，超过按不可用交付原因。
std::optional<std::string> start_everything();

// 按 Everything 的查询语法检索文件：名称、路径、扩展名及其组合。
// 不生成展示树或祖先节点；按完整路径升序取得前 limit 个实际命中。
// 取到 offset+limit+1 的路径排序前缀，再跳过 offset、多取一条确认截断；
// truncated 表示本来源窗之后存在额外命中；正常来源窗不写缺口，调用方可增加 offset 续查。
// 这是现场查询，不保存跨查询状态；调用方保证数量总和可由 ES 的 uint32 表示。
// 索引不可用时 data 缺席，调用方改用目录枚举。
// stop 绑定查询子进程等待，并在结果解码和记录边界检查；停止时保留已解码记录与未读范围说明，尚无记录则 data 缺席。
Result<FileSearchResult> search_files(std::string_view query, std::uint32_t limit, std::uint32_t offset = 0, StopEvents stop = {}, std::optional<std::string_view> scope_volume = std::nullopt);

// 结束本次启动的实例；沿用已有实例时不结束。
void stop_everything();
```

| Everything 结果字段 / 条件 | 解码动作 |
|---|---|
| filename | 路径来源；相对路径视为解码失败 |
| attributes | `FILE_ATTRIBUTE_DIRECTORY` 区分目录；未知不以零填充 |
| size 缺失或不可表示 | 保留路径，size 缺席 |
| 路径 | 归一重复分隔符和片段；保留目录尾分隔符及卷根命中 |
| 结果文件已读完 | 关闭句柄后删除；清理失败只记系统日志，不丢已解析结果 |

### 执行痕迹来源

```cpp
struct PrefetchRecord {
    std::string path;                  // 预取文件路径
    std::string image_name;            // 被预取映像的文件名
    std::optional<UtcTime> last_run;   // 文件中记录的最后一次运行时间；格式不给出时缺席
    std::optional<UtcTime> earliest_run; // 保留运行时刻中的最早值，不代表首次执行
    std::optional<std::uint32_t> run_count; // 文件记录的原生 RunCount；未取得不补零
};

// 读取 %SystemRoot%\Prefetch 下的全部预取文件，按 last_run 倒序，缺席者排在末尾。
// 目录确认不存在交付完整空范围，不推断预取功能状态；枚举全失败且无记录时data缺席。
// 目录不可读时说明未取得身份范围；单文件解码失败仍保留其来源路径，属性未知不证明执行。
// complete 非空时开始置 false；完整目录身份枚举后置 true，正文或压缩解析失败不改变它。
// 每个已枚举 .pf 路径都保留为来源身份；镜像名与时间只交付实际取得部分。
// 无有效头的文件不证明执行过对应映像，未知正文也不表示该来源文件不存在。
Result<std::vector<PrefetchRecord>> query_prefetch(StopEvents stop = {}, bool* complete = nullptr);

按 [libscca 格式定义](https://github.com/libyal/libscca/blob/main/documentation/Windows%20Prefetch%20File%20%28PF%29%20format.asciidoc)读取版本 17／23 的单个时刻、26／30／31 的至多八个保留时刻，取最大值与最小值；RunCount 按版本及 30 的布局变体读取。零时刻不作为执行时间，缺字段保留未知。

struct BrowserDownload {
    std::string browser;               // edge、chrome、firefox、360se
    std::string user_sid;
    std::string url;
    std::optional<std::string> target_path;           // Windows 文件路径；Firefox 的 file URI 经系统接口转换并解码 UTF-8 百分号序列
    std::optional<UtcTime> started_at; // SQL NULL 或不可用时间缺席，不构造零时刻
    std::string target_source; // 数据库原始目标，路径解析失败仍保留
};

// 读取各用户配置目录下浏览器的下载历史，按 started_at 倒序。
// 每次查询先把主数据库文件普通复制到当前工作目录下唯一命名的临时副本，只查询副本。
// 360 安全浏览器的加密主库在副本上解密，密钥从所属用户已加载的 HKU hive 读取。
// 查询结束先关闭 SQLite，再自动删除临时副本；不缓存副本，不向模型交付其路径。
// 复制或解析失败写缺口；不使用 SQLite 在线备份、不查询原库，不协调事务一致性。
// 浏览器不支持、该用户没有配置文件或源库不存在时跳过，不写缺口。
// complete非空时开始置false，配置文件范围、浏览器目录、数据库查询和逐行解码完整才置true。
// 已确认没有配置/库为正常缺席；读取或解码失败、停止不能视为完整空范围，不解析gap判断。
// 至少取得部分记录或确认一个来源为空时才交付 data；全部用户目录未知时 data 缺席。
Result<std::vector<BrowserDownload>> query_browser_downloads(StopEvents stop = {}, bool* complete = nullptr);
```

## 实现要点

### 采集与停止

表中控制位置由当前调用表示，不增加持久状态。

| 当前控制位置 | 事件 / 守卫 | 动作 | 后继 |
|---|---|---|---|
| 尚未读来源 | stop 已置位 | 不发起读取，data 缺席 | 返回 |
| 读取中 | 卷批次、路径/目录、预取文件、SQLite 行或 Everything 记录边界收到 stop | 保留有效记录，说明未读范围；不发起后续读取 | 返回部分或缺席 |
| 同步系统调用中 | stop 已置位 | 等当前调用返回后检查 | 停止 |
| Everything 查询子进程运行 | stop 已置位 | 结束查询进程树、清理临时导出文件 | 索引实例继续存续 |
| 来源失败 | 有可交付部分 | 保留部分并写范围缺口 | 返回 |
| 来源失败 | 无可交付结果 | data 缺席，不冒充成功空集或穷尽 | 返回 |

StopEvents 借用至返回；停止不改变数据库复制策略。

### 文件打开与格式

| 操作 | 实现 / 边界 |
|---|---|
| CreateFileW 文件/目录 | `FILE_SHARE_READ \| FILE_SHARE_WRITE \| FILE_SHARE_DELETE` |
| 单路径元数据 | `GetFileAttributesExW`；字面目录尾反斜杠、卷根不作搜索模式；返回链接自身属性 |
| 目录 / 备用流枚举 | `FindFirstFileW` / `FindFirstStreamW`；无共享模式参数 |
| 重解析点 | 不跟随；符号链接、联接交付链接自身 |
| 快捷方式 | `IShellLinkW`、`IPersistFile` 读取目标与参数 |
| Prefetch 压缩 | 未压缩 SCCA；MAM + `0x04` 解压到内存 |
| Prefetch 版本 | 17、23、26、30、31；只取映像名和最后运行时间 |
| Prefetch 解析边界 | 校验结构长、段偏移和文件数；短文件/未知头/无效布局保留来源身份，仅记诊断 |
| Prefetch 范围限制 | 仅实际目录身份枚举损失影响范围完整性 |

### 浏览器副本生命周期

```text
枚举 Chrome / Edge / Firefox / 360 用户配置
  → GetTempFileNameW 在当前工作目录创建唯一临时文件
  → 普通复制主库（每个查询独占副本）
  → 必要时解密 360 副本
  → SQLite 只读查询副本
  → 关闭语句和数据库
  → 删除临时副本（正常、失败、异常路径一致）
```

| 条件 / 操作 | 约束或交付 |
|---|---|
| SQLite 打开 | `SQLITE_OPEN_READONLY \| SQLITE_OPEN_URI`，`immutable=1` |
| `file:` URI | 空格、`%`、`?`、`#` 百分号转义 |
| 数据一致性 | 只复制主库，不复制 WAL、不协调事务；不为此另写缺口 |
| 禁止回退 | 不做在线备份、忙等待或直接读原库 |
| 复制/打开/准备/读取失败 | 日志保留错误码与原因；缺口归源库，不交付临时路径 |
| schema 不匹配 | 跳过该配置，写源库缺口 |
| 浏览器不支持、无配置或源库不存在 | 正常跳过，无缺口 |
| 副本删除失败 | 只记系统日志 |
| BAM / UserAssist | 由[registry](registry.md)读取 |

Firefox 目标路径转换：

```text
原始 file URI
  → InternetCrackUrlW 取未解码路径
  → UrlUnescapeW(URL_UNESCAPE_AS_UTF8) 解码一次
  → 转换盘符 / localhost / UNC
失败 → 保留下载行及原始 target_source，target_path 未知，只记诊断
```

字面百分号不重复解码。

### 360 安全浏览器解密

| 项目 | 格式边界 |
|---|---|
| 配置目录 | 各用户 `AppData/Roaming/360se6/User Data` 子目录 |
| 主库 | `360History`；明文 SQLite 副本直接查询 |
| 下载表 / 时间 | Chromium `downloads`、`downloads_url_chains`；1601 年起微秒 |
| 已验证加密格式 | 17.1.3217.64 实机的 wxSQLite3 旧版 AES-128-CBC 整页格式 |
| 密钥来源 | 所属用户 `HKU\<SID>\Software\360\360se6\Chrome` 的 `history_read_origin`，不读采集进程 HKCU |
| 原始候选 | Base64 解码，逗号分隔；每项须为 32 个 ASCII 十六进制字符 |

```text
for 原始密钥候选:
    填入 192 字节零缓冲
    以前 16 字节为 TEA 密钥
    前 128 字节按小端 8 字节块执行 TEA 8 个循环
    SQLite 口令 = 整个缓冲 MD5 的小写十六进制
    基础密钥 = wxSQLite3 的 32 字节填充 + MD5 + RC4 派生
    页密钥 = MD5(基础密钥 || LE32(页号) || "sAlT")
    IV = 从页号派生
    核验首个解密头：合法 SQLite 头、页大小、完整主库长度
    匹配后逐页解密临时副本
```

| 执行 / 失败 | 动作 |
|---|---|
| MD5、RC4、AES-CBC | Windows CNG；TEA 和页派生按已验证格式解析 |
| 候选及页边界 | 检查停止 |
| 密钥缺失、Base64 无效、无匹配口令、截断、不支持格式、系统加密失败 | 跳过该库，写源库缺口；继续其它用户与浏览器 |
| 凭据 | 不写日志/回执；不从 Local State、机器标识或令牌猜测，不以历史备份代替主库 |

### USN 解析与关联

| 查询范围 / 结果 | 契约 |
|---|---|
| 目标身份 | 直接打开目标取得文件 ID、卷及文件/目录类型；不先独立探测元数据 |
| 文件 / 目录 | 文件匹配自身 ID；目录匹配父 ID，默认仅直接子项；recursive 范围见下方身份闭包 |
| 同卷批量 | 本次调用只读一次日志、建立一次索引；各路径分别应用 since / until，不跨调用缓存 |
| 路径正常、范围内无变化 | data 有值，为成功取得的空集合 |
| 目标已不存在 | 不能取得定位 ID，该路径 data 缺席；建议查现存父目录，不据此确认无历史 |
| 无日志或卷读取失败 | 该路径 data 缺席并交代缺口；不把未读完的链当完整结果；其它卷继续 |
| 显式 since 早于日志起点 | 交付实际取得部分，说明最早可回溯时刻 |
| since 缺席 | 不设下界；完整性只指保留日志读取与目录闭包，不承诺恢复已不再保留的历史；空日志无需最早时间 |
| 批次交付 | 非空 queries 至少一路取得时合并 data；失败路径仅以 gap 交代；都未取得时 data 缺席 |
| 空 queries | 交付成功空集合；coverage 也为空 |
| coverage | 非空时在调用开始重置，与 queries 同序等长，失败路径也保留；消费者直接读字段，不解析 Gap |
| 展示预算 | 每路径交付全部匹配链，数据层不按文件数裁剪；统计、预算与分页归消费者 |

```text
按路径直接打开目标 → 文件 ID、所属卷（区分路径不存在）
同卷只读取一次至本次捕获的 NextUsn → 按父目录 / 文件 ID 建索引
每路径应用 since / until → 取得匹配 ID → 构造该 ID 时间范围内的完整链
链内：时间正序，同刻 USN 升序；末条为本链最后观察，改名沿同一文件 ID 串联
每路径链间：链尾时间倒序；批次按 queries 顺序合并各路径结果
```

| 解析对象 | 边界 / 交付 |
|---|---|
| 缓冲 | 字节偏移/长度转 std::size_t；先校验记录不超剩余缓冲，再校验文件名位于固定头之后且在记录内，最后复制 UTF-16 |
| V2 / V3 | 支持 V2、高 64 位为零的 V3 ID；不可表示 V3 不截断 |
| V4 | 缺少文件名和时间，跳过并写缺口 |
| 时间不可转换 | 保留身份、USN、名称、原因；时间缺席，时间筛选保守保留；不降低日志身份枚举完整性 |
| 原因 | 保留完整位掩码，不在读取层分类或压缩 |
| 链身份 | 卷序列号 + 日志实例 + 文件 ID，避免跨卷/日志重建误并 |
| 卷读取失败 | 同批保存源结局，逐路径只合并缺口，不重复记日志 |
| 日志不存在 | 不创建日志；新日志不能恢复既成变化 |

递归身份与路径：

```text
当前子树完整枚举 ID / 路径（不跟随重解析目录）
  + until 内全部保留的目录父边
  → 按完整文件引用 ID 去重的 visited / BFS 身份闭包
祖先搜索忽略 since；每目录最大 USN 边仅用于路径回溯
```

| 输出 | 来源 / 限制 |
|---|---|
| current_path | 仅当前目录地图与最大 USN 名称；不以历史边证明当前存在 |
| last_parent_path | 当前锚点与保留父边能解析的提示；历史回溯置 parent_path_historical |
| 缺边 / 环 | 路径保持未知，仍交付 ID、原始名称和父 ID |
| 关联图 | 不证明不同时间边同时成立，也不保证整条链所有事件都发生在根内 |
| 已匹配文件 ID | 交付时间窗内全部记录，改名移出目录也不截断 |
| 时间未知记录 | 消费者仅对实际选中记录的时间依赖表达未知 |

### Everything 实例

| 当前控制位置 | 事件 / 守卫 | 动作 | 后继 |
|---|---|---|---|
| 未就绪 | 启动请求 | 按 PID 独立命名，`-no-db -no-auto-index -volumes` 启动 | 等待就绪 |
| 等待就绪 | 可用 | FileState 持有进程/作业句柄 | 就绪 |
| 等待就绪 | 超过 kEverythingReadyWaitSeconds | 返回不可用原因 | 不可用 |
| 已就绪 | 再次启动请求 | 不重复启动 | 就绪 |
| 本次实例 / 沿用实例 | stop_everything | 仅结束本次持有实例 | 已清理 / 沿用不变 |

| 项目 | 查询约束 |
|---|---|
| 卷范围 | 只纳入 `FSCTL_QUERY_USN_JOURNAL` 成功卷；内部记排除卷，不创建日志 |
| 排除卷缺口 | 仅说明与 scope_volume 实际相交的未纳入卷；无 scope 按全索引范围 |
| 原始查询 | 交 `es.exe -search*`，不对整段再加引号，以保留运算符 |
| 排序 / 空导出 | 完整路径升序；空导出为零命中 |
| 来源窗 | 取 offset+limit+1 的前缀，多取一条确认截断；普通续窗不写缺口 |
| 暂存结果 | 读完关闭后删除；清理失败不丢已解析结果 |

### 错误记录

访问拒绝、卷未挂载、索引不可用：写影响范围的缺口，记录一次失败现场。
不存在、来源限额与部分结果按各接口注释交付。

## 模块状态

```cpp
struct FileState {
    std::optional<HarnessChild> everything_child; // 保存本次启动实例的进程与作业句柄，stop_everything 据此结束实例
    std::set<std::wstring> skipped_volumes; // 未纳入索引的卷身份，按查询实际范围判断
};
```

启动由 [startup](../runtime/startup.md) 按顺序触发；文件索引实例的结束判断留在本模块。

## 范围之外

不做内容搜索、哈希、文件删除或写入，不解析 `$MFT`、`$LogFile`，不提供文件时间修改保护。预取与浏览器下载库仅解析上列字段。
