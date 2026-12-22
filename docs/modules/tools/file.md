# 文件工具

## 职责

按模型发起的查询交付文件面事实：文件检索（Everything 检索、单路径查询与目录列举），可用开关追加 USN 变化、执行痕迹、浏览器下载与备用数据流；按指定字节范围读取文件，以十六进制或文本交付；另有内容预览交给随程序分发的预览程序，签名验证见[签名](../data/signature.md)。

- 声明与实现在 `src/tools/file.h`、`src/tools/file.cpp`。
- 读者是[agent](../agent.md#react-调度)；依赖[文件](../data/file.md)、[签名](../data/signature.md)与 [overview](overview.md)。

## 领域接口

### 执行痕迹

```cpp
struct ExecutionRecord {
    std::string source;               // prefetch、bam、userassist；每条记录只来自一处
    std::string name;                 // 路径已知时为目标文件名；其它情况保留来源目标名
    std::optional<std::string> path;  // 被执行目标的完整路径；BAM 提供，Prefetch 的 .pf 文件路径不是目标路径，UserAssist 可能缺席
    std::optional<UtcTime> last_run;
    std::optional<std::string> user_sid; // BAM、UserAssist 所属用户；Prefetch 缺席
    std::string evidence_key;         // Prefetch 文件路径，或 BAM/UserAssist 的注册表键与值名
    std::optional<UtcTime> earliest_run{}; // Prefetch 保留时刻中的最早值，其它来源缺席
    std::optional<std::uint32_t> run_count{}; // Prefetch 原生执行次数，其它来源缺席；供首轮按名称折叠
};
// 三路来源分别由 data/file 的 query_prefetch 与 data/registry 的 BAM、UserAssist 解码交付；
// 本函数只归一字段，不把不同来源或不同时刻压成一条；同一事实在多个来源出现时保留各自的证据。
struct ExecutionSourceCoverage {
    std::string source; // prefetch、bam、userassist，类型化结局始终按此顺序
    bool obtained = false; // 已取得来源事实或确认空范围；不是记录非空判断
    bool complete = false; // 来源枚举、读取与记录解码完整；不承诺保留了全部历史执行
};
// since 有值时限定 last_run 下界，缺席时取得来源全部保留历史；路径、名称、上界与扩展名由消费者过滤，未知时间保留。
// coverage 非空时本次调用开始重置，始终交付三路结局，包括停止前尚未读取的来源。
Result<std::vector<ExecutionRecord>> collect_execution_history(std::optional<UtcTime> since = std::nullopt, StopEvents stop = {}, std::vector<ExecutionSourceCoverage>* coverage = nullptr, bool* complete = nullptr);
```

浏览器下载直接使用 [data/file](../data/file.md) 的 query_browser_downloads。

## 工具

```json
{
  "name": "file__search",
  "description": "Search files; optional sections query execution, download and USN sources for the requested scope.",
  "parameters_schema": {
    "type": "object",
    "properties": {
      "query": {
        "type": "string",
        "description": "Without execution/download sections, Everything query text is accepted. With either history section, use only *, one full file path, one directory path ending in slash or backslash, one filename substring or wildcard name, or ext: followed by semicolon-separated extensions. Other expressions are rejected; history matches are filtered by the accepted path/name/extension scope."
      },
      "limit": {
        "type": "integer",
        "description": "Maximum matched entries in this source window; defaults to 200. Use next_file_offset to query later matches. Selected sections share the display byte budget and continue with the same arguments."
      },
      "offset": {
        "type": "integer",
        "default": 0,
        "description": "Skip this many current file/directory matches; does not affect history sections. Source windows are live queries and can change between calls."
      },
      "within_hours": {
        "type": "integer",
        "description": "Hours before the effective until for execution, download and USN sections. With since, the later lower bound applies; omit both for all retained history. Does not filter current files."
      },
      "include_executions": {
        "type": "boolean",
        "description": "Also query Prefetch, BAM and UserAssist records within the window and filter them by the supported query scope, including records whose files no longer exist; defaults to false."
      },
      "include_downloads": {
        "type": "boolean",
        "description": "Also query browser download records within the window and filter their target paths by the supported query scope, including deleted targets; defaults to false."
      },
      "include_usn": {
        "type": "boolean",
        "description": "Also report USN changes for the queried path within the window; ignored for pattern queries; defaults to false."
      },
      "usn_recursive": {
        "type": "boolean",
        "default": false,
        "description": "Include directory identities linked by current subdirectories and retained USN parent relationships; only affects include_usn on a directory path. This does not reconstruct event-time paths."
      },
      "include_streams": {
        "type": "boolean",
        "description": "Also list alternate data streams of the matched files; defaults to false."
      },
      "since": {
        "type": "string",
        "description": "Inclusive lower time bound for execution, download and USN sections (ISO 8601; no offset means host-local). With within_hours, the later lower bound applies. Does not filter current files."
      },
      "until": {
        "type": "string",
        "description": "Exclusive upper time bound for execution, download and USN sections (ISO 8601, up to 7 fractional digits; no offset means host-local). Defaults to the first call time. Does not filter current files."
      }
    },
    "required": [
      "query"
    ],
    "additionalProperties": false
  }
}
```

```json
{
  "name": "file__read",
  "description": "Read a file byte range as hexadecimal or decoded text.",
  "parameters_schema": {
    "type": "object",
    "properties": {
      "path": {
        "type": "string",
        "description": "File path; an explicit alternate data stream path is also accepted."
      },
      "byte_offset": {
        "type": "integer",
        "default": 0,
        "description": "Zero-based byte offset, at most 9223372036854775807. With unicode, the offset must be even."
      },
      "byte_count": {
        "type": "integer",
        "default": 1024,
        "description": "Number of source bytes to read, from 1 through 1024. Ranges that cannot be decoded as requested are returned as hex."
      },
      "encoding": {
        "type": "string",
        "enum": [
          "hex",
          "utf-8",
          "unicode"
        ],
        "default": "utf-8",
        "description": "hex renders original bytes; utf-8 decodes UTF-8; unicode decodes UTF-16LE. Text decoding is strict and preserves a BOM as content; decoding failure returns all original bytes as hex."
      }
    },
    "required": [
      "path"
    ],
    "additionalProperties": false
  }
}
```

```json
{
  "name": "file__preview",
  "description": "Statically preview a PE file as a Markdown sample summary.",
  "parameters_schema": {
    "type": "object",
    "properties": {
      "path": {
        "type": "string",
        "description": "PE file path to preview."
      }
    },
    "required": [
      "path"
    ],
    "additionalProperties": false
  }
}
```

```json
{
  "name": "file__signature",
  "description": "Verify the Authenticode signature of files.",
  "parameters_schema": {
    "type": "object",
    "properties": {
      "paths": {
        "type": "array",
        "items": {
          "type": "string"
        },
        "description": "File paths to verify, up to the batch limit of 100 paths per call."
      }
    },
    "required": [
      "paths"
    ],
    "additionalProperties": false
  }
}
```

```cpp
// 主文件、历史、USN/流节的展示窗口行数与签名验证批量上限。
inline constexpr std::size_t kFileRowsPerWindow = 400;
inline constexpr std::size_t kHistoryRowsPerWindow = 200;
inline constexpr std::size_t kSwitchRowsPerWindow = 200;
inline constexpr std::size_t kSignatureBatchLimit = 100;

// USN 链归属与变化原因分布所用来源身份；文件投影与工具共享身份口径。
using UsnFileIdentity = std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>; // 卷、日志、文件

ToolExecution search_files(ToolInvocation& invocation);
ToolExecution read_file(ToolInvocation& invocation);
ToolExecution preview_file(ToolInvocation& invocation);
ToolExecution verify_signatures(ToolInvocation& invocation);
```

## 查询组织

#### search

- `query` 为不含通配符或表达式的完整路径时只返回该文件，为目录路径加尾斜杠或反斜杠时列出该目录的子项，其余写法按 Everything 语法组合。
- 索引不可用或路径不在索引中时，若 `query` 是可识别的完整目录路径，改用目录枚举继续；否则主文件节未取得并写缺口，已启用的其它来源仍按各自范围查询。
- 有其它节取得有效结果时整次调用为 `limited`，全部节都未取得时为 `failed`。
- 数据层交付平铺的实际命中，本工具生成按卷归组、单子层级压缩的展示树；展示祖先不算命中。
- `limit` 取 1 至 100000，定义本次当前文件／目录来源窗口；存在额外命中时在首窗一次交付 next_file_offset 来源续读入口，正常 offset 分页不写 Gap，不推断精确剩余数量；已取得的匹配按 `kFileRowsPerWindow` 展示行分窗交付。
- `offset` 默认 0，只跳过当前文件／目录来源中的匹配，不作用于历史节；单文件定位时 offset>0 使当前文件节为空。
- 目录来源先按目录、路径顺序确定显式来源窗口，索引来源按完整路径升序；取得集合内的展示排序统一见[分布与优先级](#分布与优先级)。
- 完整范围上下文首次交付一次（必要时分片），查询文字或规范路径直接作共享值，不包装 field/value 表。首窗只在仍有来源项时交付 next_file_offset；按已消费的来源窗口位置 offset+limit 计算，不按解析或二次过滤后的条数计算，不另输出 truncated 状态或重复定位表。
- has_more 仅表示本次已取得集合还剩展示窗；修改 offset 是一次新的实时来源查询，可受文件新增、删除及索引变化影响，不承诺固定快照。
- offset+limit+1 必须在 ES 的无符号 32 位结果数量范围内。

#### 历史开关的查询语法

- `include_executions` 或 `include_downloads` 为真时，`query` 只接受 `*`、单个完整文件路径、以斜杠或反斜杠结尾的完整目录路径、单个文件名子串（可含 `*`/`?` 通配符），或 `ext:` 后跟以分号分隔的扩展名。
- 完整路径只解析一次为本次 FileScope；使用共同 device_path_to_dos 词法规范化生成忽略大小写的比较键，路径按完整路径或目录边界匹配，普通名称按目标名子串匹配（如 moba 匹配 MobaXterm.exe），通配符按整个目标名匹配，扩展名只匹配目标名，均忽略大小写；当前文件与历史来源共用该范围，索引只提供候选。
- 名称文本不含空白、引号或表达式运算符，有空格或 OR/AND 组件的完整路径按字面路径读取，不依赖文件仍存在，不承诺硬链接、8.3 名称或符号链接目标等价；`*` 匹配全部。
- 空串、组合条件、布尔表达式、`regex:`、`size:` 等其它 Everything 写法返回 `invalid arguments: query`，不把它们默默降级到历史记录的另一种含义。
- 没有这两个开关时主文件查询仍接受 Everything 语法。

#### search 的时间范围

- 仅执行、下载或实际生效的 USN 节需要解析和冻结历史时间；未请求这些节时，时间参数不约束当前文件或备用流查询。
- 时间范围由公共 query_time_range 解析为精确 [since,until)；within_hours 从有效 until 向前计算，同时提供 since 时取较晚下界；两者均缺席时不设下界，查询来源全部保留历史。日期格式遵守[日志工具](log.md#查询组织)。
- 首次调用冻结可选下界与排他上界；默认上界为首次调用时刻。上下文直接说明实际半开范围，无下界时写 all retained history；各来源共用该范围，未知时间保留为待确定候选；续窗不移动时间。
- 改变参数重新取现场，回填原绝对范围也不承诺旧快照。

#### search 的开关

- `since`、`until`、`within_hours` 只作用于 `include_executions`、`include_downloads` 与 `include_usn` 三节，不过滤匹配到的文件本身。
- `include_usn` 为真时对 query 指向的路径读取 USN 变化：完整路径给出该文件的变化链，目录默认给出直接子项的变化；usn_recursive默认false，开启时透传数据层递归身份范围，包含保留目录关系可关联的身份。
- 关系来自不同时间，不证明每条完整链事件都发生在查询根内；模式查询忽略此开关。
- `include_executions` 为真时先取得时间窗内的执行记录，再按上述语法过滤记录自身的目标路径；记录没有可规范化目标路径时，路径条件结果为未知，保留在 unresolved candidates 节且查询为 limited；名称或扩展名仍可确认匹配，不把未知计入 confirmed matches。
- `include_downloads` 为真时先取得时间窗内的浏览器下载记录，再按同一语法过滤 `target_path`。
- 这两节不以 Everything 或目录枚举的命中文件为前提，已删除的目标仍可出现。
- `include_streams` 为真时对每个命中的现存文件枚举备用数据流，命中有但没有任何流的文件不列；当前来源范围已取得且只有目录或为空时，流范围确认无适用对象。
- USN正文的historical_parent_path标记表示last_parent_path来自目录边回溯，不是当前路径或事件时点路径；缺失路径仍交付完整身份、原始名称与父ID。
- USN 与流节取得完整匹配集合，`kSwitchRowsPerWindow` 只限制展示页；执行与下载节分别排序后按 `kHistoryRowsPerWindow` 行分页，真实来源读取、解码与停止损失仍写缺口并反映在对应来源的类型化覆盖。

#### search 的续窗

- 正文固定按文件树、USN、执行、下载、流交付，共用 64 KiB 窗口及既有行数上限；超长行按 UTF-8 分片。
- 首次调用按命名节收集并装配公共展示项，`invocation.page` 只保留完整编码事实、游标及续窗所需结局；文件树用展示项区分导航与事实，USN 不另存仅供计数的身份副本或平行数组。
- 同参数续窗从保存的结果继续，不重新查询实时数据。
- 执行与下载节按时间倒序、同刻按路径、来源升序；执行节再以 `evidence_key` 断开同刻同路径同来源的并列，续窗重写当前节表头；所有节交付完才清除 `has_more`。

#### read

- 仅接受 `path`、`byte_offset`、`byte_count`、`encoding` 四个参数。
- 按字节偏移读取单个范围，单次请求最多读取[数据访问契约](../data/file.md#接口)规定的 1024 字节，不会自动读取下个字节范围；本次范围的长元数据可按相同参数分页展示，续窗复用已读缓冲。
- UTF-8 与 UTF-16LE 严格解码后的 Unicode 字符数均不超过 1024；hex 按原始字节数计限额，不以十六进制展示字符数计量。
- 范围切断字符、UTF-16LE 字节数为奇数或数据不符合指定编码时，将本次已取得的全部原始字节按hex交付，实际 encoding 表达格式回退，解码原因只记系统日志；完整字节已交付时不因此降低状态或生成缺口。
- 直接使用本次缓冲，不重新读取、不补读范围外字节、不用替换字符掩盖原始数据；模型可据此查看原始字节或调整范围重新请求文本。
- UTF-16LE 偏移为奇数仍属于参数错误，为 `failed`。
- 正常读到 EOF 与空文件为 `ok`；不存在与完全读取失败为 `failed`，部分读取失败保留有效内容并为 `limited`。
- 一次读取不承诺文件内容的原子快照。
- **preview**：把路径交给随程序分发的[样本预览程序](../preview.md)，执行与回执遵守[外部处理工具](tools.md#外部处理工具)。

#### signature

- 逐项验证，结果与输入同序，已取得结果按公共字节窗口缓存分页；`Unsigned` 与 `Invalid` 附原因，`Unchecked` 附不可读原因。
- 状态与 reason 已表达的逐文件限制只在行内交付，不在 details 复述；存在验证未完成时整次调用为 limited。
- 只有未能交付任何该文件结果时才保留其 Gap 说明。
- 非空批次没有取得任何文件结果时为failed；Unchecked行仍是可用结果，不与整批未取得混淆。
- 显式空paths为成功空集合。

## 分布与优先级

- 首调用交实际范围，真实未取得来源或筛选依赖在 details 有界说明；正常取得与完整性不再生成状态表。
- 过量判断使用完整展示项（含scope），并先扣除来源续读入口、必要反馈与围栏预算，按真实首窗剩余字节数和事实行数探测；领域概览本身不反向成为触发原因。
- 事实集合需要续窗且存在可比较集合时，按[公共概览契约](tools.md#分布与覆盖)一次交付有界概览，不占事实行数，不分页枚举桶；单文件、单条长原文和小结果直接交事实。
- 完整scope保留公共事实续读，实际所求来源未取得在首窗有界交代一次；不为技术诊断生成续窗。

- 当前文件是显式有序来源窗口，按参数 offset/limit 选取；存在后续来源项时交 next_file_offset，不输出路径排序前缀的目录、扩展名或日期总体分布。
- 目录与索引来源均不为展示来源窗口另行交付总量或固定 unknown 占位，不将截出成员当递归目录总体。
- 执行、下载分别按来源与 confirmed/unresolved 建 cohort，所有路径、时间和扩展名统计都在对应 cohort 内计算；不能仅另加一个 match_state 边际维度却混合其它分母。
- 执行按 prefetch/bam/userassist 的来源记录计数，不相加称执行次数；下载记录按 browser 来源表达。
- 记录缺时间、无可比较路径或名称时保留身份，未知量与已知但未展示的 other 分开。
- 执行完整性来自 collect_execution_history 的 ExecutionSourceCoverage；下载完整性来自 query_browser_downloads 的 complete 输出，profile及数据库枚举、读取、解码任一损失均不声称总体完整。
- 分布只描述已观察量；来源未完整时由实际限制限定解释范围，不另输出 obtained/complete/count_scope 或总体 unknown 字段。
- USN复用 query_usn_changes_batch 单查询的 UsnQueryCoverage，不从 Gap 文本推断日志起点、递归目录身份范围或日志读取完整性。
- USN 过量概览按变化原因位交代受影响文件数及记录数，原因可重叠；路径定位已由正文当前路径、父路径和 historical_parent_path 表达，不重复统计路径来源。
- 当前路径不能解释为历史事件发生地，历史父边不能升级成当前文件事实。
- 跨来源同路径关系只标 `same_literal_path`；不把当前文件、下载和执行记录证明为同一个文件实体。当前来源窗没出现某文件也不证明文件已删除。
- 概览只列能解释范围、比较同类或推动查询的关系，不为填满预算硬列维度。
- 提供至多3个有效后续调用：路径必须收紧原scope，时间使用原绝对边界，无下界时不生成 since；所有原开关和筛选保留；未知路径不能造出定点参数。
- 定点证据核对标 evidence_check，来源offset仅是现场来源续读，不称缩紧检索。

- 树内可比较成员按 run_artifact 最后、修改时间倒序、规范路径升序；子树以其最高优先级成员为比较对象，与直属文件共同排序，递归交付时保留父子关系。
- 历史记录同样将 run_artifact 排后，再按时间倒序和来源身份稳定排序。
- USN链间按链尾时间倒序，链内保留时间正序。
- 排序只使用已有元数据，不额外读取内容或全量验签。

## 输出

| file__read 输出 | 格式 |
|---|---|
| 范围元数据 | 独立围栏，一次 TSV 表头和一行数据 |
| 元数据列序 | `file_size byte_offset next_byte_offset encoding flags`；路径单独作共享上下文 |
| 内容 | 另一个独立围栏 |
| 编码 | 所有字段按公共 TSV 转义 |

- `encoding` 表示正文实际格式；解码失败时为 `hex`。请求字节数和请求编码已在参数中，不重复交付。
- `[byte_offset, next_byte_offset)` 表达实际取得的字节范围，next_byte_offset 可直接用于下一次范围读取；与 file_size 比较即可判断是否到达打开时的文件末尾。展示续窗独立于字节范围。
- hex 每行最多 16 字节，列出绝对十六进制偏移、原始字节与 ASCII 列；显式 hex 与解码失败后的 hex 使用同一格式。
- 不在 ASCII 可打印范围内的字节用 `.` 展示，原值保留在十六进制列。
- 文本保留换行、BOM 与内容原文，不改写其中的 SID。
- `flags` 遵守[自身痕迹](tools.md#自身痕迹)。

Everything 的目录命中保留为目录节点，即使没有命中文件；启用执行／下载历史的附加名称过滤时，目录自身匹配或仍有匹配后代的节点都保留，不用文件计数删除纯目录结果。

- `file__search` 的文件结果用 TSV 表达压缩后的目录关系，表头为 `type depth parent name size created modified attributes flags`。
- type 为 navigation、directory 或 file，分别表示纯导航目录、实际命中的目录、实际命中的文件；导航行不计入命中数，元数据写 -。
- depth 保持压缩展示层级，parent 为可定位的父路径；顶层目录 parent 写 -、name 保留完整路径，其余目录 name 可包含压缩后的多个相对路径段；文件 name 保留原始文件名。
- 每窗重写表头，parent 保证续窗无需依赖前窗的缩进。
- 所有已取得 size/created/modified/attributes/flags 原样保留，属性掩码为十六进制；成员顺序遵守[分布与优先级](#分布与优先级)。

- 工具内每个 USN 展示项只对应一个原始事件，卷／日志／文件身份保留在完整正文，不另存仅用于计数的身份副本。
- USN 每窗表头：`volume_serial journal_id file_id path last_parent_path time usn file_name parent_file_id reason reason_mask is_directory flags`。
- 每个原始事件一行，完整交付已取得去重记录；按卷序列号、日志实例、文件 ID 归链，链内时间／USN 正序。

- 每条记录保留时间、USN、名称、父目录 ID、完整原因掩码、原因名称与目录标记；每行保留链来源身份、当前路径与已知父目录，保证续窗可独立定位；is_directory 使用 true/false，未知路径写 -。
- 无法解析路径时保留已取得名称与来源身份，不把名称伪装成完整路径。
- 配对改名可由同一文件身份的旧／新名称事件核对，不抽样丢弃中间变化。
- 批量查询重叠来源按卷、日志、USN 去重，优先使用路径信息更完整的一份，正文保留同一来源事实。

- 文件清单在工具层建树，目录导航可压缩单子层级，但所有实际命中成员及已取得元数据均按正常窗口交付，不以数量摘要替代成员。
- 实际命中的目录保留元数据，单纯导航祖先不算命中。
- USN 同样保留全部逐次字段，不生成明细归档文件。
- 首轮投影可用独立摘要选择；需要完整信息时使用本工具的路径、来源开关和分页，不以 file__read 读取生成的原始 JSONL。

| 其它节 | TSV 列序 |
|---|---|
| signature | `path state signer flags`；验证原因按需附在 state 后 |
| executions | `time source user name path evidence flags` |
| downloads | `time browser url target_path target_source flags` |
| streams | `path stream size flags` |

- 执行节每行对应一条 Prefetch、BAM 或 UserAssist 来源记录；`evidence` 为预取文件路径或注册表值的完整定位，所属用户经账号显示换名。
- 执行记录没有目标路径或所属用户时对应列写 `-`；BAM 提供的目标路径照实写出。
- 下载节的 `target_path` 是已解析的本地目标路径，未取得时写 `-`；`target_source` 保留数据库中的原始目标文字，不能将无法解析的原值当成本地路径。待确定下载候选使用相同列序。

- 查询范围以共享文字、匹配方式和实际历史半开范围一次交付；不存在历史时间参数时不生成占位时间字段。
- 来源续读入口 next_file_offset 与展示续窗 # has_more 各自表达不同操作，不重复交代 offset/truncated 表。
- 不输出每窗 files/directories/usn_records/usn_files/executions/downloads/streams 等交付计数；事实 limit 仍区分真实成员与导航上下文。

- 文件检索把所属任务的 interrupt/cancel 事件传给目录、历史及 Everything 数据查询；Everything 子进程等待绑定同一事件，停止时结束本次查询子进程并说明未取得范围，不把停止前尚未读取的结果当作确认空集合。
- 分页只交付本次已取得集合，不重新启动来源查询。

- 文件大小和属性未取得时写 -，不补零；未知类型照实交付。
- 历史先按已知路径、名称和时间排除本次范围外记录，再以保留成员的必要依赖决定 unresolved；来源覆盖仅代表身份交付损失，不由局部时间或解析失败降低。
- 当前文件及选中附加来源的类型化完整性决定显式状态，Gap 只表达该请求仍受影响的范围。
- 可证明局限单卷的绝对路径查询下推卷范围，任意 Everything 表达式不猜卷。

USN 无下界时，完整性由日志读取与目录身份闭包决定；显式下界还要求 earliest_available 覆盖该时刻。无下界不要求空日志提供最早时间，也不承诺恢复来源已不再保留的旧记录。

选中 USN 事件时间未知时保留该事件并限定本次时间范围结论，不因此把无关身份的整个卷范围降级。

## 实现要点

- **来源归并**：Prefetch 自身路径写 `evidence_key`，不当作执行目标；BAM 值名提供目标路径，UserAssist 无路径时不推断。各来源及逐次记录保持独立，见接口。

- 执行历史保留已知来源证据身份及局部缺席的路径、时间；ExecutionSourceCoverage.complete 仅表达真实来源身份枚举／整记录交付，不由可选时间或路径解析失败决定。
- 调用方先按已知事实缩小范围，再判断所选记录的未知属性是否妨碍当前条件；加工不合并全部底层辅助 Gap。
- 来源身份丢失无法排除与当前范围相关时仍保留该源限制。

collect_execution_history 的 complete 表达各请求来源身份取得／交付的合取，在入口初始化，不从 Gap 是否为空推断；局部属性未知不删已知对象。

执行痕迹采集把 stop 原样传给 Prefetch 和注册表来源，已停止时不继续启动后续来源。集合按调用现场重新取得，不建立跨调用历史缓存；各来源与逐次证据保持独立，完整查询不按痕迹条数截断。

## 示例

- 以下均为合成数据。
- `file__read` 参数为 `{"path":"C:\\Evidence\\a.txt","byte_offset":0,"byte_count":3,"encoding":"utf-8"}`，假定文件恰为三个 ASCII 字节 `abc`，完整回执如下。
- 外层四反引号来自公共展示分页，内层分别围住范围元数据与原文：

`````text
# status: ok
````text
```text
C:\\Evidence\\a.txt
file_size	byte_offset	next_byte_offset	encoding	flags
3	0	3	utf-8	-
```
```text
abc
```
````
`````

`file__search` 参数 `{"query":"C:\\Evidence\\","include_executions":true,"include_streams":true}` 的文件树正文片段如下，省略范围、附加来源及外层围栏：

```text
type	depth	parent	name	size	created	modified	attributes	flags
navigation	0	-	C:\\Evidence\\	-	-	-	-	-
file	1	C:\\Evidence	b.dll	184320	2026-11-23T09:13:58	2026-11-23T09:13:58	0x20	-
```

执行历史按记录自身的目标路径匹配，不依赖当前文件树；历史记录出现某路径而当前来源窗口未出现它，不能单凭这两项断言文件已删除。`next_byte_offset` 用于请求下一个字节范围，`# has_more` 用于继续展示同一次已读范围，二者独立。

## 范围之外

- 不做内容搜索与全文检索，不在 harness 内计算哈希、解压、写入或删除文件；不递归遍历未指定深度的大目录；不解析文件内容，PE 内容摘要由独立预览程序负责，结构化来源（USN 记录、预取、浏览器数据库、事件）由数据访问模块按各自格式解析。
- 文件 ID 不作为工具参数：它只在 USN 结果内部用于把同一文件的变化串成一条链，单独一个 ID 无法定位对象。
