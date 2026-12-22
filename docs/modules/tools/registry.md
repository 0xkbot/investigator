# 注册表工具

## 职责

按模型发起的查询交付注册表事实：浏览键树、读取值、按名称搜索子树。读取归[注册表](../data/registry.md)。

声明与实现在 `src/tools/registry.h`、`src/tools/registry.cpp`。读者是[agent](../agent.md#react-调度)。

## 工具

```json
{
  "name": "registry__query",
  "description": "Read a registry key with its last-write time, values and subkeys up to a depth, or read a single value by name.",
  "parameters_schema": {
    "type": "object",
    "properties": {
      "path": {
        "type": "string",
        "description": "Key path such as HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run."
      },
      "name": {
        "type": "string",
        "description": "Value name to read alone; empty string for the default value. When omitted, all values of the key are returned."
      },
      "depth": {
        "type": "integer",
        "description": "Levels of subkeys to include; 0 means values only; defaults to 1, up to 4. Ignored when name is given."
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
  "name": "registry__search",
  "description": "Search key names and value names under a root by substring.",
  "parameters_schema": {
    "type": "object",
    "properties": {
      "root": {
        "type": "string",
        "description": "Key path to search under, such as HKLM\\SOFTWARE."
      },
      "text": {
        "type": "string",
        "description": "Case-insensitive substring to match against key and value names."
      },
      "limit": {
        "type": "integer",
        "description": "Hits per display window; defaults to 200, up to 2000."
      }
    },
    "required": [
      "root",
      "text"
    ],
    "additionalProperties": false
  }
}
```

```cpp
inline constexpr std::size_t kRegistryRowsPerWindow = 200; // query 的键块额度；search 使用请求的命中项额度

ToolExecution query_registry(ToolInvocation& invocation);
ToolExecution search_registry(ToolInvocation& invocation);
```

## 查询组织

| 模式 | 读取范围 | 交付顺序／限制 |
|---|---|---|
| query，name 缺席 | 该键全部值；depth 默认 1、上限 4，0 只读值 | 当前键上下文 → 名称升序值成员 → 递归子键 |
| query，name 给定 | 仅该值，忽略 depth | 键路径上下文与一行值成员；不枚举子键 |
| search | root 下完整子树的键名／值名 | 完整名称命中优先于子串、键优先于值、路径／名称稳定打平；不读值内容 |

```text
query_tree(key, remaining_depth):
    交付 key 身份与最后写入时间（未知为 -）
    交付全部值，按名称升序
    if remaining_depth > 0:
        枚举直接子键名
        for 子键: query_tree(子键, remaining_depth - 1)
    else:
        不请求子键枚举权限、不读取下一层身份
```

| 值格式 | 交付 |
|---|---|
| text 有值 | 完整文本，format=text |
| REG_DWORD／REG_QWORD | 十进制及括号十六进制，format=number |
| 其它未解码值 | 已取得全部原始十六进制，format=hex，total_bytes 保留原长度 |
| 完整字节的文本解码回退 | 不算采集失败；定点 path/name 后正常分片续读 |
| 已确认不存在 | 明确写不存在 |
| 读取失败 | failed，不写不存在 |

- 树保留完整键路径及中间键身份，不因单子键删除节点；路径已表达层级，不另重复 depth 列。键上下文给最后写入时间。
- 分支概览分别按键、值计数；小结果直接交付事实，不为统计采集总量或输出完整性状态表。
- search.limit 为每窗命中项数，默认 200、上限 2000，不截断匹配集合。
- 首窗范围／覆盖及过量概览见下文；来源未穷尽时仅 observed，整体命中数未知。
- 用户 hive 输入输出遵守[账号显示](overview.md#账号显示)。
- 固定 64 位注册表视图；32 位重定向来源用显式 `HKLM\SOFTWARE\WOW6432Node\…`，不增加视图参数。

## 输出

- 查询递归和名称搜索透传任务停止事件，停止后保留已读事实与未读范围；查询和搜索缓存本次已选结果，query 每窗至多 kRegistryRowsPerWindow 个键块（各含该键全部值）、search 每窗至多 limit 个名称命中，均受公共 64 KiB 字节额度；完整文本和二进制按 UTF-8 分片，不静默截短。
- 相同参数续读已采结果，分页不改变 status。

- 树查询首窗用短句说明生效的子键展开深度，包含省略参数时的默认值。深度为 0 表示未请求子键展开，不等于根下没有子键；不另维护根子键数量。
- depth=0 及递归最后一层均不请求子键枚举权限、不读取下一层身份；单值模式不枚举子键。
- 每个键的完整路径、最后写入时间及全部值表组成一个逻辑事实项；键没有值时仍交付键身份。完整路径属于项正文，超长路径与值沿公共 UTF-8 分片协议续读，先拼接再解释；分页上下文不承载可能超长的主机身份。单值模式同样将键路径、表头和值置于同一正文项。
- 值成员表为 `name type value format total_bytes flags`，同一键内只显示一次表头；默认值名显示 `(Default)`。不再给键和值强行套同一宽表及不适用占位列。
- type 仍用 REG_* 名称；原始十六进制保持每 32 字节换行，作为 value 单元格按公共 TSV 规则转义一次。format 保留文本解码回退的识别，total_bytes 保留原长度。
- flags 保留 run_artifact；显示分片通过公共片段协议说明，不把已取得的二进制截断。不额外交本窗计数。
- 搜索结果仍为 path、kind、name 三列，不将键路径和值名拼成一个身份。

## 查询概览与下钻

- 单值查询先交 path/name 和完整值；一个长值的分片不构成需要分布的集合。
- 小树或少量名称命中直接交事实。
- 只有正常事实分页需要续窗且有可比较集合时，才生成[公共有界概览](tools.md#分布与覆盖)，在首窗一次性交付、不占事实 limit。
- 首窗始终能判断 root/path、原 text/name、实际 depth、采集完整性和计数单位；实际值或子树范围未取得在首窗有界说明，技术诊断不生成续窗；辅助时间未知只由字段表达。

- 名称搜索只为有多个成员的首级分支生成分布，供模型收紧 root；没有分支选择性时简述即可，不生成 key/value/exact 命中边际频数或单例统计表。
- 可聚合分支用 row_kind、branch、hits 三列 TSV，单位由标题说明为名称命中；命中根键自身时以独立 row_kind 表达，不能用可能与真实名称碰撞的伪分支名。
- 已知分支按频数头、尾交替选取并去重，名称稳定打平；未展示组及成员数量合成一句必要范围说明，预算未展示与未取得范围分别表达。
- 每个命中身份仅归属一个分支，未展开成员量可与已展示成员数相加得到已取得集合；采集不完整时仍不代表源树整体。

- 树查询只在多分支确能压缩成员时列分支范围的 keys_observed、values_observed 和已读范围覆盖，计数包含已取得的键/值事实，不把根的直接子键名数量当递归键数。
- 分支最后写入时间只能定位键的写入观察，不解释为值内容的修改时间。
- 没有能推动定位的差异时保留范围，直接进入完整事实，不为数量过多强加统计。

- 可执行后续调用用 intent、tool、arguments 三列 TSV，arguments 为完整 JSON，最多三条。
- select_subset 对 search 保留原 text，并将 root 收紧到确实位于原根内的具体分支；evidence_check 对已显示键/值调用 registry__query，不能声称该核对重放了全部名称命中。
- 没有额外线索的 GUID 单例不强行给“异常分支”建议；本工具搜索名称的能力不扩成值内容搜索。
- 改变参数重新读取现场，不能把新查询的结果当原游标集合。

结果状态由本次所求键、值和深度内身份的实际完整性决定，附带写入时间未知不改变状态；Gap 仅说明必要范围，不作为状态依据。

## 示例

以下为合成数据。`registry__query` 参数为 `{"path":"HKLM\\SOFTWARE\\Example","name":"Start"}`，已完整取得一个 DWORD 时的完整回执；单值模式没有子键展开范围表：

````text
# status: ok
```text
HKLM\\SOFTWARE\\Example
name	type	value	format	total_bytes	flags
Start	REG_DWORD	2 (0x2)	number	4	-
```
````

省略 name、使用 `depth=0` 时，树查询正文的范围片段如下；它表示没有请求展开子键，并不表示根下没有子键：

```text
Subkey expansion depth: 0.
```

查询确认该值不存在时，完整回执为下列形状；读取失败则为 `failed`，不能输出“不存在”：

```text
# status: ok
value does not exist
```

## 范围之外

不写入、删除、重命名键与值；不展开 `REG_EXPAND_SZ` 中的变量；不搜索值数据内容；不解析 hive 文件。
