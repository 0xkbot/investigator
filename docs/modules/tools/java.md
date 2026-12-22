# Java 诊断工具

## 职责

处置任务按任务提示通过 script__run 实施处置改动（含 JVM 状态变更）；JAVA_Jattch 在该阶段用于调查、采集和复核。工具本身仍按本页契约直接执行，不新增审批机制。

通过随包的原生 jattach 客户端向本机 HotSpot JVM 发送 Attach 命令，交付目标身份、执行结局及原始输出。Java 线程栈、属性、类信息等诊断事实供 agent 定位类、方法与异常行为；`load`、`setflag` 等命令可改变目标状态。

- 拥有模型工具名 **`JAVA_Jattch`**，大小写与拼写固定，不另设别名。
- 声明与实现在 `src/tools/java.h`、`src/tools/java.cpp`。
- 读者是 [agent](../agent.md#react-调度)；依赖[工具公共契约](tools.md)、[子进程执行](../runtime/exec.md)与[存储](../store.md)。
- 命令由目标 JVM 执行。

## 接口

```json
{
  "name": "JAVA_Jattch",
  "description": "Send an Attach command to a local HotSpot JVM through the bundled native jattach client. Retrieve Java thread stacks, JVM properties and other diagnostics supported by the target. Commands can also change JVM state or load agents. No installed JDK tools are required.",
  "parameters_schema": {
    "type": "object",
    "properties": {
      "pid": {
        "type": "integer",
        "description": "PID of one running JVM. Obtain it from process__query. Must be positive and fit a signed 32-bit integer; process names and PID 0 are not accepted."
      },
      "command": {
        "type": "string",
        "enum": [
          "jcmd",
          "threaddump",
          "properties",
          "agentProperties",
          "datadump",
          "dumpheap",
          "inspectheap",
          "setflag",
          "printflag",
          "load"
        ],
        "description": "Top-level jattach command, not the diagnostic command inside jcmd. Use jcmd with args=[\"help\"] to discover diagnostics supported by the target JVM. load and setflag change the target; other operations can also affect it."
      },
      "args": {
        "type": "array",
        "items": {
          "type": "string"
        },
        "default": [],
        "description": "Arguments following the top-level command. For jcmd, provide exactly one nonempty single-line diagnostic command, such as [\"Thread.print -l\"], retaining any quotes required by the JVM command parser. Other commands accept at most three argument strings. Each argument must fit 1023 UTF-8 bytes, encode losslessly in the Windows native code page within 1023 bytes, and contain no NUL. Commands that write files in the target JVM must use absolute output paths; prefer this run's artifacts or dumps directory."
      },
      "timeout_seconds": {
        "type": "integer",
        "default": 60,
        "description": "Positive client execution time limit in seconds. Ending the client does not confirm that an operation already submitted to the target JVM has stopped or rolled back."
      }
    },
    "required": [
      "pid",
      "command"
    ],
    "additionalProperties": false
  }
}
```

```cpp
// 每次调用执行一次命令，不分页，不复用上次结果；停止事件借用所属任务。
// 所有已启动调用均保留 stdout/stderr 产物，包括非零退出、超时与被停止的调用。
ToolExecution run_java_jattach(ToolInvocation& invocation);
extern const Tool java_jattach_tool;
```

- 一级命令集合由随包客户端确定，`jcmd` 内部诊断名与选项交目标 JVM 判断。
- 基础参数检查归[公共入口](tools.md#接口)；schema 描述的范围、数量、NUL、单行（禁止 CR/LF）、编码和长度限制由 handler 检查，失败给字段级 `invalid arguments`，不启动客户端或截断参数。
- 其它参数原样保留，不改写路径、引号、账号标记或环境变量。

## 实现要点

### 随包组件与兼容范围

- 源码来源与固定提交归 [第三方组件来源](../../../redist/SOURCES.md#java-诊断组件)。本地适配保留上游源码中的许可注释与修改说明，不在目标主机下载组件，也不依赖现场的 `jcmd.exe` 或额外 Java 运行时。
- 固定客户端路径为程序目录下的 `redist/java/jattach-x64.exe`、`redist/java/jattach-x86.exe`。
- 两份均由同一份 `third_party/jattach/src/windows/jattach.c` 独立构建，各自为单文件程序，使用 `/O2 /MT`，不依赖额外 VC 运行库。
- 目标 JVM 已有的运行时仍是执行命令的前提。
- 两种架构分别构建，不能让主程序的 x64 构建隐含代替 x86 产物。保留上游对远程调用 stub 的编译要求，不套用主程序的 C++、Unicode、运行时检查或跨函数优化选项。Windows 主机侧必须交付与目标 JVM 相同位数的客户端。
- 在本机 Windows x64 主机上支持 x64 与 x86 HotSpot JVM，包括基于 HotSpot 的 OpenJDK 发行版。
- OpenJ9、GraalVM Native Image、ARM64 JVM 和其它协议不列为支持范围。
- 具体诊断命令以目标的 `help` 为准；当前线程快照不能补回未记录的历史调用链，平台线程栈也不等于全部虚拟线程栈。
- 执行时打开目标进程，读取机器类型，并在本次调用中持有句柄以固定进程身份；创建时间尽力取得，仅作回执元数据，缺席写 - 且不阻断 Attach。
- 目标不可访问、已经退出或机器类型不支持时交付 `failed`；位数选择取现场进程信息，不从进程名、安装路径或旧快照猜测。
- 非 JVM、禁用 Attach、缺少所需导出等失败以客户端实际结果交付，不推断为没有异常。
- 所选客户端缺失或无法启动时本调用 `failed`，交代具体分发缺失或启动错误；其它工具不受影响。不自动切换架构或重试。

### 客户端本地适配

- Windows 参数入口使用宽字符，再按 Windows 原生代码页无损转换为 Attach 参数，遵从 [OpenJDK Windows Attach 的平台字符转换](https://github.com/openjdk/jdk17u/blob/master/src/jdk.attach/windows/native/libattach/VirtualMachineImpl.c)。
- UTF-8 用于模型输入和输入字节数校验，传输编码使用 `GetACP()`；代码页为 UTF-8 时使用严格 UTF-8 转换，其它代码页禁用最佳匹配并检查默认字符替换。
- 无法无损表示时在接触目标之前失败，不能把字符替换成问号，也不能强制改成 UTF-8 后让目标按本地代码页误读。
- 每个 Attach 参数使用带终止符的 1024 字节缓冲。handler 与客户端均在各自输入边界检查输入 UTF-8 字节数及实际传输字节数不超过 1023；客户端拒绝后不注入远程线程。
- 命名管道名包含本次客户端 PID，避免多个 agent 同时启动不同客户端时只依赖毫秒计时产生重名。一进程只执行一次 Attach 调用，不引入常驻服务或跨调用连接。
- 保留客户端读取 JVM 响应码并将其作为退出码的行为，以及原始诊断输出。Attach 传输成功不代表类或进程安全；部分操作还会在正文中交付进一步的执行结果，不能只凭退出码断言副作用已经完成。

### 执行、停止与产物

客户端执行阶段（调用内控制位置，不新增跨调用状态）：

| 当前阶段 | 事件／条件 | 动作 | 下一阶段／结局 |
|---|---|---|---|
| 准备 | 选定目标位数 | 固定随包程序；PID、一级命令、各参数独立 quote_windows_argument | 创建产物 |
| 创建产物 | CREATE_NEW 重名 | 另取运行内序号，不覆盖 | 重试创建 |
| 创建产物 | 成功 | stdout/stderr 直接落盘，交 start_harness_child | 启动 |
| 启动 | CreateProcessW 成功 | 关闭调用方输出句柄，wait_harness_child 借用任务停止事件 | 等待 |
| 启动 | 失败 | 保留已创建文件并说明未执行 | not_started |
| 等待 | 正常结束 | 保存实际退出码与已取得输出 | exited |
| 等待 | 超时 | 执行层结束客户端及子进程；不结束目标 JVM | timed_out，目标操作未确认 |
| 等待 | 打断／取消 | 同上 | interrupted，目标操作未确认 |
| 任意返回 | 调用结束 | RAII 释放目标进程／输出句柄及执行层对象 | 产物保留 |

| 项目 | 契约 |
|---|---|
| 创建方式 | CreateProcessW；不经 cmd／PowerShell，不从参数接受可执行文件路径 |
| 文件名 | `artifacts/java_<task_id>_<n>.out`、`.err`，当前工作目录下 CREATE_NEW |
| 输出内存 | 直接写文件，不先无限累积 |
| 目标侧线程／入队命令 | 客户端停止后可能继续；不声称撤销、回滚、停止或清理完成 |
| 目标产物／状态 | load、堆转储、JFR 等按实际命令语义；stdout 保存不证明 JVM 目标文件已生成 |
| 目标相对路径 | 由 JVM 环境解释；写文件命令要求明确绝对路径，工具不解析／重写任意文件名 |
| 回执总预算 | 两路预览、元数据、围栏合计 ≤ 公共 64 KiB，按实际元数据分配余量 |
| 全文 | 原始字节保留，不截短；前缀经[公共产物读取](tools.md#接口)按 UTF-8 边界取合法文本 |
| 来源编码 | 可能随 JVM 命令变化；to_valid_utf8 仅合法化预览，原始编码须查产物 |
| 文件损失 | 按[公共缺口契约](../common.md#查询结果)交付实际损失 |

### 回执与结果判定

所有已启动调用保留下列元数据和两路输出预览；完整产物通过 `file__read` 读取。输出按[公共原文边界](tools.md#回执装配)封装，不改写账号与路径。

- 目标与执行属性使用单对象 `field value` TSV，字段为 `pid`、`process_created_at`、`started_at`、`ended_at`、`exit_code`；缺席值写 `-`。客户端缺失、超时、打断或结局未知由执行反馈交代。
- 时间字段使用受调查电脑本地时间；`started_at` 和 `ended_at` 表示本次客户端执行调用的边界，不伪称目标中某个方法的执行时间。
- 参数由既有调用记录保存；回执不重复参数或客户端选择。两路输出合用一张 `stream path preview_bytes total_bytes` TSV，各自的路径和长度只在此表交付一次，原始预览在对应流名下单独围栏；预览只含前缀时在 preview_bytes 后注明 prefix。
- 预览截短不算采集缺失。

| 情形 | ToolStatus | 交付位置与含义 |
|---|---|---|
| 参数无效、目标身份或架构无法确认、客户端缺失、启动失败 | `Failed` | `details` 交代未执行及实际原因；不能声称目标没有异常 |
| 正常退出且退出码为 0，输出读取完整 | `Ok` | `content` 交付元数据、输出路径与预览；stderr 非空也保留，不据此单独判定命令失败 |
| 已退出但退出码未取得 | `Limited` | 保留元数据、路径和输出；执行结局未知 |
| 正常退出且退出码非 0 | `Failed` | 元数据、两路输出路径和错误预览全部放进 `details`；保留 stdout 中的错误原因 |
| 已启动后超时、打断或取消 | `Limited` | `content` 保留此前已写出的输出和元数据；`details` 说明客户端被结束及目标操作结果未确认；退出码缺席 |
| 客户端正常退出但输出归档或读取不完整 | `Limited`；若退出码非 0 则仍为 `Failed` | 保留实际取得部分，说明缺失范围；不能把预览或文件字节数伪称完整 |

[agent 的失败回执](../agent.md#回执与展示)只交付 `details`，所以 `Failed` 的元数据和预览不能只放在 `content`。创建输出文件后的启动失败同样交代已留下的文件。非零退出的原文只作诊断。

`has_more` 始终为 false，不建立分页游标；同样参数再次调用就是再次执行，不能为获取后续输出而重新提交命令。工具回执不重排或过滤 JVM 原文，不将线程数或采样次数解释成方法调用次数，不把重复请求合成一次操作。

### 自身痕迹与记录

- 客户端经执行层登记为 harness 子进程；目标身份、实际参数与调用时间供 agent 关联本次操作痕迹。
- Windows Attach 会在目标中临时分配内存并创建远程线程；这些是本次操作可能产生的痕迹。回执对每次已启动调用固定说明这一事实，包括失败或超时的调用，不把整个目标 JVM、所有可执行内存或同一时间窗的其它行为静默排除。
- 客户端在正常路径结束自己的远程调用并释放相应资源；客户端被强制结束时不保证目标内临时线程或分配已经清理，不从另一轮调用中盲目清理未知对象。
- 调用参数与回执随既有模型交互记录归档，stdout/stderr 文件属于本次运行产物。程序不自动卸载 agent、还原 flag、停止 JFR 或删除目标命令产生的文件，这些状态按后续明确操作处理。

### 接入与验收

工具在公共注册表出现一次，所有任务使用同一份参数声明与执行入口；不新增首轮 Java 全机扫描。终端由 agent 的动作标题映射显示“Java 诊断”并附 PID 与一级命令，不在标题里展开主机输出。发行构建同时交付两种架构的客户端；主程序的工具实现编入现有构建。

- 验收使用会话临时产物，在 Win10/Win11 真实 JVM 上覆盖不同 JDK 代际、至少一个 x86 JVM、只有运行时而没有 JDK 工具的环境，以及错误 PID、非 JVM、Attach 不可用、命令不支持、中文和带空格路径、参数边界、并发调用、大输出、非零响应、超时与取消。
- 检查 JVM 实际收到的参数、返回正文、退出码、完整产物及失败 `details`，并验证停止客户端没有结束目标 JVM；验收证据与临时产物遵守 [CLAUDE.md](../../../CLAUDE.md#验收与交付)。

## 示例

取得线程及锁：

```json
{"pid":1234,"command":"jcmd","args":["Thread.print -l"],"timeout_seconds":60}
```

以下为合成数据，该调用正常退出时的元数据及输出表片段如下；省略两路预览和固定 Attach 痕迹说明。该工具不使用查询分页，取得后续输出应读取产物，不能重复执行命令来“续读”：

```text
field	value
pid	1234
process_created_at	2026-11-27T08:00:00.0000000
started_at	2026-11-27T09:30:00.0000000
ended_at	2026-11-27T09:30:01.0000000
exit_code	0

stream	path	preview_bytes	total_bytes
stdout	artifacts/java_2_1.out	2048	2048
stderr	artifacts/java_2_1.err	0	0
```

stdout 可能包含 `Connected to remote process`、`JVM response code = ...` 与实际线程栈；不假设第一行就是 Java 线程，不删除这些客户端输出以伪装成另一种来源。

## 模块状态

| 资源／状态 | 所有者／写者 | 读者／作用 | 生命周期 |
|---|---|---|---|
| 原子递增产物序号 | 各任务调用线程 | 避免 CREATE_NEW 文件重名 | 运行结束销毁 |
| 目标进程句柄 | 单次调用 | 固定目标身份、读取机器类型 | RAII 释放 |
| 输出句柄／执行层子进程对象 | 单次调用 | 重定向与等待 | RAII；启动后关闭调用方输出句柄 |
| 任务停止事件 | 所属任务 | 调用借用 | 至客户端等待结束 |

无 JVM 会话池、跨调用结果缓存、自动重试队列或首轮快照状态。

## 范围之外

- 不枚举 Java 进程（使用 `process__query`），不连接其它主机，不部署 Java 运行时，不提供 Arthas 的方法增强与动态调用链跟踪，不解析 `.hprof`、`.jfr` 或 Java 字节码，不还原未记录的历史调用链。
- Java 方法栈由 JVM 输出，本工具不将原文另行解析、合并或作为异常结论；特定格式的后续加工由取得线索后的调查决定。
