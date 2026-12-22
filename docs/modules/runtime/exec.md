# 子进程执行与 harness 作业

## 职责

| 项目 | 归属 |
|---|---|
| 实现 | `src/runtime/exec.h`、`src/runtime/exec.cpp` |
| 本模块 | 用提升令牌启动、等待、结束子进程；harness 作业及自身进程判定 |
| 调用方 | [startup](startup.md)、[script](../tools/script.md)、[Everything](../data/file.md)、[外部处理](../tools/tools.md#外部处理工具)、[Java](../tools/java.md) |
| 依赖 | [common](../common.md) 的句柄、时间类型 |

## 接口

### 作业与自身进程

```cpp
// 建立 harness 作业对象，启动时最先调用。作业只设 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE，
// 本进程退出时作业内进程随之结束。失败打印原因并返回 false，启动结束。
bool create_harness_job();

// 当前进程、仍存活登记子进程或作业成员；created_at 给定时同时核对身份，避免 PID 复用。
// 不能确认成员身份时返回 false，不把访问失败猜成自身。无新状态。
bool is_harness_process(std::uint32_t pid, std::optional<UtcTime> created_at = {});
```

### 启动与等待

```cpp
// 停止事件供子进程等待及来源采集循环检查。句柄借用，不关闭；
// 调用方须保证它们在子进程存续期间有效。两项皆空时该进程不可中断。
struct StopEvents {
    HANDLE interrupt = nullptr;
    HANDLE cancel = nullptr;
    bool requested() const; // 任一非空事件置位；无等待、不持有或关闭句柄。
};

struct HarnessChild {
    UniqueHandle process;     // 子进程句柄，所有权归调用方，析构时关闭
    UniqueHandle nested_job;  // 嵌套作业，设了 KILL_ON_JOB_CLOSE：关闭它的最后一个句柄即结束作业内全部进程
    StopEvents stop;          // 本次启动绑定的停止事件
};

// 子进程继承工作目录与提升令牌，登记为 harness 进程，只继承本次传入的输出句柄。
// 输出句柄为 nullptr 时接空设备；调用方返回后关闭自己的句柄。任一步失败时结束已创建的进程，data 缺席。
Result<HarnessChild> start_harness_child(std::wstring command_line, HANDLE stdout_handle, HANDLE stderr_handle, StopEvents stop = {});

enum class HarnessChildEnd {
    Exited,      // 时限内退出
    TimedOut,    // 到时限未退出，进程树已结束
    Interrupted  // 停止事件先到，进程树已结束
};

struct HarnessChildWait {
    HarnessChildEnd end;
    std::optional<DWORD> exit_code; // 仅 Exited 有值
};

// 停止事件取自 child.stop：任一置位即结束进程树并返回 Interrupted，两项皆空时不可中断。
// timeout_seconds 缺席时不设时限。返回前结束嵌套作业中残留的进程，保证调用方返回后没有孤儿进程。
HarnessChildWait wait_harness_child(const HarnessChild& child, std::optional<std::uint32_t> timeout_seconds);

struct HarnessChildRun {
    HarnessChildEnd end;
    std::optional<DWORD> exit_code; // 仅 Exited 有值；进程树由本次运行结束时缺席，不伪造退出码
    std::string stdout_bytes;       // 原始字节，不做编码转换；三种结局都保留结束前已读到的字节
    std::string stderr_bytes;
};

// 启动、读取管道、等待一次完成，输出留在内存。启动或读取失败时 data 缺席。
// 外部处理工具用本函数；双流预览与原文保存由调用方按工具公共契约处理。
// 脚本工具用 start_harness_child 把输出直接写入工作目录，再用 wait_harness_child 等待。
// 需要让子进程把输出直接写进文件、不在内存留副本的调用方改用 start_harness_child，
// 把 stdout_handle 与 stderr_handle 指向自己打开的文件。
// 停止事件随子进程绑定，语义同 start_harness_child 与 wait_harness_child。
Result<HarnessChildRun> run_harness_child(std::wstring command_line, std::optional<std::uint32_t> timeout_seconds, StopEvents stop = {});
```

## 实现要点

### 子进程生命周期

控制位置由函数调用与句柄存续表示，不增加持久状态。

| 当前控制位置 | 事件 / 守卫 | 动作 | 下一控制位置 |
|---|---|---|---|
| 未创建 | 启动请求 | `CreateProcessW` 挂起创建 | 已创建、未运行 |
| 已创建、未运行 | 加入嵌套作业成功 | 登记自身身份；`ResumeThread` | 运行 |
| 启动任一步 | 失败 | 结束已创建进程，释放本次资源 | 返回 data 缺席 |
| 运行 | 进程退出 | 保存退出码，结束残留后代 | Exited |
| 运行 | 时限先到 | `TerminateJobObject`，不伪造退出码 | TimedOut |
| 运行 | interrupt 或 cancel 先到 | `TerminateJobObject`，不伪造退出码 | Interrupted |
| 任一结束结局 | 两路管道已关闭、读线程均退出 | join 读线程，交付已读字节 | 返回 |
| 任一持有位置 | 最后一个嵌套作业句柄关闭 | 结束该作业内全部进程 | 释放 |

```text
run_harness_child:
    start_harness_child
    并行：stdout 读线程 || stderr 读线程 || 调用线程等待进程/停止/超时
    等待结局 → 结束嵌套作业内残留进程 → 管道关闭 → join 两个读线程
    交付 end、可选退出码、两路已读字节
```

禁止先同步读完管道再等待进程：后代持有写端时会阻塞超时与打断。

### 创建与继承

| 项目 | 约束 |
|---|---|
| 创建标志 | `CREATE_SUSPENDED \| CREATE_NO_WINDOW \| EXTENDED_STARTUPINFO_PRESENT` |
| 句柄继承 | `bInheritHandles=TRUE`；`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 只含本次标准输入和输出副本 |
| 列表生命周期 | 列表内句柄可继承；`lpValue` 存活至 `DeleteProcThreadAttributeList` |
| 作业 | 外层与嵌套作业只设 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`；Windows 8+ 支持多作业 |
| 命令行 | 原样交给 `CreateProcessW`；PowerShell 由调用方显式给出，不额外套 `cmd.exe` |
| 输出去向 | 内存输出用 run；文件输出用 start + wait，避免保留副本 |

### 所有权与并发

| 对象 | 所有者 / 同步 | 结束条件 |
|---|---|---|
| 外层 harness 作业 | 进程；启动时建立 | 本进程退出，结束成员 |
| `HarnessChild.process` / `nested_job` | 调用方 RAII | 关闭句柄；嵌套作业最后句柄关闭即结束树 |
| `StopEvents` | 借用；不关闭、不保存额外执行状态 | 调用方保证子进程存续期间有效 |
| 传入输出句柄 | 调用方；仅子进程取得副本 | start 返回后调用方关闭自己的句柄 |
| 自身登记表 | `processes_mutex` | 查询时清除退出项 |
| 登记身份句柄 | 复制 `SYNCHRONIZE \| PROCESS_QUERY_LIMITED_INFORMATION` | 存活期间持有，防 PID 复用 |

### 结束边界

| 条件 | 后续操作 |
|---|---|
| 采集停止或失败 | 结束本次执行；不恢复、补采或重试 |
| 保留部分事实 | 用 Gap 或领域结果说明未完成范围；未使用数据直接丢弃 |
| 子进程树结束 | 仅保证本次作业内进程结束 |
| 客户端已向既有目标提交操作 | 不取消、不回滚目标内操作；[Java](../tools/java.md#执行停止与产物) 定义目标内线程结局 |
| 任务终止与消息等待 | 沿用 agent 状态机 |

## 模块状态

```cpp
struct HarnessProcess {
    std::uint32_t pid;
    UtcTime created_at;   // 进程创建时间，与 PID 一起认定一个进程
};

struct HarnessProcessEntry {
    UniqueHandle handle;    // SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION；保留到运行结束，使 PID 不被系统复用
    HarnessProcess process; // pid 与创建时间
};

struct ExecState {
    HANDLE job = nullptr;                        // create_harness_job 写；进程枚举读；不主动关闭
    std::mutex processes_mutex;                  // 保护 processes
    std::vector<HarnessProcessEntry> processes;  // 启动子进程时追加；退出后在查询时移除
};
```

进程内唯一，静态初始化不执行系统操作；没有清理步骤，作业随进程句柄关闭而结束其成员。

## 范围之外

不做脚本内容的生成与语法检查（归[脚本工具](../tools/script.md)），不做输出解码与编码转换，不做进程树以外的调度、重试或并发上限。
