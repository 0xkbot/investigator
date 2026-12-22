# 存储

## 职责

| 项目 | 归属 |
|---|---|
| 实现 | `src/store.h`、`src/store.cpp` |
| 本模块 | 工作目录、任务 JSONL 外层结构与文件写入、系统日志 |
| 业务字段 | event 与 data 由构造记录的模块定义，本模块不解释 |
| 调用方 / 依赖 | 全部模块；[common 时间](common.md#时间) |

## 接口

### 工作目录

```text
确认配置与交互终端 → results/<主机本地年-月-日-时-分钟>/
  → 切换进程当前目录，打印绝对路径 → 启动采集及工作线程
```

产物均相对本次目录写入；脚本与子进程继承该目录。例如 `results/2026-11-26-09-15/`。

```
logs/system.log             本次运行的系统日志
logs/tasks/task_<id>.jsonl  单个任务的过程记录
logs/tasks.json             任务图快照
scripts/                    脚本工具写入的 .ps1 与输出
dumps/                      进程内存转储
evtx/                       启动时导出的通道副本
artifacts/                  其它采集产物
```

程序不清理旧产物。

本次运行目录由启动入口调用以下接口创建；内部子目录由首次写入时创建。

```cpp
// 在启动时的当前目录下创建 results/<本地年-月-日-时-分钟>/，并切换进程当前目录。
// 仅在启动主线程调用一次，早于采集、日志写入和工作线程启动；之后不再切换当前目录。
// 成功打印归档目录的绝对路径并返回 true；失败向标准错误打印原因并返回 false，启动入口结束运行。
bool prepare_run_directory();
```

### 任务记录

```cpp
// 追加一行到 logs/tasks/task_<task_id>.jsonl：本函数只加 time、event、data 外壳与换行，
// data 由调用方构造并序列化为 JSON 对象。可在任意线程调用，内部串行化，保证一行完整写入。
// 写入失败在内部写一条系统日志，不改变调用方流程，不重试。
void append_task_record(TaskId task_id, std::string_view event, const nlohmann::json& data);

// 覆盖写一份归档：先写同目录临时文件，再原子替换；用于任务图快照等整体重写的文件。
// 允许 JSON 数组等任意文档；不取 write_mutex，可在任意线程调用，同一路径的并发写入由调用方串行化
// （任务图由 agent 的 task_graph_mutex 保证）。成功返回 true；失败返回 false 并在内部写一条系统日志。
// 调用方据返回值决定是否记录归档路径；任务图写入失败不改变调用方状态。
bool write_json_file(std::string_view relative_path, const nlohmann::json& document);
```

一行记录的形状固定为 `{"time":"<本地时间>","event":"<事件名>","data":{…}}`，`event` 与 `data` 的含义由写入方定义。时间取写入时刻，与记录内的业务时间无关。

### 系统日志

```cpp
// 追加一行到 logs/system.log：受调查电脑本地时间、context 与 failure。
// context 说明正在做什么，写到能识别出调用点；failure 是错误码文字或系统消息，
// 由调用方经 common 的 win32_failure、nt_failure、hresult_failure 格式化。
// 可在任意线程调用，与任务记录共用同一把锁。写入失败时丢弃本条，不再产生日志，不改变调用方流程。
void log_failure(std::string_view context, std::string_view failure);
```

## 实现要点

### 写入状态转换

| 操作位置 | 事件 / 守卫 | 动作 | 后继 |
|---|---|---|---|
| 任务/系统日志待写 | 获得 write_mutex | 单独打开、追加一行、关闭 | 释放锁 |
| 任务日志写入 | 失败 | 内部记一次系统日志，不重试 | 调用方流程不变 |
| 系统日志写入 | 失败 | 丢弃本条，不递归产生日志 | 调用方流程不变 |
| JSON 覆盖待写 | 调用方已串行化同一路径 | 同目录临时文件写完整文档 | 待替换 |
| 待替换 | 写入成功 | MoveFileExW 原子替换 | 返回 true |
| 覆盖写任一步 | 失败 | 内部记系统日志 | 返回 false |

| 项目 | 约束 |
|---|---|
| 相对路径 | 不保存第二份目录状态，不从配置取工作目录；程序/config/redist 位置归各 owner |
| 逐行写 | 不长期持文件句柄，不依赖退出刷新；锁防止并发半行交错 |
| 任务文件名 | `task_<id>.jsonl`，十进制无前导零，同任务连续追加 |
| 系统日志文字 | context/failure 的换行、制表符可见转义；多行材料由调用方拆条或转义 |
| 覆盖临时名 | 同目录 `.tmp` 后缀加随机数；`MOVEFILE_REPLACE_EXISTING` |
| 覆盖并发 | 不取 write_mutex；同一路径由调用方串行化，任务图用 agent task_graph_mutex |
| 旧产物 | 不自动清理 |

## 模块状态

```cpp
struct StoreState {
    std::mutex write_mutex; // 串行化任务记录与系统日志的写入；不保护其它内容
};
```

进程内唯一，静态初始化不执行文件操作；没有清理步骤。

## 范围之外

不做日志轮转、压缩与清理；不定义任何记录的 `event` 名称与 `data` 字段（由 agent、LLM 与各工具定义）；不提供读取、回放或恢复接口；不管理程序目录与 redist 文件。
