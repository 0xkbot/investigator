<div align="center">

<img src="assets/investigator.svg" alt="" width="80">

<h1>Investigator（测试版）</h1>

<p><strong>面向 Windows 主机现场取证与入侵调查的 AI 应急响应工具</strong></p>
<p>现场采集 · 线索追踪 · 证据关联 · 中文调查报告 · 人工授权处置</p>

[![Windows x64](https://img.shields.io/badge/Windows-x64-0078D4)](#运行要求)
[![C++23](https://img.shields.io/badge/C%2B%2B-23-00599C?logo=cplusplus&logoColor=white)](#从源码构建)

[项目介绍](#项目介绍) · [功能特性](#功能特性) · [调查覆盖](#调查覆盖) · [工作流程](#工作流程) · [界面预览](#界面预览) · [快速开始](#快速开始) · [调查产物与复盘](#调查产物与复盘)

</div>

## 项目介绍

**Investigator** 直接在受调查的 Windows 主机上运行。C++ 程序采集主机基线、进程、文件、自启动项和安全日志，AI Agent 根据现场线索调用工具补充取证，生成中文调查报告，说明结论依据和仍待核实的问题。

假设你发现一个进程频繁连接外部地址，可以直接在终端里提问。

> 这个进程是谁启动的？对应的文件从哪里来？重启后还会运行吗？

Agent 可以沿进程树追查启动来源，结合浏览器下载记录和文件执行痕迹还原时间线，再查看服务、计划任务和注册表启动项，判断该程序能否自动启动。你可以随时补充线索，或在收到报告后回看工具结果、继续追问。

[**快速开始 →**](#快速开始) · [模型配置](docs/modules/config.md) · [终端操作](docs/modules/console.md)

[![调查报告中关于服务映像缺失的发现、证据和推断](assets/readme/screenshots/report.png)](assets/readme/screenshots/report.png)

<p align="center"><sub>日志审计工作台 · 查看服务映像缺失的调查依据和仍待核实的问题。点击图片查看原图。</sub></p>

## 功能特性

| 功能 | 你可以做什么 |
|---|---|
| 现场采集 | 让程序自动采集并整理现场信息，或在启动时指定调查重点。 |
| 线索追踪 | 让 Agent 查询原始事件、读取文件内容，或分派子任务并行追查不同线索。 |
| 交互调查 | 在终端中切换任务、查看工具结果、回答问题，随时打断任务并调整调查方向。 |
| 报告与复盘 | 阅读中文报告，在日志审计查看器中回看模型交互、工具调用和人工操作。 |
| 授权处置 | 审阅和修订处置方案。只有配置允许且分析员明确批准方案后，Agent 才能进入处置阶段。 |

### 调查覆盖

| 方向 | 能力 |
|---|---|
| 进程与运行现场 | 进程树、命令行、模块、内存区域、线程起点、网络端点、句柄、已加载驱动及指定内存范围转储 |
| 文件与来源痕迹 | 文件检索、内容范围读取、Authenticode 验签、备用数据流、USN 变化、Prefetch / BAM / UserAssist 执行痕迹与浏览器下载记录 |
| 持久化 | 注册表启动点、启动文件夹、服务、计划任务与 WMI 永久事件订阅，关联实际载体、签名与运行进程 |
| 事件与命令历史 | 事件通道查询、登录及安全事件分析、PSReadLine 历史、4688 进程创建事件与 4104 PowerShell 脚本块重组 |
| 注册表 | 键值读取、子键展开、键名和值名搜索 |
| 主机背景 | 系统与账号、安全配置、审计策略、日志通道覆盖、网络配置、共享及相关本机痕迹 |
| 样本预览 | PE 文件的确定性静态摘要，包括结构、导入导出、符号、托管信息和字符串；预览不执行样本 |
| Java 诊断 | 通过随包 jattach 客户端访问本机 HotSpot JVM，获取线程栈、系统属性及目标支持的诊断信息 |
| 脚本扩展 | 执行 Windows PowerShell 5.1 脚本，保存源码、标准输出和标准错误 |

具体覆盖与限制见[模块索引](docs/README.md#模块与文件组织)。筛查命中是待核实的线索，最终结论需要落实到对象、证据和实际读取范围。

## 工作流程

```mermaid
flowchart TD
    A[启动准备与现场采集] --> B[主机基线与四方向首轮材料]
    B --> C[主任务统一调查与关联证据]
    C --> D[中文调查报告与讨论]
    D --> E{分析员决定}
    E -->|补充线索| C
    E -->|结束审阅| H[收尾与资源清理]
    E -->|配置允许且明确批准方案| F[按方案执行处置]
    F --> G[复核结果与处置报告]
    G --> H
```

只有调查发现入侵事件且仍需遏制、根除或恢复时，才提出处置方案；普通基线缺口与常规加固机会不构成处置依据。处置阶段保留调查与复核能力，分析员也可继续讨论、修订并重新批准方案。任务与阶段的完整规则见 [agent 文档](docs/modules/agent.md)。

## 界面预览

点击截图可查看原图。终端画面来自 Windows 11 实机组件测试，通过 xterm.js 回放终端输出。本次测试未连接模型，报告和审计画面使用此前的实机调查记录。

| 现场调查 | 终端操作 |
|:---:|:---:|
| [![查询 Windows 时间服务配置和系统文件签名](assets/readme/screenshots/terminal.png)](assets/readme/screenshots/terminal.png) | [![按 F1 查看任务切换和报告审阅快捷键](assets/readme/screenshots/help.png)](assets/readme/screenshots/help.png) |
| 查看注册表和文件签名的查询结果 | 按 `F1` 查看常用快捷键 |
| **终端报告回放** | **工具调用与回执** |
| [![在终端回看服务映像缺失的调查结论](assets/readme/screenshots/review.png)](assets/readme/screenshots/review.png) | [![在审计工作台查看事件日志查询参数与返回结果](assets/readme/screenshots/logs.png)](assets/readme/screenshots/logs.png) |
| 阅读调查事实、推断和待核实事项 | 对照查询条件和实际返回的记录数 |

[![在日志审计工作台切换任务并查看安全日志采集范围](assets/readme/screenshots/context.png)](assets/readme/screenshots/context.png)

<p align="center"><sub>调查背景 · 按任务查看安全日志的采集范围和每小时事件异常统计。</sub></p>

## 快速开始

> [!IMPORTANT]
> Investigator 目前处于测试阶段。即使开启仅调查模式，采集工具和脚本仍可能改变主机状态。首次使用建议在测试环境中运行，并将 `auto_mode` 设为 `false`，逐次审阅脚本。

### 运行要求

| 项目 | 要求 |
|---|---|
| 系统 | 64 位 Windows；Windows 10 1903（18362）及以上，或 Windows Server 2022 及以上 |
| 权限 | 本机管理员并提升运行；未提升时程序请求 UAC 后重新启动 |
| 终端 | 交互式 Windows 控制台 |
| 脚本环境 | Windows PowerShell 5.1，完整语言模式 |
| 模型服务 | 支持工具调用、用量返回及所选方言参数的 Chat Completions 端点 |

主程序不需要额外安装 Python、Node.js 或已有 EDR 传感器。Everything、Sysmon、句柄查询驱动、样本预览程序和 Java 诊断客户端由程序包提供。

采集和工具执行在本机完成；调查材料会提交到配置的模型端点进行分析。使用本机模型服务时，也需要单独准备相应服务与模型。

### 配置与启动

1. 将完整程序包放到目标主机，保留 `investigator.exe`、`redist/` 及其目录结构。
2. 在程序目录中复制配置模板：

   ```powershell
   Copy-Item .\config.example.json .\config.json
   ```

3. 编辑 `config.json` 顶层的 `llm` 对象，填写实际服务的端点、模型、方言、凭据与 Token 预算。`endpoint` 填 API 基址，不包含 `/chat/completions`。
4. 在该目录的交互式终端中运行：

   ```powershell
   .\investigator.exe
   ```

程序只读取可执行文件同目录的 `config.json`，修改配置后需要重启。模板提供 `deepseek`、`qwen`、`glm`、`ollama` 和 `workbuddy` 五种方言的配置示例；不同服务的参数适配和验证范围见[配置模板](config.example.json)及 [LLM 文档](docs/modules/llm.md#方言)。

启动前主要确认以下选项：

| 配置项 | 作用 |
|---|---|
| `initial_command` | 指定调查重点；空字符串表示按整体调查目标开始 |
| `investigation_only` | 为 `true` 时禁止进入处置阶段；模板为 `true` |
| `auto_mode` | 为 `false` 时脚本均需人工批准；为 `true` 时调查脚本直接执行，处置脚本经独立 LLM 风险判定后，仅明确低危时自动执行，其余转人工审批；模板为 `true` |

`investigation_only` 限制的是处置阶段，调查工具和脚本仍可能改变主机状态。若需要逐次审阅脚本，将 `auto_mode` 设为 `false`。处置方案始终需要分析员明确批准，自动模式不替代方案批准。完整配置说明见[配置文档](docs/modules/config.md)。

调查目标示例，可填入 `initial_command` 或在运行中发送：

> 重点检查最近出现的异常外联进程，核对其启动来源、关联文件和持久化项，并说明证据支持的结论与仍待核实的问题。

### 常用操作

| 操作 | 按键或命令 |
|---|---|
| 查看帮助 | `F1` 或 `/help` |
| 查看与切换任务 | `Ctrl+T` 或 `/tasks` |
| 阅读完整调查背景 | `Ctrl+B` 或 `/background` |
| 查看工具结果或思考全文 | `Ctrl+O` |
| 回答当前任务的问题 | `Ctrl+R` 或 `/question` |
| 查看处置方案 | `Ctrl+P` 或 `/plan`；在候选方案面板按 `F2` 明确批准 |
| 打断当前运行任务 | 主视图中按 `Ctrl+C`，或输入 `/interrupt` |
| 正常结束审阅 | 报告已交付且待处理协作结束后输入 `/finish` |
| 取消整次运行 | `/exit` |

更多操作见[终端界面文档](docs/modules/console.md#按键与焦点)。

## 调查产物与复盘

每次运行在启动目录下创建 `results/<本地年-月-日-时-分钟>/`，启动时打印绝对路径。该目录按实际操作保存任务记录、系统日志、脚本与输出、事件日志副本、内存转储及其它采集产物；程序不自动清理旧产物。布局见[存储文档](docs/modules/store.md#工作目录)。

发行包和仓库均附带独立的日志审计查看器（`tools/log_audit.py` 与 `tools/log_audit/` 资源目录）。使用 Python 3.10 及以上版本，在发行包解压目录或仓库根目录执行以下命令，将示例路径替换为实际运行目录：

```powershell
py -3 tools/log_audit.py "results/2026-12-01-10-30" --open
```

查看器可对照任务背景、模型分析、工具参数与回执，添加审核标记和备注，并导出审计记录或独立 HTML。它不参与主程序运行，也不调用模型。用法见[日志审计文档](docs/log-audit.md)。

## 从源码构建

使用 Windows 上支持项目所需 C++23 特性的 MSVC、Windows SDK 与 CMake 3.24 及以上版本。通过 Visual Studio 的 CMake 生成器配置 x64 构建，在仓库根目录执行：

```powershell
cmake -S . -B build/windows -A x64
cmake --build build/windows --config Release --target investigator --parallel 2
```

构建同时生成主程序、样本预览程序和 x86 / x64 Java 诊断客户端，复制随包文件与配置模板。运行前仍需准备 `config.json`。工具链约束与现有回归测试入口见[构建约定](docs/README.md#构建约定)，第三方组件来源见 [redist/SOURCES.md](redist/SOURCES.md)。

## 适用边界

- 调查范围是本机，不主动枚举其它主机、目录服务或 Entra 租户，也不进行跨主机溯源。
- 信任内核事实，不覆盖内核 rootkit 对抗、物理或内核内存采集，以及固件 / UEFI 调查。
- 启动会导出日志副本，并按现场情况准备用户 hive、文件索引、句柄驱动及 Sysmon；结束时按本次取得的资源执行清理，沿用资源保留。具体行为见[启动准备与清理](docs/modules/runtime/startup.md)。
- 证据受来源保留范围、权限与采集时机限制；未发现异常的结论只适用于实际调查范围，不能据此认定整台主机安全。

## 文档导航

| 文档 | 内容 |
|---|---|
| [项目设计与编码规范](docs/README.md) | 架构、职责边界、模块索引与编码规范 |
| [开发与验收流程](CLAUDE.md) | 开发、文档维护与验收要求 |
| [配置说明](docs/modules/config.md) | 配置位置、字段与默认值 |
| [终端操作](docs/modules/console.md) | 交互、任务切换、审批与界面说明 |
| [工具公共契约](docs/modules/tools/tools.md) | 工具调用、回执与分页规则 |
| [日志审计查看器](docs/log-audit.md) | 调查过程阅读、审核与导出 |
