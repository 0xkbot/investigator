# 第三方组件来源

下表现有组件下载于 2026-11-09，均取当日官方最新版。随程序携带的二进制在 `redist/`，编进程序的源码在 `third_party/`。

| 文件 | 版本 | 来源 | SHA-256 |
|---|---|---|---|
| `third_party/sqlite/sqlite3.c` | SQLite 3.54.1 amalgamation | https://www.sqlite.org/2026/sqlite-amalgamation-3540100.zip | `0c657666d819f261cc4007526ad57e1669de9949df7a8ea847aa284a2bf0ee52` |
| `third_party/sqlite/sqlite3.h` | SQLite 3.54.1 amalgamation | 同上 | `d6c84557261893439b341d2e6c35187ae3ea24fbfd843ad94616f72d89242b8c` |
| `third_party/nlohmann/json.hpp` | nlohmann/json v3.12.0 | https://github.com/nlohmann/json/releases/download/v3.12.0/json.hpp | `aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63` |
| `redist/everything/Everything.exe` | Everything 1.5.0.1424b x64 | https://www.voidtools.com/Everything-1.5.0.1424b.x64.zip | `4c994da9c376ce264fb4f0b8a46d76abad3ce160d0cb8aa85883867ebc725fd4` |
| `redist/everything/es.exe` | ES 1.1.0.38 x64 | https://www.voidtools.com/ES-1.1.0.38.x64.zip | `f7378761cf6e01f51c4123a485e628d70e3fea147d341f473ce2820844e5cee5` |
| `redist/sysmon/Sysmon64.exe` | Sysmon（2026-11-09 的官方最新版） | https://download.sysinternals.com/files/Sysmon.zip | `83d31f2478dc6716cfdbf69e5c384bf043072b5f0d8d7b2eea365f709fda4352` |
| `redist/procexp/procexp64.sys` | Process Explorer 17.21 内嵌驱动（资源 BINRES 150，FileVersion 17.21） | https://download.sysinternals.com/files/ProcessExplorer.zip 中 procexp64.exe 的资源；句柄名称查询与版本握手按随包 17.21 二进制及 Windows 11 22631 实机核对 | `8f8bf44bc6cfa63c2d849711adc9329f1afbc090ff8866f2170f68a85671753d` |

`redist/preview.exe` 由本项目的 `src/preview.cpp`、`src/preview/render.cpp` 和 `third_party/symbol_parser` 在构建时生成；不属于外部提供的二进制。它静态链接的解析组件与知识数据来源见源码中的 `third_party/symbol_parser/SOURCES.md`。

## Java 诊断组件

Java 诊断工具的源码基线固定为 [jattach 提交 `b5cebf8b9ef4ddf2b109a7c0cfb1335ce9d468f8`](https://github.com/jattach/jattach/tree/b5cebf8b9ef4ddf2b109a7c0cfb1335ce9d468f8)，许可为 Apache-2.0。使用其中 `src/windows/jattach.c`，保留到 `third_party/jattach/`，附本地修改说明；不跟随浮动分支在线构建。

上游文件的校验值、本地修改和具体编译选项见 [`third_party/jattach/SOURCES.md`](../third_party/jattach/SOURCES.md)；随包路径与运行契约归 [Java 诊断工具](../docs/modules/tools/java.md#随包组件与兼容范围)。根构建 `cmake --build <build> --target investigator --config Release` 自动独立生成两种架构的客户端，并将它们复制到发行目录的 `redist/java/`。

下表为 2026-11-26 在 Windows 11 22631、MSVC 14.52 上的 Release 构建记录；产物路径相对发行目录，客户端版本为 `2.2-investigator`，采用静态 C 运行库。两份客户端的导入表均只有 `ADVAPI32.dll` 与 `KERNEL32.dll`。

| 文件 | 来源／构建 | SHA-256 |
|---|---|---|
| `third_party/jattach/src/windows/jattach.c` | 固定上游提交加本地适配 | `ec7815144fa2de35a82342dc16f01bae488b5d872d2417e9142b9e44edd5ee63` |
| `redist/java/jattach-x64.exe` | x64、`/O2 /MT`、164352 字节 | `240b831034c940eb42fe8e131a6a0b41a7efce7aa3eafb2f4021c9131a744f05` |
| `redist/java/jattach-x86.exe` | x86、`/O2 /MT`、135680 字节 | `9bc3f3bc1c29e0600c4db6a51133952af01d4512331df172fdbbdb41fdbfcb14` |
