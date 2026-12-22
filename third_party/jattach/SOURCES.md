# jattach Windows 客户端

上游为 [jattach/jattach](https://github.com/jattach/jattach)，固定提交 `b5cebf8b9ef4ddf2b109a7c0cfb1335ce9d468f8`。协议与本项目调用契约归 [Java 工具](../../docs/modules/tools/java.md)，本目录只定义来源、本地适配和构建方法。

## 原始文件

| 文件 | 上游 SHA-256 |
|---|---|
| `src/windows/jattach.c` | `bb34b2f4ea3e066a81a6cc4327cc92c5d989869b11e16fce790dac09363b2abd` |
| `Makefile` | `b89fae15a808414c953e7d737729b6104cee948d40e802ffedf7afdcc28942ba` |

`Makefile` 原样保留；本项目不用上游 Makefile 构建 Windows 产物。`src/windows/jattach.c` 保留上游版权，并明确注明本地修改。

## 本地适配

- `wmain` 接收宽字符参数，先校验原始参数的 UTF-8 长度，再按 Windows 平台代码页 `GetACP()` 无损编码 Attach 参数，匹配 HotSpot Windows 的平台字符串解释。非 UTF-8 代码页禁止最佳匹配和默认字符替换；不可无损表示的输入在注入前失败。UTF-8 输入与实际传输参数均最多 1023 字节，不截断。
- 管道名加入客户端 PID，避免不同调用在同一计时刻重名。
- stdout/stderr 使用二进制输出，stdout 不缓冲；JVM 输出按原字节传递，已写出的部分不会只滞留于客户端的 stdio 缓冲。
- 读取完整的响应码行再判断退出码；保留原有响应前缀和正文，不根据正文猜测成功。
- 核对远程代码和参数写入结果，以及远程线程的实际等待结局；正常可回收路径释放客户端持有的句柄与目标临时分配。客户端强制停止后的目标边界仍按模块契约交代。

## 构建

根 CMake 构建通过本目录 `CMakeLists.txt` 和 `build_windows.cmake` 生成两个独立 C 程序。每次在所选 VS 的 `vcvarsall.bat` 环境里执行 `cl.exe`，分别传 `x64` 与 `x86`，不继承主程序的 C++ 或预处理配置，也清除编译器与链接器的环境追加参数。

核心编译选项为 `/TC /O2 /MT /GL- /Gy- /D_CRT_SECURE_NO_WARNINGS`，链接采用 `/INCREMENTAL:NO /OPT:NOICF`。远程 stub 的始末地址用于计算要复制的字节范围，因此保留其函数边界，禁用跨函数优化、函数折叠及增量链接跳转。本地不对第三方文件应用主程序的 `/WX`，不降低项目源码的警告级别。

运行构建不下载源码。两个构建目录与输出互不覆盖，生成 `jattach-x64.exe` 和 `jattach-x86.exe`；主程序构建把它们复制到输出目录的 `redist/java/`。程序只导入 Windows 系统 DLL，不需要额外 Java 或 VC 运行库。
