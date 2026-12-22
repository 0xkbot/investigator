# symbol_parser

PE 静态符号解析与降噪的独立 C++ 静态库，已接入[样本预览程序](../../docs/modules/preview.md)。输入为当前文件字节，输出为符号、语言结构、字符串候选及展示选择；判断依靠格式、元数据与确定性规则，不调用模型。

## 职责

解析取得文件内的符号与文本事实，不按展示预算删项；降噪选择预览内容，不修改解析结果。语言采集提供模块、类型和符号导航，降噪减少运行库、框架和符号残片对预览的占用。

| 文档 | 唯一负责的契约 |
|---|---|
| [符号与字符串解析](docs/parsing.md) | 输入、结果、定位、完整性、PE 表、语言结构与字符串候选 |
| [托管 PE 预览](docs/managed.md) | CLI 摘要、结构字符串与托管展示选择 |
| [降噪选择](docs/denoising.md) | 库符号与源码路径筛选、字符串去重、内容判断、排序及预算选择 |

本库不依赖 harness 的数据、任务、日志、模型或工具类型；harness 通过独立预览进程取得输出，遵守[外部处理工具契约](../../docs/modules/tools/tools.md#外部处理工具)。

## 范围

- 只解析磁盘文件布局的 PE32／PE32+，按文件声明的指针宽度读取；程序本身为 Windows x64，不能因此把输入一律当作 64 位。
- 取得普通与延迟导入、导出及其别名和转发目标、COFF 符号，并采集 C/C++、Go、Rust、Delphi、VB6、NativeAOT 的文件内语言结构。
- 普通托管 .NET 使用 DNMD 读取 CLI 元数据，见[托管 PE 预览](docs/managed.md)；CLI 不直接证明源语言为 C#。
- 采集适合静态预览的字符串，并复用符号、依赖身份和库文本知识进行降噪。
- 只使用当前输入文件。不读取外部 PDB、源码或旁路调试文件，不下载符号。
- 不迁移函数签名匹配、签名库生成、IDA／IDB、反汇编、函数边界发现、交叉引用、反编译或仿真。
- 不解析 ELF、Mach-O 及裸码。NativeAOT 的原生 PE 元数据在本范围内。
- 不承担完整 PE 预览中的资源展示、验签、熵、解包、脱壳、载荷提取和文件分类。只在字符串扫描边界判断需要时读取资源、证书等目录的范围。

对剥离符号且缺少语言元数据的程序，不承诺恢复内部函数名。源码路径、类型名和无名函数边界不能升级为具名函数。未知或不支持的结构须如实交代覆盖，不能制造名字补齐结果。

所有语言服务于静态预览及降噪。内部定位用于校验范围和名称绑定；预览不展示文件偏移，不提供按偏移复查或深入分析流程。

## 构建与目录

独立 CMake 子项目，静态库目标与命名空间均为 `symbol_parser`。使用 C++23、MSVC 和静态 C 运行库，遵守[项目构建约定](../../docs/README.md#构建约定)。不为其它平台增加适配层。

在 Visual Studio x64 开发命令行中，从仓库根目录执行：

```bat
cmake -S third_party/symbol_parser -B build/symbol-parser -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/symbol-parser
```

调用方也可以 `add_subdirectory(third_party/symbol_parser)` 后链接 `symbol_parser` 目标，并包含 `symbol_parser/parsing.h` 和 `symbol_parser/denoising.h`。依赖源码和固定知识数据已随库提供，配置、编译和运行均无需 Python 或网络。开发者重新导入知识数据时使用 `tools/import_knowledge.py` 和显式构建的 `symbol_parser_lexicon_builder`，具体步骤见[来源说明](SOURCES.md#知识数据)。

目录按职责组织：

```text
symbol_parser/
  README.md
  docs/
    parsing.md
    managed.md
    denoising.md
  CMakeLists.txt                 # 支持单独配置和被 add_subdirectory 引入
  SOURCES.md                    # 依赖与知识数据来源
  include/symbol_parser/
    parsing.h                   # parsing.md 的公开类型与 parse_pe
    denoising.h                 # denoising.md 的公开类型与选择接口
  src/
    pe.cpp                      # PE 映射、目录、COFF 与 DWARF 接入
    internal.h / internal.cpp   # 内部映像读面、解码与层级组装
    language/                   # 各语言元数据采集
    strings.cpp                 # 字符串候选采集
    denoising.cpp               # 符号与字符串的展示选择
  data/                         # 降噪所需的库名称、文本、词表与公共后缀数据
```

第三方组件、固定版本和知识来源见 [SOURCES.md](SOURCES.md)，来源版本记录在 `vendor/sources.json` 和 `data/sources.json`。不依赖开发机偶然安装的库。修饰名使用 LLVM Demangle，Unicode 使用 utf8proc，正则使用 PCRE2，英文词典使用 MARISA；DWARF 只读取编译单元语言及源文件名。词频、分词和公共后缀数据随构建固定。

## 生命周期与接入

[解析接口](docs/parsing.md#接口)定义输入借用、结果所有权、完整性和并发约束；[降噪模块状态](docs/denoising.md#模块状态)定义只读知识表。本库不执行输入、不装载目标 DLL、不修改文件、不维护分析间缓存。

[预览程序](../../docs/modules/preview.md)持有文件句柄、完整文件字节与子进程，负责文件读取、展示预算、正文和退出结局。根构建静态链接本库并复制产物至 `redist/preview.exe`；独立进程参数、输出与停止由外部处理工具契约定义。

## 验收

使用真实 PE 样本与 Analyst 2.0 的静态解析、预览选择对照，分别核对原始事实与展示结果。依据是有效身份、名字与正文绑定、文件偏移、语言归属、层级、完整性和线索保留，不能仅比较最终展示条数。名称解码组件造成的格式差异须核对等价作用域与过滤行为，不能把所有输出差异都当作无关变化。

覆盖 PE32／PE32+、普通与延迟导入、序号导入、别名及转发导出、有／无 COFF 和 DWARF，以及六种语言的实际样本；Go 需包含多代 pclntab 和混淆样本，VB6 包含原生与 p-code，NativeAOT 包含元数据缺失或方法折叠情形。损坏、截断和不支持的结构只允许影响不能独立确认的事实，不得越界读取或伪报完整。

降噪对照重点是用户函数和端点是否误删、标准库是否淹没导航、相似字符串是否挤占预算，以及重复运行的顺序是否稳定。预算不足与解析受限分别说明。Windows 实机运行记录注明系统和样本；不新增固定测试、fixture 或 baseline，临时核验遵守[项目验收规范](../../CLAUDE.md#验收与交付)。文档检查、构建检查和实机验证分别报告。
