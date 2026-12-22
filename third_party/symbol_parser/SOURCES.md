# 源码与知识数据来源

所有依赖均从本目录源码静态构建，不访问网络或加载 Python。`vendor/sources.json` 记录依赖版本和下载来源；`data/sources.json` 记录 Analyst 修订、数据包与 Unicode 版本。

## 编译依赖

| 组件 | 固定版本与来源 | 用途 |
|---|---|---|
| PCRE2 | [10.45](https://github.com/PCRE2Project/pcre2/tree/pcre2-10.45) | 8 位 Unicode 正则；保留核心库及其 CMake 配置所需文件，移除未使用的测试、示例和其它构建入口 |
| utf8proc | [2.10.0](https://github.com/JuliaStrings/utf8proc/tree/v2.10.0) | UTF-8 解码和 Unicode 字符属性 |
| DNMD | [51ebc208](https://github.com/AaronRobinsonMSFT/DNMD/tree/51ebc20877e938def61e9ed6a1820a4ce857c958) | CLI 元数据读取，只静态编译底层 `dnmd`；不构建接口、工具或测试 |
| LLVM Demangle | [20.1.8](https://github.com/llvm/llvm-project/tree/llvmorg-20.1.8/llvm/lib/Demangle) | Itanium C++ 和 Rust v0 修饰名解码 |
| MARISA | [0.3.1](https://github.com/s-yata/marisa-trie/tree/v0.3.1)，采用 BSD-2-Clause 许可 | 英文固定词典；只静态编译字典核心，不携带上游测试、工具或绑定 |

PE、DWARF 编译单元及各语言元数据的读取由本库实现。MSVC 名字继续按 Analyst 原始修饰名规则分类，不以另一套 demangle 文本改变降噪语义。

LLVM Demangle 只保留本项目编译的修饰名解析实现及其头文件，不携带未接入的通用分发和 D 语言实现。

## 知识数据

规则与语言解析的迁移基线为本地 Analyst 2.0，修订 `2beebb74cd2cb26c6104bc2eaba838d8866cbe56`；知识规则来自其 `src/third-party/string_semantics`。构建直接使用已导出的 `.inc`，不要求 Analyst 环境存在。

| 数据 | 来源与版本 | 说明 |
|---|---|---|
| 库名称、符号语法、库文本、分类和分组规则 | Analyst `string_semantics` | Analyst 修订见 `data/sources.json` |
| 英文词频阈值集合 | [wordfreq 3.1.1](https://pypi.org/project/wordfreq/3.1.1/)；提取 ASCII 字母词中长度至少 3、Zipf 频率至少 3.5 的词 | 词频数据来自 Robyn Speer 的 wordfreq 项目 |
| 字母词分词成本 | [wordninja 2.0.0](https://pypi.org/project/wordninja/2.0.0/)；保留 ASCII 字母词及原始成本 | 分词数据来自 Derek Anderson 的 wordninja 项目 |
| 公共域名后缀 | [tldextract 5.3.2](https://pypi.org/project/tldextract/5.3.2/) 所用 [Public Suffix List](https://publicsuffix.org/list/)，固定导出 ICANN 部分，排除 private 部分 | 构建使用已导出的后缀集合 |
| 拉丁字母范围 | Analyst 开发环境的 Python Unicode 15.0.0 字符名称表 | 固定导出名称包含 LATIN 的字母范围，保持源规则的文字识别行为；一般 Unicode 属性由 utf8proc 提供 |

英文常用词与分词词表合并生成 `data/lexicon.inc`；词典 ID、常用词位图和成本的无损编码格式见[降噪选择](docs/denoising.md#字符串展示资格)。分词成本保持原始 double 位模式，不按排名重新计算。

重新导入前先通过 CMake 显式构建开发辅助目标 `symbol_parser_lexicon_builder`，再使用 Analyst 的开发虚拟环境执行 `tools/import_knowledge.py /path/to/Analyst_2.0 --lexicon-builder /path/to/symbol_parser_lexicon_builder.exe`。辅助目标使用随库提供的固定版 MARISA，负责生成字典和实际词 ID；Python 导入工具负责合并词表、无损编码并核对原始权重。辅助目标不属于默认构建或发行包，运行程序不依赖它。

重新生成会更新知识集合和来源版本；应重新核对选择行为与版本信息，不能只凭编译成功判断等价。
