# 符号与字符串解析

## 职责

公开声明位于 `include/symbol_parser/parsing.h`。`parse_pe` 对一份 PE 文件字节完成格式符号、语言结构及可选的字符串采集，正式预览程序是结果的读取方。[降噪选择](denoising.md)只读取本页定义的事实，不重新解析文件或回写结果。

## 接口

以下声明位于 `namespace symbol_parser`，头文件直接包含所用标准库声明。结果使用独立类型，不引用 harness 的 `Result` 或带日志副作用的 `Gap`。

```cpp
// data 缺席：没有取得可使用的 PE 基础结果，gaps 非空。
// data 有值：保留全部可独立确认的事实；gaps 非空表示仍有未取得范围。
// gaps 为英文覆盖说明，指出对象、缺失范围与原因；不从说明文字驱动程序分支。
template <class T>
struct ParseResult {
    std::optional<T> data;
    std::vector<std::string> gaps;
};

enum class Language { Cpp, Go, Rust, Delphi, Vb6, NativeAot };
enum class SymbolKind { Function, Variable };
enum class ModuleKind { Namespace, Package, Module, Crate, Unit, Project, Assembly };
enum class TypeKind { Class, Type, Receiver, ObjectModule };

struct Symbol {
    std::string name;                          // 结构声明的原名，非空
    std::optional<std::string> demangled_name;  // 可靠解码时出现，原名仍保留
    SymbolKind kind;
    std::uint64_t file_offset;                 // 代码入口或变量存储字节，不是名称的位置
    std::optional<std::uint64_t> declaration_file_offset; // 绑定身份的声明可定位时出现
};

struct SymbolRange {
    std::size_t begin;
    std::size_t end;                           // symbols 的半开下标范围，不是文件偏移
};

struct TypeInfo {
    TypeKind kind;
    std::string name;
    std::optional<SymbolRange> symbols;        // LanguageInfo.symbols 未取得时缺席
};

struct ModuleInfo {
    ModuleKind kind;
    std::string name;
    std::vector<TypeInfo> types;
    std::optional<SymbolRange> symbols;        // 包含直属符号及全部 types 的符号
};

struct LanguageInfo {
    Language language;
    std::vector<ModuleInfo> modules;            // 无已确认层级时为空，仍可有未归属符号
    std::optional<std::vector<Symbol>> symbols;
    std::optional<std::vector<std::string>> source_paths;
    std::optional<std::vector<std::string>> obfuscated_names; // 仅 Go：已判混淆时出现
};

enum class ImportSource { Normal, Delay };

struct NamedImport {
    std::string name;
    std::uint16_t hint;
    std::uint64_t hint_name_file_offset;
};

struct ImportSymbol {
    std::variant<NamedImport, std::uint16_t> identity; // 名称导入或原始序号，不合成名称
    std::uint64_t thunk_file_offset;            // lookup thunk 的声明位置
};

struct ImportModule {
    std::string name;
    ImportSource source;
    std::uint64_t descriptor_file_offset;
    std::uint64_t name_file_offset;
    std::optional<std::vector<ImportSymbol>> symbols;
};

struct LocalExport {
    std::uint32_t rva;
    std::optional<std::uint64_t> file_offset;   // 目标有文件字节时出现；供预览绑定导出重复符号
};
struct ForwardedExport { std::string target; };

struct Export {
    std::uint32_t ordinal;
    std::vector<std::string> names;             // 该槽的全部别名，纯序号导出为空
    std::uint64_t table_entry_file_offset;
    std::variant<LocalExport, ForwardedExport> target;
};

enum class EntrySource { PeEntry, TlsCallback };

struct EntryPoint {
    EntrySource source;
    std::uint64_t address;                     // PeEntry 为 RVA；TlsCallback 为声明 VA
    std::optional<std::uint64_t> file_offset;   // 入口可映射至文件字节时出现；供预览绑定入口名字
};

enum class TextEncoding { Ascii, Utf8, Utf16Le, Utf16Be };

struct StringCandidate {
    std::uint64_t file_offset;
    std::uint64_t byte_length;                 // 不含终止符，单位是输入文件字节
    TextEncoding encoding;
    std::string value;                         // 解码后的 UTF-8 正文，保留换行
};

struct PeFile {
    std::uint16_t machine;                     // COFF Machine 原值，供预览说明映像架构
    std::uint8_t pointer_size;                 // 4 或 8，由 Optional Header 决定
    std::uint64_t image_base;
    std::optional<std::vector<EntryPoint>> entry_points;
    std::optional<std::vector<ImportModule>> imports;
    std::optional<std::vector<Export>> exports;
    std::vector<LanguageInfo> languages;        // 每种已确认语言最多一项
    std::optional<std::vector<StringCandidate>> strings;
    std::optional<ManagedInfo> managed;         // CLI 摘要，公开定义由 managed.md 维护
};

// bytes 为同一输入的完整文件布局，借用仅到调用结束；不接受内存映像布局。
// collect_strings=false 时不采集原生或托管字符串；跳过本身不是解析缺口。
// 托管文件的结构字符串位于 managed.strings，PeFile.strings 缺席。
// 全量解析，不接受展示预算；返回值拥有全部记录，不保留指向 bytes 的视图。
// 调用同步完成，无文件访问、网络或全局可变分析状态；独立调用可以并发。
ParseResult<PeFile> parse_pe(std::span<const std::byte> bytes, bool collect_strings = true);
```

`optional<vector<...>>` 缺席表示该集合未取得，空数组表示已经确认没有成员。部分集合保留已确认的成员，并在 `gaps` 说明其余范围；不能用空数组冒充读取失败。无对应目录属于已确认空集合。语言身份一经确认，即使后续结构读取失败仍保留 `LanguageInfo`；完整检查没有结构证据时不添加语言。语言检测受限时由 `gaps` 说明，不能从空 `languages` 推断已排除全部语言。

`source_paths` 只汇总文件明确归属于该语言的路径，按首次出现顺序精确去重，不表示主机上存在该源码。`obfuscated_names` 缺席表示没有判为混淆；出现时保留至多五个未交付的名字示例，先每个包一个再补足。名字被整体清空时可以为空，不能据此承诺恢复原名。

### 符号与层级

语言符号是唯一的具体符号数组，层级只保存范围。模块按首次出现顺序排列，每个模块先排列直属符号，再排列各类型的直属符号；所有模块覆盖数组前缀，未归属符号位于尾部。兄弟模块与兄弟类型的范围不重叠，模块范围包含其类型范围。没有成员的节点保留空范围；符号集合未取得时，所有节点范围一起缺席。

只有结构确认的同一实体才能合并，不能仅因名称相同合并。命名空间路径与嵌套类型名称保持完整，不增加递归层级。没有归属的符号不补造模块。降噪和渲染不得重排原数组、压缩下标或改写节点范围。

函数必须具有可靠的名称与正文绑定，且代码入口有文件字节和可执行属性；变量须有结构确认的身份和存储位置。导出表单独保留全部有效导出，不能把每个导出都当作函数。转发字符串不是本地实现入口。COFF 的类型与修饰名类别按来源解释，类型元数据不登记为普通变量；其它语言先认领符号，C/C++ 只接收尚未认领的格式符号。

### 语言覆盖

| 语言 | 身份和符号来源 | 覆盖边界 |
|---|---|---|
| C/C++ | COFF、具名本地导出、MSVC／Itanium 修饰名、文件内 DWARF 编译单元 | 修饰名或 DWARF 语言属性确认语言；普通 C 名称本身不确认语言。类须有成员文法、构造析构、虚表或 RTTI 等证据，不能只按 `::` 切分 |
| Go | pclntab、moduledata、buildinfo、文件表 | 处理多代布局并校验回指和表边界；混淆时按可信结构恢复部分入口，保留 main 包、入口及链接器生成名，避免交付失去身份的库函数混淆名 |
| Rust | 带类型的格式符号、legacy／v0 修饰名、DWARF、panic Location | panic Location 只取得源码路径；无符号的普通 `.rs` 文本不产生函数。只有导出名字、没有可靠函数／变量类别时不补造符号 |
| Delphi | VMT、typeinfo、经典和扩展方法表 | 处理指针宽度及布局差异；虚表或类引用与具名方法分别交付，不把每个虚表槽当作已知方法 |
| VB6 | VBHeader、ProjectInfo、对象表与过程表 | 名字与入口须可靠配对；原生代码可交付函数。p-code 保留已确认工程／对象并说明过程正文未定位，不制造原生函数 |
| NativeAOT | ReadyToRun、EmbeddedMetadata、StackTrace 方法地址映射 | 保留程序集与类型；32 位元数据恢复不在当前范围。方法映射缺失时不交付函数；多个方法折叠到同一入口时不猜归属 |

DWARF 只读取编译单元顶层的语言与源码路径，不遍历函数／变量 DIE。语言判定不依赖普通字符串、工具链猜测、运行库名称或外部识别工具。Go 的版本相关布局只采用已核对的表项，未知版本保留通用可读事实并说明不能进行的结构恢复。

### 名称和定位

PE 原始字节名称按每字节对应 U+0000—U+00FF 的方式转成合法 UTF-8，保留可逆的字节身份；不能直接把任意原始字节当作 UTF-8。结构规定 UTF-8／UTF-16 的元数据严格解码，失败时保留能独立交付的原名或节点，省略未取得的条件字段并说明覆盖。修饰名解码失败不写替换名。

所有 `file_offset` 相对整个输入文件；RVA 与声明 VA 不混用。格式入口保留声明坐标，预览程序可以结合 `image_base` 展示。字符串和符号正文偏移均不得指向仅有虚拟大小、没有文件字节的范围。符号声明位置只能用于核查绑定，不能替代正文定位。

### 字符串候选

字符串扫描从有文件字节的节及可确认的 overlay 取范围，排除资源所在节、DWARF 调试节、COFF 符号与字符串表、Go 名字与文件表、导入模块名和 Hint/Name 项。overlay 排除证书表及其对齐范围；无法确认边界时不猜测扫描范围，并说明缺口。映像读面、目录范围和排除区间均为实现内部数据，不作为额外公开结果。

保持迁移来源的候选证据：至少六个字符，ASCII／UTF-8／UTF-16 的可打印性与文本特征，NUL 或扫描范围末端的终止证据，以及不同端序和对齐的重叠比较。UTF-16 同时检查两种端序和两种字节对齐，映像字节序只用于证据打平后的优先选择。非西文文本保持来源实现的覆盖边界，不宣称完整的多语言字符串识别。

候选不跨扫描范围。同一偏移、编码和字节长度的重复采集只保留一次，结果按偏移、ASCII／UTF-8／UTF-16LE／UTF-16BE 的顺序稳定排列。采集阶段只处理编码和结构证据，不按库文本、词频或调查价值删项。调用方掌握打包／安装器身份时可以关闭扫描，本库不自行判断是否需要脱壳。

## 实现要点

在二进制读取边界检查偏移、长度、计数、加法乘法溢出和映射范围；不能把文件字节直接强转为可能未对齐的 SDK 结构并解引用。头和表声明值与实际可读范围分开处理。表中一个名称不可读不使其它完整成员消失，某张独立表不可读不撤销已确认的其它表。

RVA 映射须核对 Analyst 所用 `pefile` 的节对齐行为，不能简单替换为未经校验的节内减法。普通／延迟导入以 lookup table 为名称来源，不把已绑定的 IAT 当前值当作名字；序号导入保留原值。导出按地址表槽汇总全部别名，空槽不生成记录，不沿用第三方解析器静默截断或制造占位名称的行为。

已知的损坏、截断、无结构证据和不支持布局按上述结果语义处理，不以异常驱动正常探测。内存分配失败等未预期异常向调用边界传播；本库不捕获后伪装成格式缺口，也不调用 harness 日志。所有临时资源由当前调用以 RAII 管理。

## 范围之外

托管 PE 的公开类型和特殊采集规则由 [managed.md](managed.md) 定义。本页的 `PeFile` 在 `ManagedInfo` 定义后声明。

本页不定义文本渲染、展示预算、库代码筛选或调查结论；其余功能边界见[子项目范围](../README.md#范围)。
