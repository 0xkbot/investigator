#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <variant>
#include <vector>

namespace symbol_parser {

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

enum class ManagedEntry { None, Declared, ModuleInitializer };
struct ManagedMethod {
    std::string name;
    std::optional<std::string> signature;       // 参数／返回类型，不是机器码函数签名匹配
    ManagedEntry entry = ManagedEntry::None;
};
struct ManagedType {
    std::string name;                          // 完整命名空间；嵌套类型为 Outer/Inner
    std::vector<ManagedMethod> methods;
};
struct ManagedAssemblyReference { std::string name; std::string version; };
struct ManagedMemberReference {
    std::string type_name;
    std::string name;
    std::optional<std::string> signature;
    std::optional<std::size_t> assembly_index;  // ManagedInfo.assemblies；未能绑定时缺席
};
struct ManagedImport {
    std::string module;
    std::string name;
    std::size_t type_index;                    // ManagedInfo.types
    std::size_t method_index;                  // 对应 ManagedType.methods
};
struct ManagedResource { std::string name; std::optional<std::string> linked_file; };
enum class ManagedStringSource { User, Identifier, ResourceName, AttributeValue };
struct ManagedString { ManagedStringSource source; std::string value; };
struct ManagedInfo {
    std::optional<std::string> assembly_name;
    std::optional<std::string> assembly_version;
    std::optional<std::string> runtime_version;
    std::uint32_t flags = 0;                   // COR20 flags；不能仅由 PE32 推断运行位数
    std::vector<ManagedType> types;
    std::vector<ManagedAssemblyReference> assemblies;
    std::vector<ManagedMemberReference> external_members;
    std::vector<ManagedImport> imports;
    std::vector<ManagedResource> resources;
    std::optional<std::vector<ManagedString>> strings;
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
    std::optional<ManagedInfo> managed;
};

// bytes 为同一输入的完整文件布局，借用仅到调用结束；不接受内存映像布局。
// collect_strings=false 时不采集原生或托管字符串；跳过本身不是解析缺口。
// 托管文件的结构字符串位于 managed.strings，PeFile.strings 缺席。
// 全量解析，不接受展示预算；返回值拥有全部记录，不保留指向 bytes 的视图。
// 调用同步完成，无文件访问、网络或全局可变分析状态；独立调用可以并发。
ParseResult<PeFile> parse_pe(std::span<const std::byte> bytes, bool collect_strings = true);

} // namespace symbol_parser
