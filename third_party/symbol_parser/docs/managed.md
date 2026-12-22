# 托管 PE 预览

本页定义 `parsing.h` 的托管结果与 `denoising.h` 的选择接口。DNMD 只负责当前文件中的 CLI 元数据读取；本库交付程序集、类型、方法、外部 API、P/Invoke、资源名称与字符串摘要，不交付文件偏移、Token、IL 正文、交叉引用、反编译结果或定位复查接口。CLI 元数据不能证明源语言一定是 C#。

## 解析结果

```cpp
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
```

`PeFile.managed` 是 `optional<ManagedInfo>`：没有 CLI 目录时缺席；存在声明时出现，即使后续解析失败也保留已取得部分并写入 `parse_pe.gaps`。结果拥有数据，不保留 DNMD 句柄、输入视图或元数据 Token。

`parse_pe` 复用现有 PE 映射读取 COR20 头与元数据区间。托管文件不再调用原生裸字符串扫描；`PeFile.strings` 缺席，字符串位于 `managed.strings`。`collect_strings=false` 时两者均不采集。原生语言采集继续独立执行，允许混合映像。

类型与方法按元数据声明顺序保存。方法即使没有 IL 正文也可用于预览；签名不能解码时保留已确认名称，省略签名并交代缺口。嵌套关系有环、类型引用无效或解码失败时，保留其它独立记录。签名递归深度上限 32，列表上限 1024；TypeSpec 解析按依赖处理，无法解出的引用不合成类型名。

外部成员通过 AssemblyRef、TypeRef 的外层作用域和 TypeSpec 泛型基类型绑定程序集；本程序集泛型实例的 MemberRef 只有在名称和元数据签名字节匹配唯一 MethodDef／Field 时才排除，不能仅按名称误删。P/Invoke 由 ImplMap 声明取得，资源只列名称与链接目标，不提取正文。

字符串保留 `#US` 正文、`#Strings` 标识符与资源名、特性固定参数中可确认的字符串。UTF-8／UTF-16 严格解码；`#US` 长度减去末尾标志字节；特性只解可确认的定宽基元／string 参数前缀。同一特性 Blob 的同一字符串位置只采集一次。无最少六字符或英文可读性要求。

DNMD 仅使用底层公开接口。创建句柄前，调用方检查元数据流区间、唯一的 `#~`／`#-` 表流及其表头：只接受当前 DNMD 支持的 CLI 表编号，所有已声明表的行数字段必须完整、非零且能以 24 位 RID 表示。零行声明及不支持的表布局返回托管解析缺口，不传入 DNMD 触发调试断言。表正文的布局与范围由 DNMD 检查。

调用方另行检查每个返回字符串的 NUL 终止、Blob 的完整正文边界；不把返回指针或长度当成已验证数据。独立调用持有各自句柄，以 RAII 销毁；不加载程序集、不执行目标代码、不使用 CLR 或 Python。

## 展示选择

```cpp
struct SelectedManagedType {
    std::size_t type_index;
    std::vector<std::size_t> method_indices;
};
struct ManagedSelection {
    std::vector<SelectedManagedType> types;
    std::vector<std::size_t> external_member_indices;
    std::size_t system_type_groups = 0;
};
ManagedSelection select_managed(const ManagedInfo& info);
StringSelection select_strings(const ManagedInfo& info,
    std::span<const StringDisplay> displays, std::size_t budget_bytes);
```

类型导航隐藏任一嵌套段以 `<` 开头的生成类型，完整事实仍保留；入口方法可由 `ManagedMethod.entry` 单独展示。入口所在类型优先，类型内入口方法优先，其余保持声明顺序。P/Invoke 和资源可直接读对应结果集合。

系统外部 API 按程序集身份整体过滤：`mscorlib`、`netstandard`、`WindowsBase`、`PresentationCore`、`PresentationFramework`、`Accessibility`，以及以 `System` 或 `Microsoft.` 开头的程序集；未绑定组保留。`system_type_groups` 是被省略的不同程序集／类型组数。不因本地类型的命名空间像系统库就删掉它。

托管字符串选择只取消 Identifier 来源的展示资格，不按同值符号名、原生符号语法或英文可读性排除业务文本；合法的中文、短文本与 `Main` 等名字可以保留。复用[原生选择的分类评分、相似分组、覆盖收益和预算内核](denoising.md#排序分组与预算)，最多选 400 项，以原采集顺序打平。展示文字、成本与长文本取舍遵守[渲染契约](denoising.md#渲染与完整性)。
