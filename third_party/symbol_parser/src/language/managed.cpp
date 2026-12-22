#include "../internal.h"
#include "symbol_parser/denoising.h"

#include <dnmd.h>

namespace symbol_parser::detail {
namespace {
using Token = std::uint32_t;
constexpr Token kTypeDef = 0x02000000, kTypeRef = 0x01000000, kTypeSpec = 0x1b000000;
constexpr Token kMethod = 0x06000000, kAssemblyRef = 0x23000000;
constexpr Token table(Token token) { return token & 0xff000000; }
constexpr Token rid(Token token) { return token & 0xffffff; }

struct MethodSignature {
    bool is_static = false;
    std::uint32_t generic_count = 0;
    std::string return_type;
    std::vector<std::string> parameters;
    std::string render(std::string_view name) const {
        return (is_static ? "static " : "") + return_type + " " + std::string(name) +
            (generic_count ? "<" + std::to_string(generic_count) + ">" : "") + "(" + join(parameters, ", ") + ")";
    }
};

class SignatureReader {
public:
    Bytes data;
    std::size_t position = 0;
    bool failed = false;
    std::function<std::optional<std::string>(Token)> resolve;
    SignatureReader(Bytes bytes, std::function<std::optional<std::string>(Token)> resolver)
        : data(bytes), resolve(std::move(resolver)) {}
    std::uint8_t byte() {
        if (position >= data.size()) { failed = true; return 0; }
        return std::to_integer<std::uint8_t>(data[position++]);
    }
    Bytes take(std::size_t size) {
        if (size > data.size() - position) { failed = true; position = data.size(); return {}; }
        auto out = data.subspan(position, size); position += size; return out;
    }
    std::uint32_t compressed() {
        auto first = byte();
        if (!(first & 0x80)) return first;
        if (!(first & 0x40)) return (std::uint32_t(first & 0x3f) << 8) | byte();
        if (first & 0x20) { failed = true; return 0; }
        auto second = byte(), third = byte(), fourth = byte();
        return (std::uint32_t(first & 0x1f) << 24) | (std::uint32_t(second) << 16) | (std::uint32_t(third) << 8) | fourth;
    }
    std::uint32_t count() { auto n = compressed(); if (n > 1024) { failed = true; return 0; } return n; }
    Token type_token() {
        auto coded = compressed();
        constexpr std::array<Token, 3> tables{kTypeDef, kTypeRef, kTypeSpec};
        if ((coded & 3) == 3 || !(coded >> 2) || (coded >> 2) > 0xffffff) { failed = true; return 0; }
        return tables[coded & 3] | (coded >> 2);
    }
    std::string type(unsigned depth = 0) {
        if (failed || depth > 32) { failed = true; return {}; }
        auto element = byte();
        static const std::map<unsigned, std::string_view> primitive{
            {1,"void"},{2,"bool"},{3,"char"},{4,"sbyte"},{5,"byte"},{6,"short"},{7,"ushort"},
            {8,"int"},{9,"uint"},{10,"long"},{11,"ulong"},{12,"float"},{13,"double"},{14,"string"},
            {0x16,"typedref"},{0x18,"IntPtr"},{0x19,"UIntPtr"},{0x1c,"object"}};
        if (auto it = primitive.find(element); it != primitive.end()) return std::string(it->second);
        switch (element) {
        case 0x11: case 0x12: {
            auto name = resolve(type_token()); if (!name) failed = true; return name.value_or("");
        }
        case 0x0f: return type(depth + 1) + "*";
        case 0x10: return "ref " + type(depth + 1);
        case 0x1d: return type(depth + 1) + "[]";
        case 0x45: return "pinned " + type(depth + 1);
        case 0x1f: case 0x20: {
            if (!resolve(type_token())) failed = true;
            return type(depth + 1);
        }
        case 0x13: return "!" + std::to_string(compressed());
        case 0x1e: return "!!" + std::to_string(compressed());
        case 0x15: {
            auto base = type(depth + 1); auto n = count(); std::vector<std::string> arguments;
            for (unsigned i = 0; i < n; ++i) arguments.push_back(type(depth + 1));
            return base + "<" + join(arguments, ", ") + ">";
        }
        case 0x14: {
            auto base = type(depth + 1); auto rank = count();
            for (int part = 0; part < 2; ++part) { auto n = count(); for (unsigned i = 0; i < n; ++i) (void)compressed(); }
            return base + "[" + std::string(rank ? rank - 1 : 0, ',') + "]";
        }
        case 0x1b: (void)method(depth + 1); return "fnptr";
        case 0x41: return "...";
        default: failed = true; return {};
        }
    }
    MethodSignature method(unsigned depth = 0) {
        MethodSignature out;
        auto flags = byte(); out.is_static = !(flags & 0x20);
        if (flags & 0x10) out.generic_count = compressed();
        auto n = count(); out.return_type = type(depth);
        for (unsigned i = 0; i < n; ++i) out.parameters.push_back(type(depth));
        return out;
    }
};

struct Metadata {
    Bytes bytes;
    std::map<std::string_view, Bytes> streams;
    std::unique_ptr<void, decltype(&md_destroy_handle)> handle{nullptr, md_destroy_handle};
    ManagedInfo result;
    std::vector<std::string>& gaps;
    std::map<Token, Token> nesting;
    std::map<Token, std::optional<std::string>> names;
    std::set<Token> resolving;
    std::map<Token, std::size_t> type_indices, assembly_indices;
    std::map<Token, std::pair<std::size_t, std::size_t>> method_indices;
    std::set<std::size_t> resource_name_positions;

    Metadata(Bytes data, std::vector<std::string>& errors) : bytes(data), gaps(errors) {}
    void gap(std::string_view reason) { gaps.emplace_back(reason); }
    Bytes stream(std::string_view name) const { auto it = streams.find(name); return it == streams.end() ? Bytes{} : it->second; }
    bool open() {
        if (integer(bytes, 0, 4) != 0x424a5342 || !fits(bytes, 0, 20)) { gap("The CLI metadata root is truncated or invalid; managed records were not obtained."); return false; }
        auto length = *integer(bytes, 12, 4);
        auto start = 16 + ((length + 3) & ~std::uint64_t{3});
        if (!fits(bytes, 16, length) || !fits(bytes, start, 4)) { gap("The CLI version header is truncated; managed records were not obtained."); return false; }
        if (auto version = c_string(bytes, 16, 16 + length)) result.runtime_version = utf8(*version);
        auto count = *integer(bytes, start + 2, 2); start += 4;
        for (std::uint64_t i = 0; i < count; ++i) {
            if (!fits(bytes, start, 8)) { gap("CLI stream descriptors are truncated; managed records were not obtained."); return false; }
            auto pos = *integer(bytes, start, 4), size = *integer(bytes, start + 4, 4); start += 8;
            auto name = c_string(bytes, start, std::min<std::uint64_t>(bytes.size(), start + 32));
            if (!name || !fits(bytes, pos, size)) { gap("A CLI stream has an invalid name or range; managed records were not obtained."); return false; }
            if (*name != "#~" && *name != "#-" && *name != "#Strings" && *name != "#US" && *name != "#Blob" && *name != "#GUID" && *name != "#JTD") {
                gap("The CLI metadata contains an unsupported stream; managed records were not obtained."); return false;
            }
            if (!streams.emplace(*name, bytes.subspan(static_cast<std::size_t>(pos), static_cast<std::size_t>(size))).second || (*name == "#Strings" && !size)) {
                gap("CLI streams have duplicate identities or an unsupported empty string heap; managed records were not obtained."); return false;
            }
            start += (name->size() + 1 + 3) & ~std::uint64_t{3};
        }
        if (streams.contains("#~") == streams.contains("#-")) {
            gap("The CLI metadata does not declare a unique table stream; managed records were not obtained."); return false;
        }
        auto tables = stream(streams.contains("#~") ? "#~" : "#-");
        auto valid = integer(tables, 8, 8);
        // DNMD asserts on unknown table IDs and on present tables with zero rows.
        // Its non-PDB build supports the CLI tables from Module through GenericParamConstraint.
        constexpr auto kSupportedTables = (std::uint64_t{1} << (mdtid_GenericParamConstraint + 1)) - 1;
        if (!fits(tables, 0, 24) || !valid || (*valid & ~kSupportedTables)) {
            gap("The CLI table header is truncated or declares unsupported tables; managed records were not obtained."); return false;
        }
        std::uint64_t row_count_offset = 24;
        for (auto remaining = *valid; remaining; remaining >>= 1) {
            if (!(remaining & 1)) continue;
            auto rows = integer(tables, row_count_offset, 4);
            if (!rows || !*rows || *rows > 0xffffff) {
                gap("The CLI table row counts are truncated, zero or exceed the RID range; managed records were not obtained."); return false;
            }
            row_count_offset += 4;
        }
        mdhandle_t raw{};
        if (!md_create_handle(bytes.data(), bytes.size(), &raw)) { gap("DNMD could not read the CLI metadata tables; managed records were not obtained."); return false; }
        handle.reset(raw); return true;
    }
    std::optional<std::size_t> heap_position(Bytes heap, const void* pointer, std::size_t size) {
        auto begin = reinterpret_cast<std::uintptr_t>(heap.data()), address = reinterpret_cast<std::uintptr_t>(pointer);
        if (address < begin || address - begin > heap.size() || size > heap.size() - (address - begin)) return {};
        return address - begin;
    }
    template<class F> void rows(mdtable_id_t id, F action) {
        mdcursor_t row{}; std::uint32_t count{};
        if (!md_create_cursor(handle.get(), id, &row, &count)) return;
        for (std::uint32_t i = 0; i < count; ++i) {
            Token token{}; (void)md_cursor_to_token(row, &token); action(row, token);
            if (i + 1 < count && !md_cursor_next(&row)) { gap("A CLI metadata table ended early; only complete records were retained."); break; }
        }
    }
    std::optional<mdcursor_t> cursor(Token token) {
        mdcursor_t row{}; if (!md_token_to_cursor(handle.get(), token, &row)) return {}; return row;
    }
    std::optional<std::string> text(mdcursor_t row, col_index_t column) {
        char const* value{};
        if (md_get_column_value_as_utf8(row, column, &value)) {
            auto heap = stream("#Strings");
            if (auto pos = heap_position(heap, value, 0)) if (auto raw = c_string(heap, *pos, heap.size())) if (auto out = utf8(*raw)) return out;
        }
        gap("Some CLI names are outside their string heap, unterminated or invalid UTF-8; those names were not obtained."); return {};
    }
    std::optional<Bytes> blob(mdcursor_t row, col_index_t column) {
        std::uint8_t const* value{}; std::uint32_t length{};
        if (md_get_column_value_as_blob(row, column, &value, &length)) {
            auto heap = stream("#Blob");
            if (auto pos = heap_position(heap, value, length)) return heap.subspan(*pos, length);
        }
        gap("Some CLI blobs exceed their heap or have invalid lengths; affected signatures or attribute values were not obtained."); return {};
    }
    Token reference(mdcursor_t row, col_index_t column) {
        Token token{}; if (!md_get_column_value_as_token(row, column, &token)) return 0; return rid(token) ? token : 0;
    }
    std::uint32_t number(mdcursor_t row, col_index_t column) {
        std::uint32_t value{}; if (!md_get_column_value_as_constant(row, column, &value)) gap("Some CLI numeric columns could not be read; affected declarations are incomplete."); return value;
    }
    std::optional<std::string> resolve(Token token) {
        if (!token) return {};
        if (auto found = names.find(token); found != names.end()) return found->second;
        if (resolving.size() >= 64 || !resolving.insert(token).second) { gap("CLI type names contain cyclic or excessive nesting; affected names were not obtained."); return {}; }
        std::optional<std::string> out;
        if (auto row = cursor(token)) {
            if (table(token) == kTypeDef || table(token) == kTypeRef) {
                auto name = text(*row, table(token) == kTypeDef ? mdtTypeDef_TypeName : mdtTypeRef_TypeName);
                Token outer = 0;
                if (table(token) == kTypeDef) { if (auto it = nesting.find(token); it != nesting.end()) outer = it->second; }
                else { auto scope = reference(*row, mdtTypeRef_ResolutionScope); if (table(scope) == kTypeRef) outer = scope; }
                if (name) {
                    if (outer) { if (auto parent = resolve(outer)) out = *parent + "/" + *name; }
                    else if (auto ns = text(*row, table(token) == kTypeDef ? mdtTypeDef_TypeNamespace : mdtTypeRef_TypeNamespace)) out = ns->empty() ? *name : *ns + "." + *name;
                }
            } else if (table(token) == kTypeSpec) {
                if (auto data = blob(*row, mdtTypeSpec_Signature)) {
                    SignatureReader reader(*data, [this](Token t) { return resolve(t); }); auto name = reader.type();
                    if (!reader.failed) out = std::move(name);
                }
            }
        }
        resolving.erase(token); names.emplace(token, out); return out;
    }
    std::optional<MethodSignature> method_signature(mdcursor_t row, col_index_t column) {
        if (auto data = blob(row, column)) {
            SignatureReader reader(*data, [this](Token t) { return resolve(t); }); auto sig = reader.method();
            if (!reader.failed) return sig;
        }
        gap("Some CLI method signatures could not be decoded; confirmed names were retained without signatures."); return {};
    }
    std::optional<std::string> member_signature(mdcursor_t row, std::string_view name) {
        auto data = blob(row, mdtMemberRef_Signature); if (!data) return {};
        SignatureReader reader(*data, [this](Token t) { return resolve(t); });
        std::string out;
        if (!data->empty() && std::to_integer<unsigned>(data->front()) == 6) { (void)reader.byte(); out = reader.type(); }
        else out = reader.method().render(name);
        if (reader.failed) { gap("Some CLI member signatures could not be decoded; confirmed member names were retained."); return {}; }
        return out;
    }
    Token generic_type(Token token) {
        auto row = cursor(token); if (!row || table(token) != kTypeSpec) return 0;
        auto data = blob(*row, mdtTypeSpec_Signature); if (!data) return 0;
        SignatureReader reader(*data, [](Token) { return std::optional<std::string>{}; });
        if (reader.byte() != 0x15) return 0;
        auto kind = reader.byte(); if (kind != 0x11 && kind != 0x12) return 0;
        auto result_token = reader.type_token(); return reader.failed ? 0 : result_token;
    }
    std::optional<std::size_t> assembly(Token token) {
        std::set<Token> seen;
        for (unsigned depth = 0; token && depth < 64; ++depth) {
            if (!seen.insert(token).second) break;
            if (table(token) == kAssemblyRef) { auto it = assembly_indices.find(token); if (it != assembly_indices.end()) return it->second; break; }
            auto row = cursor(token); if (!row) break;
            if (table(token) == kTypeRef) token = reference(*row, mdtTypeRef_ResolutionScope);
            else if (table(token) == kTypeSpec) token = generic_type(token);
            else break;
        }
        return {};
    }
    std::string version(mdcursor_t row, bool assembly_def) {
        auto major = number(row, assembly_def ? mdtAssembly_MajorVersion : mdtAssemblyRef_MajorVersion);
        auto minor = number(row, assembly_def ? mdtAssembly_MinorVersion : mdtAssemblyRef_MinorVersion);
        auto build = number(row, assembly_def ? mdtAssembly_BuildNumber : mdtAssemblyRef_BuildNumber);
        auto revision = number(row, assembly_def ? mdtAssembly_RevisionNumber : mdtAssemblyRef_RevisionNumber);
        return std::to_string(major) + "." + std::to_string(minor) + "." + std::to_string(build) + "." + std::to_string(revision);
    }
    void build(std::uint32_t entry, bool collect_text);
    void strings();
};

void Metadata::build(std::uint32_t entry, bool collect_text) {
    rows(mdtid_NestedClass, [&](auto row, Token) {
        auto nested = reference(row, mdtNestedClass_NestedClass), outer = reference(row, mdtNestedClass_EnclosingClass);
        if (nested && outer) nesting.emplace(nested, outer);
    });
    rows(mdtid_Assembly, [&](auto row, Token) { if (!result.assembly_name) { result.assembly_name = text(row, mdtAssembly_Name); result.assembly_version = version(row, true); } });
    rows(mdtid_AssemblyRef, [&](auto row, Token token) {
        if (auto name = text(row, mdtAssemblyRef_Name)) { assembly_indices.emplace(token, result.assemblies.size()); result.assemblies.push_back({*name, version(row, false)}); }
    });
    rows(mdtid_TypeDef, [&](auto, Token token) {
        if (auto name = resolve(token)) { type_indices.emplace(token, result.types.size()); result.types.push_back({*name, {}}); }
        else gap("Some CLI types have unresolved names or nesting; those types were not obtained.");
    });
    // The local key is used only to avoid misreporting a generic instance's own member as an external API.
    using OwnedKey = std::tuple<Token, std::string, std::string>;
    std::map<OwnedKey, std::size_t> owned;
    rows(mdtid_MethodDef, [&](auto row, Token token) {
        Token owner{};
        if (!md_find_token_of_range_element(row, &owner) || !type_indices.contains(owner)) { gap("Some CLI methods have no confirmed declaring type; those methods were not obtained."); return; }
        auto name = text(row, mdtMethodDef_Name); if (!name) return;
        auto type_index = type_indices.at(owner); auto& type = result.types[type_index];
        ManagedMethod method{*name, {}, ManagedEntry::None};
        if (auto signature = method_signature(row, mdtMethodDef_Signature)) method.signature = signature->render(*name);
        if (!(result.flags & 0x10) && entry == token) method.entry = ManagedEntry::Declared;
        else if (type.name == "<Module>" && *name == ".cctor") method.entry = ManagedEntry::ModuleInitializer;
        method_indices.emplace(token, std::pair{type_index, type.methods.size()}); type.methods.push_back(std::move(method));
        if (auto data = blob(row, mdtMethodDef_Signature)) ++owned[{owner, *name, std::string(as_text(*data))}];
    });
    if (!(result.flags & 0x10) && entry && !method_indices.contains(entry)) gap("The declared CLI entry method could not be resolved to a preview method.");
    rows(mdtid_Field, [&](auto row, Token) {
        Token owner{}; if (!md_find_token_of_range_element(row, &owner) || !type_indices.contains(owner)) return;
        auto name = text(row, mdtField_Name); auto data = blob(row, mdtField_Signature);
        if (name && data) ++owned[{owner, *name, std::string(as_text(*data))}];
    });
    rows(mdtid_MemberRef, [&](auto row, Token) {
        auto parent = reference(row, mdtMemberRef_Class); auto name = text(row, mdtMemberRef_Name);
        std::optional<std::string> type_name;
        if (table(parent) == kMethod) {
            if (auto it = method_indices.find(parent); it != method_indices.end()) {
                const auto& type = result.types[it->second.first]; type_name = type.name + "::" + type.methods[it->second.second].name;
            }
        } else if (table(parent) == kTypeDef || table(parent) == kTypeRef || table(parent) == kTypeSpec) type_name = resolve(parent);
        else if (auto parent_row = cursor(parent); parent_row && table(parent) == 0x1a000000) type_name = text(*parent_row, mdtModuleRef_Name);
        if (!name || !type_name) { gap("Some CLI external members have unresolved names or owners; those members were not obtained."); return; }
        if (table(parent) == kTypeSpec) if (auto base = generic_type(parent); table(base) == kTypeDef) {
            auto data = blob(row, mdtMemberRef_Signature);
            if (data) { auto it = owned.find({base, *name, std::string(as_text(*data))}); if (it != owned.end() && it->second == 1) return; }
        }
        result.external_members.push_back({*type_name, *name, member_signature(row, *name), assembly(parent)});
    });
    rows(mdtid_ImplMap, [&](auto row, Token) {
        auto method = reference(row, mdtImplMap_MemberForwarded), module = reference(row, mdtImplMap_ImportScope);
        if (table(method) != kMethod) return;
        auto index = method_indices.find(method); auto module_row = cursor(module);
        if (index == method_indices.end() || !module_row) { gap("Some CLI P/Invoke declarations have unresolved methods or modules; those imports were not obtained."); return; }
        auto name = text(row, mdtImplMap_ImportName), module_name = text(*module_row, mdtModuleRef_Name);
        if (name && module_name) result.imports.push_back({*module_name, *name, index->second.first, index->second.second});
    });
    rows(mdtid_ManifestResource, [&](auto row, Token) {
        auto name = text(row, mdtManifestResource_Name); if (!name) return;
        char const* name_pointer{};
        if (md_get_column_value_as_utf8(row, mdtManifestResource_Name, &name_pointer))
            if (auto pos = heap_position(stream("#Strings"), name_pointer, 0)) resource_name_positions.insert(*pos);
        std::optional<std::string> linked;
        if (auto implementation = reference(row, mdtManifestResource_Implementation)) {
            auto target = cursor(implementation);
            if (target && table(implementation) == 0x26000000) linked = text(*target, mdtFile_Name);
            else if (target && table(implementation) == kAssemblyRef) linked = text(*target, mdtAssemblyRef_Name);
            else if (target && table(implementation) == 0x27000000) linked = text(*target, mdtExportedType_TypeName);
            if (!linked) gap("Some linked CLI resource targets could not be resolved; only their names were retained.");
        }
        result.resources.push_back({*name, linked});
    });
    if (collect_text) strings();
}

void Metadata::strings() {
    result.strings.emplace();
    auto add = [&](ManagedStringSource source, std::optional<std::string> value) {
        if (value && !value->empty()) result.strings->push_back({source, std::move(*value)});
        else if (!value) gap("Some CLI strings have invalid encodings; those string values were not obtained.");
    };
    auto users = stream("#US"); std::size_t position = 1;
    while (position < users.size()) {
        if (users[position] == std::byte{0}) { ++position; continue; }
        mduserstringcursor_t cursor_value = static_cast<mduserstringcursor_t>(position); mduserstring_t value{}; std::uint32_t heap_index{};
        if (!md_walk_user_string_heap(handle.get(), &cursor_value, &value, &heap_index) || cursor_value <= 0 || static_cast<std::size_t>(cursor_value) <= position) {
            gap("The CLI user string heap has an invalid length prefix; its remaining values were not obtained."); break;
        }
        if (value.str_bytes) {
            auto start = heap_position(users, value.str, value.str_bytes);
            if (!start) { gap("A CLI user string exceeds its heap; remaining values were not obtained."); break; }
            add(ManagedStringSource::User, utf16(users.subspan(*start, value.str_bytes - 1)));
        }
        position = static_cast<std::size_t>(cursor_value);
    }
    auto identifiers = stream("#Strings"); position = 0;
    while (position < identifiers.size()) {
        auto raw = c_string(identifiers, position, identifiers.size());
        if (!raw) { gap("The CLI identifier heap has no final terminator; its remaining names were not obtained."); break; }
        if (!raw->empty()) { auto value = utf8(*raw); auto source = resource_name_positions.contains(position) ? ManagedStringSource::ResourceName : ManagedStringSource::Identifier; add(source, std::move(value)); }
        position += raw->size() + 1;
    }
    std::set<std::size_t> seen;
    std::map<Token, std::optional<MethodSignature>> constructors;
    rows(mdtid_CustomAttribute, [&](auto row, Token) {
        auto constructor = reference(row, mdtCustomAttribute_Type);
        auto found = constructors.find(constructor);
        if (found == constructors.end()) {
            std::optional<MethodSignature> signature;
            if (auto target = cursor(constructor); target && (table(constructor) == kMethod || table(constructor) == 0x0a000000)) signature = method_signature(*target, table(constructor) == kMethod ? mdtMethodDef_Signature : mdtMemberRef_Signature);
            found = constructors.emplace(constructor, std::move(signature)).first;
        }
        if (!found->second) return;
        auto data = blob(row, mdtCustomAttribute_Value); if (!data || integer(*data, 0, 2) != 1) return;
        SignatureReader reader(*data, [](Token) { return std::optional<std::string>{}; }); (void)reader.take(2);
        static const std::map<std::string_view, unsigned> widths{{"bool",1},{"sbyte",1},{"byte",1},{"char",2},{"short",2},{"ushort",2},{"int",4},{"uint",4},{"float",4},{"long",8},{"ulong",8},{"double",8}};
        for (const auto& parameter : found->second->parameters) {
            if (parameter == "string") {
                if (reader.position < data->size() && (*data)[reader.position] == std::byte{0xff}) { (void)reader.byte(); continue; }
                auto length = reader.compressed(); auto start = reader.position; auto content = reader.take(length);
                if (reader.failed) break;
                auto absolute = heap_position(stream("#Blob"), data->data() + start, length);
                if (!content.empty() && absolute && seen.insert(*absolute).second) add(ManagedStringSource::AttributeValue, utf8(as_text(content)));
            } else { auto width = widths.find(parameter); if (width == widths.end()) break; (void)reader.take(width->second); }
            if (reader.failed) break;
        }
    });
}
} // namespace

ManagedInfo collect_managed(Bytes metadata, std::uint32_t flags, std::uint32_t entry, bool collect_text, std::vector<std::string>& gaps) {
    Metadata reader(metadata, gaps); reader.result.flags = flags;
    if (reader.open()) reader.build(entry, collect_text);
    return std::move(reader.result);
}
} // namespace symbol_parser::detail

namespace symbol_parser {
ManagedSelection select_managed(const ManagedInfo& info) {
    ManagedSelection result;
    auto is_entry = [](const ManagedType& type) { return std::ranges::any_of(type.methods, [](const auto& method) { return method.entry != ManagedEntry::None; }); };
    for (std::size_t i = 0; i < info.types.size(); ++i) {
        const auto& type = info.types[i]; bool generated = false;
        for (auto part : detail::split(type.name, "/")) if (part.starts_with('<')) generated = true;
        if (generated) continue;
        SelectedManagedType selected{i, {}};
        for (std::size_t j = 0; j < type.methods.size(); ++j) selected.method_indices.push_back(j);
        std::stable_sort(selected.method_indices.begin(), selected.method_indices.end(), [&](auto a, auto b) { return (type.methods[a].entry != ManagedEntry::None) > (type.methods[b].entry != ManagedEntry::None); });
        result.types.push_back(std::move(selected));
    }
    std::stable_sort(result.types.begin(), result.types.end(), [&](const auto& a, const auto& b) { return is_entry(info.types[a.type_index]) > is_entry(info.types[b.type_index]); });
    static const detail::Names system{"mscorlib","netstandard","WindowsBase","PresentationCore","PresentationFramework","Accessibility"};
    std::set<std::pair<std::size_t, std::string>> hidden;
    for (std::size_t i = 0; i < info.external_members.size(); ++i) {
        const auto& member = info.external_members[i];
        if (member.assembly_index) {
            const auto& name = info.assemblies[*member.assembly_index].name;
            if (system.contains(name) || name.starts_with("System") || name.starts_with("Microsoft.")) { hidden.emplace(*member.assembly_index, member.type_name); continue; }
        }
        result.external_member_indices.push_back(i);
    }
    result.system_type_groups = hidden.size(); return result;
}
} // namespace symbol_parser
