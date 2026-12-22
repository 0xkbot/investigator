#pragma once

#include <cstddef>
#include <span>
#include <string_view>
#include <vector>

#include "parsing.h"

namespace symbol_parser {

struct SelectedModule {
    std::size_t module_index;                  // LanguageInfo.modules 的下标
    std::vector<std::size_t> type_indices;     // 该模块 types 中保留节点的下标
};

struct LanguageSelection {
    std::vector<SelectedModule> modules;        // 保留原顺序，允许节点没有具体成员
    std::vector<std::size_t> symbol_indices;   // 完整 symbols 中保留项的下标，升序
    std::vector<std::size_t> source_path_indices; // 完整 source_paths 中保留项的下标
};

// 只排除系统／标准库、已登记库框架和有结构依据的包管理器依赖。
// 各数组未取得时对应选择为空，其覆盖仍由 parse_pe 的结果与 gaps 表达。
// 不按展示预算截断，不移除导出重复项；这些展示安排由调用方处理。
LanguageSelection select_symbols(const LanguageInfo& language);

struct StringDisplay {
    std::size_t string_index;                  // PeFile.strings 或 ManagedInfo.strings 的下标，每项最多出现一次
    std::string_view text;                     // 候选的实际展示文字，长文本由预览预算决定是否展示
    std::size_t byte_cost;                     // 此行最终 UTF-8 输出成本，含转义、分隔及换行，须大于零
};

struct StringSelection {
    std::vector<std::size_t> string_indices;   // PeFile.strings 下标，按最终阅读顺序排列
    std::size_t unselected;                    // 有展示资格但未被选中的候选数
};

// file.strings 须已取得；displays 由同一 file 构造，只列调用方能够展示的项。
// 内容分析使用原始 value，text 只用于最终展示去重，byte_cost 只用于预算。
// 选择返回的总成本不超过 budget_bytes；零预算时不选择，仍计算 unselected。
// 输入借用仅到调用结束，结果只拥有下标与计数；不保存 text 的视图。
StringSelection select_strings(const PeFile& file, std::span<const StringDisplay> displays, std::size_t budget_bytes);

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

} // namespace symbol_parser
