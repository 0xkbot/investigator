#include "tools/overview.h"
#include "config.h"
#include <array>
#include <iostream>
#include <stdexcept>

using namespace investigator;
int main() {
    const auto original = g_config.llm.working_context_tokens;
    try {
        ProjectionSection activity{"Event activity", {}};
        ProjectionSection alerts{"Security alerts", {}};
        activity.header = alerts.header = "value";
        for (std::size_t i = 0; i < 20; ++i) {
            activity.rows.push_back({"activity-" + std::to_string(i) + std::string(180, 'a'), 1, {}, i});
            activity.rows.back().selection_order = 2 * i;
            alerts.rows.push_back({"alert-" + std::to_string(i) + std::string(180, 'b'), 1, {}, i});
            alerts.rows.back().selection_order = 2 * i + 1;
        }
        g_config.llm.working_context_tokens = 2000;
        const auto text = render_projection(std::array{ProjectionGroup{"Event logs", {activity, alerts}}});
        if (text.size() > 1200 || text.find("activity-0") == std::string::npos ||
            text.find("alert-0") == std::string::npos ||
            text.find("not shown due to display budget.") == std::string::npos ||
            text.find("folded:") != std::string::npos || text.find("query ") != std::string::npos)
            throw std::runtime_error("shared budget must retain both activity and product-alert leads");
        for (auto& row : activity.rows) row.selection_order.reset();
        for (auto& row : alerts.rows) row.selection_order.reset();
        const auto ordinary = render_projection(std::array{ProjectionGroup{"Event logs", {activity, alerts}}});
        if (ordinary.find("activity-0") == std::string::npos || ordinary.find("alert-0") == std::string::npos)
            throw std::runtime_error("default allocation must give both sections a byte-share opportunity");
        g_config.llm.working_context_tokens = 128000;
        // An unlimited display retains all candidates in their display order.
        const auto full = render_projection(std::array{ProjectionGroup{"Event logs", {activity, alerts}}});
        if (full.find("activity-19") == std::string::npos || full.find("alert-19") == std::string::npos)
            throw std::runtime_error("full budget lost candidates");
        g_config.llm.working_context_tokens = original;
        std::cout << "security projection budget checks passed\n";
        return 0;
    } catch (const std::exception& e) {
        g_config.llm.working_context_tokens = original;
        std::cerr << e.what() << '\n'; return 1;
    }
}
