#include "tools/overview_frequency.h"

#include <algorithm>
#include <cmath>
#include <iostream>
#include <stdexcept>

using namespace investigator::frequency;
namespace {
void check(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
std::vector<Day> history(std::size_t n, std::uint64_t count) {
    std::vector<Day> days(n);
    for (std::size_t i = 0; i < n; ++i) {
        days[i].date = static_cast<std::int64_t>(i);
        days[i].weekday = static_cast<unsigned>(i % 7);
        days[i].complete_hours = 0xffffffu;
        days[i].counts.fill(count);
    }
    return days;
}
const Assessment& find(const std::vector<Assessment>& rows, std::size_t day, unsigned hour) {
    auto at = std::ranges::find_if(rows, [&](const auto& row) { return row.day == day && row.hour == hour; });
    if (at == rows.end()) throw std::runtime_error("missing observed complete hour");
    return *at;
}
void held_out_baseline() {
    auto days = history(10, 100);
    days[5].counts[12] = 150;
    const auto rows = assess(days);
    const auto& peak = find(rows, 5, 12);
    check(peak.expected_count && std::abs(*peak.expected_count - 100) < .01, "held-out spike must not inflate its baseline");
    check(peak.score && *peak.score > 0, "50 percent increase must not be rejected by a doubling threshold");
    check(std::ranges::count_if(rows, [](const auto& row) { return row.score && *row.score > 0; }) == 1,
        "rounding in a constant history must not manufacture positive deviations");
}
void sparse_and_unknown() {
    auto days = history(5, 0);
    days[2].counts[3] = 1;
    auto rows = assess(days);
    const auto& rare = find(rows, 2, 3);
    check(rare.expected_count == 0 && rare.score && std::isfinite(*rare.score) && *rare.score > 0,
        "one record above a known zero baseline remains a finite-ranked lead");
    days.resize(1); days[0].counts[3] = 1;
    rows = assess(days);
    check(!find(rows, 0, 3).expected_count, "one day cannot be its own held-out training set");
}
void coverage() {
    auto days = history(8, 4);
    days[3].complete_hours &= ~(1u << 6);
    days[3].counts[6] = 1000000;
    days[4].regular = false;
    const auto rows = assess(days);
    check(!std::ranges::any_of(rows, [](const auto& row) { return row.day == 4 || (row.day == 3 && row.hour == 6); }),
        "partial hours and irregular days must not enter complete-hour evaluation");
    const auto& ordinary = find(rows, 5, 6);
    check(ordinary.expected_count && std::abs(*ordinary.expected_count - 4) < .01,
        "uncovered counts must not enter other hours' baselines");
}
void learned_clock_pattern() {
    auto days = history(28, 2);
    for (auto& day : days) for (unsigned h = 8; h < 19; ++h) day.counts[h] = 50;
    days[15].counts[3] = 20;
    days[15].counts[12] = 60;
    const auto rows = assess(days);
    const auto& night = find(rows, 15, 3);
    const auto& noon = find(rows, 15, 12);
    check(night.expected_count && noon.expected_count && *night.expected_count < 3 && *noon.expected_count > 45,
        "the machine's daily pattern must be learned, not a global constant");
    check(night.score && noon.score && *night.score > *noon.score,
        "small unusual night activity can outrank a larger ordinary daytime count");
}
void cancellation() {
    auto days = history(28, 3);
    check(assess(days, [] { return true; }).empty(), "pre-cancelled fit must return no partial assessments");
    unsigned checks = 0;
    check(assess(days, [&] { return ++checks > 40; }).empty(), "cancellation during fitting must discard partial assessments");
}
}
int main() {
    try {
        held_out_baseline(); sparse_and_unknown(); coverage(); learned_clock_pattern(); cancellation();
        std::cout << "security frequency regression checks passed\n";
        return 0;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
