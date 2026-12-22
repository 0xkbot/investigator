#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <vector>

namespace investigator::frequency {
struct Day {
    std::int64_t date = 0; // Local calendar days since the epoch; drives trend and contiguous holdout blocks.
    unsigned weekday = 0; // chrono weekday encoding: Sunday=0, Saturday=6.
    std::array<std::uint64_t, 24> counts{};
    std::uint32_t complete_hours = 0; // Low 24 bits; uncovered hours never become training zeros.
    bool regular = true; // False on DST/offset-transition days; excludes them from fitting and scoring.
};
struct Assessment {
    std::size_t day = 0; // Index in the caller's Day span, not a compacted training-row index.
    unsigned hour = 0;
    std::optional<double> expected_count; // Absent if no usable held-out model; zero is a known zero baseline.
    // Predictive upper-tail surprise, used only to order investigation leads.
    std::optional<double> score;
};
// Scores nonzero complete hours. Each time block is held out from both model
// selection and robust refitting; covered zero hours remain in the training set.
// Results follow input date/hour order. Unavailable assessments have neither optional value.
// Non-deviations have score zero; a known zero baseline keeps a finite positive score.
// Cancellation discards partial results. No Windows runtime or caller state is retained.
std::vector<Assessment> assess(std::span<const Day> days,
    const std::function<bool()>& stopped = {});
}
