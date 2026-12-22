#include "tools/overview_frequency.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <map>
#include <numeric>
#include <utility>

namespace investigator::frequency {
namespace {
// Shift small arguments, then use Stirling corrections without subtracting large lgamma values.
long double log_beta(long double a, long double b) {
    long double correction = 0;
    while (a < 8) { correction += std::log(a + b) - std::log(a); a += 1; }
    while (b < 8) { correction += std::log(a + b) - std::log(b); b += 1; }
    const auto stirling = [](long double x) {
        const long double inverse = 1 / x, square = inverse * inverse;
        return inverse * (1.0L / 12 - square * (1.0L / 360 - square * (1.0L / 1260 -
            square * (1.0L / 1680 - square / 1188))));
    };
    const long double sum = a + b;
    const long double log_a = a > b ? std::log1p(-b / sum) : std::log(a / sum);
    const long double log_b = b > a ? std::log1p(-a / sum) : std::log(b / sum);
    return correction + (a - .5L) * log_a + (b - .5L) * log_b - .5L * std::log(sum) +
        .91893853320467274178L + stirling(a) + stirling(b) - stirling(sum);
}
// Modified Lentz evaluation of the incomplete-beta continued fraction (NIST 8.17).
std::optional<double> beta_fraction(double a, double b, double x) {
    constexpr double tiny = 1e-300;
    const auto nonzero = [](double v) { return std::abs(v) < tiny ? std::copysign(tiny, v) : v; };
    double c = 1, d = 1 / nonzero(1 - (a + b) * x / (a + 1)), f = d;
    for (unsigned m = 1; m <= 512; ++m) {
        const double j = static_cast<double>(m), j2 = 2 * j;
        const auto step = [&](double v) {
            d = 1 / nonzero(1 + v * d);
            c = nonzero(1 + v / c);
            const double delta = c * d;
            f *= delta;
            return delta;
        };
        step(j * (b - j) * x / ((a + j2 - 1) * (a + j2)));
        const double delta = step(-(a + j) * (a + b + j) * x / ((a + j2) * (a + j2 + 1)));
        if (!std::isfinite(f)) return std::nullopt;
        if (std::abs(delta - 1) <= 1e-12) return f;
    }
    return std::nullopt;
}
std::optional<double> beta_cdf(double x, double a, double b) {
    if (!(a > 0 && b > 0) || !std::isfinite(a + b)) return std::nullopt;
    if (x <= 0) return 0;
    if (x >= 1) return 1;
    if (x > (a + 1) / (a + b + 2)) {
        const auto complement = beta_cdf(1 - x, b, a);
        return complement ? std::optional{std::clamp(1 - *complement, 0.0, 1.0)} : std::nullopt;
    }
    const auto fraction = beta_fraction(a, b, x);
    if (!fraction || *fraction <= 0) return std::nullopt;
    const long double log_value = -log_beta(a, b) +
        a * std::log(static_cast<long double>(x)) + b * std::log1p(-static_cast<long double>(x)) + std::log(*fraction / a);
    const double value = static_cast<double>(std::exp(log_value));
    return std::isfinite(value) ? std::optional{std::clamp(value, 0.0, 1.0)} : std::nullopt;
}
std::optional<double> count_tail(std::uint64_t count, double mean, double shape) {
    // NB P(X >= count) is the regularized beta at mean/(shape+mean), with parameters count/shape.
    if (static_cast<double>(count) <= mean) return 1;
    return beta_cdf(mean / (shape + mean), static_cast<double>(count), shape);
}

// Limits below bound numerical fitting work, not the normal event frequency.
constexpr unsigned kMaximumFolds = 8;
constexpr unsigned kFitIterations = 40;
constexpr double kMinimumShape = 1e-5, kMaximumShape = 1e6;
constexpr double kResidualLimit = 2.58;
struct Observation {
    std::size_t day;
    unsigned hour;
    double count, trend;
    bool weekend;
};
struct Design {
    unsigned terms = 0, reference_hour = 0; // Bits: hour-of-day, weekend, linear date trend.
    std::uint32_t zero_hours = 0, unseen_hours = 0;
    std::array<bool, 2> zero_week{}, unseen_week{};
    bool weekend_coefficient = true;
    std::size_t size() const { return 1 + ((terms & 1) ? 23u : 0u) + ((terms & 2) ? 1u : 0u) + ((terms & 4) ? 1u : 0u); }
    std::vector<std::pair<std::size_t, double>> values(const Observation& row) const {
        std::vector<std::pair<std::size_t, double>> result{{0, 1}};
        std::size_t next = 1;
        if (terms & 1) { if (row.hour != reference_hour) result.emplace_back(row.hour, 1); next += 23; }
        if (terms & 2) { if (weekend_coefficient && row.weekend) result.emplace_back(next, 1); ++next; }
        if (terms & 4) result.emplace_back(next, row.trend);
        return result;
    }
};
struct Fit {
    Design design;
    std::vector<double> coefficients;
    double shape = 1, likelihood = -std::numeric_limits<double>::infinity();
    bool zero = false;
    std::optional<double> mean(const Observation& row) const {
        if (zero) return 0;
        if ((design.terms & 1) && (design.unseen_hours & (1u << row.hour))) return {};
        if ((design.terms & 1) && (design.zero_hours & (1u << row.hour))) return 0;
        if ((design.terms & 2) && design.unseen_week[row.weekend ? 1 : 0]) return {};
        if ((design.terms & 2) && design.zero_week[row.weekend ? 1 : 0]) return 0;
        double eta = coefficients[0];
        std::size_t next = 1;
        if (design.terms & 1) { if (row.hour != design.reference_hour) eta += coefficients[row.hour]; next += 23; }
        if (design.terms & 2) { if (design.weekend_coefficient && row.weekend) eta += coefficients[next]; ++next; }
        if (design.terms & 4) eta += coefficients[next] * row.trend;
        // A divergent fit is unavailable, not a fabricated bounded prediction.
        if (!std::isfinite(eta) || eta < -700 || eta > 700) return {};
        const auto value = std::exp(eta);
        return std::isfinite(value) ? std::optional{value} : std::nullopt;
    }
};
bool cancelled(const std::function<bool()>& stop) { return stop && stop(); }

std::optional<std::vector<double>> solve(std::vector<double> matrix, std::vector<double> rhs) {
    const auto n = rhs.size();
    double scale = 0;
    for (std::size_t i = 0; i < n; ++i) scale = std::max(scale, std::abs(matrix[i * n + i]));
    if (!(scale > 0)) return {};
    for (std::size_t col = 0; col < n; ++col) {
        auto pivot = col;
        for (std::size_t row = col + 1; row < n; ++row)
            if (std::abs(matrix[row * n + col]) > std::abs(matrix[pivot * n + col])) pivot = row;
        if (std::abs(matrix[pivot * n + col]) <= scale * 1e-12) return {};
        for (std::size_t j = col; j < n; ++j) std::swap(matrix[col * n + j], matrix[pivot * n + j]);
        std::swap(rhs[col], rhs[pivot]);
        for (std::size_t row = col + 1; row < n; ++row) {
            const double factor = matrix[row * n + col] / matrix[col * n + col];
            for (std::size_t j = col + 1; j < n; ++j) matrix[row * n + j] -= factor * matrix[col * n + j];
            rhs[row] -= factor * rhs[col];
        }
    }
    std::vector<double> result(n);
    for (std::size_t i = n; i-- > 0;) {
        double value = rhs[i];
        for (std::size_t j = i + 1; j < n; ++j) value -= matrix[i * n + j] * result[j];
        result[i] = value / matrix[i * n + i];
        if (!std::isfinite(result[i])) return {};
    }
    return result;
}

double likelihood(std::span<const Observation> rows, const Fit& fit,
    std::span<const double> weights, const std::function<bool()>& stop) {
    long double total = 0;
    std::map<double, long double> combinations;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        if ((i & 255u) == 0 && cancelled(stop)) return -std::numeric_limits<double>::infinity();
        const auto mean = fit.mean(rows[i]);
        if (!mean) return -std::numeric_limits<double>::infinity();
        const double y = rows[i].count, r = fit.shape;
        if (*mean == 0) { if (y) return -std::numeric_limits<double>::infinity(); else continue; }
        auto [at, inserted] = combinations.try_emplace(y);
        if (inserted && y) at->second = -log_beta(y + 1, r) - std::log(y + r);
        const double log_denominator = std::log1p(*mean / r);
        const long double value = at->second - r * log_denominator +
            y * (std::log(*mean) - std::log(r) - log_denominator);
        total += (weights.empty() ? 1 : weights[i]) * value;
    }
    return static_cast<double>(total);
}

struct Prediction { double count, mean, weight; };
double shape_likelihood(std::span<const Prediction> groups, double shape,
    const std::function<bool()>& stop) {
    long double total = 0;
    std::map<double, long double> combinations;
    for (std::size_t i = 0; i < groups.size(); ++i) {
        if ((i & 255u) == 0 && cancelled(stop)) return -std::numeric_limits<double>::infinity();
        const auto& row = groups[i];
        auto [at, inserted] = combinations.try_emplace(row.count);
        if (inserted && row.count) at->second = -log_beta(row.count + 1, shape) - std::log(row.count + shape);
        const double denominator = std::log1p(row.mean / shape);
        total += row.weight * (at->second - shape * denominator +
            row.count * (std::log(row.mean) - std::log(shape) - denominator));
    }
    return static_cast<double>(total);
}

// Alternate mean fitting (NB Fisher scoring) and one-dimensional dispersion ML.
std::optional<Fit> fit_model(std::span<const Observation> rows, Design design,
    std::span<const double> weights, const std::function<bool()>& stop,
    const Fit* initial = nullptr) {
    const auto p = design.size();
    if (rows.size() <= p + 1 || cancelled(stop)) return {};
    // A covered categorical cell containing only zeros has a boundary MLE:
    // its mean is exactly zero. Unobserved cells remain unknown. Fix the unused
    // log-link coefficient instead of rejecting the whole seasonal structure.
    if (design.terms & 3) {
        std::array<long double, 24> hourly{};
        std::array<long double, 2> week{};
        std::array<bool, 24> seen{};
        std::array<bool, 2> week_seen{};
        for (const auto& row : rows) {
            hourly[row.hour] += row.count; seen[row.hour] = true;
            week[row.weekend ? 1 : 0] += row.count; week_seen[row.weekend ? 1 : 0] = true;
        }
        bool reference = false;
        for (unsigned h = 0; h < 24; ++h) {
            if (!seen[h]) design.unseen_hours |= 1u << h;
            else if (hourly[h] == 0) design.zero_hours |= 1u << h;
            else if (!reference) { design.reference_hour = h; reference = true; }
        }
        for (unsigned i = 0; i < 2; ++i) {
            design.zero_week[i] = week_seen[i] && week[i] == 0;
            design.unseen_week[i] = !week_seen[i];
        }
        design.weekend_coefficient = week[0] > 0 && week[1] > 0;
    }
    long double sum = 0, squares = 0, weight = 0;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const double w = weights.empty() ? 1 : weights[i];
        sum += w * rows[i].count; squares += w * rows[i].count * rows[i].count; weight += w;
    }
    if (!(weight > 0)) return {};
    if (sum == 0) {
        if (design.terms) return {};
        return Fit{design, std::vector<double>(p), kMaximumShape, 0, true};
    }
    const double average = static_cast<double>(sum / weight);
    const double variance = static_cast<double>(std::max(0.0L, squares / weight - sum * sum / (weight * weight)));
    Fit fit{design, std::vector<double>(p),
        std::clamp(average * average / std::max(variance - average, 1e-12), kMinimumShape, kMaximumShape)};
    fit.coefficients[0] = std::log(average);
    if (initial && initial->design.terms == design.terms && !initial->zero) fit = *initial;
    std::vector<std::vector<std::pair<std::size_t, double>>> features;
    features.reserve(rows.size());
    for (const auto& row : rows) features.push_back(design.values(row));
    double previous = likelihood(rows, fit, weights, stop);
    if (!std::isfinite(previous)) return {};
    bool converged = false;
    for (unsigned iteration = 0; iteration < kFitIterations; ++iteration) {
        if (cancelled(stop)) return {};
        std::vector<double> matrix(p * p), gradient(p);
        for (std::size_t i = 0; i < rows.size(); ++i) {
            const auto mean = fit.mean(rows[i]);
            if (!mean) return {};
            if (*mean == 0) { if (rows[i].count) return {}; else continue; }
            const double w = weights.empty() ? 1 : weights[i];
            const double information = w * *mean / (1 + *mean / fit.shape);
            const double residual = w * (rows[i].count - *mean) / (1 + *mean / fit.shape);
            for (const auto& [a, va] : features[i]) {
                gradient[a] += residual * va;
                for (const auto& [b, vb] : features[i]) matrix[a * p + b] += information * va * vb;
            }
        }
        for (std::size_t i = 0; i < p; ++i)
            if (matrix[i * p + i] == 0 && gradient[i] == 0) matrix[i * p + i] = 1;
        const auto delta = solve(std::move(matrix), std::move(gradient));
        if (!delta) return {};
        bool accepted = false;
        for (double step = 1; step >= 1.0 / 4096; step /= 2) {
            Fit proposal = fit;
            for (std::size_t i = 0; i < p; ++i) proposal.coefficients[i] += step * (*delta)[i];
            const double value = likelihood(rows, proposal, weights, stop);
            if (std::isfinite(value) && value >= previous - 1e-8) {
                fit = std::move(proposal); previous = value; accepted = true; break;
            }
        }
        if (!accepted) return {};
        const double old = previous;
        // For fixed means, identical count/mean pairs have identical likelihoods.
        // Aggregate them once so dispersion search does not revisit zero hours.
        std::map<std::pair<double, double>, double> grouped;
        for (std::size_t i = 0; i < rows.size(); ++i) {
            const auto mean = fit.mean(rows[i]);
            if (!mean) return {};
            if (*mean == 0) { if (rows[i].count) return {}; else continue; }
            grouped[{rows[i].count, *mean}] += weights.empty() ? 1 : weights[i];
        }
        std::vector<Prediction> predictions;
        predictions.reserve(grouped.size());
        for (const auto& [key, w] : grouped) predictions.push_back({key.first, key.second, w});
        double left = std::log(kMinimumShape), right = std::log(kMaximumShape);
        // Fixed bracket is a numerical range; no event-count threshold is applied.
        for (unsigned search = 0; search < 28; ++search) {
            if (cancelled(stop)) return {};
            const double a = left + (right - left) / 3, b = right - (right - left) / 3;
            const double av = shape_likelihood(predictions, std::exp(a), stop);
            const double bv = shape_likelihood(predictions, std::exp(b), stop);
            if (av < bv) left = a; else right = b;
        }
        Fit proposal = fit; proposal.shape = std::exp((left + right) / 2);
        const double value = likelihood(rows, proposal, weights, stop);
        if (value > previous) { fit = std::move(proposal); previous = value; }
        double largest = 0;
        for (const double v : *delta) largest = std::max(largest, std::abs(v));
        if (largest < 1e-5 && std::abs(previous - old) < 1e-7 * (1 + std::abs(previous))) {
            converged = true; break;
        }
    }
    if (!converged) return {};
    fit.likelihood = previous;
    return fit;
}

std::optional<Fit> learn(std::span<const Observation> rows, const std::function<bool()>& stop) {
    std::optional<Fit> best;
    double best_bic = std::numeric_limits<double>::infinity();
    for (unsigned terms = 0; terms < 8; ++terms) {
        if (cancelled(stop)) return {};
        auto fitted = fit_model(rows, {terms}, {}, stop);
        if (!fitted) continue;
        const double bic = -2 * fitted->likelihood +
            static_cast<double>(fitted->design.size() + 1) * std::log(static_cast<double>(rows.size()));
        // Include the fitted dispersion in model complexity, using the same observations for every structure.
        if (bic < best_bic) { best_bic = bic; best = std::move(fitted); }
    }
    if (!best || best->zero) return best;
    // Downweight only high positive residuals: ordinary quiet hours must still establish the baseline.
    for (unsigned refit = 0; refit < 3; ++refit) {
        if (cancelled(stop)) return {};
        std::vector<double> weights;
        weights.reserve(rows.size());
        for (const auto& row : rows) {
            const auto mean = best->mean(row);
            if (!mean) return {};
            if (*mean == 0) { weights.push_back(1); continue; }
            const double residual = (row.count - *mean) / std::sqrt(*mean + *mean * *mean / best->shape);
            weights.push_back(residual > kResidualLimit ? kResidualLimit / residual : 1);
        }
        auto fitted = fit_model(rows, best->design, weights, stop, &*best);
        if (!fitted) break; // The last converged fit remains usable.
        best = std::move(fitted);
    }
    return best;
}
}

std::vector<Assessment> assess(std::span<const Day> days, const std::function<bool()>& stop) {
    std::vector<Assessment> result;
    std::vector<Observation> rows;
    std::vector<std::size_t> observed_days;
    for (std::size_t i = 0; i < days.size(); ++i) {
        if (cancelled(stop)) return {};
        if (!days[i].regular || !days[i].complete_hours) continue;
        observed_days.push_back(i);
        for (unsigned h = 0; h < 24; ++h) if (days[i].complete_hours & (1u << h)) {
            rows.push_back({i, h, static_cast<double>(days[i].counts[h]), 0,
                days[i].weekday == 0 || days[i].weekday == 6});
            if (days[i].counts[h]) result.push_back({i, h, {}, {}});
        }
    }
    if (cancelled(stop)) return {};
    if (rows.empty() || observed_days.size() < 2) return result;
    const double origin = static_cast<double>(days[observed_days.front()].date);
    const double extent = static_cast<double>(days[observed_days.back()].date) - origin;
    for (auto& row : rows) row.trend = extent > 0 ?
        2 * (static_cast<double>(days[row.day].date) - origin) / extent - 1 : 0;
    // Center and scale dates for conditioning; this affine transform preserves the linear-trend model.
    // Contiguous calendar-day blocks, at most eight fits per type. This excludes
    // each scored day entirely without quadratic leave-one-day-out fitting.
    const auto folds = std::min<std::size_t>(kMaximumFolds, observed_days.size());
    for (std::size_t fold = 0; fold < folds; ++fold) {
        if (cancelled(stop)) return {};
        const auto begin = observed_days[fold * observed_days.size() / folds];
        const auto end = fold + 1 == folds ? days.size() : observed_days[(fold + 1) * observed_days.size() / folds];
        const auto has_target = std::ranges::any_of(result, [&](const auto& r) { return r.day >= begin && r.day < end; });
        if (!has_target) continue;
        std::vector<Observation> training;
        for (const auto& row : rows) if (row.day < begin || row.day >= end) training.push_back(row);
        const auto fitted = learn(training, stop);
        if (!fitted) continue;
        for (auto& target : result) if (target.day >= begin && target.day < end) {
            const Observation observation{target.day, target.hour, static_cast<double>(days[target.day].counts[target.hour]),
                extent > 0 ? 2 * (static_cast<double>(days[target.day].date) - origin) / extent - 1 : 0,
                days[target.day].weekday == 0 || days[target.day].weekday == 6};
            target.expected_count = fitted->mean(observation);
            if (!target.expected_count) continue;
            const double mean = *target.expected_count;
            if (observation.count <= mean + 1e-8 * std::max(1.0, mean)) { target.score = 0; continue; }
            if (mean == 0) { target.score = 300; continue; }
            const auto tail = count_tail(days[target.day].counts[target.hour], mean, fitted->shape);
            if (tail) target.score = -std::log10(std::max(*tail, 1e-300));
            else target.expected_count.reset();
        }
    }
    if (cancelled(stop)) return {};
    return result;
}
}
