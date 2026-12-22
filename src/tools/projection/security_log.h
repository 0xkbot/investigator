#pragma once
#include "tools/overview.h"
#include <cstddef>
#include <span>
namespace investigator {
struct SecurityProduct;
inline constexpr std::size_t kSecurityAlertProjectionInitialLimit = 30;
// Borrows registrations for this call; selects one supported product. Initialize 360 registration first.
// Returns candidate sections for the root's shared rendering; stopping returns an empty collection.
std::vector<ProjectionSection> project_security_log(std::span<const SecurityProduct> security_products, StopEvents stop = {});
}
