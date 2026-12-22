#pragma once

#include "common.h"

namespace investigator {

enum class SignatureState { Valid, Invalid, Unsigned, Unchecked };
struct SignatureInfo {
    SignatureState state;
    std::string signer;
    std::string reason;
};
// Revalidates the current file on every call, offline without revocation lookups.
// A missing/unreadable file is Unchecked; Unsigned/Invalid are normal verification outcomes.
Result<SignatureInfo> verify_file(std::string_view path);

} // namespace investigator
