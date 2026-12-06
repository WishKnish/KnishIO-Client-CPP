#pragma once

// Test-only ML-DSA-87 entry points. Not installed. rnd = 32 zero bytes is the FIPS 204
// deterministic variant (MlDsa87::signDeterministic); any other fixed rnd is test-only. Exists so
// the shared vectors can be reproduced byte for byte.

#include <cstdint>
#include <vector>

namespace KnishIO::MlDsa87Internal {

// Throws std::invalid_argument when seed or rnd is not 32 bytes or context is longer than 255
// bytes, std::runtime_error when the backend fails.
std::vector<uint8_t> signWithRnd(const std::vector<uint8_t> &seed, const std::vector<uint8_t> &message, const std::vector<uint8_t> &rnd, const std::vector<uint8_t> &context = {});

// "kcore" when this build signs with KnishIO Crypto Core, "mldsa-native" otherwise.
const char *backend();

} // namespace KnishIO::MlDsa87Internal
