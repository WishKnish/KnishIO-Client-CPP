#pragma once

// ML-DSA-87 signatures (FIPS 204, pure variant, external interface). The private key is the
// 32-byte key-generation seed; the expanded secret key never leaves the library. sign is hedged
// (32 fresh random bytes per signature), so two signatures of the same message differ;
// signDeterministic is the FIPS 204 deterministic variant. Sign and verify take an optional
// context string of at most CONTEXT_MAX_BYTES bytes (empty by default).
// The backend is kcore when the SDK is built with KNISHIO_USE_KCORE=ON against KnishIO Crypto
// Core 0.3.0 or later, otherwise the vendored mldsa-native. Signing needs about 110 KiB of stack
// (mldsa-native 105 KiB plus kcore's buffers when kcore is the backend; the SDK's own buffers are
// on the heap), which is close to the 128 KiB default thread stack of musl; call it on a thread
// with at least 256 KiB.

#include <cstddef>
#include <cstdint>
#include <vector>

namespace KnishIO {

struct MlDsa87
{
	static constexpr size_t SEED_BYTES = 32;
	static constexpr size_t PUBLIC_KEY_BYTES = 2592;
	static constexpr size_t SIGNATURE_BYTES = 4627;
	static constexpr size_t CONTEXT_MAX_BYTES = 255;

	// Public key of the key pair generated from seed. Throws std::invalid_argument when seed is
	// not 32 bytes, std::runtime_error when the backend fails.
	static std::vector<uint8_t> publicKeyFromSeed(const std::vector<uint8_t> &seed);

	// Hedged signature of message under context with the key pair of seed. Throws
	// std::invalid_argument when seed is not 32 bytes or context is longer than 255 bytes,
	// std::runtime_error when the backend or the random source fails.
	static std::vector<uint8_t> sign(const std::vector<uint8_t> &seed, const std::vector<uint8_t> &message, const std::vector<uint8_t> &context = {});

	// FIPS 204 deterministic signature (rnd = 32 zero bytes); same arguments and exceptions as
	// sign. FIPS 204 recommends the hedged sign where side channels are a concern.
	static std::vector<uint8_t> signDeterministic(const std::vector<uint8_t> &seed, const std::vector<uint8_t> &message, const std::vector<uint8_t> &context = {});

	// True when signature is a valid signature of message under publicKey and context. A public
	// key or signature of the wrong length, or a context longer than 255 bytes, gives false;
	// never throws.
	static bool verify(const std::vector<uint8_t> &publicKey, const std::vector<uint8_t> &message, const std::vector<uint8_t> &signature, const std::vector<uint8_t> &context = {});
};

} // namespace KnishIO
