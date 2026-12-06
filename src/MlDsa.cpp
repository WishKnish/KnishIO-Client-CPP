#include "MlDsa.h"
#include "MlDsaInternal.h"

#include "kcore_bridge.h"
#include <openssl/rand.h>
#include <sodium.h>
#include <stdexcept>
#include <string>

// With kcore linked (KNISHIO_USE_KCORE=ON) and kcore 0.3.0 or later (KNISHIO_KCORE_HAS_MLDSA, set
// by CMakeLists.txt from the found package version) ML-DSA runs in kcore, which compiles the same
// mldsa-native v2.1.0 code. Older kcore has no ML-DSA, so the vendored build is used.
#if defined(KNISHIO_HAVE_KCORE) && defined(KNISHIO_KCORE_HAS_MLDSA)
#define KNISHIO_MLDSA_VIA_KCORE 1
#else
// Vendored mldsa-native, src/crypto/mldsa_native_unit.c (prefix mldsa87).
extern "C" {
int mldsa87_keypair_internal(uint8_t pk[2592], uint8_t sk[4896], const uint8_t seed[32]);
int mldsa87_signature_internal(uint8_t sig[4627], const uint8_t *m, size_t mlen, const uint8_t *pre,
                               size_t prelen, const uint8_t rnd[32], const uint8_t sk[4896],
                               int externalmu);
int mldsa87_verify(const uint8_t sig[4627], const uint8_t *m, size_t mlen, const uint8_t *ctx,
                   size_t ctxlen, const uint8_t pk[2592]);
}
#endif

namespace KnishIO {

namespace {

constexpr size_t SECRET_KEY_BYTES = 4896;
constexpr size_t RND_BYTES = 32;

// Expanded secret key, zeroized when it leaves scope.
struct SecretKey
{
	std::vector<uint8_t> bytes = std::vector<uint8_t>(SECRET_KEY_BYTES);
	SecretKey() = default;
	SecretKey(const SecretKey &) = delete;
	SecretKey &operator=(const SecretKey &) = delete;
	~SecretKey() { sodium_memzero(bytes.data(), bytes.size()); }
};

void requireSeed(const std::vector<uint8_t> &seed)
{
	if (seed.size() != MlDsa87::SEED_BYTES) {
		throw std::invalid_argument("KnishIO: ML-DSA-87 seed must be 32 bytes, got " + std::to_string(seed.size()));
	}
}

void requireContext(const std::vector<uint8_t> &context)
{
	if (context.size() > MlDsa87::CONTEXT_MAX_BYTES) {
		throw std::invalid_argument("KnishIO: ML-DSA-87 context must be at most 255 bytes, got " +
		                            std::to_string(context.size()));
	}
}

void keypair(const std::vector<uint8_t> &seed, std::vector<uint8_t> &publicKey, SecretKey &secretKey)
{
	publicKey.assign(MlDsa87::PUBLIC_KEY_BYTES, 0);
#ifdef KNISHIO_MLDSA_VIA_KCORE
	const int result = kcore_mldsa87_keypair(seed.data(), publicKey.data(), secretKey.bytes.data());
#else
	const int result = mldsa87_keypair_internal(publicKey.data(), secretKey.bytes.data(), seed.data());
#endif
	if (result != 0) {
		throw std::runtime_error("KnishIO: ML-DSA-87 key generation failed");
	}
}

} // namespace

std::vector<uint8_t> MlDsa87::publicKeyFromSeed(const std::vector<uint8_t> &seed)
{
	requireSeed(seed);
	std::vector<uint8_t> publicKey;
	SecretKey secretKey;
	keypair(seed, publicKey, secretKey);
	return publicKey;
}

std::vector<uint8_t> MlDsa87Internal::signWithRnd(const std::vector<uint8_t> &seed, const std::vector<uint8_t> &message, const std::vector<uint8_t> &rnd, const std::vector<uint8_t> &context)
{
	requireSeed(seed);
	requireContext(context);
	if (rnd.size() != RND_BYTES) {
		throw std::invalid_argument("KnishIO: ML-DSA-87 signing randomness must be 32 bytes");
	}
	std::vector<uint8_t> publicKey;
	SecretKey secretKey;
	keypair(seed, publicKey, secretKey);
	std::vector<uint8_t> signature(MlDsa87::SIGNATURE_BYTES);
#ifdef KNISHIO_MLDSA_VIA_KCORE
	const int result = kcore_mldsa87_sign(secretKey.bytes.data(), message.data(), message.size(), context.data(),
	                                      context.size(), rnd.data(), signature.data());
#else
	// FIPS 204 pure-signing prefix: domain separator 0, context length, context bytes.
	std::vector<uint8_t> prefix = {0x00, static_cast<uint8_t>(context.size())};
	prefix.insert(prefix.end(), context.begin(), context.end());
	const int result = mldsa87_signature_internal(signature.data(), message.data(), message.size(), prefix.data(),
	                                              prefix.size(), rnd.data(), secretKey.bytes.data(), 0);
#endif
	if (result != 0) {
		throw std::runtime_error("KnishIO: ML-DSA-87 signing failed");
	}
	return signature;
}

const char *MlDsa87Internal::backend()
{
#ifdef KNISHIO_MLDSA_VIA_KCORE
	return "kcore";
#else
	return "mldsa-native";
#endif
}

std::vector<uint8_t> MlDsa87::sign(const std::vector<uint8_t> &seed, const std::vector<uint8_t> &message, const std::vector<uint8_t> &context)
{
	requireSeed(seed);
	requireContext(context);
	std::vector<uint8_t> rnd(RND_BYTES);
	if (RAND_bytes(rnd.data(), static_cast<int>(rnd.size())) != 1) {
		throw std::runtime_error("KnishIO: no randomness for ML-DSA-87 signing");
	}
	try {
		std::vector<uint8_t> signature = MlDsa87Internal::signWithRnd(seed, message, rnd, context);
		sodium_memzero(rnd.data(), rnd.size());
		return signature;
	} catch (...) {
		sodium_memzero(rnd.data(), rnd.size());
		throw;
	}
}

std::vector<uint8_t> MlDsa87::signDeterministic(const std::vector<uint8_t> &seed, const std::vector<uint8_t> &message, const std::vector<uint8_t> &context)
{
	return MlDsa87Internal::signWithRnd(seed, message, std::vector<uint8_t>(RND_BYTES, 0), context);
}

bool MlDsa87::verify(const std::vector<uint8_t> &publicKey, const std::vector<uint8_t> &message, const std::vector<uint8_t> &signature, const std::vector<uint8_t> &context)
{
	if (publicKey.size() != PUBLIC_KEY_BYTES || signature.size() != SIGNATURE_BYTES ||
	    context.size() > CONTEXT_MAX_BYTES) {
		return false;
	}
#ifdef KNISHIO_MLDSA_VIA_KCORE
	return kcore_mldsa87_verify(publicKey.data(), message.data(), message.size(), context.data(), context.size(),
	                            signature.data()) == 0;
#else
	return mldsa87_verify(signature.data(), message.data(), message.size(), context.data(), context.size(),
	                      publicKey.data()) == 0;
#endif
}

} // namespace KnishIO
