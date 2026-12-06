/**
 * @file mldsa_vectors.cpp
 * @brief ML-DSA-87 against the shared cross-SDK vectors (fixtures/mldsa-vectors.json, vendored
 *        from sdks/shared-test-results; a missing or unparsable file fails).
 *
 *   keygen, acvp_keygen          MlDsa87::publicKeyFromSeed equals expectedPublicKey
 *   sign_deterministic,          MlDsa87::signDeterministic (with the case's context, empty when
 *   sign_context                 absent) reproduces expectedSignature byte for byte, and
 *                                MlDsa87::verify accepts it under that context
 *   sign_rnd                     the same through MlDsa87Internal::signWithRnd with the vector's rnd
 *   verify, verify_context,      MlDsa87::verify(..., context) equals expectedValid
 *   acvp_sigver
 *   wallet_identity              Wallet::mldsaPublicKey (base64) equals expectedPublicKey; fresh
 *                                hedged signatures verify under it and differ
 * Each section's case names are checked in order before any loop. Hedged signing is checked
 * against a second context and the deterministic signature, and a 256-byte context must be
 * refused. The backend check proves which implementation this build signs with (kcore in the
 * KNISHIO_USE_KCORE lane against kcore 0.3.0+).
 */
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "MlDsa.h"
#include "MlDsaInternal.h"
#include "Wallet.h"
#include "utility.h"
#include "third_party/nlohmann/json.hpp"

#ifndef KNISHIO_MLDSA_VECTORS_PATH
#define KNISHIO_MLDSA_VECTORS_PATH "fixtures/mldsa-vectors.json"
#endif
#ifndef KNISHIO_EXPECT_MLDSA_BACKEND
#define KNISHIO_EXPECT_MLDSA_BACKEND "mldsa-native"
#endif

using json = nlohmann::json;
using KnishIO::MlDsa87;
using KnishIO::Wallet;
namespace MlDsa87Internal = KnishIO::MlDsa87Internal;

namespace {

int failures = 0;
int checks = 0;

void check(bool ok, const std::string &section, const std::string &name, const std::string &what)
{
	++checks;
	if (!ok) {
		std::cout << "  FAIL " << section << "/" << name << " — " << what << std::endl;
		++failures;
	}
}

std::vector<uint8_t> bytes(const json &value)
{
	return fromHexString(value.get<std::string>());
}

// The section's tests, after checking its case names equal `names` in order.
json sectionTests(const json &vectors, const std::string &section, const std::vector<std::string> &names)
{
	const json &tests = vectors.at(section).at("tests");
	std::vector<std::string> found;
	for (const auto &t : tests) {
		found.push_back(t.at("name").get<std::string>());
	}
	const bool ok = found == names;
	check(ok, section, "(case names)", "ordered case-name list differs from the expected one");
	return ok ? tests : json::array();
}

std::vector<uint8_t> contextOf(const json &t)
{
	return fromHexString(t.value("context", std::string()));
}

void testKeygen(const json &tests, const std::string &section)
{
	for (const auto &t : tests) {
		check(MlDsa87::publicKeyFromSeed(bytes(t.at("seed"))) == bytes(t.at("expectedPublicKey")),
		      section, t.at("name"), "public key differs");
	}
}

// withRnd: sign through MlDsa87Internal::signWithRnd with the vector's rnd; otherwise through the
// public MlDsa87::signDeterministic.
void testSign(const json &tests, const std::string &section, bool withRnd)
{
	for (const auto &t : tests) {
		const std::string name = t.at("name");
		const auto seed = bytes(t.at("seed"));
		const auto message = bytes(t.at("message"));
		const auto context = contextOf(t);
		const auto expected = bytes(t.at("expectedSignature"));
		check(MlDsa87::verify(MlDsa87::publicKeyFromSeed(seed), message, expected, context), section, name,
		      "expectedSignature does not verify");
		const auto signature = withRnd ? MlDsa87Internal::signWithRnd(seed, message, bytes(t.at("rnd")), context)
		                               : MlDsa87::signDeterministic(seed, message, context);
		check(signature == expected, section, name, "signature differs from expectedSignature");
	}
}

void testVerify(const json &tests, const std::string &section)
{
	for (const auto &t : tests) {
		const bool valid =
			MlDsa87::verify(bytes(t.at("publicKey")), bytes(t.at("message")), bytes(t.at("signature")), contextOf(t));
		check(valid == t.at("expectedValid").get<bool>(), section, t.at("name"), "verdict differs from expectedValid");
	}
}

// Hedged signing under a context, and the 255-byte context limit.
void testHedgedAndLimits()
{
	std::vector<uint8_t> seed(MlDsa87::SEED_BYTES);
	for (size_t i = 0; i < seed.size(); ++i) {
		seed[i] = static_cast<uint8_t>(i);
	}
	const std::string text = "KnishIO ML-DSA hedged";
	const std::vector<uint8_t> message(text.begin(), text.end());
	const std::vector<uint8_t> context = {'c', 't', 'x', '-', 'a'};
	const std::vector<uint8_t> other = {'c', 't', 'x', '-', 'b'};
	const auto publicKey = MlDsa87::publicKeyFromSeed(seed);
	const auto hedged = MlDsa87::sign(seed, message, context);
	const auto deterministic = MlDsa87::signDeterministic(seed, message, context);
	check(MlDsa87::verify(publicKey, message, hedged, context), "hedged", "(context)",
	      "hedged signature does not verify under its context");
	check(!MlDsa87::verify(publicKey, message, hedged, other), "hedged", "(other context)",
	      "hedged signature verifies under a different context");
	check(hedged != deterministic, "hedged", "(differs)", "hedged signature equals the deterministic one");

	const std::vector<uint8_t> tooLong(MlDsa87::CONTEXT_MAX_BYTES + 1, 0);
	int refused = 0;
	try {
		(void)MlDsa87::sign(seed, message, tooLong);
	} catch (const std::invalid_argument &) {
		++refused;
	}
	try {
		(void)MlDsa87::signDeterministic(seed, message, tooLong);
	} catch (const std::invalid_argument &) {
		++refused;
	}
	check(refused == 2, "limits", "(sign 256)", "a 256-byte context must throw std::invalid_argument");
	check(!MlDsa87::verify(publicKey, message, deterministic, tooLong), "limits", "(verify 256)",
	      "a 256-byte context must verify false");
}

void testWalletIdentity(const json &tests)
{
	const std::string text = "KnishIO ML-DSA wallet";
	const std::vector<uint8_t> message(text.begin(), text.end());
	for (const auto &t : tests) {
		const std::string name = t.at("name");
		Wallet wallet(t.at("secret").get<std::string>(), t.at("token").get<std::string>(),
		              t.at("position").get<std::string>(), 64, 1024, t.at("otsVersion").get<int>());
		const auto publicKey = wallet.mldsaPublicKey();
		check(toBase64(publicKey) == t.at("expectedPublicKey").get<std::string>(), "wallet_identity", name,
		      "public key differs from expectedPublicKey");
		const auto first = wallet.signMlDsa(message);
		const auto second = wallet.signMlDsa(message);
		check(MlDsa87::verify(publicKey, message, first) && MlDsa87::verify(publicKey, message, second) && first != second,
		      "wallet_identity", name, "fresh signatures do not verify or are not hedged");
	}

	// A wallet without a key (a shadow wallet known only by bundle) has no ML-DSA identity.
	Wallet shadow = Wallet::createShadow("0000000000000000000000000000000000000000000000000000000000000000");
	bool refusedKey = false;
	bool refusedSign = false;
	try {
		(void)shadow.mldsaPublicKey();
	} catch (const std::runtime_error &) {
		refusedKey = true;
	}
	try {
		(void)shadow.signMlDsa(message);
	} catch (const std::runtime_error &) {
		refusedSign = true;
	}
	check(refusedKey && refusedSign, "wallet_identity", "(keyless)", "a wallet without a key must throw std::runtime_error");

	bool badSeed = false;
	try {
		(void)MlDsa87::publicKeyFromSeed(std::vector<uint8_t>(31, 0));
	} catch (const std::invalid_argument &) {
		badSeed = true;
	}
	check(badSeed, "keygen", "(seed length)", "a 31-byte seed must throw std::invalid_argument");
}

} // namespace

int main()
{
	std::cout << "ML-DSA-87 vectors (" << KNISHIO_MLDSA_VECTORS_PATH << "), backend " << MlDsa87Internal::backend() << std::endl;
	check(std::string(MlDsa87Internal::backend()) == KNISHIO_EXPECT_MLDSA_BACKEND, "backend",
	      KNISHIO_EXPECT_MLDSA_BACKEND, "this build signs with a different backend");
	std::ifstream in(KNISHIO_MLDSA_VECTORS_PATH);
	if (!in) {
		std::cout << "  FAIL cannot read " << KNISHIO_MLDSA_VECTORS_PATH << std::endl;
		return 1;
	}
	try {
		const json root = json::parse(in);
		const json &vectors = root.at("vectors");
		// All nine sections' case names first, then the loops.
		const json keygen = sectionTests(vectors, "keygen", {"seed_counting", "seed_zero", "seed_ff"});
		const json det = sectionTests(vectors, "sign_deterministic", {"empty_message", "ascii_probe", "kilobyte"});
		const json rnd = sectionTests(vectors, "sign_rnd", {"ascii_probe_rnd07", "kilobyte_rnd_counting"});
		const json verify = sectionTests(vectors, "verify",
		                                 {"valid", "message_changed", "signature_first_byte", "signature_middle_byte",
		                                  "signature_last_byte", "signature_truncated", "signature_extended",
		                                  "signature_empty", "wrong_public_key", "public_key_truncated"});
		const json wallet = sectionTests(vectors, "wallet_identity",
		                                 {"hex_secret_user_v1", "hex_secret_user_v2", "nonhex_secret_test_v1",
		                                  "nonhex_secret_test_v2", "hex_secret_empty_token_v1",
		                                  "hex_secret_empty_token_v2"});
		const json signContext =
			sectionTests(vectors, "sign_context", {"context_ascii", "context_255", "context_one_byte_empty_message"});
		const json verifyContext = sectionTests(vectors, "verify_context",
		                                        {"valid", "context_missing", "context_changed", "context_too_long",
		                                         "empty_context_signature_with_context"});
		const json acvpKeygen = sectionTests(vectors, "acvp_keygen",
		                                     {"tc51", "tc52", "tc53", "tc54", "tc55", "tc56", "tc57", "tc58", "tc59",
		                                      "tc60", "tc61", "tc62", "tc63", "tc64", "tc65", "tc66", "tc67", "tc68",
		                                      "tc69", "tc70", "tc71", "tc72", "tc73", "tc74", "tc75"});
		const json acvpSigver = sectionTests(vectors, "acvp_sigver",
		                                     {"tc61", "tc62", "tc63", "tc64", "tc65", "tc66", "tc67", "tc68", "tc69",
		                                      "tc70", "tc71", "tc72", "tc73", "tc74", "tc75"});
		testKeygen(keygen, "keygen");
		testSign(det, "sign_deterministic", false);
		testSign(rnd, "sign_rnd", true);
		testVerify(verify, "verify");
		testWalletIdentity(wallet);
		testSign(signContext, "sign_context", false);
		testVerify(verifyContext, "verify_context");
		testKeygen(acvpKeygen, "acvp_keygen");
		testVerify(acvpSigver, "acvp_sigver");
		testHedgedAndLimits();
	} catch (const std::exception &e) {
		std::cout << "  FAIL exception: " << e.what() << std::endl;
		return 1;
	}
	std::cout << checks << " checks, " << failures << " failures" << std::endl;
	return failures ? 1 : 0;
}
