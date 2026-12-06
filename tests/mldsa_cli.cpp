/**
 * @file mldsa_cli.cpp
 * @brief ML-DSA-87 command-line helper for the cross-SDK matrix (scripts/mldsa-matrix.sh).
 * Test helper: secrets and seeds are command-line arguments. Use test vectors only.
 *
 * Byte arguments are lowercase hex, "-" means empty; secret, token and position are literal text.
 * One line on stdout; exit 0 on success (a "false" verdict included), 2 on bad usage, 1 on any
 * other failure with the reason on stderr.
 *
 *   backend
 *   pubkey <seed>
 *   sign <seed> <message> <context>
 *   sign-deterministic <seed> <message> <context>
 *   verify <publicKey> <message> <signature> <context>
 *   wallet-pubkey <secret> <token> <position> <otsVersion>
 *   wallet-sign <secret> <token> <position> <otsVersion> <message>
 */
#include <cstdint>
#include <exception>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

#include "MlDsa.h"
#include "MlDsaInternal.h"
#include "Wallet.h"
#include "utility.h"

using KnishIO::MlDsa87;
using KnishIO::Wallet;

namespace {

constexpr int EXIT_USAGE = 2;

int usage()
{
	std::cerr << "Usage: mldsa_cli backend | pubkey <seed> | sign <seed> <message> <context> |\n"
	             "       sign-deterministic <seed> <message> <context> |\n"
	             "       verify <publicKey> <message> <signature> <context> |\n"
	             "       wallet-pubkey <secret> <token> <position> <otsVersion> |\n"
	             "       wallet-sign <secret> <token> <position> <otsVersion> <message>\n";
	return EXIT_USAGE;
}

int nibble(char c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	return -1;
}

// Decodes a lowercase-hex argument ("-" is empty); nullopt on bad input.
std::optional<std::vector<uint8_t>> argBytes(const std::string &arg)
{
	const std::string hex = arg == "-" ? std::string() : arg;
	if (hex.size() % 2 != 0) {
		return std::nullopt;
	}
	std::vector<uint8_t> out(hex.size() / 2);
	for (size_t i = 0; i < out.size(); ++i) {
		const int hi = nibble(hex[2 * i]);
		const int lo = nibble(hex[2 * i + 1]);
		if (hi < 0 || lo < 0) {
			return std::nullopt;
		}
		out[i] = static_cast<uint8_t>((hi << 4) | lo);
	}
	return out;
}

// Builds the wallet as tests/mldsa_vectors.cpp does.
Wallet makeWallet(const std::vector<std::string> &args)
{
	return Wallet(args[0], args[1], args[2], 64, 1024, args[3] == "1" ? 1 : 2);
}

int run(const std::string &cmd, const std::vector<std::string> &args)
{
	if (cmd == "backend" && args.empty()) {
		std::cout << KnishIO::MlDsa87Internal::backend() << "\n";
		return 0;
	}
	if (cmd == "pubkey" && args.size() == 1) {
		const auto seed = argBytes(args[0]);
		if (!seed || seed->size() != MlDsa87::SEED_BYTES) {
			return usage();
		}
		std::cout << toHexString(MlDsa87::publicKeyFromSeed(*seed)) << "\n";
		return 0;
	}
	if ((cmd == "sign" || cmd == "sign-deterministic") && args.size() == 3) {
		const auto seed = argBytes(args[0]);
		const auto message = argBytes(args[1]);
		const auto context = argBytes(args[2]);
		if (!seed || !message || !context || seed->size() != MlDsa87::SEED_BYTES) {
			return usage();
		}
		const auto signature = cmd == "sign" ? MlDsa87::sign(*seed, *message, *context)
		                                     : MlDsa87::signDeterministic(*seed, *message, *context);
		std::cout << toHexString(signature) << "\n";
		return 0;
	}
	if (cmd == "verify" && args.size() == 4) {
		const auto publicKey = argBytes(args[0]);
		const auto message = argBytes(args[1]);
		const auto signature = argBytes(args[2]);
		const auto context = argBytes(args[3]);
		if (!publicKey || !message || !signature || !context) {
			return usage();
		}
		std::cout << (MlDsa87::verify(*publicKey, *message, *signature, *context) ? "true" : "false") << "\n";
		return 0;
	}
	if ((cmd == "wallet-pubkey" && args.size() == 4) || (cmd == "wallet-sign" && args.size() == 5)) {
		if (args[3] != "1" && args[3] != "2") {
			return usage();
		}
		std::optional<std::vector<uint8_t>> message;
		if (cmd == "wallet-sign" && !(message = argBytes(args[4]))) {
			return usage();
		}
		Wallet wallet = makeWallet(args);
		std::cout << toHexString(message ? wallet.signMlDsa(*message) : wallet.mldsaPublicKey()) << "\n";
		return 0;
	}
	return usage();
}

} // namespace

int main(int argc, char *argv[])
{
	if (argc < 2) {
		return usage();
	}
	try {
		return run(argv[1], std::vector<std::string>(argv + 2, argv + argc));
	} catch (const std::exception &e) {
		std::cerr << "mldsa_cli: " << e.what() << "\n";
		return 1;
	}
}
