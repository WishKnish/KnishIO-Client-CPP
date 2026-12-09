/**
 * @file encrypted_transport_fail_closed.cpp
 * @brief An encryption-enabled client must fail CLOSED when the ML-KEM transport keys are
 *        missing, instead of silently sending the operation in plaintext.
 *
 * `executeInternal` used to gate the CipherHash envelope on
 * `cipherEnabled && cipherWallet && serverPubKey.has_value() && shouldEncryptRequest(request)`
 * and, when that was false, fell through to `postData = request.toJsonString()` — the caller
 * asked for an encrypted transport and silently got none. PHP (Libraries/Cipher.php) and Kotlin
 * (httpClient/HttpClient.kt) already threw `Authorized wallet missing.` /
 * `Server public key missing.` here; this pins the same behaviour for C++.
 *
 * The bypass set must keep working: the auth bootstrap (`__schema`, `ContinuId`, `AccessToken`,
 * U-isotope `ProposeMolecule`) cannot be encrypted, because the validator's public key is what it
 * is fetching. A bypassed operation must therefore still be attempted on an encryption-enabled
 * client with no keys.
 *
 * No validator is needed: the URI is a closed loopback port, so a request that IS attempted comes
 * back as a CURL transport error rather than an encryption error.
 */
#include <cctype>
#include <cstdint>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include "KnishIOClient.h"
#include "Wallet.h"
#include "utility.h"

#include "http/GraphQLClient.h"

using knishio::KnishIOClient;
using knishio::http::EncryptedTransportException;
using knishio::http::GraphQLClient;

namespace {

int failures = 0;

void check(bool ok, const std::string& name, const std::string& detail = {}) {
    std::cout << (ok ? "  \033[0;32mPASS\033[0m " : "  \033[0;31mFAIL\033[0m ") << name;
    if (!ok && !detail.empty()) {
        std::cout << "\n       " << detail;
    }
    std::cout << std::endl;
    if (!ok) {
        ++failures;
    }
}

// Closed loopback port: a request that is actually attempted fails fast with a CURL error.
const std::string kUri = "http://127.0.0.1:1/graphql";

GraphQLClient::Request balanceRequest() {
    GraphQLClient::Request request;
    request.query = "query B { Balance(token: \"USER\") { address } }";
    return request;
}

// Validator key pin fixture, shared by every SDK: 1,568 bytes of 0x01 and its SHA-256, plus the
// SHA-256 of 1,568 bytes of 0x02 as the wrong pin.
const std::string kPinnedKey = toBase64(std::vector<uint8_t>(1568, 0x01));
const std::string kPinnedKeyFingerprint = "2580b8f4d43523776340a2895a99bcb943f42f6aa46ff7d35692ac7b2113aa8a";
const std::string kWrongFingerprint = "804da2290fddcb44d163679b0f6f64eeff2b1fc47d44778075fbd3b4c85f178e";

struct Outcome {
    bool threw = false;
    std::string message;
};

// Run `action`, recording whether it threw EncryptedTransportException and with what message.
template <typename Action>
Outcome capture(Action action) {
    Outcome outcome;
    try {
        action();
    } catch (const EncryptedTransportException& e) {
        outcome.threw = true;
        outcome.message = e.what();
    } catch (const std::exception& e) {
        outcome.message = std::string("wrong exception type: ") + e.what();
    }
    return outcome;
}

// Send a normal (encrypted) operation. A stored key + wallet means the request is wrapped and
// attempted, so the closed loopback port answers with a CURL error; without them it fails closed.
Outcome sendEncrypted(GraphQLClient& client) {
    std::string reply;
    Outcome outcome = capture([&client, &reply]() {
        reply = client.execute(balanceRequest()).get().error.value_or("(no error)");
    });
    if (!outcome.threw && outcome.message.empty()) {
        outcome.message = reply;
    }
    return outcome;
}

}  // namespace

int main() {
    std::cout << "Encrypted transport fail-closed (PQ-transport Phase E)\n";

    // (1) Encryption on, no cipher context at all → the request must never leave.
    {
        GraphQLClient client(kUri, 2000, 0);
        client.setEncryption(true);
        std::string message;
        bool threw = false;
        try {
            auto response = client.execute(balanceRequest()).get();
            message = response.error.value_or("(no error, request was sent in plaintext)");
        } catch (const EncryptedTransportException& e) {
            threw = true;
            message = e.what();
        } catch (const std::exception& e) {
            message = std::string("wrong exception type: ") + e.what();
        }
        check(threw && message.find("Authorized wallet missing.") != std::string::npos,
              "a normal operation with no transport keys fails closed", message);
    }

    // (2) A validator public key without a wallet is still unusable → still fails closed.
    {
        GraphQLClient client(kUri, 2000, 0);
        client.setEncryption(true);
        client.setCipherContext(nullptr, "ignored-public-key");
        std::string message;
        bool threw = false;
        try {
            auto response = client.execute(balanceRequest()).get();
            message = response.error.value_or("(no error, request was sent in plaintext)");
        } catch (const EncryptedTransportException& e) {
            threw = true;
            message = e.what();
        } catch (const std::exception& e) {
            message = std::string("wrong exception type: ") + e.what();
        }
        check(threw && message.find("Authorized wallet missing.") != std::string::npos,
              "a pubkey without a wallet fails closed", message);
    }

    // (3) The auth bootstrap must still go out: a bypassed operation is attempted in plaintext,
    //     so what comes back is a transport error, not an encryption error.
    {
        GraphQLClient client(kUri, 2000, 0);
        client.setEncryption(true);
        GraphQLClient::Request request;
        request.query = "query { __schema { types { name } } }";
        std::string message;
        bool threw = false;
        try {
            auto response = client.execute(request).get();
            message = response.error.value_or("(no error)");
        } catch (const std::exception& e) {
            threw = true;
            message = std::string("threw: ") + e.what();
        }
        check(!threw && message.find("CURL error") != std::string::npos,
              "a bypassed operation is still attempted in plaintext", message);
    }

    // (4) An empty advertised key is not a key. This is also the only way the "Server public key
    //     missing." branch is reachable through the public setCipherContext, which always
    //     populates the optional.
    {
        auto wallet = std::make_shared<KnishIO::Wallet>(std::string(2048, 'a'), "AUTH");
        GraphQLClient client(kUri, 2000, 0);
        client.setEncryption(true);
        client.setCipherContext(wallet, "");
        std::string message;
        bool threw = false;
        try {
            auto response = client.execute(balanceRequest()).get();
            message = response.error.value_or("(no error, request was sent in plaintext)");
        } catch (const EncryptedTransportException& e) {
            threw = true;
            message = e.what();
        } catch (const std::exception& e) {
            message = std::string("wrong exception type: ") + e.what();
        }
        check(threw && message.find("Server public key missing.") != std::string::npos,
              "an empty validator key fails closed as missing", message);
    }

    auto wallet = std::make_shared<KnishIO::Wallet>(std::string(2048, 'a'), "AUTH");

    // (a) A matching pin (given in upper case: either case is accepted) stores the key, so an
    //     encrypted operation is wrapped and attempted.
    {
        GraphQLClient client(kUri, 2000, 0);
        client.setEncryption(true);
        std::string upper = kPinnedKeyFingerprint;
        for (auto& c : upper) {
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }
        client.setValidatorKeyFingerprint(upper);
        const Outcome set = capture([&]() { client.setCipherContext(wallet, kPinnedKey); });
        const Outcome sent = sendEncrypted(client);
        check(!set.threw && set.message.empty() && !sent.threw
                  && sent.message.find("CURL error") != std::string::npos,
              "(a) a key matching the pinned fingerprint is stored",
              set.message + " / " + sent.message);
    }

    // (b) A mismatched pin throws and stores nothing (neither key nor wallet), so the next
    //     encrypted operation still fails closed. A key that is not canonical base64 is a mismatch.
    {
        GraphQLClient client(kUri, 2000, 0);
        client.setEncryption(true);
        client.setValidatorKeyFingerprint(kWrongFingerprint);
        const Outcome set = capture([&]() { client.setCipherContext(wallet, kPinnedKey); });
        const Outcome sent = sendEncrypted(client);
        check(set.threw
                  && set.message.find("Validator ML-KEM key does not match the pinned fingerprint") != std::string::npos
                  && sent.threw && sent.message.find("Authorized wallet missing.") != std::string::npos,
              "(b) a mismatched key throws and is not stored", set.message + " / " + sent.message);

        GraphQLClient strict(kUri, 2000, 0);
        strict.setValidatorKeyFingerprint(kPinnedKeyFingerprint);
        const Outcome bad = capture([&]() { strict.setCipherContext(wallet, kPinnedKey + "!"); });
        check(bad.threw && bad.message.find("does not match the pinned fingerprint") != std::string::npos,
              "(b) a key that is not strict base64 is a mismatch", bad.message);
    }

    // (c) Without a pin any key is stored, as before.
    {
        GraphQLClient client(kUri, 2000, 0);
        client.setEncryption(true);
        const Outcome set = capture([&]() { client.setCipherContext(wallet, kPinnedKey); });
        const Outcome sent = sendEncrypted(client);
        check(!set.threw && set.message.empty() && !sent.threw
                  && sent.message.find("CURL error") != std::string::npos,
              "(c) with no pin any key is stored", set.message + " / " + sent.message);
    }

    // (d) A pin with an absent key throws.
    {
        GraphQLClient client(kUri, 2000, 0);
        client.setValidatorKeyFingerprint(kPinnedKeyFingerprint);
        const Outcome set = capture([&]() { client.setCipherContext(wallet, ""); });
        check(set.threw
                  && set.message.find("Validator sent no ML-KEM key; a fingerprint is pinned") != std::string::npos,
              "(d) a pin with an absent key throws", set.message);
    }

    // (e) A 63-character fingerprint throws at configuration, on the transport and the Builder.
    {
        const std::string shortPin = kPinnedKeyFingerprint.substr(0, 63);
        GraphQLClient client(kUri, 2000, 0);
        const Outcome onTransport = capture([&]() { client.setValidatorKeyFingerprint(shortPin); });
        const Outcome onBuilder = capture([&]() {
            KnishIOClient::Builder builder;
            builder.validatorKeyFingerprint(shortPin);
        });
        const std::string expected = "validatorKeyFingerprint must be 64 hex characters";
        check(onTransport.threw && onTransport.message.find(expected) != std::string::npos
                  && onBuilder.threw && onBuilder.message.find(expected) != std::string::npos,
              "(e) a 63-character fingerprint is refused at configuration",
              onTransport.message + " / " + onBuilder.message);
    }

    std::cout << (failures == 0 ? "\nAll checks passed\n" : "\nFailures: " + std::to_string(failures) + "\n");
    return failures == 0 ? 0 : 1;
}
