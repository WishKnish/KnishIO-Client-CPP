/**
 * @file write_recovery.cpp
 * @brief Writes and logins that were lost, refused or rejected: the reported outcome per reply, the
 *        recovery receipt, resolveOutcome, resubmit, and the refusal to sign twice at one position
 *        whatever became of the first molecule, over the plain and the encrypted transport. Loopback validator (fault_validator.h); no network.
 */
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "KnishIOClient.h"
#include "Molecule.h"
#include "exception/KnishIOException.h"
#include "fault_validator.h"
#include "http/GraphQLClient.h"
#include "response/Response.h"
#include "signature_recorder.h"
#include "utility.h"

using knishio::KnishIOClient;
using knishio::MoleculeOutcome;
using knishio::RecoveryHandle;
using knishio_fault::Fault;
using knishio_fault::json;
using knishio_fault::reply;
using knishio_fault::signingPosition;
using knishio_fault::Validator;

namespace knishio {
// Declared as a friend in KnishIOClient.h.
class KnishIOClientTestAccess {
public:
    static auto submitBuilt(KnishIOClient& client, KnishIO::Molecule& molecule) { return client.submitMolecule(molecule, true); }
};
}  // namespace knishio

namespace {

int failures = 0;

void check(bool ok, const std::string& name, const std::string& detail = {}) {
    std::cout << (ok ? "  PASS " : "  FAIL ") << name;
    if (!ok && !detail.empty()) std::cout << "\n       " << detail;
    std::cout << '\n';
    if (!ok) ++failures;
}

struct Session {
    Validator validator;
    std::string secret = KnishIOClient::generateSecret();
    std::unique_ptr<KnishIOClient> client;

    explicit Session(bool encrypt = false, bool login = true, int timeoutMs = 60000)
        : client(newClient("127.0.0.1", timeoutMs)) {
        if (login && !client->requestAuthToken(secret, std::nullopt, encrypt).get()->isAuthorized()) {
            throw std::runtime_error("the login failed");
        }
    }
    // Another molecule of this identity moved the head.
    void moveHead() {
        const KnishIO::Wallet head(secret, "USER", KnishIOClient::generateSecret(64));
        validator.setHead({{"position", head.position}, {"address", head.address}, {"tokenSlug", "USER"}, {"bundleHash", head.bundle}});
    }
    [[nodiscard]] std::unique_ptr<KnishIOClient> newClient(const std::string& host = "127.0.0.1", int timeoutMs = 60000) const {
        return KnishIOClient::Builder().uris({validator.uri(host)}).cellSlug("public").maxRetries(1)
            .timeout(std::chrono::milliseconds(timeoutMs)).build();
    }
    [[nodiscard]] auto write(const std::string& id) const {
        return client->createMeta("Recovery", id, {{"k", "v"}}).get();
    }
    [[nodiscard]] size_t sent() const { return validator.proposals().size(); }
};

json moleculeOf(const knishio_fault::Post& post) { return post.request["variables"]["molecule"]; }
std::string hashOf(const knishio_fault::Post& post) { return moleculeOf(post)["molecularHash"]; }
std::string digestOf(const knishio_fault::Post& post) { return post.request["extensions"]["knishioRecovery"]; }

std::string name(MoleculeOutcome outcome) {
    switch (outcome) {
        case MoleculeOutcome::Accepted: return "accepted";
        case MoleculeOutcome::Rejected: return "rejected";
        case MoleculeOutcome::Pending: return "pending";
        case MoleculeOutcome::Unknown: return "unknown";
    }
    return "?";
}

void digestVector() {
    std::cout << "\nRecovery digest\n";
    RecoveryHandle handle;
    handle.molecularHash = "0340dad0f2eg0cb28e0ae95f218ed1c21b69c00150725da778993692cfgf70aa";
    handle.recoverySecret = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    check(handle.digest() == "18c0118e040558b2397ebf518dd0c7e26422e42749f9122cc01cd5dd1898edff",
          "the digest equals the shared vector", handle.digest());
}

void outcomeTable(bool encrypt) {
    std::cout << "\nOutcome per reply" << (encrypt ? ", encrypted session\n" : "\n");
    Fault slow;
    slow.delayMs = 60000;
    Fault truncated;
    truncated.truncate = true;
    struct Case {
        std::string label;
        Fault fault;
        bool unknown;
    };
    std::vector<Case> cases = {
        {"a dropped reply", knishio_fault::dropped(), true},
        {"a timeout", slow, true},
        {"a truncated reply", truncated, true},
        {"an unreadable reply", reply("<html>"), true},
        {"GraphQL errors and no result", reply(R"({"data":null,"errors":[{"message":"boom"}]})"), true},
        {"an empty result", reply(R"({"data":{"ProposeMolecule":null}})"), true},
        {"another molecule's hash",
         reply(R"({"data":{"ProposeMolecule":{"molecularHash":"00","status":"accepted","reason":null}}})"), true},
        {"no hash", reply(R"({"data":{"ProposeMolecule":{"status":"rejected"}}})"), true},
    };
    for (const int status : {400, 401, 403, 404, 413, 429}) {
        cases.push_back({"HTTP " + std::to_string(status), knishio_fault::httpStatus(status), false});
    }
    for (const int status : {302, 408, 409, 500, 503}) {
        cases.push_back({"HTTP " + std::to_string(status), knishio_fault::httpStatus(status), true});
    }
    Session s(encrypt, true, 6000);
    for (const auto& c : cases) {
        s.validator.failPropose(c.fault);
        const size_t before = s.sent();
        const auto result = s.write(c.label);
        const auto post = s.validator.proposals().back();
        const auto* handle = result->getRecoveryHandle();
        bool ok = s.sent() == before + 1 && post.encrypted == encrypt && !result->isAccepted() && !result->isSuccess()
            && result->getError().has_value() && result->isOutcomeUnknown() == c.unknown;
        ok = ok && handle != nullptr;
        if (handle != nullptr) {
            ok = ok && result->getMolecularHash() == hashOf(post) && handle->molecularHash == hashOf(post)
                && handle->molecule == moleculeOf(post) && handle->digest() == digestOf(post)
                && handle->uri == s.validator.uri() && handle->cellSlug == "public" && handle->recoverySecret.size() == 64
                && result->getStatus() == "unknown"
                && result->getError()->find(handle->recoverySecret) == std::string::npos;
        }
        ok = ok && result->getStatus() != "rejected" && result->getRejectionReason().empty();
        check(ok, c.label + (c.unknown ? ": unknown" : ": an ordinary error") + ", with the local hash and handle",
              result->getError().value_or("(no error)"));
        if (!c.unknown) s.moveHead();   // the refused molecule keeps its position
    }

    Fault warned;
    warned.addErrors = true;
    s.validator.failPropose(warned);
    check(s.write("accepted with errors")->isAccepted(), "an accepted result with GraphQL errors beside it: accepted");
    s.validator.decide("rejected", "not allowed");
    const auto rejected = s.write("rejected with errors");
    check(!rejected->isOutcomeUnknown() && rejected->getStatus() == "rejected" && rejected->getRejectionReason() == "not allowed",
          "a rejected result with GraphQL errors beside it: rejected");

    // A status that is no verdict, and the duplicate reply, about the right molecule.
    s.validator.failPropose(std::nullopt);
    s.validator.decide("pending");
    const auto pending = s.write("pending");
    check(pending->isOutcomeUnknown(), "status pending: unknown");
    const auto duplicate = s.client->resubmit(*pending->getRecoveryHandle()).get();
    check(duplicate->isOutcomeUnknown() && duplicate->getRejectionReason() == "Molecule with this hash already exists"
              && duplicate->getStatus() == "unknown",
          "\"already exists\": unknown, not rejected", duplicate->getStatus());
}

void notSent() {
    std::cout << "\nA request that never left\n";
    auto s = std::make_unique<Session>();
    const std::string plain = s->validator.uri();
    for (const auto& [label, uri] : std::vector<std::pair<std::string, std::string>>{
             {"connection refused", "http://127.0.0.1:1/graphql"},
             {"unknown host", "http://no-such-host.invalid/graphql"},
             {"a failed TLS handshake", "https" + plain.substr(4)}}) {
        const auto client = KnishIOClient::Builder().uris({uri}).maxRetries(1).timeout(std::chrono::seconds(10)).build();
        client->setSecret(s->secret);
        const KnishIO::Wallet source(s->secret, "USER");
        const auto propose = [&](const std::string& id) {
            auto molecule = std::make_unique<KnishIO::Molecule>("public");
            molecule->remainderWallet = std::make_shared<KnishIO::Wallet>(s->secret, "USER");
            molecule->initMeta(source, {{"k", "v"}}, "Recovery", id);
            return client->proposeMolecule(molecule.release()).get();
        };
        const auto result = propose("first");
        check(!result->isOutcomeUnknown() && result->getError().has_value() && result->getRecoveryHandle() != nullptr,
              label + ": an ordinary error that carries the handle", result->getError().value_or("(no error)"));
        const auto second = propose("second");
        const std::string text = second->getError().value_or("(no error)");
        check(second->isOutcomeUnknown() && second->getMolecularHash() == result->getMolecularHash()
                  && text.find("signed but not sent") != std::string::npos,
              label + ": no second molecule is signed at that position", text);
    }
}

void commitThenDrop(bool encrypt, bool idleConnection) {
    std::cout << "\nStored, then the reply is lost" << (encrypt ? ", encrypted" : "")
              << (idleConnection ? ", idle connection available\n" : ", new connection\n");
    Session s(encrypt);
    s.validator.closeAfterReply(!idleConnection);
    s.validator.failPropose(knishio_fault::dropped());
    const size_t before = s.sent();
    const auto lost = s.write("lost");
    check(s.sent() == before + 1 && lost->isOutcomeUnknown(), "one POST, unknown outcome",
          std::to_string(s.sent() - before) + " POSTs");
    if (!lost->isOutcomeUnknown()) return;

    const auto outcome = s.client->resolveOutcome(*lost->getRecoveryHandle()).get();
    check(outcome.outcome == MoleculeOutcome::Accepted, "resolveOutcome: accepted", name(outcome.outcome));
    const auto recoveries = s.validator.posts("RecoverMolecule(");
    check(s.sent() == before + 1 && recoveries.size() == 1 && recoveries[0].encrypted == encrypt,
          "one RecoverMolecule, nothing submitted", std::to_string(recoveries.size()));
    s.validator.failPropose(std::nullopt);
    check(s.write("next")->isAccepted() && s.sent() == before + 2, "the next write is accepted");
}

void positionGuard() {
    std::cout << "\nNo second signature at an unresolved position\n";
    Session s;
    s.validator.decide("pending");
    const auto first = s.write("first");
    const size_t sent = s.sent();
    const auto second = s.write("second");
    const auto token = s.client->createToken("TOK", 5).get();
    const auto login = s.client->requestAuthToken(s.secret).get();
    for (const knishio::response::Response* refused :
         std::initializer_list<const knishio::response::Response*>{second.get(), token.get(), login.get()}) {
        check(refused->isOutcomeUnknown() && !refused->isSuccess()
                  && refused->getRecoveryHandle()->molecularHash == first->getMolecularHash(),
              "refused with the first molecule's handle", refused->getError().value_or("(no error)"));
    }
    check(s.sent() == sent, "nothing is sent", std::to_string(s.sent() - sent));

    const RecoveryHandle handle = *first->getRecoveryHandle();
    check(s.client->resolveOutcome(handle).get().outcome == MoleculeOutcome::Pending, "resolveOutcome: pending");
    check(s.write("still blocked")->isOutcomeUnknown() && s.sent() == sent, "pending keeps the position blocked");

    s.validator.setStatus(handle.molecularHash, "rejected");
    check(s.client->resolveOutcome(handle).get().outcome == MoleculeOutcome::Rejected, "resolveOutcome: rejected");
    s.validator.decide("accepted");
    check(s.write("after the rejection")->isOutcomeUnknown() && s.sent() == sent, "a rejection keeps the position blocked");
    s.moveHead();
    check(s.write("after the head moved")->isAccepted(), "a moved head is signed");

    s.validator.decide("pending");
    check(s.write("again")->isOutcomeUnknown(), "another unresolved write");
    s.validator.decide("accepted");
    s.moveHead();
    check(s.write("moved head")->isAccepted(), "a head that moved on is signed without resolving");
}

void lostLogin() {
    std::cout << "\nA lost login\n";
    Session s(false, false);
    s.validator.failPropose(knishio_fault::dropped());
    const auto lost = s.client->requestAuthToken(s.secret).get();
    check(lost->isOutcomeUnknown() && s.sent() == 1 && !s.client->isAuthenticated(), "the first login is unknown, one POST");
    if (!lost->isOutcomeUnknown()) return;
    check(s.client->resolveOutcome(*lost->getRecoveryHandle()).get().outcome == MoleculeOutcome::Accepted
              && !s.client->isAuthenticated() && s.sent() == 1,
          "it is resolved without a session; no token, no new login");
    s.validator.failPropose(std::nullopt);
    const json head = s.validator.head();
    check(s.client->requestAuthToken(s.secret).get()->isAuthorized()
              && moleculeOf(s.validator.proposals().back())["atoms"][0]["position"] == head["position"],
          "the next login signs from the new head");
    check(s.write("after login")->isAccepted(), "and the next write is accepted");

    s.validator.decide("pending");
    const size_t sent = s.sent();
    check(s.client->requestAuthToken(s.secret).get()->isOutcomeUnknown() && s.sent() == sent + 1,
          "an undecided pointer login does not fall back to an AUTH wallet");
    check(s.client->requestAuthToken(s.secret).get()->isOutcomeUnknown() && s.sent() == sent + 1,
          "and no second login is signed at the pointer");
}

void storedHandle() {
    std::cout << "\nA stored handle in a new client without a session\n";
    Session s;
    s.validator.decide("pending");
    const auto lost = s.write("stored");
    const std::string text = lost->getRecoveryHandle()->serialize();
    const RecoveryHandle handle = RecoveryHandle::deserialize(text);
    check(handle.serialize() == text && handle.digest() == lost->getRecoveryHandle()->digest(), "serialize round-trips");
    s.validator.setStatus(handle.molecularHash, "accepted");

    const auto fresh = s.newClient();
    RecoveryHandle wrong = handle;
    wrong.recoverySecret = std::string(64, '0');
    const auto refused = fresh->resolveOutcome(wrong).get();
    check(refused.outcome == MoleculeOutcome::Unknown && !refused.reason.empty(), "a wrong secret stays unknown",
          name(refused.outcome));
    check(s.validator.posts("moleculeStatus(").empty(), "no moleculeStatus query without a session");
    check(fresh->resolveOutcome(handle).get().outcome == MoleculeOutcome::Accepted, "the right secret: accepted");

    for (const auto& bad : {std::string("not json"), std::string("{}"), std::string("[]")}) {
        bool threw = false;
        try {
            (void)RecoveryHandle::deserialize(bad);
        } catch (const knishio::ValidationException&) {
            threw = true;
        }
        check(threw, "deserialize refuses " + bad);
    }
    RecoveryHandle elsewhere = handle;
    elsewhere.uri = "https://other.example/graphql";
    bool threw = false;
    try {
        (void)fresh->resolveOutcome(elsewhere).get();
    } catch (const knishio::ValidationException& e) {
        threw = std::string(e.what()).find(handle.recoverySecret) == std::string::npos;
    }
    check(threw, "a handle of another validator is refused");
}

void plaintextRemote() {
    std::cout << "\nThe secret is not sent over plain HTTP to another host\n";
    Session s(false, false);
    const auto client = s.newClient("0.0.0.0");   // reaches this stub, but is not a loopback name
    const auto login = client->requestAuthToken(s.secret).get();
    check(login->isAuthorized(), "the login works", login->getError().value_or("(no error)"));
    if (!login->isAuthorized()) return;
    s.validator.failPropose(knishio_fault::dropped());
    const auto lost = client->createMeta("Recovery", "remote", {{"k", "v"}}).get();
    check(lost->isOutcomeUnknown(), "the write reached the validator and its reply was lost",
          lost->getError().value_or("(no error)"));
    if (!lost->isOutcomeUnknown()) return;
    const auto outcome = client->resolveOutcome(*lost->getRecoveryHandle()).get();
    check(s.validator.posts("RecoverMolecule(").empty() && outcome.outcome == MoleculeOutcome::Accepted,
          "no RecoverMolecule; the session's moleculeStatus answers", name(outcome.outcome));
    const auto noSession = s.newClient("0.0.0.0");
    check(noSession->resolveOutcome(*lost->getRecoveryHandle()).get().outcome == MoleculeOutcome::Unknown
              && s.validator.posts("RecoverMolecule(").empty(),
          "without a session it stays unknown and is not sent");
}

void olderValidator() {
    std::cout << "\nA validator without recovery support\n";
    Session s;
    s.validator.setOld(true);
    s.validator.failPropose(knishio_fault::dropped());
    const auto lost = s.write("old");
    if (!lost->isOutcomeUnknown()) {
        check(false, "the write is unknown");
        return;
    }
    const size_t sent = s.sent();
    check(s.client->resolveOutcome(*lost->getRecoveryHandle()).get().outcome == MoleculeOutcome::Accepted,
          "moleculeStatus answers when RecoverMolecule is an unknown field");
    s.validator.setOld(false);
    const auto outcome = s.client->resolveOutcome(*lost->getRecoveryHandle()).get();
    check(outcome.outcome == MoleculeOutcome::Unknown && s.sent() == sent, "neither known: unknown, nothing submitted",
          name(outcome.outcome));
    s.validator.failRecover(knishio_fault::httpStatus(500));
    check(s.client->resolveOutcome(*lost->getRecoveryHandle()).get().outcome == MoleculeOutcome::Unknown,
          "a failed RecoverMolecule: unknown");
}

void expiredEncryptedSession() {
    std::cout << "\nAn encrypted session that no longer works\n";
    Session s(true);
    s.validator.failPropose(knishio_fault::dropped());
    const auto lost = s.write("expired");
    if (!lost->isOutcomeUnknown()) {
        check(false, "the write is unknown");
        return;
    }
    s.validator.expireTokens();
    const auto outcome = s.client->resolveOutcome(*lost->getRecoveryHandle()).get();
    check(outcome.outcome == MoleculeOutcome::Accepted && !s.validator.posts("RecoverMolecule(").back().encrypted,
          "the recovery also works without the session", name(outcome.outcome));
}

void resubmits(bool encrypt) {
    std::cout << "\nresubmit" << (encrypt ? ", encrypted\n" : "\n");
    Session s(encrypt);
    s.validator.decide("accepted", "", false);   // lost before it was stored
    s.validator.failPropose(knishio_fault::dropped());
    const auto lost = s.write("never stored");
    if (!lost->isOutcomeUnknown()) {
        check(false, "the write is unknown");
        return;
    }
    const RecoveryHandle handle = *lost->getRecoveryHandle();
    const auto first = s.validator.proposals().back();
    check(s.client->resolveOutcome(handle).get().outcome == MoleculeOutcome::Unknown, "resolveOutcome: unknown");

    const size_t sent = s.sent();
    s.validator.failPropose(knishio_fault::httpStatus(400));
    const auto refused = s.client->resubmit(handle).get();
    check(!refused->isOutcomeUnknown() && !refused->isSuccess() && s.sent() == sent + 1, "HTTP 400: an ordinary error");
    const auto blocked = s.write("blocked");
    const std::string text = blocked->getError().value_or("(no error)");
    check(blocked->isOutcomeUnknown() && s.sent() == sent + 1 && text.find("outcome is unknown") != std::string::npos,
          "the first attempt still blocks the position, and its outcome is still unknown", text);

    s.validator.failPropose(std::nullopt);
    s.validator.decide("accepted");
    const auto again = s.client->resubmit(handle).get();
    const auto second = s.validator.proposals().back();
    check(again->isAccepted() && s.sent() == sent + 2, "accepted, one POST", again->getError().value_or("(no error)"));
    check(second.request == first.request && second.encrypted == encrypt, "the request is identical, digest included");
    check(s.write("next")->isAccepted(), "the next write is accepted");
}

// A write that never reached the ledger, as a stored handle.
RecoveryHandle lostWrite(Session& s) {
    s.validator.decide("accepted", "", false);
    s.validator.failPropose(knishio_fault::dropped());
    const auto lost = s.write("never stored");
    s.validator.decide("accepted");
    s.validator.failPropose(std::nullopt);
    if (!lost->isOutcomeUnknown()) throw std::runtime_error("the write is not unknown");
    return RecoveryHandle::deserialize(lost->getRecoveryHandle()->serialize());
}

void resubmitWithoutSession(bool encrypt, bool expired) {
    std::cout << "\nresubmit, " << (expired ? "expired session" : "new client without a session")
              << (encrypt ? ", encrypted\n" : "\n");
    Session s(encrypt);
    const RecoveryHandle handle = lostWrite(s);
    const auto first = s.validator.proposals().back();
    const json head = s.validator.head();
    std::unique_ptr<KnishIOClient> fresh;
    if (expired) {
        s.validator.expireTokens();
    } else {
        fresh = KnishIOClient::Builder().uris({s.validator.uri()}).cellSlug("public").maxRetries(1)
                    .enableEncryption(encrypt).build();
        fresh->setSecret(s.secret);
    }
    KnishIOClient& client = expired ? *s.client : *fresh;

    const size_t sent = s.sent();
    const auto result = client.resubmit(handle).get();
    const auto posts = s.validator.proposals();
    check(result->isAccepted(), "accepted", result->getError().value_or("(no error)"));
    check(posts.size() == sent + 2, "one sign-in and one POST of the molecule", std::to_string(posts.size() - sent));
    if (posts.size() != sent + 2) return;
    const json signIn = moleculeOf(posts[sent])["atoms"][0];
    check(signIn["isotope"] == "U" && signIn["token"] == "AUTH" && signIn["position"] != head["position"],
          "the sign-in uses a fresh AUTH wallet, not the pointer");
    check(posts.back().request == first.request && posts.back().encrypted == encrypt, "the molecule is sent unchanged");
    check(!client.isAuthenticated(), "the sign-in's session is dropped");
    check(client.requestAuthToken(s.secret, std::nullopt, encrypt).get()->isAuthorized()
              && moleculeOf(s.validator.proposals().back())["atoms"][0]["token"] == "USER"
              && client.createMeta("Recovery", "next", {{"k", "v"}}).get()->isAccepted(),
          "a normal login from the new head and the next write work");
}

void resubmitSignInFails() {
    std::cout << "\nresubmit without a session: the sign-in fails\n";
    Session s;
    const RecoveryHandle handle = lostWrite(s);
    const size_t sent = s.sent();
    const auto submitted = [&] {
        size_t count = 0;
        const auto posts = s.validator.proposals();
        for (size_t i = sent; i < posts.size(); ++i) count += hashOf(posts[i]) == handle.molecularHash ? 1 : 0;
        return count;
    };

    const auto noSecret = s.newClient();
    bool threw = false;
    try {
        (void)noSecret->resubmit(handle).get();
    } catch (const knishio::KnishIOException&) {
        threw = true;
    }
    check(threw && s.sent() == sent, "without a secret it throws and sends nothing");

    const auto fresh = s.newClient();
    fresh->setSecret(s.secret);
    s.validator.failPropose(knishio_fault::httpStatus(429));
    const auto refused = fresh->resubmit(handle).get();
    check(!refused->isSuccess() && !refused->isOutcomeUnknown() && refused->getStatus() != "rejected" && submitted() == 0,
          "a refused sign-in: an ordinary error, the molecule is not sent", refused->getError().value_or("(no error)"));
    s.validator.failPropose(std::nullopt);
    s.validator.decide("rejected", "no login");
    const auto rejected = fresh->resubmit(handle).get();
    check(!rejected->isSuccess() && rejected->getStatus() != "rejected" && submitted() == 0,
          "a rejected sign-in does not read as a rejection of the molecule", rejected->getStatus());
    s.validator.decide("accepted");
    const auto login = fresh->requestAuthToken(s.secret).get();
    check(login->isOutcomeUnknown() && login->getRecoveryHandle()->molecularHash == handle.molecularHash,
          "the restored handle still blocks its position");
}

void restoredHandleBlocks() {
    std::cout << "\nA refused resubmit of a restored handle blocks its position\n";
    Session s;
    const RecoveryHandle handle = lostWrite(s);
    const auto fresh = s.newClient();
    fresh->setSecret(s.secret);
    // Another molecule of the same identity took the token; this client is signed in at a later head.
    const json head = s.validator.head();
    s.moveHead();
    if (!fresh->requestAuthToken().get()->isAuthorized()) throw std::runtime_error("the login failed");
    s.validator.setHead(head);
    s.validator.failPropose(knishio_fault::httpStatus(400));
    const size_t sent = s.sent();
    const auto refused = fresh->resubmit(handle).get();
    check(!refused->isOutcomeUnknown() && !refused->isSuccess() && s.sent() == sent + 1, "HTTP 400, one POST, no sign-in");
    s.validator.failPropose(std::nullopt);
    const auto next = fresh->createMeta("Recovery", "blocked", {{"k", "v"}}).get();
    check(next->isOutcomeUnknown() && next->getRecoveryHandle()->molecularHash == handle.molecularHash
              && s.sent() == sent + 1,
          "the next write at that position is refused", std::to_string(s.sent() - sent) + " POSTs");
}

void noCompetingSignIn() {
    std::cout << "\nNo implicit sign-in while a login is unresolved\n";
    Session s;
    const RecoveryHandle handle = lostWrite(s);
    const auto fresh = s.newClient();
    s.validator.setHead(nullptr);   // so the lost login used its own position
    s.validator.decide("pending");
    const auto lost = fresh->requestAuthToken(s.secret).get();
    s.validator.decide("accepted");
    const size_t sent = s.sent();
    const auto refused = fresh->resubmit(handle).get();
    check(lost->isOutcomeUnknown() && refused->isOutcomeUnknown()
              && refused->getRecoveryHandle()->molecularHash == lost->getRecoveryHandle()->molecularHash && s.sent() == sent,
          "resubmit returns the login's handle and sends nothing", std::to_string(s.sent() - sent) + " POSTs");
    check(fresh->requestAuthToken(s.secret).get()->isAuthorized(), "an explicit login at a fresh position is allowed");
}

const std::vector<int> refusals = {400, 401, 403, 404, 413, 429};

// A 4xx refusal does not free the position: the signature has left this host.
void refusedWrite(int status, bool encrypt) {
    std::cout << "\nA write refused with HTTP " << status << (encrypt ? ", encrypted\n" : "\n");
    Session s(encrypt);
    s.validator.failPropose(knishio_fault::httpStatus(status));
    const auto refused = s.write("refused");
    s.validator.failPropose(std::nullopt);
    const auto* own = refused->getRecoveryHandle();
    check(!refused->isOutcomeUnknown() && !refused->isSuccess() && refused->getStatus() != "rejected" && own != nullptr,
          "an ordinary error that carries the handle", refused->getError().value_or("(no error)"));
    if (own == nullptr) return;
    const RecoveryHandle handle = *own;
    const auto original = s.validator.proposals().back();
    const size_t sent = s.sent();

    const auto write = s.write("another");
    const auto token = s.client->createToken("TOK", 5).get();
    const auto login = s.client->requestAuthToken(s.secret, std::nullopt, encrypt).get();
    for (const knishio::response::Response* blocked :
         std::initializer_list<const knishio::response::Response*>{write.get(), token.get(), login.get()}) {
        const std::string text = blocked->getError().value_or("(no error)");
        check(blocked->isOutcomeUnknown() && blocked->getRecoveryHandle()->molecularHash == handle.molecularHash
                  && text.find("refused") != std::string::npos && text.find(handle.recoverySecret) == std::string::npos,
              "another molecule at that position is refused with its handle", text);
    }
    check(s.sent() == sent, "nothing is sent", std::to_string(s.sent() - sent));
    check(s.client->resolveOutcome(handle).get().outcome == MoleculeOutcome::Unknown
              && s.write("after resolving")->isOutcomeUnknown() && s.sent() == sent,
          "resolveOutcome does not free it either");

    const auto again = s.client->resubmit(handle).get();
    check(again->isAccepted() && s.validator.proposals().back().request == original.request, "resubmit: accepted, identical",
          again->getError().value_or("(no error)"));
    const std::string head = s.validator.head()["position"];
    check(s.write("next")->isAccepted() && signingPosition(s.validator.proposals().back()) == head,
          "the next write signs at the new head");
}

void refusedAfterExpiry(bool encrypt) {
    std::cout << "\nAn expired session refuses a write" << (encrypt ? ", encrypted\n" : "\n");
    Session s(encrypt);
    s.validator.expireTokens();
    const auto refused = s.write("expired");
    const size_t sent = s.sent();
    check(refused->getRecoveryHandle() != nullptr && !refused->isOutcomeUnknown(), "HTTP 401 with the handle",
          refused->getError().value_or("(no error)"));
    if (refused->getRecoveryHandle() == nullptr) return;
    check(s.write("another")->isOutcomeUnknown() && s.sent() == sent, "the next write is refused locally");
    check(s.client->resubmit(*refused->getRecoveryHandle()).get()->isAccepted() && s.sent() == sent + 2,
          "resubmit signs in from another key and is accepted");
    const std::string head = s.validator.head()["position"];
    check(s.client->requestAuthToken(s.secret, std::nullopt, encrypt).get()->isAuthorized()
              && signingPosition(s.validator.proposals().back()) == head && s.write("next")->isAccepted(),
          "a login from the new head and the next write work");
}

void rejectedWrite() {
    std::cout << "\nA write the ledger rejects\n";
    Session s;
    s.validator.decide("rejected", "not allowed");
    check(s.write("rejected")->getStatus() == "rejected", "the rejection is reported");
    s.validator.decide("accepted");
    const std::string head = s.validator.head()["position"];
    check(s.write("next")->isAccepted() && signingPosition(s.validator.proposals().back()) == head,
          "head moved: the next write signs at the new head");

    s.validator.moveHeadOnRejection(false);
    s.validator.decide("rejected", "not allowed");
    const auto rejected = s.write("rejected, head kept");
    s.validator.decide("accepted");
    const size_t sent = s.sent();
    const auto blocked = s.write("blocked");
    const std::string text = blocked->getError().value_or("(no error)");
    check(!blocked->isSuccess() && s.sent() == sent && blocked->getRecoveryHandle() != nullptr
              && blocked->getMolecularHash() == rejected->getMolecularHash() && text.find("rejected") != std::string::npos,
          "head not moved: refused with the rejected molecule's handle", text);
    const auto login = s.client->requestAuthToken(s.secret).get();
    check(login->isAuthorized() && s.sent() == sent + 1
              && moleculeOf(s.validator.proposals().back())["atoms"][0]["token"] == "AUTH",
          "a login does not sign there again and uses a fresh AUTH wallet", login->getError().value_or("(no error)"));
    s.moveHead();
    check(s.write("moved")->isAccepted(), "and once the head moves, it is signed");
}

// The head read after an accepted write can be stale (a lagging replica).
void staleHead() {
    std::cout << "\nA stale head after an accepted write\n";
    Session s;
    const json old = s.validator.head();
    check(s.write("accepted")->isAccepted(), "the first write is accepted");
    s.validator.setHead(old);
    const size_t sent = s.sent();
    const auto blocked = s.write("stale");
    check(!blocked->isSuccess() && !blocked->isOutcomeUnknown() && s.sent() == sent, "the old position is not signed again",
          blocked->getError().value_or("(no error)"));
}

void refusedLogins(int status) {
    std::cout << "\nLogins refused with HTTP " << status << "\n";
    {
        Session s;   // the head is a USER pointer now
        s.validator.failPropose(knishio_fault::httpStatus(status));
        const auto refused = s.client->requestAuthToken(s.secret).get();
        s.validator.failPropose(std::nullopt);
        const size_t sent = s.sent();
        const auto again = s.client->requestAuthToken(s.secret).get();
        check(refused->getRecoveryHandle() != nullptr && !refused->isOutcomeUnknown() && again->isOutcomeUnknown()
                  && again->getRecoveryHandle()->molecule == refused->getRecoveryHandle()->molecule && s.sent() == sent,
              "pointer-signed: the next login signs nothing at the pointer", again->getError().value_or("(no error)"));
        if (refused->getRecoveryHandle() == nullptr) return;
        check(s.client->resubmit(*refused->getRecoveryHandle()).get()->isAccepted()
                  && s.client->requestAuthToken(s.secret).get()->isAuthorized() && s.write("next")->isAccepted(),
              "resubmitted, a login from the new head and a write work");
    }
    Session s(false, false);
    s.validator.failPropose(knishio_fault::httpStatus(status));
    const auto refused = s.client->requestAuthToken(s.secret).get();
    s.validator.failPropose(std::nullopt);
    const auto again = s.client->requestAuthToken(s.secret).get();
    const auto posts = s.validator.proposals();
    check(!refused->isAuthorized() && again->isAuthorized() && posts.size() == 2
              && signingPosition(posts[0]) != signingPosition(posts[1]),
          "first login: the next one works from another position", again->getError().value_or("(no error)"));

    // ... and a refused first login does not stand in the way of resubmit's own sign-in.
    Session other;
    const RecoveryHandle handle = lostWrite(other);
    const auto fresh = other.newClient();
    fresh->setSecret(other.secret);
    other.validator.failPropose(knishio_fault::httpStatus(status));
    (void)fresh->resubmit(handle).get();
    other.validator.failPropose(std::nullopt);
    check(fresh->resubmit(handle).get()->isAccepted(), "a refused sign-in does not block resubmit's next one");
}

// The node goes away between the head read and the POST: the molecule is signed but never sent.
void connectionRefused(bool encrypt) {
    std::cout << "\nA write that cannot connect after signing" << (encrypt ? ", encrypted\n" : "\n");
    Session s(encrypt);
    const size_t sent = s.sent();
    s.validator.goDownAfterHeadRead();
    const auto unsent = s.write("unsent");
    s.validator.comeUp();
    const size_t signatures = signature_recorder::all().size();
    check(!unsent->isOutcomeUnknown() && unsent->getRecoveryHandle() != nullptr && s.sent() == sent,
          "an ordinary error that carries the handle; nothing was sent", unsent->getError().value_or("(no error)"));
    if (unsent->getRecoveryHandle() == nullptr) return;
    const RecoveryHandle handle = *unsent->getRecoveryHandle();
    const auto blocked = s.write("another");
    const std::string text = blocked->getError().value_or("(no error)");
    check(blocked->isOutcomeUnknown() && blocked->getMolecularHash() == handle.molecularHash
              && text.find("signed but not sent") != std::string::npos && signature_recorder::all().size() == signatures
              && s.sent() == sent,
          "another write is refused before signing", text);
    check(s.client->resubmit(handle).get()->isAccepted() && s.sent() == sent + 1
              && moleculeOf(s.validator.proposals().back()) == handle.molecule
              && digestOf(s.validator.proposals().back()) == handle.digest(),
          "resubmit: accepted, the signed bytes and digest of the handle");
    const std::string head = s.validator.head()["position"];
    check(s.write("next")->isAccepted() && signingPosition(s.validator.proposals().back()) == head,
          "the next write signs at the new head");
}

// The position stays reserved, and the exception keeps its type and gives the handle.
template <class Error, class Operation>
void failsAfterSigning(Session& s, const std::string& label, const Operation& operation) {
    const size_t signatures = signature_recorder::all().size();
    const size_t sent = s.sent();
    std::optional<RecoveryHandle> handle;
    std::string what = "(no exception)";
    try {
        operation();
    } catch (const Error& e) {
        what = e.what();
        if (const auto* own = knishio::recoveryHandleOf(e)) handle = *own;
    } catch (const std::exception& e) {
        what = std::string("another type: ") + e.what();
    }
    check(handle.has_value() && signature_recorder::all().size() == signatures + 1 && s.sent() == sent
              && what.find(handle->recoverySecret) == std::string::npos,
          label + ": the usual exception, with the handle", what);
    if (!handle.has_value()) return;
    s.client->switchEncryption(false);
    const auto blocked = s.write("after " + label);
    check(blocked->isOutcomeUnknown() && blocked->getMolecularHash() == handle->molecularHash
              && signature_recorder::all().size() == signatures + 1 && s.sent() == sent,
          label + ": another write is refused before signing", blocked->getError().value_or("(no error)"));
    check(s.client->resubmit(*handle).get()->isAccepted() && s.sent() == sent + 1, label + ": resubmit is accepted");
}

void localFailures() {
    std::cout << "\nLocal failures\n";
    for (const std::string& key : {std::string(), std::string("no ML-KEM key")}) {
        Session s(false, false);
        s.validator.advertiseKey(key);
        if (!s.client->requestAuthToken(s.secret).get()->isAuthorized()) throw std::runtime_error("the login failed");
        s.client->switchEncryption(true);
        if (key.empty()) {
            failsAfterSigning<knishio::http::EncryptedTransportException>(s, "no key to encrypt to", [&] { (void)s.write("a"); });
            continue;
        }
        const auto unsent = s.write("a");
        check(!unsent->isOutcomeUnknown() && unsent->getRecoveryHandle() != nullptr && s.sent() == 1,
              "an unusable encryption key: an ordinary error that carries the handle", unsent->getError().value_or("(no error)"));
        s.client->switchEncryption(false);
        check(s.write("b")->isOutcomeUnknown() && s.sent() == 1, "an unusable encryption key: another write is refused");
    }
    {
        Session s;
        KnishIO::Molecule wrongKey = *s.client->createMolecule();
        wrongKey.initMeta(*wrongKey.sourceWallet, {{"k", "v"}}, "Recovery", "wrong key");
        wrongKey.sourceWallet->ots_version = 1;   // the address is a version 2 one
        failsAfterSigning<knishio::SignatureMismatchException>(s, "a signature that does not verify", [&] {
            (void)knishio::KnishIOClientTestAccess::submitBuilt(*s.client, wrongKey);
        });
    }
    Session s;
    const size_t signatures = signature_recorder::all().size();
    KnishIO::Molecule defective = *s.client->createMolecule();
    defective.initMeta(*defective.sourceWallet, {{"k", "v"}}, "Recovery", "defective");
    defective.atoms.pop_back();   // no ContinuID atom
    KnishIO::Wallet foreign(KnishIOClient::generateSecret(), "BUF", "", 64, 1024, 2);
    foreign.balance = "50";
    const std::vector<std::pair<std::string, std::function<void()>>> invalid = {
        {"no metadata", [&] { (void)s.client->createMeta("Recovery", "empty", {}).get(); }},
        {"a malformed policy", [&] { (void)s.client->createMeta("Recovery", "policy", {{"readPolicy", "{"}}).get(); }},
        {"a missing atom", [&] { (void)knishio::KnishIOClientTestAccess::submitBuilt(*s.client, defective); }},
        {"another identity's wallet", [&] { (void)s.client->withdrawBufferToken("BUF", 20, &foreign).get(); }},
    };
    for (const auto& [label, operation] : invalid) {
        std::string what;
        try {
            operation();
        } catch (const std::exception& e) {
            what = knishio::recoveryHandleOf(e) == nullptr ? e.what() : "it was signed";
        }
        check(!what.empty() && signature_recorder::all().size() == signatures, "invalid input signs nothing: " + label, what);
    }
    int threw = 0;
    s.validator.failHead(knishio_fault::httpStatus(503));
    try {
        (void)s.write("no head");
    } catch (const knishio::ContinuIdException& e) {
        threw += knishio::recoveryHandleOf(e) == nullptr ? 1 : 0;
    }
    s.validator.failHead(std::nullopt);
    try {
        (void)s.client->createMeta("Recovery", "not UTF-8", {{"k", "\xff"}}).get();
    } catch (const std::exception& e) {
        threw += knishio::recoveryHandleOf(e) == nullptr ? 1 : 0;
    }
    check(threw == 2 && signature_recorder::all().size() == signatures && s.write("next")->isAccepted()
              && signature_recorder::all().size() == signatures + 1,
          "neither do a failed head read and an unserialisable meta; the next write at that head is accepted",
          std::to_string(threw) + " exceptions, " + std::to_string(signature_recorder::all().size() - signatures) + " signatures");
}

void loginsThatCannotConnect() {
    std::cout << "\nLogins that cannot connect after signing\n";
    {
        Session s;
        s.validator.goDownAfterHeadRead();
        const auto unsent = s.client->requestAuthToken(s.secret).get();
        s.validator.comeUp();
        const size_t signatures = signature_recorder::all().size();
        const auto again = s.client->requestAuthToken(s.secret).get();
        check(!unsent->isOutcomeUnknown() && unsent->getRecoveryHandle() != nullptr && again->isOutcomeUnknown()
                  && signature_recorder::all().size() == signatures,
              "pointer-signed: the next login signs nothing at the pointer", again->getError().value_or("(no error)"));
        if (unsent->getRecoveryHandle() == nullptr) return;
        check(s.client->resubmit(*unsent->getRecoveryHandle()).get()->isAccepted()
                  && s.client->requestAuthToken(s.secret).get()->isAuthorized(),
              "resubmitted, the next login works");
    }
    Session s(false, false);
    s.validator.goDownAfterHeadRead();
    const auto unsent = s.client->requestAuthToken(s.secret).get();
    s.validator.comeUp();
    const auto again = s.client->requestAuthToken(s.secret).get();
    const auto signatures = signature_recorder::all();
    check(!unsent->isAuthorized() && again->isAuthorized()
              && signatures[signatures.size() - 1].position != signatures[signatures.size() - 2].position,
          "first login: the next one works from another position", again->getError().value_or("(no error)"));
}

// proposeMolecule: a molecule of the caller's own reserves its position; the same one may go again.
void prebuiltMolecule() {
    std::cout << "\nA caller-built molecule\n";
    Session s;
    KnishIO::Molecule built = *s.client->createMolecule();
    built.initMeta(*built.sourceWallet, {{"k", "v"}}, "Recovery", "prebuilt");
    KnishIO::Molecule other = built;
    other.atoms.clear();
    other.initMeta(*built.sourceWallet, {{"k", "other"}}, "Recovery", "prebuilt");
    const auto propose = [&](const KnishIO::Molecule& molecule) {
        return s.client->proposeMolecule(new KnishIO::Molecule(molecule)).get();
    };
    s.validator.failPropose(knishio_fault::httpStatus(429));
    const auto refused = propose(built);
    s.validator.failPropose(std::nullopt);
    const auto original = s.validator.proposals().back();
    const size_t sent = s.sent();
    check(refused->getRecoveryHandle() != nullptr && propose(other)->isOutcomeUnknown() && s.sent() == sent,
          "another molecule at its position is refused");
    const auto again = propose(built);
    check(again->isAccepted() && s.sent() == sent + 1 && s.validator.proposals().back().request == original.request,
          "the same molecule is sent again unchanged, recovery digest included", again->getError().value_or("(no error)"));
}

// Starts `first`, holds it at the moment of signing, and runs `second` to its end meanwhile (or until
// it signs too, which releases both).
template <class First, class Second>
auto raceAtSigning(const First& first, const Second& second) {
    std::mutex mutex;
    std::condition_variable changed;
    int arrived = 0;
    bool released = false;
    signature_recorder::beforeSign([&] {
        std::unique_lock<std::mutex> lock(mutex);
        ++arrived;
        changed.notify_all();
        changed.wait(lock, [&] { return arrived >= 2 || released; });
    });
    auto one = first();
    {
        std::unique_lock<std::mutex> lock(mutex);
        if (!changed.wait_for(lock, std::chrono::seconds(120), [&] { return arrived >= 1; })) released = true;
    }
    auto two = second();
    two.wait();
    {
        const std::lock_guard<std::mutex> lock(mutex);
        released = true;
    }
    changed.notify_all();
    auto results = std::make_pair(one.get(), two.get());
    signature_recorder::beforeSign({});
    return results;
}

void concurrentSigning() {
    std::cout << "\nTwo calls at one head at the same time\n";
    const auto verdict = [](const std::string& label, size_t before, const auto& results) {
        check(signature_recorder::all().size() == before + 1 && results.first->getError() == std::nullopt
                  && !results.second->isSuccess() && results.second->getError().has_value(),
              label + ": one signature, the other call is refused",
              std::to_string(signature_recorder::all().size() - before) + " signatures; "
                  + results.second->getError().value_or("(no error)"));
    };
    {
        Session s;
        const size_t before = signature_recorder::all().size();
        verdict("two writes of one client", before,
                raceAtSigning([&] { return s.client->createMeta("Recovery", "one", {{"k", "v"}}); },
                              [&] { return s.client->createMeta("Recovery", "two", {{"k", "v"}}); }));
        check(s.write("after")->isAccepted(), "the next write is accepted");
    }
    {
        Session s;
        const auto other = s.newClient();
        const size_t before = signature_recorder::all().size();
        verdict("a write and a login of two clients", before,
                raceAtSigning([&] { return s.client->createMeta("Recovery", "one", {{"k", "v"}}); },
                              [&] { return other->requestAuthToken(s.secret); }));
    }
    Session s;
    const auto build = [&](const std::string& value) {
        auto molecule = s.client->createMolecule();
        molecule->initMeta(*molecule->sourceWallet, {{"k", value}}, "Recovery", "built");
        return molecule;
    };
    auto one = build("one");
    auto two = build("two");
    const size_t before = signature_recorder::all().size();
    verdict("two caller-built molecules", before,
            raceAtSigning([&] { return s.client->proposeMolecule(one.release()); },
                          [&] { return s.client->proposeMolecule(two.release()); }));
}

void twoClients() {
    std::cout << "\nTwo clients of one identity in this process\n";
    Session s;
    const auto other = s.newClient();
    if (!other->requestAuthToken(s.secret).get()->isAuthorized()) throw std::runtime_error("the login failed");
    s.validator.failPropose(knishio_fault::httpStatus(429));
    const auto refused = s.write("refused");
    s.validator.failPropose(std::nullopt);
    const size_t signatures = signature_recorder::all().size();
    const auto blocked = other->createMeta("Recovery", "other client", {{"k", "v"}}).get();
    check(blocked->isOutcomeUnknown() && blocked->getMolecularHash() == refused->getMolecularHash()
              && signature_recorder::all().size() == signatures,
          "the other client does not sign there either", blocked->getError().value_or("(no error)"));
    s.client.reset();
    check(other->createMeta("Recovery", "after", {{"k", "v"}}).get()->isOutcomeUnknown()
              && signature_recorder::all().size() == signatures, "nor once the first client is gone");
    check(blocked->getRecoveryHandle() != nullptr && other->resubmit(*blocked->getRecoveryHandle()).get()->isAccepted(),
          "it can resubmit the first client's molecule");
}

void neverForgotten() {
    std::cout << "\nPositions are not forgotten\n";
    Session s;
    const json first = s.validator.head();
    for (int i = 0; i < 120; ++i) {
        s.validator.decide(i % 4 == 3 ? "rejected" : "accepted", i % 4 == 3 ? "not allowed" : "");
        (void)s.write(std::to_string(i));
    }
    s.validator.decide("accepted");
    const json last = s.validator.head();
    const size_t signatures = signature_recorder::all().size();
    const auto refusedAt = [&](const json& head, const std::string& label) {
        s.validator.setHead(head);
        const auto blocked = s.write(label);
        check(!blocked->isSuccess() && blocked->getError().has_value() && signature_recorder::all().size() == signatures,
              label + ": refused before signing", blocked->getError().value_or("(no error)"));
    };
    refusedAt(first, "a head that returns to the first of 120 positions");
    json upper = first;
    std::string position = first["position"];
    for (auto& c : position) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    upper["position"] = position;
    refusedAt(upper, "the same position in upper case, which is the same key");

    s.client->setCellSlug("other-cell");
    refusedAt(first, "after a change of cell");
    s.client->setSecret(KnishIOClient::generateSecret());
    s.client->setSecret(s.secret);
    refusedAt(first, "after setSecret there and back");
    s.client->setCellSlug("public");
    s.validator.setHead(last);
    check(s.write("current head")->isAccepted(), "the current head is signed");
}

// The key is derived from the position as a number: other spellings of it are the same key.
void positionSpellings() {
    std::cout << "\nOther spellings of a signed position\n";
    Session s;
    const auto upper = [](std::string text) {
        for (auto& c : text) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return text;
    };
    const std::string position = "00ab" + KnishIOClient::generateSecret(60);
    json head = s.validator.head();
    head["position"] = position;
    head["address"] = KnishIO::Wallet(s.secret, "USER", position, 64, 1024, 2).address;
    s.validator.setHead(head);
    s.validator.failPropose(knishio_fault::httpStatus(429));
    const std::string hash = s.write("refused")->getMolecularHash();
    s.validator.failPropose(std::nullopt);
    const size_t signatures = signature_recorder::all().size();

    head["position"] = upper(position);
    s.validator.setHead(head);
    check(s.write("upper case")->getMolecularHash() == hash && signature_recorder::all().size() == signatures,
          "a head in upper case is refused before signing");
    for (const std::string& malformed : {position.substr(2), "00" + position, "0x" + position.substr(2)}) {
        head["position"] = malformed;
        s.validator.setHead(head);
        bool threw = false;
        try {
            (void)s.write("malformed");
        } catch (const knishio::ContinuIdException&) {
            threw = true;
        }
        check(threw && signature_recorder::all().size() == signatures, "a head of another length or with a prefix is malformed");
    }
    const auto proposeFrom = [&](const std::string& spelling) {
        const KnishIO::Wallet source(s.secret, "USER", spelling, 64, 1024, 2);
        auto molecule = s.client->createMolecule(std::nullopt, &source);
        molecule->initMeta(source, {{"k", spelling}}, "Recovery", "own wallet");
        return s.client->proposeMolecule(molecule.release()).get();
    };
    for (const std::string& spelling : {upper(position), position.substr(2), "0000" + position}) {
        check(proposeFrom(spelling)->getMolecularHash() == hash && signature_recorder::all().size() == signatures,
              "a caller's source wallet at " + spelling.substr(0, 6) + "... is refused before signing");
    }
    // A position that is not hex stands for its hash, so "0x..." is another key, and has a hex spelling.
    const std::string prefixed = "0x" + position;
    check(proposeFrom(prefixed)->isAccepted() && signature_recorder::all().size() == signatures + 1,
          "a source wallet at 0x... has another key and signs");
    const auto hexForm = proposeFrom(shake256Hex(prefixed, 256));
    check(!hexForm->isSuccess() && signature_recorder::all().size() == signatures + 1,
          "the hex form of that position is refused before signing", hexForm->getError().value_or("(no error)"));
}

void unknownIsSticky() {
    std::cout << "\nUnknown stays unknown after a refused repeat\n";
    Session s;
    const RecoveryHandle write = lostWrite(s);
    const auto fresh = s.newClient();
    s.validator.setHead(nullptr);
    s.validator.decide("pending");
    const auto login = fresh->requestAuthToken(s.secret).get();
    s.validator.decide("accepted");
    if (!login->isOutcomeUnknown()) throw std::runtime_error("the login is not unknown");
    s.validator.failPropose(knishio_fault::httpStatus(429));
    (void)fresh->resubmit(*login->getRecoveryHandle()).get();
    s.validator.failPropose(std::nullopt);
    const size_t sent = s.sent();
    const auto blocked = fresh->resubmit(write).get();
    check(blocked->isOutcomeUnknown() && blocked->getMolecularHash() == login->getRecoveryHandle()->molecularHash
              && s.sent() == sent,
          "the implicit sign-in of resubmit is refused with the login's handle", blocked->getError().value_or("(no error)"));
}

void rejectionHandle() {
    std::cout << "\nA rejection for a temporary reason\n";
    Session s;
    s.validator.decide("rejected", "Validator is catching up", false);   // decided nothing, head unmoved
    const auto rejected = s.write("temporary");
    check(rejected->getStatus() == "rejected" && !rejected->isOutcomeUnknown() && rejected->getRecoveryHandle() != nullptr,
          "the rejection carries the handle");
    s.validator.decide("accepted");
    const size_t signatures = signature_recorder::all().size();
    const auto blocked = s.write("another");
    const std::string text = blocked->getError().value_or("(no error)");
    check(!blocked->isSuccess() && text.find("temporary") != std::string::npos && text.find("resubmit") != std::string::npos
              && signature_recorder::all().size() == signatures,
          "the guard names resubmit as the way out", text);
    if (rejected->getRecoveryHandle() == nullptr) return;
    check(s.client->resubmit(*rejected->getRecoveryHandle()).get()->isAccepted() && s.write("next")->isAccepted(),
          "resubmit is accepted, and so is the next write");
}

// Two different molecules are never sent for one position, not even when both are already signed.
void conflictingHandles() {
    std::cout << "\nTwo stored handles for one position\n";
    Session s;
    KnishIO::Molecule outside = *s.client->createMolecule();
    outside.initMeta(*outside.sourceWallet, {{"k", "outside"}}, "Recovery", "outside");
    s.validator.failPropose(knishio_fault::httpStatus(429));
    (void)s.write("own");
    s.validator.failPropose(std::nullopt);
    outside.sign(s.secret);   // by the caller, not the client
    RecoveryHandle handle;
    handle.molecularHash = outside.molecularHash;
    handle.recoverySecret = KnishIOClient::generateSecret(64);
    handle.uri = s.validator.uri();
    handle.molecule = json::parse(outside.toJson());
    signature_recorder::clear();   // that second signature was the caller's
    const size_t sent = s.sent();
    const auto refused = s.client->resubmit(handle).get();
    check(!refused->isSuccess() && s.sent() == sent && refused->getMolecularHash() != handle.molecularHash,
          "the second one is not sent", refused->getError().value_or("(no error)"));
}

void nothingLogged() {
    std::cout << "\nLogs\n";
    Validator validator;
    std::ostringstream captured;
    std::string secret;
    std::string signature;
    auto* const original = std::cout.rdbuf(captured.rdbuf());
    try {
        const auto client = KnishIOClient::Builder().uris({validator.uri()}).cellSlug("public").maxRetries(0)
                                .enableLogging().build();
        (void)client->requestAuthToken(KnishIOClient::generateSecret()).get();
        validator.failPropose(knishio_fault::dropped());
        const auto lost = client->createMeta("Recovery", "log", {{"k", "v"}}).get();
        if (const auto* handle = lost->getRecoveryHandle()) {
            secret = handle->recoverySecret;
            signature = handle->molecule["atoms"][0]["otsFragment"];
            (void)client->resolveOutcome(*handle).get();
        }
    } catch (const std::exception&) {
        secret.clear();
    }
    std::cout.rdbuf(original);
    const std::string log = captured.str();
    check(!secret.empty() && log.find("is unknown") != std::string::npos && log.find(secret) == std::string::npos
              && log.find(signature) == std::string::npos,
          "the log names the unknown outcome, not the recovery secret or the signature");
}

}  // namespace

int main() {
    std::cout << "Write recovery (loopback validator)\n";
    const std::vector<std::pair<std::string, void (*)()>> tests = {
        {"digest", digestVector},
        {"outcome table", [] { outcomeTable(false); }},
        {"encrypted outcome table", [] { outcomeTable(true); }},
        {"not sent", notSent},
        {"commit then drop", [] { commitThenDrop(false, false); }},
        {"commit then drop, idle connection", [] { commitThenDrop(false, true); }},
        {"encrypted commit then drop", [] { commitThenDrop(true, true); }},
        {"position guard", positionGuard},
        {"lost login", lostLogin},
        {"stored handle", storedHandle},
        {"plaintext remote", plaintextRemote},
        {"older validator", olderValidator},
        {"expired encrypted session", expiredEncryptedSession},
        {"resubmit", [] { resubmits(false); }},
        {"encrypted resubmit", [] { resubmits(true); }},
        {"resubmit without a session", [] { resubmitWithoutSession(false, false); }},
        {"encrypted resubmit without a session", [] { resubmitWithoutSession(true, false); }},
        {"resubmit after expiry", [] { resubmitWithoutSession(false, true); }},
        {"encrypted resubmit after expiry", [] { resubmitWithoutSession(true, true); }},
        {"resubmit, sign-in fails", resubmitSignInFails},
        {"restored handle", restoredHandleBlocks},
        {"no competing sign-in", noCompetingSignIn},
        {"refused write", [] { for (const int status : refusals) refusedWrite(status, false); }},
        {"encrypted refused write", [] { refusedWrite(429, true); }},
        {"expired session", [] { refusedAfterExpiry(false); }},
        {"encrypted expired session", [] { refusedAfterExpiry(true); }},
        {"rejected write", rejectedWrite},
        {"connection refused", [] { connectionRefused(false); }},
        {"encrypted connection refused", [] { connectionRefused(true); }},
        {"local failures", localFailures},
        {"logins that cannot connect", loginsThatCannotConnect},
        {"stale head", staleHead},
        {"refused logins", [] { for (const int status : refusals) refusedLogins(status); }},
        {"caller-built molecule", prebuiltMolecule},
        {"concurrent signing", concurrentSigning},
        {"two clients", twoClients},
        {"never forgotten", neverForgotten},
        {"position spellings", positionSpellings},
        {"unknown is sticky", unknownIsSticky},
        {"rejection handle", rejectionHandle},
        {"conflicting handles", conflictingHandles},
        {"logs", nothingLogged},
    };
    for (const auto& [label, test] : tests) {
        try {
            test();
        } catch (const std::exception& e) {
            check(false, label + " runs to the end", e.what());
        }
        const std::string reused = signature_recorder::reusedPosition();
        if (!reused.empty()) check(false, label + ": no position is signed for two molecules", reused);
        signature_recorder::clear();
    }
    std::cout << (failures == 0 ? "\nAll checks passed\n" : "\nFailures: " + std::to_string(failures) + "\n");
    return failures == 0 ? 0 : 1;
}
