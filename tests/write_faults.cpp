/**
 * @file write_faults.cpp
 * @brief Failed ContinuID reads, lost replies and refused writes, against a loopback validator.
 *
 *  - A head read that fails in any way signs and sends nothing, for writes and for a login; only
 *    an explicit null head permits a write from a fresh position.
 *  - A mutation is sent once whatever its reply, on new and reused connections and with retries
 *    configured; queries still retry.
 *  - isSuccess(), isAccepted() and isCreated() agree, and a failed write carries an error.
 */
#include <functional>
#include <iostream>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "KnishIOClient.h"
#include "Molecule.h"
#include "exception/KnishIOException.h"
#include "fault_validator.h"
#include "http/GraphQLClient.h"
#include "response/Response.h"

using knishio::KnishIOClient;
using knishio::http::GraphQLClient;
using knishio_fault::Fault;
using knishio_fault::json;
using knishio_fault::Validator;

namespace {

int failures = 0;

void check(bool ok, const std::string& name, const std::string& detail = {}) {
    std::cout << (ok ? "  PASS " : "  FAIL ") << name;
    if (!ok && !detail.empty()) std::cout << "\n       " << detail;
    std::cout << '\n';
    if (!ok) ++failures;
}

std::unique_ptr<KnishIOClient> clientFor(const Validator& validator, int retries = 0, int timeoutMs = 60000) {
    return KnishIOClient::Builder().uris({validator.uri()}).cellSlug("public").maxRetries(retries)
        .timeout(std::chrono::milliseconds(timeoutMs)).build();
}

struct Session {
    Validator validator;
    std::unique_ptr<KnishIOClient> client;
    std::string secret = KnishIOClient::generateSecret();

    explicit Session(int retries = 0, int timeoutMs = 60000) : client(clientFor(validator, retries, timeoutMs)) {
        if (!client->requestAuthToken(secret).get()->isAuthorized()) throw std::runtime_error("the login failed");
    }
    ~Session() {
        const std::string reused = knishio_fault::reusedPosition(validator.proposals());
        if (!reused.empty()) check(false, "no signing position carries two molecules", reused);
    }
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    // Molecules sent after the login.
    [[nodiscard]] size_t sent() const { return validator.proposals().size() - 1; }
};

std::string position(const knishio_fault::Post& proposal) {
    return proposal.request["variables"]["molecule"]["atoms"][0]["position"];
}

std::vector<std::pair<std::string, Fault>> headFaults(const json& head) {
    using knishio_fault::reply;
    const auto with = [&head](const char* key, const json& value) {
        json changed = head;
        changed[key] = value;
        return reply(json{{"data", {{"ContinuId", changed}}}}.dump());
    };
    Fault slow;
    slow.delayMs = 60000;
    Fault truncated;
    truncated.truncate = true;
    return {
        {"HTTP 500 with a null head", reply(R"({"data":{"ContinuId":null}})", 500)},
        {"GraphQL errors and a null head", reply(R"({"data":{"ContinuId":null},"errors":[{"message":"db"}]})")},
        {"GraphQL errors and no data", reply(R"({"data":null,"errors":[{"message":"db"}]})")},
        {"no ContinuId field", reply(R"({"data":{}})")},
        {"another field", reply(R"({"data":{"continuid":null}})")},
        {"null data", reply(R"({"data":null})")},
        {"a head that is no object", reply(R"({"data":{"ContinuId":false}})")},
        {"a short position", with("position", "abc")},
        {"a non-hex position", with("position", std::string(64, 'z'))},
        {"no position", with("position", nullptr)},
        {"no address", with("address", nullptr)},
        {"an address of another wallet", with("address", std::string(64, 'c'))},
        {"another token", with("tokenSlug", "AUTH")},
        {"another bundle", with("bundleHash", std::string(64, 'd'))},
        {"malformed JSON", reply(R"({"data":{"Cont)")},
        {"a truncated reply", truncated},
        {"a timeout", slow},
        {"a dropped connection", knishio_fault::dropped()},
    };
}

void failedHeadReads() {
    std::cout << "\nA failed head read signs nothing\n";
    Session s(0, 6000);
    const json head = s.validator.head();
    for (const auto& [name, fault] : headFaults(head)) {
        s.validator.failHead(fault);
        int errors = 0;
        for (int i = 0; i < 2; ++i) {   // two different messages: both must be refused
            try {
                (void)s.client->createMeta("Fault", name, {{"n", std::to_string(i)}}).get();
            } catch (const knishio::KnishIOException&) {
                ++errors;
            }
        }
        const auto login = s.client->requestAuthToken(s.secret).get();
        check(errors == 2 && login->getError().has_value() && !login->isAuthorized() && s.sent() == 0,
              name + ": two writes and a login fail, no mutation is sent",
              std::to_string(errors) + " typed errors, " + std::to_string(s.sent()) + " mutations");
    }

    s.validator.failHead(knishio_fault::reply(R"({"data":{"ContinuId":null}})", 500));
    const std::vector<std::pair<std::string, std::function<void()>>> writes = {
        {"createToken", [&] { (void)s.client->createToken("TOK", 5).get(); }},
        {"createWallet", [&] { (void)s.client->createWallet("TOK").get(); }},
        {"claimShadowWallet", [&] { (void)s.client->claimShadowWallet("TOK", "batch").get(); }},
        {"replenishToken", [&] { (void)s.client->replenishToken("TOK", 5).get(); }},
        {"createMolecule", [&] { (void)s.client->createMolecule(); }},
    };
    for (const auto& [name, write] : writes) {
        bool threw = false;
        try {
            write();
        } catch (const knishio::KnishIOException&) {
            threw = true;
        }
        check(threw && s.sent() == 0, name + " is refused after a failed head read", std::to_string(s.sent()) + " mutations");
    }

    s.validator.failHead(std::nullopt);
    check(s.client->createMeta("Fault", "control", {{"k", "v"}}).get()->isAccepted() && s.sent() == 1
              && position(s.validator.proposals().back()) == head["position"].get<std::string>(),
          "control: a valid head is signed at its position");
}

void genesisWrites() {
    std::cout << "\nAn explicit null head permits a fresh position\n";
    Session s;
    std::set<std::string> positions;
    for (int i = 0; i < 3; ++i) {
        s.validator.setHead(nullptr);
        (void)s.client->createMeta("Fault", "genesis", {{"n", std::to_string(i)}}).get();
        positions.insert(position(s.validator.proposals().back()));
    }
    check(s.sent() == 3 && positions.size() == 3, "three genesis writes use three positions",
          std::to_string(positions.size()));
}

void singleDispatch() {
    std::cout << "\nA mutation is sent once, with 2 retries configured\n";
    const auto redirect = [](const Validator& v) {
        Fault f = knishio_fault::httpStatus(307);
        f.headers = "Location: " + v.uri() + "\r\n";
        return f;
    };
    for (const bool reused : {false, true}) {
        const std::string on = reused ? " (idle connection available)" : " (new connection)";
        Session s(2);
        s.validator.closeAfterReply(!reused);
        const std::vector<std::pair<std::string, Fault>> faults = {
            {"a reply dropped after the write was stored", knishio_fault::dropped()},
            {"HTTP 503", knishio_fault::httpStatus(503)},
            {"HTTP 417", knishio_fault::httpStatus(417)},
            {"a redirect", redirect(s.validator)},
        };
        for (const auto& [name, fault] : faults) {
            const size_t before = s.validator.proposals().size();
            s.validator.failPropose(fault);
            const auto result = s.client->createMeta("Fault", name, {{"k", "v"}}).get();
            const size_t posts = s.validator.proposals().size() - before;
            check(posts == 1 && !result->isAccepted() && result->getError().has_value(), name + ": one POST" + on,
                  std::to_string(posts) + " POSTs, status " + result->getStatus());
        }

        s.validator.failPropose(knishio_fault::dropped());
        const size_t before = s.validator.proposals().size();
        const auto login = s.client->requestAuthToken(s.secret).get();
        check(s.validator.proposals().size() - before == 1 && !login->isAuthorized() && login->getError().has_value(),
              "a login whose reply is dropped is sent once and does not fall back" + on,
              std::to_string(s.validator.proposals().size() - before) + " POSTs");
    }

    Validator validator;
    GraphQLClient http(validator.uri(), 5000, 1);
    http.setAuthToken(validator.issueToken());
    validator.failPropose(knishio_fault::dropped());
    const std::string mutation = "# query\nmutation P($m: X) { ProposeMolecule(molecule: $m) { status } }";
    const json variables = {{"m", 1}, {"molecule", {{"molecularHash", "h"}, {"atoms", json::array({{{"isotope", "M"}}})}}}};
    (void)http.query("query { health }").get();   // leaves an idle connection
    (void)http.mutate(mutation, variables).get();
    check(validator.proposals().size() == 1, "GraphQLClient::mutate sends once",
          std::to_string(validator.proposals().size()));
    GraphQLClient::Request request;
    request.query = mutation;
    request.variables = variables;
    (void)http.query("query { health }").get();
    (void)http.execute(request).get();
    check(validator.proposals().size() == 2, "GraphQLClient::execute sends a mutation once",
          std::to_string(validator.proposals().size() - 1));

    validator.failBalance(knishio_fault::httpStatus(503));
    (void)http.query("query { Balance(token: \"mutation\") { amount } }").get();
    request.query = "query mutations { Balance(token: \"mutation\") { mutation } }";
    (void)http.execute(request).get();
    check(validator.posts("Balance(").size() == 4, "queries still retry",
          std::to_string(validator.posts("Balance(").size()));
}

void noRedirects() {
    std::cout << "\nNo request follows a redirect\n";
    for (const int status : {302, 307, 308}) {
        Session s;
        const Validator other;
        Fault fault = knishio_fault::httpStatus(status);
        fault.headers = "Location: " + other.uri() + "\r\n";
        s.validator.failHead(fault);
        s.validator.failBalance(fault);
        s.validator.failPropose(fault);
        bool threw = false;
        try {
            (void)s.client->createMeta("Fault", "redirect", {{"k", "v"}}).get();
        } catch (const knishio::KnishIOException&) {
            threw = true;
        }
        const auto balance = s.client->queryBalance("TOK").get();
        s.validator.failHead(std::nullopt);
        const auto write = s.client->createMeta("Fault", "redirect", {{"k", "v"}}).get();
        const auto login = s.client->requestAuthToken(s.secret).get();
        check(other.posts("").empty() && threw && !balance->getBalance().has_value() && !write->isSuccess()
                  && !login->isAuthorized(),
              "HTTP " + std::to_string(status) + ": the other host gets nothing and the reads and writes fail",
              std::to_string(other.posts("").size()) + " requests reached it");
    }
}

void resultsAgree() {
    std::cout << "\nisSuccess, isAccepted and isCreated agree\n";
    struct Case {
        std::string name;
        std::string verdict;
        std::optional<Fault> fault;
        bool accepted;
    };
    const std::vector<Case> cases = {
        {"accepted", "accepted", std::nullopt, true},
        {"rejected", "rejected", std::nullopt, false},
        {"a GraphQL error", "accepted", knishio_fault::reply(R"({"data":null,"errors":[{"message":"no"}]})"), false},
        {"HTTP 400", "accepted", knishio_fault::httpStatus(400), false},
        {"HTTP 503", "accepted", knishio_fault::httpStatus(503), false},
        {"a dropped reply", "accepted", knishio_fault::dropped(), false},
    };
    for (const auto& c : cases) {
        Session s;
        s.validator.decide(c.verdict, c.verdict == "rejected" ? "not allowed" : "");
        s.validator.failPropose(c.fault);
        const auto token = s.client->createToken("TOK", 5).get();
        check(token->isCreated() == c.accepted && token->isSuccess() == c.accepted
                  && token->getError().has_value() != c.accepted,
              "createToken, " + c.name, token->getError().value_or("(no error)"));
    }
    for (const auto& c : cases) {
        Session s;
        s.validator.decide(c.verdict, c.verdict == "rejected" ? "not allowed" : "");
        s.validator.failPropose(c.fault);
        const auto meta = s.client->createMeta("Fault", "x", {{"k", "v"}}).get();
        check(meta->isAccepted() == c.accepted && meta->isSuccess() == c.accepted
                  && meta->getError().has_value() != c.accepted,
              "createMeta, " + c.name, meta->getError().value_or("(no error)"));
        if (c.verdict == "rejected") {
            check(meta->getStatus() == "rejected" && meta->getRejectionReason() == "not allowed",
                  "a rejection keeps its status and reason");
        }
    }
    check(knishio::response::ResponseBalance().isSuccess(), "a query response without an error is still a success");
}

}  // namespace

int main() {
    std::cout << "Write faults (loopback validator)\n";
    for (const auto& [name, test] : std::vector<std::pair<std::string, void (*)()>>{
             {"failed head reads", failedHeadReads}, {"genesis writes", genesisWrites},
             {"single dispatch", singleDispatch}, {"no redirects", noRedirects}, {"results agree", resultsAgree}}) {
        try {
            test();
        } catch (const std::exception& e) {
            check(false, name + " runs to the end", e.what());
        }
    }
    std::cout << (failures == 0 ? "\nAll checks passed\n" : "\nFailures: " + std::to_string(failures) + "\n");
    return failures == 0 ? 0 : 1;
}
