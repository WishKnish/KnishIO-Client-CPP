#include "KnishIOClient.h"
#include "Wallet.h"
#include "Molecule.h"
#include "AtomsNotFoundException.h"
#include "crypto_bigint.h"
#include "utility.h"
#include "exception/KnishIOException.h"
#include "http/GraphQLClient.h"
#include "response/Response.h"
#include "response/UnknownOutcome.h"
#include <cctype>
#include <cstdint>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <sodium.h>
#include <algorithm>
#include <map>
#include <mutex>
#include <thread>
#include <unordered_map>

namespace knishio {

// Import KnishIO namespace types
using KnishIO::Wallet;
using KnishIO::Molecule;
using KnishIO::Atom;

// Version information.
// Keep in step with project(VERSION) in CMakeLists.txt — this is what
// KnishIOClient::getVersion() returns to consumers.
constexpr const char* SDK_VERSION = "2.5.0";

namespace {

const char* const CONTINUID_QUERY =
    "query ContinuId($bundle: String, $token: String) {"
    " ContinuId(bundle: $bundle, token: $token) {"
    " position address tokenSlug bundleHash pubkey characters } }";

const char* const PROPOSE_MOLECULE =
    "mutation ProposeMolecule($molecule: MoleculeInput!) {"
    " ProposeMolecule(molecule: $molecule) {"
    " molecularHash status reason payload createdAt } }";

const char* const RECOVER_MOLECULE =
    "mutation($molecularHash:String!,$recoverySecret:String!){"
    "RecoverMolecule(molecularHash:$molecularHash,recoverySecret:$recoverySecret){"
    "molecularHash status reason}}";

const char* const MOLECULE_STATUS =
    "query($hash:String!){moleculeStatus(hash:$hash){molecularHash status reason}}";

// What came of sending one signed molecule.
enum class Verdict : std::uint8_t {
    Accepted,
    Rejected,
    NotSent,   // signed, but no byte left this host
    Refused,   // HTTP refusal before execution
    Unknown    // possibly executed
};

struct Proposal {
    Verdict verdict = Verdict::NotSent;
    std::string error;    // set unless accepted
    nlohmann::json data;  // the reply's `data` (or the whole reply without one), when readable
    std::optional<RecoveryHandle> handle;
};

template <class R>
std::unique_ptr<R> proposalResponse(const Proposal& proposal) {
    std::unique_ptr<R> result;
    if (proposal.handle.has_value()) {
        result = std::make_unique<response::Recoverable<R>>(proposal.handle.value(), proposal.verdict == Verdict::Unknown);
    } else {
        result = std::make_unique<R>();
    }
    result->setData(proposal.data);
    if (proposal.verdict != Verdict::Accepted) {
        result->setError(proposal.error);
    }
    return result;
}

std::string stringField(const nlohmann::json& object, const char* key) {
    const auto it = object.find(key);
    return it != object.end() && it->is_string() ? it->get<std::string>() : std::string();
}

bool hasGraphQLErrors(const nlohmann::json& body) {
    const auto errors = body.find("errors");
    return errors != body.end() && !errors->is_null() && !(errors->is_array() && errors->empty());
}

// data.<field> of a GraphQL reply; nullptr when the reply is no object or lacks the field.
const nlohmann::json* dataField(const nlohmann::json& body, const char* field) {
    const auto data = body.find("data");
    if (data == body.end()) {
        return nullptr;
    }
    const auto it = data->find(field);
    return it != data->end() ? &*it : nullptr;
}

std::string firstAtomField(const nlohmann::json& molecule, const char* key) {
    const auto atoms = molecule.find("atoms");
    return atoms != molecule.end() && atoms->is_array() && !atoms->empty()
        ? stringField(atoms->front(), key) : std::string();
}

// A U-isotope (authorization) molecule: public, sent without a session.
bool isLogin(const nlohmann::json& molecule) {
    return firstAtomField(molecule, "isotope") == "U";
}

// Reads the verdict on the molecule `hash` from its reply. Whatever does not prove an acceptance,
// a rejection or a refusal before execution is Unknown: the molecule may be on the ledger.
Proposal classify(const http::GraphQLClient::Dispatch& dispatch, const std::string& hash) {
    const http::GraphQLClient::Response& reply = dispatch.response;
    Proposal result;
    const std::string http = "Molecule proposal failed (HTTP " + std::to_string(reply.statusCode) + ")";
    if (!dispatch.sent) {
        result.error = "Molecule proposal was not sent: " + reply.error.value_or("unknown transport error");
        return result;
    }
    switch (reply.statusCode) {
        case 400: case 401: case 403: case 404: case 413: case 429:
            result.verdict = Verdict::Refused;
            result.error = http;
            return result;
        default:
            break;
    }

    result.verdict = Verdict::Unknown;
    if (!reply.isSuccess()) {
        result.error = reply.statusCode == 0 ? reply.error.value_or("no reply") : http;
        return result;
    }
    const nlohmann::json body = nlohmann::json::parse(reply.body, nullptr, false);
    if (!body.is_object()) {
        result.error = "the reply is not a GraphQL response";
        return result;
    }
    const auto data = body.find("data");
    result.data = data != body.end() && !data->is_null() ? *data : body;

    const nlohmann::json* molecule = dataField(body, "ProposeMolecule");
    if (molecule == nullptr || !molecule->is_object()) {
        result.error = hasGraphQLErrors(body) ? "GraphQL errors and no result" : "the reply has no result";
        return result;
    }
    if (stringField(*molecule, "molecularHash") != hash) {
        result.error = "the reply is not about this molecule";
        return result;
    }
    const std::string status = stringField(*molecule, "status");
    const std::string reason = stringField(*molecule, "reason");
    if (status == "accepted") {
        result.verdict = Verdict::Accepted;
    } else if (status == "rejected" && reason.rfind("Molecule with this hash already exists", 0) != 0) {
        result.verdict = Verdict::Rejected;
        result.error = "Molecule rejected: " + (reason.empty() ? std::string("no reason given") : reason);
    } else {
        // "already exists": a stored copy, whose own status the reply does not give.
        result.error = status == "rejected" ? reason : "the reply has no final status";
    }
    return result;
}

// The verdict in a RecoverMolecule / moleculeStatus reply; nullopt when it gives none (null,
// GraphQL errors such as an older validator's "Unknown field", or a failed request).
std::optional<ResolvedOutcome> reportedOutcome(const http::GraphQLClient::Response& reply, const char* field,
                                               const std::string& hash) {
    if (!reply.isSuccess()) {
        return std::nullopt;
    }
    const nlohmann::json body = nlohmann::json::parse(reply.body, nullptr, false);
    const nlohmann::json* report = dataField(body, field);
    if (report == nullptr || hasGraphQLErrors(body) || stringField(*report, "molecularHash") != hash) {
        return std::nullopt;
    }
    const std::string status = stringField(*report, "status");
    const std::string reason = stringField(*report, "reason");
    if (status == "accepted") return ResolvedOutcome{MoleculeOutcome::Accepted, reason};
    if (status == "rejected") return ResolvedOutcome{MoleculeOutcome::Rejected, reason};
    if (status == "pending") return ResolvedOutcome{MoleculeOutcome::Pending, reason};
    return std::nullopt;
}

// Whether a recovery secret may be sent to `uri` without the CipherHash envelope: https, or a
// loopback host. Parsed by libcurl, so the host checked is the host it connects to.
bool isProtectedEndpoint(const std::string& uri) {
    const std::unique_ptr<CURLU, decltype(&curl_url_cleanup)> url(curl_url(), curl_url_cleanup);
    if (url == nullptr || curl_url_set(url.get(), CURLUPART_URL, uri.c_str(), 0) != CURLUE_OK) {
        return false;
    }
    const auto part = [&url](CURLUPart which) {
        char* text = nullptr;
        std::string out;
        if (curl_url_get(url.get(), which, &text, 0) == CURLUE_OK && text != nullptr) {
            out = text;
        }
        curl_free(text);
        return out;
    };
    if (part(CURLUPART_SCHEME) == "https") {
        return true;
    }
    const std::string host = part(CURLUPART_HOST);
    return host == "localhost" || host == "[::1]"
        || (host.rfind("127.", 0) == 0 && host.find_first_not_of("0123456789.") == std::string::npos);
}

// A signed molecule, or one being signed. Its one-time position belongs to it for good.
struct Attempt {
    std::string molecularHash;
    Verdict verdict = Verdict::NotSent;     // what is known about it
    bool busy = false;                      // a call is signing or sending it right now
    std::optional<RecoveryHandle> handle;   // absent while signing, and once nobody needs it
};

// The one-time signing positions used in this process, by all clients. Entries are never removed: a
// validator that lags behind can report an old position again. Undecided molecules keep their
// handle; for the others an entry is a position and a hash.
class SigningRecord {
public:
    // One per process, and never destroyed: a client may still be used while the process exits.
    static SigningRecord& instance() {
        static auto& record = *new SigningRecord();
        return record;
    }

    // Takes the position for a molecule about to be signed. When it is taken already nothing changes
    // and the earlier attempt is returned. Taking it before signing makes this atomic.
    [[nodiscard]] std::optional<Attempt> take(const std::string& bundle, const std::string& position, const std::string& hash) {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto [it, taken] = attempts_.try_emplace(key(bundle, position), Attempt{hash, Verdict::NotSent, true, std::nullopt});
        return taken ? std::nullopt : std::optional<Attempt>(it->second);
    }

    // Undoes take() when signing failed, so that no signature exists.
    void giveBack(const std::string& bundle, const std::string& position) {
        const std::lock_guard<std::mutex> lock(mutex_);
        attempts_.erase(key(bundle, position));
    }

    void setHandle(const RecoveryHandle& handle) {
        update(handle, [&](Attempt& attempt) { attempt.handle = handle; });
    }

    // Records a molecule signed elsewhere (a stored handle). Returns the attempt of another molecule
    // that has the position already.
    std::optional<Attempt> add(const RecoveryHandle& handle) {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto [it, added] = attempts_.try_emplace(key(handle), Attempt{handle.molecularHash, Verdict::Unknown, false, handle});
        return added || it->second.molecularHash == handle.molecularHash ? std::nullopt : std::optional<Attempt>(it->second);
    }

    void setBusy(const RecoveryHandle& handle, bool busy) {
        update(handle, [&](Attempt& attempt) { attempt.busy = busy; });
    }

    // Records what an answer says about the molecule. Accepted is final. A repeat that was not
    // executed says nothing about the attempts before it, so an unknown outcome stays unknown.
    void settle(const RecoveryHandle& handle, Verdict verdict) {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto it = attempts_.find(key(handle));
        if (it == attempts_.end() || it->second.molecularHash != handle.molecularHash) {
            return;
        }
        Attempt& attempt = it->second;
        if (attempt.verdict == Verdict::Accepted || verdict == Verdict::NotSent
            || (verdict == Verdict::Refused && attempt.verdict != Verdict::NotSent)) {
            verdict = attempt.verdict;
        }
        attempt.verdict = verdict;
        const bool freshLogin = isLogin(handle.molecule) && firstAtomField(handle.molecule, "token") == "AUTH";
        if (verdict == Verdict::Accepted || (freshLogin && verdict != Verdict::Unknown)) {
            attempt.handle.reset();   // done, or a sign-in at a random position that nothing waits for
        } else if (verdict == Verdict::Rejected) {
            // Only the identity's latest rejection can still stand in the way of its head.
            std::string& latest = latestRejection_[stringField(handle.molecule, "bundle")];
            const auto older = attempts_.find(latest);
            if (older != attempts_.end() && older != it && older->second.verdict == Verdict::Rejected) {
                older->second.handle.reset();
            }
            latest = it->first;
        }
    }

    [[nodiscard]] std::optional<Attempt> at(const std::string& bundle, const std::string& position) {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto it = attempts_.find(key(bundle, position));
        return it != attempts_.end() ? std::optional<Attempt>(it->second) : std::nullopt;
    }

    // A sign-in of `bundle` at `uri` whose outcome is unknown, if there is one.
    [[nodiscard]] std::optional<RecoveryHandle> unresolvedLogin(const std::string& bundle, const std::string& uri) {
        const std::lock_guard<std::mutex> lock(mutex_);
        const std::string prefix = key(bundle, "");
        for (auto it = attempts_.lower_bound(prefix); it != attempts_.end() && it->first.rfind(prefix, 0) == 0; ++it) {
            const Attempt& attempt = it->second;
            if (attempt.verdict == Verdict::Unknown && attempt.handle.has_value() && attempt.handle->uri == uri
                && isLogin(attempt.handle->molecule)) {
                return attempt.handle;
            }
        }
        return std::nullopt;
    }

private:
    // One entry per signing key. Wallet::generateWalletKey takes the position as a hexadecimal number,
    // so case and leading zeros do not matter, and the hash of a position that is not hexadecimal.
    static std::string key(const std::string& bundle, const std::string& position) {
        const std::string hex = position.empty() || WalletCrypto::isValidHex(position) ? position : shake256Hex(position, 256);
        std::string out = bundle + ":" + hex.substr(std::min(hex.find_first_not_of('0'), hex.size()));
        std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return out;
    }
    static std::string key(const RecoveryHandle& handle) {
        return key(stringField(handle.molecule, "bundle"), firstAtomField(handle.molecule, "position"));
    }

    template <class Change>
    void update(const RecoveryHandle& handle, const Change& change) {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto it = attempts_.find(key(handle));
        if (it != attempts_.end() && it->second.molecularHash == handle.molecularHash) {
            change(it->second);
        }
    }

    std::mutex mutex_;
    std::map<std::string, Attempt> attempts_;                       // by bundle and position
    std::unordered_map<std::string, std::string> latestRejection_;   // bundle -> key of its attempt
};

// Marks an attempt as busy while a call works on it.
class Busy {
public:
    explicit Busy(const RecoveryHandle& handle) : handle_(handle) { SigningRecord::instance().setBusy(handle_, true); }
    ~Busy() { SigningRecord::instance().setBusy(handle_, false); }
    Busy(const Busy&) = delete;
    Busy& operator=(const Busy&) = delete;
    Busy(Busy&&) = delete;
    Busy& operator=(Busy&&) = delete;

private:
    const RecoveryHandle& handle_;
};

} // namespace

// Forward declare implementation class
class KnishIOClient::Impl {
public:
    Config config;
    std::optional<std::string> secret;
    std::optional<std::string> bundle;
    std::unique_ptr<http::GraphQLClient> httpClient;
    std::optional<std::string> authToken;
    mutable std::mt19937 rng{std::random_device{}()};

    explicit Impl(const Config& cfg) 
        : config(cfg) {
        // Initialize HTTP client with first URI
        if (!config.uris.empty()) {
            httpClient = newTransport();
            httpClient->setValidatorKeyFingerprint(config.validatorKeyFingerprint);
        }
    }

    // A transport to the client's validator with no session: no token, no encryption.
    [[nodiscard]] std::unique_ptr<http::GraphQLClient> newTransport() const {
        auto transport = std::make_unique<http::GraphQLClient>(
            config.uris[0], config.timeout.count(), config.maxRetries);
        if (config.insecureTls) {
            transport->setVerifySSL(false);
        }
        return transport;
    }

    // Signs `mol` and sends it once, unless another molecule has already been signed at its position
    // in this process, whatever became of that one: a second signature there would break the one-time
    // key, so nothing is signed and the earlier molecule is reported instead. The same molecule may go
    // again; it is sent exactly as before. `check` runs between signing and sending and may throw.
    template <class Check>
    [[nodiscard]] Proposal propose(Molecule& mol, const Check& check) {
        if (!secret.has_value() || !bundle.has_value()) {
            throw KnishIOException("No secret available for signing molecule");
        }
        if (mol.atoms.empty()) {
            throw AtomsNotFoundException();
        }
        SigningRecord& record = SigningRecord::instance();

        // Everything that can fail is done before signing, so that a signed molecule always has a
        // handle to send it with. Without the validation-context wallets, which the validator's
        // MoleculeInput rejects.
        RecoveryHandle handle;
        handle.molecularHash = Atom::hashAtomsBase17(mol.atoms);
        handle.recoverySecret = generateSecret(64);
        handle.uri = httpClient->getUri();
        handle.cellSlug = mol.cellSlug;
        handle.molecule = nlohmann::json::parse(mol.toJson());
        handle.molecule.erase("sourceWallet");
        handle.molecule.erase("remainderWallet");
        handle.molecule["molecularHash"] = handle.molecularHash;
        handle.molecule["bundle"] = bundle.value();

        const std::string position = mol.atoms.front().position;
        if (const auto earlier = record.take(bundle.value(), position, handle.molecularHash)) {
            const auto& sentBefore = earlier->handle;
            if (sentBefore.has_value() && !earlier->busy && earlier->molecularHash == handle.molecularHash
                && sentBefore->uri == handle.uri) {
                return send(sentBefore.value());
            }
            return blockedBy(earlier.value());
        }
        try {
            mol.sign(secret.value());
        } catch (...) {
            record.giveBack(bundle.value(), position);
            throw;
        }
        for (size_t i = 0; i < mol.atoms.size(); ++i) {
            handle.molecule["atoms"][i]["otsFragment"] = mol.atoms[i].otsFragment;
        }
        record.setHandle(handle);
        const Busy busy(handle);

        // A failure from here on leaves the position taken. The exception keeps its type and carries
        // the handle (recoveryHandleOf).
        try {
            check();
            return send(handle);
        } catch (const SignatureMalformedException& e) {
            throw response::Unsent<SignatureMalformedException>(e, handle);
        } catch (const SignatureMismatchException& e) {
            throw response::Unsent<SignatureMismatchException>(e, handle);
        } catch (const MoleculeException& e) {
            throw response::Unsent<MoleculeException>(e, handle);
        } catch (const KnishIOException& e) {
            throw response::Unsent<KnishIOException>(e, handle);
        } catch (const http::EncryptedTransportException& e) {
            throw response::Unsent<http::EncryptedTransportException>(e, handle);
        }
    }

    [[nodiscard]] static Proposal blockedBy(const Attempt& earlier) {
        Proposal blocked;
        blocked.verdict = Verdict::Unknown;
        blocked.handle = earlier.handle;
        const std::string spent = "Nothing was signed: molecule " + earlier.molecularHash
            + " has already used this one-time signing position";
        if (earlier.busy) {
            blocked.error = spent + "; another call is sending it, wait for the result of that call";
        } else {
            switch (earlier.verdict) {
                case Verdict::Accepted:
                    blocked.error = spent + " and was accepted; the validator still reports the position before it, try again later";
                    break;
                case Verdict::Rejected:
                    blocked.error = spent + " and was rejected. If the reason was temporary (the validator was catching up or"
                        " out of storage, the cell was inactive), send that molecule again with resubmit(); otherwise this"
                        " process cannot use the position again";
                    break;
                case Verdict::Refused:
                    blocked.error = spent + " and the validator refused to execute it; send that molecule again with resubmit()";
                    break;
                case Verdict::NotSent:
                    blocked.error = spent + ": it was signed but not sent; send it with resubmit()";
                    break;
                case Verdict::Unknown:
                    blocked.error = spent + " and its outcome is unknown; resolve it first";
                    break;
            }
        }
        if (!blocked.handle.has_value()) {
            blocked.verdict = Verdict::NotSent;   // nothing for the caller to resolve
        }
        return blocked;
    }

    void dropSession() {
        if (authToken.has_value()) {
            sodium_memzero(authToken->data(), authToken->size());
            authToken.reset();
        }
        httpClient->clearAuthToken();
    }

    // Sends the signed molecule of `handle`, which has its position in the record, once.
    [[nodiscard]] Proposal send(const RecoveryHandle& handle) {
        const Busy busy(handle);
        Proposal result = classify(httpClient->dispatch(PROPOSE_MOLECULE, {{"molecule", handle.molecule}},
                                                        {{"knishioRecovery", handle.digest()}}),
                                   handle.molecularHash);
        if (result.verdict != Verdict::Accepted) {
            result.handle = handle;
        }
        if (result.verdict == Verdict::Unknown) {
            result.error = "The outcome of molecule " + handle.molecularHash + " is unknown: " + result.error;
        }
        SigningRecord::instance().settle(handle, result.verdict);
        return result;
    }

    void requireUsable(const RecoveryHandle& handle) const {
        if (handle.molecularHash.empty() || handle.recoverySecret.empty()
            || stringField(handle.molecule, "molecularHash") != handle.molecularHash) {
            throw ValidationException("The recovery handle is incomplete");
        }
        if (handle.uri != httpClient->getUri()) {
            throw ValidationException("The recovery handle belongs to the validator " + handle.uri);
        }
    }

    ~Impl() {
        // Securely clear sensitive data
        if (secret.has_value()) {
            sodium_memzero(const_cast<char*>(secret->data()), secret->size());
        }
        if (authToken.has_value()) {
            sodium_memzero(const_cast<char*>(authToken->data()), authToken->size());
        }
    }
};

// Builder implementation
KnishIOClient::Builder& KnishIOClient::Builder::uris(const std::vector<std::string>& uris) {
    config_.uris = uris;
    return *this;
}

KnishIOClient::Builder& KnishIOClient::Builder::cellSlug(const std::string& cellSlug) {
    config_.cellSlug = cellSlug;
    return *this;
}

KnishIOClient::Builder& KnishIOClient::Builder::serverSdkVersion(int version) {
    config_.serverSdkVersion = version;
    return *this;
}

KnishIOClient::Builder& KnishIOClient::Builder::enableLogging(bool enable) {
    config_.logging = enable;
    return *this;
}

KnishIOClient::Builder& KnishIOClient::Builder::enableEncryption(bool enable) {
    config_.encrypt = enable;
    return *this;
}

KnishIOClient::Builder& KnishIOClient::Builder::insecureTls(bool enable) {
    config_.insecureTls = enable;
    return *this;
}

KnishIOClient::Builder& KnishIOClient::Builder::timeout(std::chrono::milliseconds timeout) {
    config_.timeout = timeout;
    return *this;
}

KnishIOClient::Builder& KnishIOClient::Builder::maxRetries(int retries) {
    config_.maxRetries = retries;
    return *this;
}

KnishIOClient::Builder& KnishIOClient::Builder::retryDelay(std::chrono::milliseconds delay) {
    config_.retryDelay = delay;
    return *this;
}
KnishIOClient::Builder& KnishIOClient::Builder::mlKemParameterSet(int parameterSet) {
    config_.mlKemParameterSet = parameterSet;
    return *this;
}

KnishIOClient::Builder& KnishIOClient::Builder::otsVersion(int version) {
    config_.otsVersion = Wallet::checkedOtsVersion(version);
    return *this;
}

KnishIOClient::Builder& KnishIOClient::Builder::validatorKeyFingerprint(const std::string& fingerprint) {
    config_.validatorKeyFingerprint = http::GraphQLClient::checkedValidatorKeyFingerprint(fingerprint);
    return *this;
}

std::unique_ptr<KnishIOClient> KnishIOClient::Builder::build() const {
    if (config_.uris.empty()) {
        throw KnishIOException("At least one URI must be provided");
    }
    return std::make_unique<KnishIOClient>(config_);
}

// Main class implementation
KnishIOClient::KnishIOClient(const Config& config) 
    : pImpl_(std::make_unique<Impl>(config)) {
    // Initialize libsodium if not already initialized
    if (sodium_init() < 0) {
        throw KnishIOException("Failed to initialize libsodium");
    }
    
    validateConfig();
    log("INFO", "KnishIOClient initialized with " + 
        std::to_string(config.uris.size()) + " node URI(s)");
}

KnishIOClient::~KnishIOClient() = default;

// Move constructor
KnishIOClient::KnishIOClient(KnishIOClient&&) noexcept = default;

// Move assignment operator
KnishIOClient& KnishIOClient::operator=(KnishIOClient&&) noexcept = default;

// Configuration management
void KnishIOClient::setCellSlug(const std::string& cellSlug) {
    pImpl_->config.cellSlug = cellSlug;
    log("DEBUG", "Cell slug set to: " + cellSlug);
}

std::optional<std::string> KnishIOClient::getCellSlug() const noexcept {
    return pImpl_->config.cellSlug;
}

int KnishIOClient::getOtsVersion() const noexcept {
    return pImpl_->config.otsVersion;
}

void KnishIOClient::setSecret(const std::string& secret) {
    if (secret.empty()) {
        throw KnishIOException("Secret cannot be empty");
    }

    // Any non-empty string is a secret (JS setSecret): a non-hex secret, e.g. a passphrase, is
    // hashed by Wallet::generateWalletKey before key derivation. The argument may alias the stored
    // secret, so it is copied before the stored bytes are wiped (as ~Impl wipes them).
    std::string next(secret);
    std::string nextBundle = Wallet::generateBundleHash(next);
    if (pImpl_->secret.has_value()) {
        sodium_memzero(pImpl_->secret->data(), pImpl_->secret->size());
    }
    pImpl_->secret = std::move(next);
    pImpl_->bundle = std::move(nextBundle);

    log("DEBUG", "Secret set");
}

bool KnishIOClient::hasSecret() const noexcept {
    return pImpl_->secret.has_value();
}

std::string KnishIOClient::getBundle() const {
    if (!pImpl_->bundle.has_value()) {
        throw KnishIOException("No bundle available - secret must be set first");
    }
    return pImpl_->bundle.value();
}

// Wallet operations
std::future<std::unique_ptr<response::ResponseBalance>>
KnishIOClient::queryBalance(const std::string& token,
                           const std::optional<std::string>& bundle) {
    return std::async(std::launch::async, [this, token, bundle]() -> std::unique_ptr<response::ResponseBalance> {
        ensureAuthenticated();
        const std::string b = bundle.value_or(getBundle());
        log("INFO", "Querying balance for token: " + token);

        // Resolve the on-ledger token wallet, then wrap it into the Balance shape that
        // ResponseBalance::parseData expects (data["Balance"].{position,address,amount,...}).
        TokenWalletInfo tw = resolveTokenWallet(b, token);

        auto result = std::make_unique<response::ResponseBalance>();
        if (tw.found) {
            // Re-serialize the stackable units resolveTokenWallet already parsed into the canonical
            // [{id,name,metas},...] shape, metas as the validator's JSON string, so
            // ResponseBalance::parseData populates Balance.tokenUnits (read-parity with C's
            // query_balance_wallet / JS's queryBalance).
            nlohmann::json unitsJson = nlohmann::json::array();
            for (const auto& u : tw.tokenUnits) {
                unitsJson.push_back({{"id", u.id}, {"name", u.name}, {"metas", u.metas.dump()}});
            }

            nlohmann::json balanceData;
            balanceData["Balance"] = {
                {"position", tw.position},
                {"address", tw.address},
                {"amount", tw.balance},
                {"tokenSlug", token},
                {"bundleHash", b},
                {"tokenUnits", unitsJson}
            };
            result->setData(balanceData);
            result->parseData();
        }
        return result;
    });
}

std::future<std::unique_ptr<response::ResponseWalletList>>
KnishIOClient::queryWallets(const std::optional<std::string>& bundle,
                           const std::optional<std::string>& token) {
    return std::async(std::launch::async, [this, bundle, token]() -> std::unique_ptr<response::ResponseWalletList> {
        ensureAuthenticated();
        const std::string b = bundle.value_or(getBundle());
        log("INFO", "Querying wallet list for bundle: " + b);

        // Validator: wallets(bundleHash, limit, offset) -> [Wallet]. No server-side token filter,
        // so a token filter is applied to the returned list here.
        static const std::string WALLETS_QUERY =
            "query Wallets($bundleHash: String!, $limit: Int, $offset: Int) {"
            " wallets(bundleHash: $bundleHash, limit: $limit, offset: $offset) {"
            " address bundleHash tokenSlug position pubkey balance amount batchId"
            " tokenUnits { id name metas } } }";
        nlohmann::json variables;
        variables["bundleHash"] = b;
        variables["limit"] = 100;
        variables["offset"] = 0;

        auto result = std::make_unique<response::ResponseWalletList>();
        try {
            auto httpResp = pImpl_->httpClient->query(WALLETS_QUERY, variables).get();
            if (httpResp.isSuccess()) {
                nlohmann::json body = nlohmann::json::parse(httpResp.body);
                nlohmann::json data = body.contains("data") && !body["data"].is_null() ? body["data"] : body;
                if (token.has_value() && data.is_object() && data.contains("wallets") && data["wallets"].is_array()) {
                    nlohmann::json kept = nlohmann::json::array();
                    for (const auto& wallet : data["wallets"]) {
                        const auto slug = wallet.contains("tokenSlug") ? wallet["tokenSlug"] : wallet.value("token", nlohmann::json());
                        if (slug.is_string() && slug.get<std::string>() == token.value()) {
                            kept.push_back(wallet);
                        }
                    }
                    data["wallets"] = std::move(kept);
                }
                result->setData(data);
                result->parseData();
            } else {
                result->setError("Wallets query failed (HTTP " + std::to_string(httpResp.statusCode) + ")");
            }
        } catch (const std::exception& e) {
            result->setError(std::string("Wallets query error: ") + e.what());
        }
        return result;
    });
}

std::future<std::unique_ptr<response::ResponseContinuId>>
KnishIOClient::queryContinuId(const std::string& bundle) {
    return std::async(std::launch::async, [this, bundle]() -> std::unique_ptr<response::ResponseContinuId> {
        // ContinuId queries don't require authentication (PUBLIC on the validator).
        nlohmann::json variables;
        variables["bundle"] = bundle;
        variables["token"] = "USER";
        log("INFO", "Querying ContinuID for bundle: " + bundle);

        auto result = std::make_unique<response::ResponseContinuId>();
        try {
            auto httpResp = pImpl_->httpClient->query(CONTINUID_QUERY, variables).get();
            if (httpResp.isSuccess()) {
                nlohmann::json body = nlohmann::json::parse(httpResp.body);
                result->setData(body.contains("data") && !body["data"].is_null() ? body["data"] : body);
                result->parseData();
            } else {
                result->setError("ContinuId query failed (HTTP " + std::to_string(httpResp.statusCode) + ")");
            }
        } catch (const std::exception& e) {
            result->setError(std::string("ContinuId query error: ") + e.what());
        }
        return result;
    });
}

// Molecule operations
// JS createMolecule: the source is the caller's wallet or the bundle's ContinuID USER wallet; the
// remainder is a fresh USER wallet at no lower an OTS version than the client's.
std::unique_ptr<Molecule> KnishIOClient::createMolecule(
    const std::optional<std::string>& secret,
    const Wallet* sourceWallet,
    const std::optional<std::string>& cellSlug) {

    // Use provided secret or client secret
    std::string moleculeSecret;
    if (secret.has_value()) {
        moleculeSecret = secret.value();
    } else if (hasSecret()) {
        // NOLINTNEXTLINE(bugprone-unchecked-optional-access) — guarded by hasSecret()
        moleculeSecret = pImpl_->secret.value();
    } else {
        throw KnishIOException("No secret available for molecule creation");
    }
    const int mlKem = pImpl_->config.mlKemParameterSet;

    std::shared_ptr<Wallet> source;
    if (sourceWallet != nullptr) {
        source = std::make_shared<Wallet>(*sourceWallet);
    } else {
        if (!hasSecret()) {
            throw KnishIOException("No client secret to resolve the ContinuID source wallet");
        }
        source = std::make_shared<Wallet>(continuIdSourceWallet(getBundle(), mlKem));
    }
    auto remainder = std::make_shared<Wallet>(moleculeSecret, "USER", "", 64, mlKem, successorOtsVersion(source->ots_version));
    remainder->batchId = source->batchId;

    auto molecule = std::make_unique<Molecule>(cellSlug.value_or(pImpl_->config.cellSlug.value_or("")));
    molecule->sourceWallet = source;
    molecule->remainderWallet = remainder;
    molecule->bundle = Wallet::generateBundleHash(moleculeSecret);

    log("DEBUG", "Molecule created");
    return molecule;
}

// Sign + submit a molecule via ProposeMolecule (sync; reused by proposeMolecule + the token ops).
// With checkBeforeSend the molecule must pass Molecule::check or nothing is sent, and what needs no
// signature is checked before signing: a missing ContinuID atom throws AtomsNotFoundException, any
// other failure KnishIOException.
std::unique_ptr<response::ResponseProposeMolecule>
KnishIOClient::submitMolecule(KnishIO::Molecule& mol, bool checkBeforeSend) {
    const auto run = [&](void (*check)(const Molecule&)) {
        if (!checkBeforeSend) {
            return;
        }
        try {
            check(mol);
        } catch (const AtomsNotFoundException&) {
            throw;
        } catch (const MoleculeException&) {
            throw;   // typed OTS errors (SignatureMalformed / SignatureMismatch) keep their type
        } catch (const std::runtime_error& e) {
            throw KnishIOException(e.what());
        }
    };
    run(Molecule::checkUnsigned);
    const Proposal proposal = pImpl_->propose(mol, [&] {
        run(Molecule::check);
        log("INFO", "Proposing molecule with hash: " + mol.molecularHash);
    });
    if (proposal.verdict == Verdict::Unknown) {
        log("WARN", proposal.error);
    }
    return proposalResponse<response::ResponseProposeMolecule>(proposal);
}

std::future<ResolvedOutcome> KnishIOClient::resolveOutcome(const RecoveryHandle& handle) {
    return std::async(std::launch::async, [this, handle]() -> ResolvedOutcome {
        pImpl_->requireUsable(handle);
        const std::string& hash = handle.molecularHash;

        const auto recover = [&](http::GraphQLClient& transport) -> std::optional<ResolvedOutcome> {
            try {
                return reportedOutcome(
                    transport.mutate(RECOVER_MOLECULE, nlohmann::json{{"molecularHash", hash},
                                                                      {"recoverySecret", handle.recoverySecret}}).get(),
                    "RecoverMolecule", hash);
            } catch (const std::exception&) {
                return std::nullopt;   // the encrypted transport failed closed
            }
        };
        const bool encrypted = pImpl_->httpClient->isEncrypted();
        const bool protectedEndpoint = isProtectedEndpoint(handle.uri);
        std::optional<ResolvedOutcome> result;
        if (encrypted || protectedEndpoint) {
            result = recover(*pImpl_->httpClient);
        }
        // An encrypted session that has expired cannot carry the request; the recovery does not need it.
        if (!result.has_value() && encrypted && protectedEndpoint) {
            result = recover(*pImpl_->newTransport());
        }
        if (!result.has_value() && isAuthenticated()) {
            try {
                result = reportedOutcome(
                    pImpl_->httpClient->query(MOLECULE_STATUS, nlohmann::json{{"hash", hash}}).get(),
                    "moleculeStatus", hash);
            } catch (const std::exception&) {
                result = std::nullopt;   // as above
            }
        }
        if (!result.has_value()) {
            result = ResolvedOutcome{MoleculeOutcome::Unknown, encrypted || protectedEndpoint
                ? "The validator reported no outcome for this molecule"
                : "The recovery secret is not sent over plain HTTP to a remote host"};
        }

        SigningRecord& record = SigningRecord::instance();
        record.add(handle);
        switch (result->outcome) {
            case MoleculeOutcome::Accepted: record.settle(handle, Verdict::Accepted); break;
            case MoleculeOutcome::Rejected: record.settle(handle, Verdict::Rejected); break;
            case MoleculeOutcome::Pending: record.settle(handle, Verdict::Unknown); break;
            case MoleculeOutcome::Unknown: break;   // nothing new
        }
        return result.value();
    });
}

std::future<std::unique_ptr<response::ResponseProposeMolecule>>
KnishIOClient::resubmit(const RecoveryHandle& handle) {
    return std::async(std::launch::async, [this, handle]() -> std::unique_ptr<response::ResponseProposeMolecule> {
        pImpl_->requireUsable(handle);
        if (const auto other = SigningRecord::instance().add(handle)) {   // two signatures for one key: send only one
            return proposalResponse<response::ResponseProposeMolecule>(Impl::blockedBy(other.value()));
        }
        const auto send = [&] {
            log("INFO", "Resubmitting molecule with hash: " + handle.molecularHash);
            return proposalResponse<response::ResponseProposeMolecule>(pImpl_->send(handle));
        };
        if (isLogin(handle.molecule) || hasLiveSession()) {
            return send();
        }

        // Without a session, sign in for this one request. Never from the ContinuID pointer: the lost
        // molecule has already published a signature made with that one-time key.
        if (!hasSecret()) {
            throw KnishIOException("Resubmitting without a session needs the secret; call setSecret first");
        }
        if (stringField(handle.molecule, "bundle") != getBundle()) {
            throw ValidationException("The recovery handle belongs to another secret");
        }
        if (const auto login = SigningRecord::instance().unresolvedLogin(getBundle(), handle.uri)) {
            Proposal blocked;
            blocked.verdict = Verdict::Unknown;
            blocked.error = "Nothing was signed: the outcome of an earlier sign-in, molecule " + login->molecularHash
                + ", is unknown; resolve it first";
            blocked.handle = login;
            return proposalResponse<response::ResponseProposeMolecule>(blocked);
        }
        const bool encrypt = pImpl_->httpClient->isEncrypted() || pImpl_->config.encrypt;
        // NOLINTNEXTLINE(bugprone-unchecked-optional-access) — guarded by hasSecret()
        const Wallet auth(pImpl_->secret.value(), "AUTH", "", 64, pImpl_->config.mlKemParameterSet, pImpl_->config.otsVersion);
        const auto signIn = authorizeFrom(auth, handle.cellSlug, encrypt);
        if (!signIn->isAuthorized()) {
            Proposal failed;
            failed.verdict = signIn->isOutcomeUnknown() ? Verdict::Unknown : Verdict::Refused;
            // With an unknown sign-in, that sign-in has to be resolved first.
            failed.handle = signIn->isOutcomeUnknown() ? *signIn->getRecoveryHandle() : handle;
            failed.error = "The molecule was not sent, because the sign-in for it failed: "
                + signIn->getError().value_or("no token");
            return proposalResponse<response::ResponseProposeMolecule>(failed);
        }
        // The session is unproven (not signed from the pointer), so it serves this request only.
        const std::unique_ptr<Impl, void (*)(Impl*)> session(pImpl_.get(), [](Impl* impl) { impl->dropSession(); });
        return send();
    });
}

// Whether the validator still accepts this client's token. Asked with a read, so that a molecule is
// not sent into an expired session.
bool KnishIOClient::hasLiveSession() {
    if (!isAuthenticated()) {
        return false;
    }
    try {
        return pImpl_->httpClient->query(MOLECULE_STATUS, nlohmann::json{{"hash", ""}}).get().statusCode != 401;
    } catch (const http::EncryptedTransportException&) {
        return false;   // the encrypted session cannot be used
    }
}

// The USER wallet at a bundle's live on-ledger ContinuID head (the chain head a non-U molecule must
// sign at), keyed at the OTS version its ledger address was derived at. Queries the PUBLIC
// ContinuId(bundle, "USER"). Only an explicit null means the bundle has no head yet: any other
// reply that is not a usable head throws, so a failed read is never signed around.
std::optional<KnishIO::Wallet> KnishIOClient::continuIdHeadWallet(const std::string& bundle, int mlKemParameterSet) {
    const auto reply = pImpl_->httpClient->query(CONTINUID_QUERY, nlohmann::json{{"bundle", bundle}, {"token", "USER"}}).get();
    if (!reply.isSuccess()) {
        throw ContinuIdException("query failed (" + (reply.statusCode == 0
            ? reply.error.value_or("no reply") : "HTTP " + std::to_string(reply.statusCode)) + ")");
    }
    const nlohmann::json body = nlohmann::json::parse(reply.body, nullptr, false);
    if (!body.is_object()) {
        throw ContinuIdException("the reply is not a GraphQL response");
    }
    if (hasGraphQLErrors(body)) {
        throw ContinuIdException("query error: " + body["errors"].dump());
    }
    const nlohmann::json* head = dataField(body, "ContinuId");
    if (head == nullptr) {
        throw ContinuIdException("the reply has no ContinuId field");
    }
    if (head->is_null()) {
        return std::nullopt;
    }
    const std::string position = stringField(*head, "position");
    const std::string address = stringField(*head, "address");
    const bool validPosition = position.size() == 64
        && std::all_of(position.begin(), position.end(), [](unsigned char c) { return std::isxdigit(c) != 0; });
    if (!validPosition || address.empty() || stringField(*head, "tokenSlug") != "USER"
        || stringField(*head, "bundleHash") != bundle) {
        throw ContinuIdException("the reply is not a USER wallet of this bundle with a position and an address");
    }
    const int otsVersion = bindOwnWalletOtsVersion("USER", position, address);   // throws when not this secret's
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access) — bindOwnWalletOtsVersion requires the secret
    return Wallet(pImpl_->secret.value(), "USER", position, 64, mlKemParameterSet, otsVersion);
}

KnishIO::Wallet KnishIOClient::continuIdSourceWallet(const std::string& bundle, int mlKemParameterSet) {
    auto head = continuIdHeadWallet(bundle, mlKemParameterSet);
    if (head.has_value()) {
        return std::move(head).value();
    }
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access) — callers run ensureAuthenticated() after setSecret
    return Wallet(pImpl_->secret.value(), "USER", "", 64, mlKemParameterSet, pImpl_->config.otsVersion);
}

int KnishIOClient::successorOtsVersion(int sourceOtsVersion) const {
    return std::max(sourceOtsVersion, pImpl_->config.otsVersion);
}

int KnishIOClient::bindOwnWalletOtsVersion(const std::string& token, const std::string& position,
                                           const std::string& address) const {
    const int preferred = pImpl_->config.otsVersion;
    if (position.empty() || address.empty()) {
        return preferred;
    }
    if (!pImpl_->secret.has_value()) {
        throw KnishIOException("No secret available");
    }
    const auto version = Wallet::detectOtsVersion(pImpl_->secret.value(), token, position, address, preferred);
    if (!version.has_value()) {
        throw WalletException("KnishIO: wallet " + address + " is not derived from this secret at position "
                              + position + " under OTS version 1 or 2.");
    }
    return version.value();
}

// Resolve a bundle's live on-ledger token wallet via the PUBLIC Balance query — the spendable
// source for a value transfer. The validator's Balance(bundleHash, token) returns the highest-
// balance NON-shadow wallet (address + position present) with its amount. found=false when the
// bundle holds no spendable wallet for the token. Mirrors resolveContinuIdPosition's inline style.
// The position/balance MUST come from the validator: createToken registered the token wallet at a
// random position (not recoverable client-side), and the V-isotope signer must sign at that
// registered position.
KnishIOClient::TokenWalletInfo
KnishIOClient::resolveTokenWallet(const std::string& bundle, const std::string& token, bool buffer) {
    // Balance(type: "buffer") returns only the bundle's buffer rows; any other type only its
    // regular rows (validator 0.6.1, contract 9.6).
    static const std::string BALANCE_QUERY =
        "query($bundleHash: String, $token: String, $type: String) {"
        " Balance(bundleHash: $bundleHash, token: $token, type: $type) {"
        " position address tokenSlug amount pubkey batchId bundleHash"
        " tokenUnits { id name metas } } }";
    nlohmann::json variables;
    variables["bundleHash"] = bundle;
    variables["token"] = token;
    variables["type"] = buffer ? nlohmann::json("buffer") : nlohmann::json(nullptr);

    TokenWalletInfo info;
    nlohmann::json servedWallet;
    try {
        auto httpResp = pImpl_->httpClient->query(BALANCE_QUERY, variables).get();
        if (httpResp.isSuccess()) {
            nlohmann::json body = nlohmann::json::parse(httpResp.body);
            if (body.contains("data") && body["data"].contains("Balance")
                && body["data"]["Balance"].is_object()) {
                const auto& bal = body["data"]["Balance"];
                if (bal.contains("position") && bal["position"].is_string()) {
                    info.position = bal["position"].get<std::string>();
                }
                if (bal.contains("address") && bal["address"].is_string()) {
                    info.address = bal["address"].get<std::string>();
                }
                if (bal.contains("amount") && bal["amount"].is_string()) {
                    info.balance = bal["amount"].get<std::string>();
                }
                if (bal.contains("batchId") && bal["batchId"].is_string()) {
                    info.batchId = bal["batchId"].get<std::string>();
                }
                // A spendable (non-shadow) source must have a real position + address.
                info.found = !info.position.empty() && !info.address.empty();
                servedWallet = bal;
            }
        }
    } catch (const http::EncryptedTransportException&) {
        // Fail closed must stay loud: swallowing it here would turn "we refused to send this in
        // the clear" into an empty, successful-looking ResponseBalance at the public API.
        throw;
    } catch (const std::exception&) {
        // fall through: found stays false
    }
    // Parsed outside the try: unit metas that are not JSON fail the call, as JS's JSON.parse does,
    // instead of leaving a found wallet without its units.
    info.tokenUnits = KnishIO::tokenUnitsFromGraphQL(servedWallet);
    return info;
}

// The raw path: a caller-built molecule is signed and sent as it is, with no pre-submit check
// (contract 9.7) — negative tests submit invalid molecules on purpose, and the validator's Tier 1
// check protects this path.
std::future<std::unique_ptr<response::ResponseProposeMolecule>>
KnishIOClient::proposeMolecule(Molecule* molecule,
                              const std::optional<std::string>& queryUri) {
    std::unique_ptr<Molecule> mol(molecule);
    (void)queryUri;
    return std::async(std::launch::async, [this, mol = std::move(mol)]() -> std::unique_ptr<response::ResponseProposeMolecule> {
        return submitMolecule(*mol, false);
    });
}

namespace {

// JS `meta[key] = value` on a plain object: an existing key keeps its position, a new key is appended.
void setMeta(std::vector<std::pair<std::string, std::string>>& meta, const std::string& key, const std::string& value) {
    for (auto& entry : meta) {
        if (entry.first == key) {
            entry.second = value;
            return;
        }
    }
    meta.emplace_back(key, value);
}

std::optional<std::string> metaValue(const std::vector<std::pair<std::string, std::string>>& meta, const std::string& key) {
    for (const auto& entry : meta) {
        if (entry.first == key) {
            return entry.second;
        }
    }
    return std::nullopt;
}

} // namespace

// Token operations
std::future<std::unique_ptr<response::ResponseCreateToken>>
KnishIOClient::createToken(const std::string& token,
                          double amount,
                          const std::vector<std::pair<std::string, std::string>>& meta,
                          const std::string& batchId,
                          const std::vector<std::string>& units) {
    return std::async(std::launch::async, [this, token, amount, meta, batchId, units]() -> std::unique_ptr<response::ResponseCreateToken> {
        ensureAuthenticated();
        const std::string sec = pImpl_->secret.value();
        const int mlKem = pImpl_->config.mlKemParameterSet;

        // The SOURCE signs at the bundle's LIVE ContinuID position (else the validator rejects
        // "ContinuID chain validation failed"). The recipient is the new token's wallet; the
        // remainder is a fresh chain head (the relay race).
        const std::string bundle = getBundle();
        Wallet source = continuIdSourceWallet(bundle, mlKem);   // no ContinuID -> fresh random (genesis)
        Wallet recipient(sec, token, "", 64, mlKem, pImpl_->config.otsVersion);   // new-token wallet, fresh random position
        recipient.batchId = batchId;   // JS: new Wallet({ ..., batchId }) -> C atom batchId + walletBatchId meta
        Wallet remainder(sec, "USER", "", 64, mlKem, successorOtsVersion(source.ots_version));   // fresh random remainder

        // The token meta in the caller's order, then the keys JS KnishIOClient.createToken sets.
        std::vector<std::pair<std::string, std::string>> tokenMeta = meta;
        const std::string fungibility = metaValue(meta, "fungibility").value_or("");

        // Stackable: the meta names the batch, the caller's or a fresh one (JS generateBatchId({}))
        if (fungibility == "stackable") {
            setMeta(tokenMeta, "batchId", batchId.empty() ? generateSecret(64) : batchId);
        }

        // Stackable / non-fungible units ARE the supply (JS createToken): amount = unit count,
        // splittable + decimals=0, tokenUnits meta = compact [id, name, metas] triples, a bare id
        // becoming [id, id, {}] (the form every other unit operation sends).
        long long supply = static_cast<long long>(amount);
        if (!units.empty() &&
            (fungibility == "stackable" || fungibility == "nonfungible" || fungibility == "non-fungible")) {
            const auto decimals = metaValue(meta, "decimals");
            if (decimals.has_value() && std::strtod(decimals->c_str(), nullptr) > 0) {
                throw KnishIOException("Stackable tokens with unit IDs cannot have decimals");
            }
            if (amount > 0) {
                throw KnishIOException("Stackable tokens with unit IDs cannot take an amount");
            }
            nlohmann::json unitsJson = nlohmann::json::array();
            for (const auto& u : units) unitsJson.push_back(nlohmann::json::array({u, u, nlohmann::json::object()}));
            setMeta(tokenMeta, "splittable", "1");
            setMeta(tokenMeta, "decimals", "0");
            setMeta(tokenMeta, "tokenUnits", unitsJson.dump());
            supply = static_cast<long long>(units.size());
        }

        Molecule mol(pImpl_->config.cellSlug.value_or(std::string{}));
        mol.sourceWallet = std::make_shared<Wallet>(source);
        mol.remainderWallet = std::make_shared<Wallet>(remainder);
        mol.initTokenCreation(source, recipient, std::to_string(supply), tokenMeta);

        log("INFO", "Creating token: " + token + " amount: " + std::to_string(supply));

        auto proposeResp = submitMolecule(mol);

        std::unique_ptr<response::ResponseCreateToken> result;
        if (const auto* handle = proposeResp->getRecoveryHandle()) {
            result = std::make_unique<response::Recoverable<response::ResponseCreateToken>>(*handle, proposeResp->isOutcomeUnknown());
        } else {
            result = std::make_unique<response::ResponseCreateToken>();
        }
        result->setData(proposeResp->getData());
        if (const auto error = proposeResp->getError()) {
            result->setError(error.value());
        }
        // The ProposeMolecule response carries neither slug nor amount — store them from the args
        // (supply == unit count for stackable, else the requested amount) so the getters are correct.
        result->setTokenSlug(token);
        result->setAmount(std::to_string(supply));
        return result;
    });
}

// Wallet operations
std::future<std::unique_ptr<response::ResponseProposeMolecule>>
KnishIOClient::createWallet(const std::string& token) {
    return std::async(std::launch::async, [this, token]() -> std::unique_ptr<response::ResponseProposeMolecule> {
        ensureAuthenticated();
        const std::string sec = pImpl_->secret.value();

        Wallet source = continuIdSourceWallet(getBundle(), pImpl_->config.mlKemParameterSet);   // sign at the live ContinuID position
        Wallet newWallet(sec, token, "", 64, pImpl_->config.mlKemParameterSet, pImpl_->config.otsVersion);   // the wallet being defined (fresh position)
        Wallet remainder(sec, "USER", "", 64, pImpl_->config.mlKemParameterSet, successorOtsVersion(source.ots_version));   // fresh remainder (relay race)

        Molecule mol(pImpl_->config.cellSlug.value_or(std::string{}));
        mol.sourceWallet = std::make_shared<Wallet>(source);
        mol.remainderWallet = std::make_shared<Wallet>(remainder);
        mol.initWalletCreation(source, newWallet);

        log("INFO", "Creating wallet for token: " + token);
        return submitMolecule(mol);
    });
}

std::future<std::unique_ptr<response::ResponseProposeMolecule>>
KnishIOClient::createMeta(const std::string& metaType, const std::string& metaId,
                          const std::vector<std::pair<std::string, std::string>>& meta) {
    return std::async(std::launch::async, [this, metaType, metaId, meta]() -> std::unique_ptr<response::ResponseProposeMolecule> {
        ensureAuthenticated();
        const std::string sec = pImpl_->secret.value();

        Wallet source = continuIdSourceWallet(getBundle(), pImpl_->config.mlKemParameterSet);   // sign at the live ContinuID position
        Wallet remainder(sec, "USER", "", 64, pImpl_->config.mlKemParameterSet, successorOtsVersion(source.ots_version));   // fresh remainder (relay race)

        Molecule mol(pImpl_->config.cellSlug.value_or(std::string{}));
        mol.sourceWallet = std::make_shared<Wallet>(source);
        mol.remainderWallet = std::make_shared<Wallet>(remainder);
        mol.initMeta(source, meta, metaType, metaId);

        log("INFO", "Creating meta " + metaType + "/" + metaId);
        return submitMolecule(mol);
    });
}

std::future<std::unique_ptr<response::ResponseProposeMolecule>>
KnishIOClient::claimShadowWallet(const std::string& token, const std::string& batchId) {
    return std::async(std::launch::async, [this, token, batchId]() -> std::unique_ptr<response::ResponseProposeMolecule> {
        ensureAuthenticated();
        const std::string sec = pImpl_->secret.value();

        Wallet source = continuIdSourceWallet(getBundle(), pImpl_->config.mlKemParameterSet);   // sign at the live ContinuID position
        Wallet claimWallet(sec, token, "", 64, pImpl_->config.mlKemParameterSet, pImpl_->config.otsVersion);   // the shadow wallet being claimed
        claimWallet.batchId = batchId;         // -> walletBatchId meta (validator matches by it)
        Wallet remainder(sec, "USER", "", 64, pImpl_->config.mlKemParameterSet, successorOtsVersion(source.ots_version));   // fresh remainder

        Molecule mol(pImpl_->config.cellSlug.value_or(std::string{}));
        mol.sourceWallet = std::make_shared<Wallet>(source);
        mol.remainderWallet = std::make_shared<Wallet>(remainder);
        mol.initShadowWalletClaim(source, claimWallet);

        log("INFO", "Claiming shadow wallet token: " + token + " batch: " + batchId);
        return submitMolecule(mol);
    });
}

std::future<std::unique_ptr<response::ResponseProposeMolecule>>
KnishIOClient::transferToken(const std::string& bundleHash,
                            const std::string& token,
                            double amount,
                            const std::string& batchId,
                            const std::vector<std::string>& units) {
    return std::async(std::launch::async, [this, bundleHash, token, amount, batchId, units]() -> std::unique_ptr<response::ResponseProposeMolecule> {
        // JS transferToken: stackable units set the amount; units together with an amount are refused
        if (!units.empty() && amount > 0) {
            throw KnishIOException("Stackable tokens with unit IDs cannot have an amount!");
        }
        const long long amountLL = units.empty() ? static_cast<long long>(amount)
                                                 : static_cast<long long>(units.size());
        ensureAuthenticated();
        const std::string sec = pImpl_->secret.value();
        const std::string senderBundle = getBundle();

        // 1. SOURCE: the bundle's on-ledger token wallet. Its position + balance come from the
        //    validator's Balance query (createToken registered it at a random position; the
        //    V-isotope signer must sign at that registered position).
        TokenWalletInfo src = resolveTokenWallet(senderBundle, token);
        if (!src.found) {
            throw KnishIOException("No spendable wallet for token " + token);
        }
        long long srcBalance = 0;
        try { srcBalance = std::stoll(src.balance); } catch (const std::exception&) { srcBalance = 0; }
        if (srcBalance < amountLL) {
            throw KnishIOException("Insufficient balance for token " + token);
        }

        // re-derives the registered address from secret+token+position, at the version it was derived at
        Wallet source(sec, token, src.position, 64, pImpl_->config.mlKemParameterSet, bindOwnWalletOtsVersion(token, src.position, src.address));
        source.balance = src.balance;             // initValue debits the full balance (UTXO pattern)
        source.tokenUnits = src.tokenUnits;       // stackable units from the Balance response (forward-compat)
        source.batchId = src.batchId;             // JS: the Balance response's batchId

        // 2. RECIPIENT: a shadow wallet for the recipient bundle (we have no secret for it -> no
        //    position/address; identified by bundle + token + batchId). The validator's recipient
        //    path keys off metaId(=bundle) + batchId; the empty address/position are ignored on the
        //    shadow branch, and a fresh recipient REQUIRES the batchId. As JS: the caller's batch id,
        //    else a fresh one when the source has a batch id (Wallet.initBatchId).
        const std::string recipientBatchId =
            !batchId.empty() ? batchId : (source.batchId.empty() ? std::string() : generateSecret(64));
        Wallet recipient = Wallet::createShadow(bundleHash, token, recipientBatchId, pImpl_->config.mlKemParameterSet);

        // 3. REMAINDER: a fresh same-token wallet (new position) holding (balance - amount); the
        //    validator registers it, advancing the sender's chain. It keeps the source's batch id
        //    (JS createRemainder; the batch-id rule requires remainder == source).
        Wallet remainder(sec, token, "", 64, pImpl_->config.mlKemParameterSet, successorOtsVersion(source.ots_version));
        remainder.batchId = source.batchId;

        // Stackable (NFT) transfer: partition the source's tokenUnits → source + recipient get the
        // SENT units, remainder gets the KEPT units. No-op for fungible (units empty). Must run
        // before initValue reads the wallets' units. (A live source carries units only once
        // tokenUnits response-parsing lands — follow-up; offline drivers set units directly.)
        if (!units.empty()) {
            source.splitUnits(units, remainder, &recipient);
        }

        // 4. Pure 3-V value molecule (NO ContinuID I-atom — the sender is non-genesis, having funded
        //    the token). initValue: V0 source -balance, V1 recipient +amount, V2 remainder +change.
        Molecule mol(pImpl_->config.cellSlug.value_or(std::string{}));
        mol.sourceWallet = std::make_shared<Wallet>(source);
        mol.remainderWallet = std::make_shared<Wallet>(remainder);
        mol.initValue(source, recipient, remainder, std::to_string(amountLL));

        log("INFO", "Transferring " + std::to_string(amountLL) + " " + token + " to " + bundleHash);
        return submitMolecule(mol);
    });
}

std::future<std::unique_ptr<response::ResponseProposeMolecule>>
KnishIOClient::transferTokens(const std::string& token,
                             const std::vector<TransferRecipient>& recipients) {
    return std::async(std::launch::async, [this, token, recipients]() -> std::unique_ptr<response::ResponseProposeMolecule> {
        ensureAuthenticated();
        const std::string sec = pImpl_->secret.value();
        const std::string senderBundle = getBundle();

        // Per-recipient amount: stackable -> unit count; fungible -> explicit amount (never both)
        std::vector<std::string> amounts;
        amounts.reserve(recipients.size());
        long long total = 0;
        for (const auto& r : recipients) {
            long long amt;
            if (!r.units.empty()) {
                if (r.amount > 0) {
                    throw KnishIOException("TransferRecipient accepts either units (stackable) or amount (fungible), not both");
                }
                amt = static_cast<long long>(r.units.size());
            } else {
                amt = static_cast<long long>(r.amount);
            }
            amounts.push_back(std::to_string(amt));
            total += amt;
        }

        // 1. SOURCE: the bundle's on-ledger token wallet (position + balance + units from Balance)
        TokenWalletInfo src = resolveTokenWallet(senderBundle, token);
        if (!src.found) {
            throw KnishIOException("No spendable wallet for token " + token);
        }
        long long srcBalance = 0;
        try { srcBalance = std::stoll(src.balance); } catch (const std::exception&) { srcBalance = 0; }
        if (srcBalance < total) {
            throw KnishIOException("Insufficient balance for token " + token);
        }
        Wallet source(sec, token, src.position, 64, pImpl_->config.mlKemParameterSet, bindOwnWalletOtsVersion(token, src.position, src.address));   // re-derives the registered address
        source.balance = src.balance;             // initValues debits the full balance (UTXO)
        source.tokenUnits = src.tokenUnits;
        source.batchId = src.batchId;

        // 2. RECIPIENTS: a shadow wallet per destination (bundle + token + batchId; empty pos/addr).
        //    As JS: the caller's batch id, else a fresh one per recipient when the source has one.
        std::vector<Wallet> recipientWallets;
        recipientWallets.reserve(recipients.size());
        for (const auto& r : recipients) {
            const std::string recipientBatchId =
                !r.batchId.empty() ? r.batchId : (source.batchId.empty() ? std::string() : generateSecret(64));
            recipientWallets.push_back(Wallet::createShadow(r.bundleHash, token, recipientBatchId, pImpl_->config.mlKemParameterSet));
        }

        // 3. REMAINDER: a fresh same-token wallet (new position) holding (balance - total); it keeps
        //    the source's batch id (JS createRemainder)
        Wallet remainder(sec, token, "", 64, pImpl_->config.mlKemParameterSet, successorOtsVersion(source.ots_version));
        remainder.batchId = source.batchId;

        // 4. Stackable (NFT): partition the source's units → source keeps the SENT union, each
        //    recipient its subset, remainder the KEPT. No-op for fungible. Must run before initValues.
        std::vector<std::vector<std::string>> unitLists;
        unitLists.reserve(recipients.size());
        bool anyUnits = false;
        for (const auto& r : recipients) {
            unitLists.push_back(r.units);
            if (!r.units.empty()) { anyUnits = true; }
        }
        if (anyUnits) {
            source.splitUnitsMulti(unitLists, recipientWallets, remainder);
        }

        // 5. Pure (N+2)-V value molecule (NO ContinuID I-atom — the sender is non-genesis).
        Molecule mol(pImpl_->config.cellSlug.value_or(std::string{}));
        mol.sourceWallet = std::make_shared<Wallet>(source);
        mol.remainderWallet = std::make_shared<Wallet>(remainder);
        mol.initValues(source, recipientWallets, amounts, remainder);

        log("INFO", "Transferring " + token + " to " + std::to_string(recipients.size()) + " recipients");
        return submitMolecule(mol);
    });
}

std::future<std::unique_ptr<response::ResponseProposeMolecule>>
KnishIOClient::burnToken(const std::string& token, double amount, const std::vector<std::string>& units) {
    return std::async(std::launch::async, [this, token, amount, units]() -> std::unique_ptr<response::ResponseProposeMolecule> {
        // JS burnTokens: stackable units set the amount; units together with an amount are refused
        if (!units.empty() && amount > 0) {
            throw KnishIOException("Stackable tokens with unit IDs cannot have an amount!");
        }
        const long long amountLL = units.empty() ? static_cast<long long>(amount)
                                                 : static_cast<long long>(units.size());
        ensureAuthenticated();
        const std::string sec = pImpl_->secret.value();
        const std::string senderBundle = getBundle();

        // SOURCE: the bundle's on-ledger token wallet (registered at its create position; the
        // V-isotope signer must sign there). Resolved live via the Balance query.
        TokenWalletInfo src = resolveTokenWallet(senderBundle, token);
        if (!src.found) {
            throw KnishIOException("No spendable wallet for token " + token);
        }
        long long srcBalance = 0;
        try { srcBalance = std::stoll(src.balance); } catch (const std::exception&) { srcBalance = 0; }
        if (srcBalance < amountLL) {
            throw KnishIOException("Insufficient balance for token " + token);
        }

        // re-derives the registered address from secret+token+position, at the version it was derived at
        Wallet source(sec, token, src.position, 64, pImpl_->config.mlKemParameterSet, bindOwnWalletOtsVersion(token, src.position, src.address));
        source.balance = src.balance;             // initValue debits the full balance (UTXO pattern)
        source.tokenUnits = src.tokenUnits;       // stackable units from the Balance response (forward-compat)

        // BURN TARGET: the all-zeros bundle = token destruction. No secret -> no position/address;
        // NO batchId (a batchId would make it a claimable shadow). The validator credits the burn
        // amount to this unspendable bundle, satisfying conservation while destroying the tokens.
        Wallet burnWallet = Wallet::createShadow("0000000000000000000000000000000000000000000000000000000000000000",
                                                 token, "", pImpl_->config.mlKemParameterSet, source.ots_version);

        // REMAINDER: a fresh same-token wallet holding (balance - amount).
        Wallet remainder(sec, token, "", 64, pImpl_->config.mlKemParameterSet, successorOtsVersion(source.ots_version));

        // Stackable (NFT) burn: partition the source's tokenUnits → source keeps the BURNED units,
        // remainder keeps the rest (no recipient — the units are destroyed). No-op for fungible.
        if (!units.empty()) {
            source.splitUnits(units, remainder, nullptr);
        }

        // Pure 3-V value molecule (NO ContinuID I-atom). initValue: V0 source -balance,
        // V1 burn target +amount (metaType walletBundle, metaId all-zeros), V2 remainder +change.
        Molecule mol(pImpl_->config.cellSlug.value_or(std::string{}));
        mol.sourceWallet = std::make_shared<Wallet>(source);
        mol.remainderWallet = std::make_shared<Wallet>(remainder);
        mol.initValue(source, burnWallet, remainder, std::to_string(amountLL));

        log("INFO", "Burning " + std::to_string(amountLL) + " " + token);
        return submitMolecule(mol);
    });
}

std::future<std::unique_ptr<response::ResponseProposeMolecule>>
KnishIOClient::depositBufferToken(const std::string& token, double amount,
                                 const std::vector<std::pair<std::string, std::string>>& tradeRates) {
    return std::async(std::launch::async, [this, token, amount, tradeRates]() -> std::unique_ptr<response::ResponseProposeMolecule> {
        ensureAuthenticated();
        const std::string sec = pImpl_->secret.value();
        const std::string senderBundle = getBundle();

        // SOURCE: the bundle's on-ledger token wallet (registered create position; the V-isotope signer
        // must sign there). Resolved live via the Balance query.
        TokenWalletInfo src = resolveTokenWallet(senderBundle, token);
        if (!src.found) {
            throw KnishIOException("No spendable wallet for token " + token);
        }
        const long long amountLL = static_cast<long long>(amount);
        long long srcBalance = 0;
        try { srcBalance = std::stoll(src.balance); } catch (const std::exception&) { srcBalance = 0; }
        if (srcBalance < amountLL) {
            throw KnishIOException("Insufficient balance for token " + token);
        }

        Wallet source(sec, token, src.position, 64, pImpl_->config.mlKemParameterSet, bindOwnWalletOtsVersion(token, src.position, src.address));   // re-derives the registered address
        source.balance = src.balance;             // initDepositBuffer debits the full balance (UTXO)

        // BUFFER: a FRESH same-token wallet that receives the deposited amount (B-isotope).
        Wallet buffer(sec, token, "", 64, pImpl_->config.mlKemParameterSet, successorOtsVersion(source.ots_version));

        // REMAINDER: a FRESH same-token wallet holding (balance - amount).
        Wallet remainder(sec, token, "", 64, pImpl_->config.mlKemParameterSet, successorOtsVersion(source.ots_version));

        // V-B-V buffer-deposit molecule (NO ContinuID I-atom).
        Molecule mol(pImpl_->config.cellSlug.value_or(std::string{}));
        mol.sourceWallet = std::make_shared<Wallet>(source);
        mol.remainderWallet = std::make_shared<Wallet>(remainder);
        mol.initDepositBuffer(source, buffer, remainder, std::to_string(amountLL), tradeRates);

        log("INFO", "Depositing " + std::to_string(amountLL) + " " + token + " into buffer");
        return submitMolecule(mol);
    });
}

std::future<std::unique_ptr<response::ResponseProposeMolecule>>
KnishIOClient::withdrawBufferToken(const std::string& token, double amount, const KnishIO::Wallet* sourceWallet) {
    std::shared_ptr<Wallet> given = sourceWallet != nullptr ? std::make_shared<Wallet>(*sourceWallet) : nullptr;
    return std::async(std::launch::async, [this, token, amount, given]() -> std::unique_ptr<response::ResponseProposeMolecule> {
        ensureAuthenticated();
        const std::string sec = pImpl_->secret.value();
        const std::string senderBundle = getBundle();
        const int mlKem = pImpl_->config.mlKemParameterSet;

        // SOURCE S: the caller's buffer wallet, or the bundle's buffer row from Balance(type: "buffer").
        // A regular row is never a buffer source (validator 0.6.1 rejects a B debit from it).
        std::shared_ptr<Wallet> source = given;
        if (source == nullptr) {
            TokenWalletInfo src = resolveTokenWallet(senderBundle, token, true);
            if (!src.found) {
                throw KnishIOException("No spendable buffer wallet for token " + token);
            }
            source = std::make_shared<Wallet>(sec, token, src.position, 64, mlKem,
                                              bindOwnWalletOtsVersion(token, src.position, src.address));
            source->balance = src.balance;
            source->batchId = src.batchId;
            source->tokenUnits = src.tokenUnits;
        }
        const long long amountLL = static_cast<long long>(amount);
        long long srcBalance = 0;
        try { srcBalance = std::stoll(source->balance); } catch (const std::exception&) { srcBalance = 0; }
        if (srcBalance < amountLL) {
            throw KnishIOException("Insufficient buffer balance for token " + token);
        }

        // A wallet this secret does not derive would be signed for in vain.
        if (given != nullptr && Wallet::detectOtsVersion(sec, source->token, source->position, source->address,
                                                         source->ots_version) != source->ots_version) {
            throw WalletException("KnishIO: the buffer wallet " + source->address + " is not derived from this secret");
        }

        // RECIPIENT: the caller's OWN bundle (JS: recipients = { getBundle(): amount }), addressless; a
        // fresh batch id only when S has one.
        Wallet recipient = Wallet::createShadow(senderBundle, token,
                                                source->batchId.empty() ? std::string() : generateSecret(64), mlKem);

        // REMAINDER: a FRESH position (S.createRemainder): value credited at S's consumed signing
        // position would be stranded, and validator 0.6.1 rejects it.
        Wallet remainder(sec, token, "", 64, mlKem, successorOtsVersion(source->ots_version));
        remainder.batchId = source->batchId;

        Molecule mol(pImpl_->config.cellSlug.value_or(std::string{}));
        mol.sourceWallet = source;
        mol.remainderWallet = std::make_shared<Wallet>(remainder);
        mol.initWithdrawBuffer(*source, {recipient}, {std::to_string(amountLL)}, remainder);

        log("INFO", "Withdrawing " + std::to_string(amountLL) + " " + token + " from buffer");
        return submitMolecule(mol);
    });
}

std::future<std::unique_ptr<response::ResponseProposeMolecule>>
KnishIOClient::replenishToken(const std::string& token, double amount, const std::vector<std::string>& units) {
    return std::async(std::launch::async, [this, token, amount, units]() -> std::unique_ptr<response::ResponseProposeMolecule> {
        ensureAuthenticated();
        const std::string sec = pImpl_->secret.value();
        const int mlKem = pImpl_->config.mlKemParameterSet;

        const long long amountLL = static_cast<long long>(amount);
        if (units.empty() && amountLL <= 0) {
            throw KnishIOException("Amount to replenish must be positive");
        }
        if (!units.empty() && amountLL != 0 && amountLL != static_cast<long long>(units.size())) {
            throw KnishIOException("Replenish amount must be omitted or equal the unit count");
        }

        // Signed like createToken: the USER wallet at the live ContinuID pointer, a fresh USER remainder.
        const std::string bundle = getBundle();
        Wallet source = continuIdSourceWallet(bundle, mlKem);
        Wallet remainder(sec, "USER", "", 64, mlKem, successorOtsVersion(source.ots_version));

        // CREDITED: the identity's existing wallet for the token, or a new one.
        TokenWalletInfo existing = resolveTokenWallet(bundle, token);
        Wallet credited(sec, token, existing.found ? existing.position : std::string(), 64, mlKem,
                        existing.found ? bindOwnWalletOtsVersion(token, existing.position, existing.address)
                                       : pImpl_->config.otsVersion);
        if (existing.found) {
            credited.address = existing.address;
            credited.batchId = existing.batchId;
        }

        std::vector<KnishIO::TokenUnit> newUnits;
        newUnits.reserve(units.size());
        for (const auto& id : units) {
            newUnits.push_back(KnishIO::TokenUnit{id, id, {}});
        }

        Molecule mol(pImpl_->config.cellSlug.value_or(std::string{}));
        mol.sourceWallet = std::make_shared<Wallet>(source);
        mol.remainderWallet = std::make_shared<Wallet>(remainder);
        mol.initTokenReplenish(source, credited, std::to_string(amountLL), newUnits);

        log("INFO", "Replenishing token " + token);
        return submitMolecule(mol);
    });
}

std::future<std::unique_ptr<response::ResponseProposeMolecule>>
KnishIOClient::fuseToken(const std::string& bundleHash, const std::string& tokenSlug,
                         const std::string& newTokenUnitId, const std::vector<std::string>& fusedTokenUnitIds) {
    return std::async(std::launch::async, [this, bundleHash, tokenSlug, newTokenUnitId, fusedTokenUnitIds]() -> std::unique_ptr<response::ResponseProposeMolecule> {
        ensureAuthenticated();
        const std::string sec = pImpl_->secret.value();
        const std::string senderBundle = getBundle();
        const int mlKem = pImpl_->config.mlKemParameterSet;

        // SOURCE S: the bundle's wallet for the stackable token (position, balance, units, batch id).
        TokenWalletInfo src = resolveTokenWallet(senderBundle, tokenSlug);
        if (!src.found) {
            throw KnishIOException("No spendable wallet for token " + tokenSlug);
        }
        Wallet source(sec, tokenSlug, src.position, 64, mlKem, bindOwnWalletOtsVersion(tokenSlug, src.position, src.address));
        source.balance = src.balance;
        source.batchId = src.batchId;
        source.tokenUnits = src.tokenUnits;

        // RECIPIENT of the new unit: a fresh own wallet, or the addressless wallet of another bundle.
        Wallet recipient = bundleHash == senderBundle
            ? Wallet(sec, tokenSlug, "", 64, mlKem, pImpl_->config.otsVersion)
            : Wallet::createShadow(bundleHash, tokenSlug, "", mlKem, pImpl_->config.otsVersion);
        Wallet remainder(sec, tokenSlug, "", 64, mlKem, successorOtsVersion(source.ots_version));

        Molecule mol(pImpl_->config.cellSlug.value_or(std::string{}));
        mol.sourceWallet = std::make_shared<Wallet>(source);
        mol.remainderWallet = std::make_shared<Wallet>(remainder);
        mol.initTokenFusion(source, recipient, remainder, fusedTokenUnitIds, newTokenUnitId);

        log("INFO", "Fusing " + std::to_string(fusedTokenUnitIds.size()) + " " + tokenSlug + " units into " + newTokenUnitId);
        return submitMolecule(mol);
    });
}

// Authentication

// The USER remainder takes a random position (Wallet default) and becomes the new ContinuID head; the
// I atom carries previousPosition = source.position. U-isotope ProposeMolecule is PUBLIC (no prior
// token); the validator extracts the pubkey from the U-atom + issues a bundle-scoped JWT, which is
// bound here (with `source` as the transport's decrypting wallet) on acceptance.
std::unique_ptr<response::ResponseRequestAuthorization>
KnishIOClient::authorizeFrom(const Wallet& source, const std::string& cell, bool encrypt) {
    if (!hasSecret()) {
        throw KnishIOException("No secret available for authentication");
    }
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access) — guarded by hasSecret()
    Wallet remainder(pImpl_->secret.value(), "USER", "", 64, pImpl_->config.mlKemParameterSet,
                     successorOtsVersion(source.ots_version));
    Molecule mol(cell);
    mol.sourceWallet = std::make_shared<Wallet>(source);
    mol.remainderWallet = std::make_shared<Wallet>(remainder);
    mol.initAuthorization(source, encrypt);

    const Proposal proposal = pImpl_->propose(mol, [&] {
        log("INFO", "Requesting authorization token (molecular hash: " + mol.molecularHash + ")");
    });
    // The issued JWT also passes through buffers that are not wiped, by design: the transport's reply
    // body, nlohmann's parse buffers, and the copy in the response returned to the caller. Only the
    // client's and the transport's stored copies are wiped (~Impl, setAuthToken). Wiping the rest
    // would need a zeroing allocator across the JSON types.
    auto result = proposalResponse<response::ResponseRequestAuthorization>(proposal);
    if (proposal.verdict != Verdict::Accepted) {
        log("WARN", proposal.error);
        return result;
    }

    // PQ-transport Phase E: plumb the validator's advertised ML-KEM pubkey (payload "key") + the auth
    // source wallet (its walletPubkey is what the validator encrypts CipherHash responses to) into the
    // transport, then set the session encryption flag to match the requested mode. This runs before
    // the token is bound: with a pinned fingerprint, a mismatched or absent key throws here and the
    // refused sign-in leaves neither its key nor its token behind.
    pImpl_->httpClient->setCipherContext(std::make_shared<Wallet>(source), result->getPublicKey());
    std::string jwt = result->getAuthToken();
    if (jwt.empty()) {
        result->setError("The authorization was accepted without a token");
        return result;
    }
    pImpl_->dropSession();
    pImpl_->authToken = jwt;
    pImpl_->httpClient->setAuthToken(jwt);
    sodium_memzero(jwt.data(), jwt.size());
    pImpl_->httpClient->setEncryption(encrypt);
    return result;
}

std::future<std::unique_ptr<response::ResponseRequestAuthorization>>
KnishIOClient::requestAuthToken(const std::optional<std::string>& secret,
                               const std::optional<std::string>& cellSlug,
                               bool encrypt) {
    return std::async(std::launch::async, [this, secret, cellSlug, encrypt]() -> std::unique_ptr<response::ResponseRequestAuthorization> {
        // Use provided secret or client secret
        if (secret.has_value()) {
            setSecret(secret.value());
        } else if (!hasSecret()) {
            throw KnishIOException("No secret available for authentication");
        }
        const std::string sec = pImpl_->secret.value();
        const int mlKem = pImpl_->config.mlKemParameterSet;
        const std::string cell = cellSlug.value_or(pImpl_->config.cellSlug.value_or(std::string{}));

        // Genesis, or the one fallback: sign from a fresh AUTH wallet at a random position. The
        // validator issues an unproven token for a bundle that already has a ContinuID pointer.
        auto authorizeFromFreshAuthWallet = [&](const std::string& why) {
            auto result = authorizeFrom(Wallet(sec, "AUTH", "", 64, mlKem, pImpl_->config.otsVersion), cell, encrypt);
            if (result->isAuthorized()) {
                log("INFO", "Authorization token issued from a fresh AUTH wallet (" + why + ")");
            }
            return result;
        };

        // A returning user signs from the ContinuID pointer: the USER wallet the validator
        // registered at the bundle's ContinuID position. Validator 0.5.0 marks the token proven only
        // when atoms[0] sits at that position with that wallet's address (i_isotope.rs
        // auth_bundle_proven). The token filter matters: without it the validator falls back to the
        // newest wallet of ANY token when the bundle has no ContinuID meta. ContinuId is PUBLIC and
        // bypasses the encrypted transport, so this works on a fresh, unauthenticated client.
        std::optional<Wallet> pointer;
        try {
            pointer = continuIdHeadWallet(getBundle(), mlKem);
        } catch (const KnishIOException& e) {
            // A pointer that cannot be read is returned as the authorization error, not guessed around.
            auto failed = std::make_unique<response::ResponseRequestAuthorization>();
            failed->setError(e.what());
            return failed;
        }
        if (!pointer.has_value()) {
            return authorizeFromFreshAuthWallet("genesis: no USER ContinuID pointer");
        }
        // The pointer's key is spent by a molecule the ledger rejected without moving the pointer: the
        // fallback below is all that is left.
        const auto earlier = SigningRecord::instance().at(getBundle(), pointer->position);
        if (earlier.has_value() && earlier->verdict == Verdict::Rejected) {
            return authorizeFromFreshAuthWallet("the molecule signed at the ContinuID pointer was rejected");
        }

        auto login = authorizeFrom(pointer.value(), cell, encrypt);
        if (login->isAuthorized()) {
            log("INFO", "Authorization token issued from the ContinuID pointer (USER wallet at position "
                + pointer->position + ")");
        }
        // Only a validator rejection falls back; an unknown outcome or a failure is returned as it
        // is. The fallback runs ONCE (testnet allows 3 auths/min/IP, so one login sends at most two
        // authorization molecules) and its outcome, rejection included, is returned unchanged.
        const nlohmann::json reply = login->getData();
        const auto* verdict = reply.is_object() && reply.contains("ProposeMolecule") ? &reply["ProposeMolecule"] : nullptr;
        if (login->isOutcomeUnknown() || verdict == nullptr || stringField(*verdict, "status") != "rejected") {
            return login;
        }
        log("WARN", "Falling back once to a fresh AUTH wallet");
        return authorizeFromFreshAuthWallet("fallback after the pointer-signed login was rejected");
    });
}

bool KnishIOClient::isAuthenticated() const noexcept {
    return pImpl_->authToken.has_value() && !pImpl_->authToken->empty();
}

void KnishIOClient::switchEncryption(bool encrypt) {
    // PQ-transport Phase E: toggle the encrypted transport on the active session. The cipher
    // context (the auth source wallet + validator pubkey) was plumbed during requestAuthToken.
    pImpl_->httpClient->setEncryption(encrypt);
}

// Utility methods
std::string KnishIOClient::generateSecret(size_t length) {
    if (length == 0 || length % 2 != 0) {
        throw KnishIOException("Secret length must be positive and even");
    }
    
    // Generate random bytes
    size_t byteLength = length / 2;
    std::vector<unsigned char> randomBytes(byteLength);
    randombytes_buf(randomBytes.data(), byteLength);
    
    // Convert to hexadecimal string
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (unsigned char byte : randomBytes) {
        oss << std::setw(2) << static_cast<int>(byte);
    }
    
    return oss.str();
}

std::string KnishIOClient::generateSecret(const std::string& seed, size_t length) {
    if (seed.empty()) {
        throw KnishIOException("Seed cannot be empty for deterministic generation");
    }
    
    if (length == 0 || length % 2 != 0) {
        throw KnishIOException("Secret length must be positive and even");
    }
    
    // Generate deterministic secret using SHAKE256 with seed (matches JS/Python exactly).
    // `length` hex chars = length*4 bits, uniformly (e.g. 128 -> 512 bits -> 64 bytes -> 128 hex),
    // matching JS/Python generateSecret(seed, 128) used to derive the 64-byte ML-KEM seed.
    size_t bits = length * 4;
    return shake256Hex(seed, bits);
}

std::string KnishIOClient::generateBatchId(const std::string& molecularHash, long long index) {
    // JS crypto.js generateBatchId: generateBundleHash(String(molecularHash) + String(index))
    return shake256Hex(molecularHash + std::to_string(index), 256);
}

std::string KnishIOClient::getVersion() noexcept {
    return SDK_VERSION;
}

// Internal helper methods
std::string KnishIOClient::getRandomUri() const {
    if (pImpl_->config.uris.empty()) {
        throw KnishIOException("No URIs available");
    }
    
    if (pImpl_->config.uris.size() == 1) {
        return pImpl_->config.uris[0];
    }
    
    // Select random URI for load balancing
    std::uniform_int_distribution<size_t> dist(0, pImpl_->config.uris.size() - 1);
    return pImpl_->config.uris[dist(pImpl_->rng)];
}

void KnishIOClient::log(const std::string& level, const std::string& message) const {
    if (!pImpl_->config.logging) {
        return;
    }
    
    auto now = std::chrono::system_clock::now();
    auto time_t = std::chrono::system_clock::to_time_t(now);
    
    std::cout << "[" << std::put_time(std::localtime(&time_t), "%Y-%m-%d %H:%M:%S") 
              << "] [" << level << "] " << message << '\n';
}

void KnishIOClient::ensureAuthenticated() const {
    if (!isAuthenticated()) {
        throw KnishIOException("Authentication required for this operation");
    }
}

void KnishIOClient::validateConfig() const {
    if (pImpl_->config.uris.empty()) {
        throw KnishIOException("At least one URI must be configured");
    }
    
    // Validate URIs format
    for (const auto& uri : pImpl_->config.uris) {
        if (uri.empty() || (uri.find("http://") != 0 && uri.find("https://") != 0)) {
            throw KnishIOException("Invalid URI format: " + uri);
        }
    }
    
    if (pImpl_->config.timeout.count() <= 0) {
        throw KnishIOException("Timeout must be positive");
    }
    
    if (pImpl_->config.maxRetries < 0) {
        throw KnishIOException("Max retries cannot be negative");
    }

    (void)Wallet::checkedOtsVersion(pImpl_->config.otsVersion);
}

} // namespace knishio