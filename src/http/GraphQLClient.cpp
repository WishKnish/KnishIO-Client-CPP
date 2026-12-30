#include "http/GraphQLClient.h"
#include "exception/KnishIOException.h"
#include "third_party/nlohmann/json.hpp"
#include "Wallet.h"
#include "utility.h"
#include <sstream>
#include <thread>
#include <mutex>
#include <atomic>
#include <cstring>
#include <regex>
#include <algorithm>
#include <cctype>
#include <sodium.h>
#include <openssl/evp.h>

namespace knishio {
namespace http {

namespace {

// PQ-transport (Phase E): the canonical ML-KEM CipherHash transport query (matches the validator
// + the other SDKs).
const char* const CIPHER_HASH_QUERY =
    "query ( $Hash: String! ) { CipherHash ( Hash: $Hash ) { hash } }";

// Light parse of a GraphQL query → (operation_type, root_field_name), for the CipherHash bypass.
std::pair<std::string, std::string> parseOperation(const std::string& query) {
    std::string type = "query";
    std::smatch m;
    std::regex opRe(R"(\b(query|mutation|subscription)\b)", std::regex::icase);
    if (std::regex_search(query, m, opRe)) {
        type = m[1].str();
        std::transform(type.begin(), type.end(), type.begin(),
                       [](unsigned char c) { return static_cast<char>(::tolower(c)); });
    }
    std::string name;
    auto brace = query.find('{');
    if (brace != std::string::npos) {
        std::string rest = query.substr(brace + 1);
        std::smatch nm;
        std::regex idRe(R"([A-Za-z_][A-Za-z0-9_]*)");
        if (std::regex_search(rest, nm, idRe)) {
            name = nm[0].str();
        }
    }
    return {type, name};
}

// Whether a GraphQL document contains a mutation: the word at the top level, outside comments,
// strings, arguments and selections. An operation that is only named "mutation" counts too, which
// costs a query its retries and nothing else.
bool containsMutation(const std::string& document) {
    int depth = 0;
    for (size_t i = 0; i < document.size();) {
        const char c = document[i];
        if (c == '#') {
            i = document.find_first_of("\r\n", i);
            if (i == std::string::npos) return false;
        } else if (c == '"') {
            const std::string quote = document.compare(i, 3, "\"\"\"") == 0 ? "\"\"\"" : "\"";
            i += quote.size();
            while (i < document.size() && document.compare(i, quote.size(), quote) != 0) {
                i += document[i] == '\\' ? 2 : 1;
            }
            i += quote.size();
        } else if (std::isalpha(static_cast<unsigned char>(c)) != 0 || c == '_') {
            const size_t start = i;
            while (i < document.size()
                   && (std::isalnum(static_cast<unsigned char>(document[i])) != 0 || document[i] == '_')) {
                ++i;
            }
            if (depth == 0 && document.compare(start, i - start, "mutation") == 0) return true;
        } else {
            if (c == '{' || c == '(' || c == '[') ++depth;
            if (c == '}' || c == ')' || c == ']') --depth;
            ++i;
        }
    }
    return false;
}

#if LIBCURL_VERSION_NUM >= 0x075000
// libcurl calls this on a ready connection, just before it sends a request. The first call marks
// the request as sent; a second one would be a resend and is refused.
int allowOneRequest(void* sent, char*, char*, int, int) {
    bool& flag = *static_cast<bool*>(sent);
    if (flag) return CURL_PREREQFUNC_ABORT;
    flag = true;
    return CURL_PREREQFUNC_OK;
}
#endif

// Whether an outgoing request should be wrapped in CipherHash. Bypass (plaintext): __schema/
// ContinuId queries, the AccessToken mutation, and the U-isotope ProposeMolecule (auth bootstrap —
// the key exchange itself can't be encrypted). Mirrors the validator/other-SDK bypass set.
bool shouldEncryptRequest(const GraphQLClient::Request& request) {
    auto op = parseOperation(request.query);
    const std::string& type = op.first;
    const std::string& name = op.second;
    if (type == "query" && (name == "__schema" || name == "ContinuId")) return false;
    if (type == "mutation" && name == "AccessToken") return false;
    if (type == "mutation" && name == "ProposeMolecule" && request.variables.has_value()) {
        const auto& v = request.variables.value();
        if (v.contains("molecule") && v["molecule"].contains("atoms")
            && v["molecule"]["atoms"].is_array() && !v["molecule"]["atoms"].empty()) {
            const auto& a0 = v["molecule"]["atoms"][0];
            if (a0.contains("isotope") && a0["isotope"].is_string()
                && a0["isotope"].get<std::string>() == "U") {
                return false;
            }
        }
    }
    return true;
}

// The validator's kem_fingerprint rule: lowercase hex SHA-256 of the raw ML-KEM key bytes. The
// key must be canonical standard base64 (fromBase64 is lenient, so a decode that does not
// re-encode to the same string is refused); an invalid encoding yields "" and never matches.
std::string kemFingerprint(const std::string& keyBase64) {
    const std::vector<uint8_t> raw = fromBase64(keyBase64);
    if (raw.empty() || toBase64(raw) != keyBase64) {
        return {};
    }
    std::vector<unsigned char> digest(EVP_MAX_MD_SIZE);
    unsigned int digestLen = 0;
    if (EVP_Digest(raw.data(), raw.size(), digest.data(), &digestLen, EVP_sha256(), nullptr) != 1) {
        return {};
    }
    digest.resize(digestLen);
    return toHexString(digest);
}

} // anonymous namespace

// Implementation class
class GraphQLClient::Impl {
public:
    std::string uri;
    long timeout;
    RetryConfig retryConfig;
    std::optional<std::string> authToken;
    std::unordered_map<std::string, std::string> customHeaders;
    bool verbose = false;
    bool verifySSL = true;  /* false allows self-signed dev validators */

    // PQ-transport (Phase E): ML-KEM CipherHash encrypted transport state.
    bool cipherEnabled = false;
    std::optional<std::string> serverPubKey;        // validator's advertised ML-KEM pubkey (base64)
    std::shared_ptr<KnishIO::Wallet> cipherWallet;  // the auth source wallet that decrypts responses
    std::optional<std::string> validatorKeyFingerprint;  // pinned SHA-256 of the validator's key (lowercase hex)

    // Statistics
    mutable std::mutex statsMutex;
    std::atomic<size_t> totalRequests{0};
    std::atomic<size_t> failedRequests{0};
    std::atomic<size_t> retryCount{0};
    std::atomic<bool> lastRequestSucceeded{false};
    
    // CURL handle pool for thread safety
    mutable std::mutex curlMutex;
    std::vector<CURL*> curlHandles;
    
    Impl(const std::string& uri, long timeout, int maxRetries)
        : uri(uri), timeout(timeout) {
        retryConfig.maxRetries = maxRetries;
    }
    
    ~Impl() {
        // Clean up CURL handles
        std::lock_guard<std::mutex> lock(curlMutex);
        for (CURL* handle : curlHandles) {
            curl_easy_cleanup(handle);
        }
        curlHandles.clear();
        if (authToken) {
            sodium_memzero(authToken->data(), authToken->size());
        }
    }
    
    CURL* getCurlHandle() {
        std::lock_guard<std::mutex> lock(curlMutex);
        if (!curlHandles.empty()) {
            CURL* handle = curlHandles.back();
            curlHandles.pop_back();
            curl_easy_reset(handle);
            return handle;
        }
        return curl_easy_init();
    }
    
    void returnCurlHandle(CURL* handle) {
        std::lock_guard<std::mutex> lock(curlMutex);
        curlHandles.push_back(handle);
    }
};

// Response methods
nlohmann::json GraphQLClient::Response::toJson() const {
    if (body.empty()) {
        return nlohmann::json();
    }
    
    try {
        return nlohmann::json::parse(body);
    } catch (const nlohmann::json::parse_error& e) {
        throw GraphQLException("Failed to parse JSON response: " + std::string(e.what()));
    }
}

// Request methods
std::string GraphQLClient::Request::toJsonString() const {
    nlohmann::json root;
    root["query"] = query;
    
    if (variables.has_value()) {
        root["variables"] = variables.value();
    }
    
    if (operationName.has_value()) {
        root["operationName"] = operationName.value();
    }
    
    return root.dump();
}

// Main class implementation
GraphQLClient::GraphQLClient(const std::string& uri, long timeout, int maxRetries)
    : pImpl_(std::make_unique<Impl>(uri, timeout, maxRetries)) {
    initializeCurl();
}

GraphQLClient::~GraphQLClient() {
    cleanupCurl();
}

// Move constructor
GraphQLClient::GraphQLClient(GraphQLClient&&) noexcept = default;

// Move assignment operator
GraphQLClient& GraphQLClient::operator=(GraphQLClient&&) noexcept = default;

void GraphQLClient::initializeCurl() {
    static std::once_flag initFlag;
    std::call_once(initFlag, []() {
        if (curl_global_init(CURL_GLOBAL_ALL) != 0) {
            throw KnishIOException("Failed to initialize libcurl");
        }
    });
}

void GraphQLClient::cleanupCurl() {
    // Note: curl_global_cleanup() should only be called once at program exit
    // We don't call it here as other instances might still be using curl
}

std::future<GraphQLClient::Response> GraphQLClient::query(
    const std::string& query,
    const std::optional<nlohmann::json>& variables) {
    
    return std::async(std::launch::async, [this, query, variables]() {
        Request request;
        request.query = query;
        request.variables = variables;
        return executeWithRetry(request, false);
    });
}

std::future<GraphQLClient::Response> GraphQLClient::mutate(
    const std::string& mutation,
    const std::optional<nlohmann::json>& variables) {
    
    return std::async(std::launch::async, [this, mutation, variables]() {
        Request request;
        request.query = mutation;
        request.variables = variables;
        return executeWithRetry(request, true);
    });
}

GraphQLClient::Dispatch GraphQLClient::dispatch(const std::string& mutation,
                                                const nlohmann::json& variables,
                                                const nlohmann::json& extensions) {
    Request request;
    request.query = mutation;
    request.variables = variables;
    const nlohmann::json body = {{"query", mutation}, {"variables", variables}, {"extensions", extensions}};

    Dispatch result;
    result.response.statusCode = 0;
    try {
        result.response = executeInternal(request, body.dump(), true, result.sent);
    } catch (const EncryptedTransportException& e) {
        if (!result.sent) {
            throw;
        }
        result.response.error = e.what();
    } catch (const std::exception& e) {
        result.response.error = e.what();
    }
    pImpl_->lastRequestSucceeded = result.response.isSuccess();
    if (!result.response.isSuccess()) {
        pImpl_->failedRequests++;
    }
    return result;
}

std::future<GraphQLClient::Response> GraphQLClient::execute(const Request& request) {
    return std::async(std::launch::async, [this, request]() {
        return executeWithRetry(request, containsMutation(request.query));
    });
}

// Retries queries only: after a lost reply a mutation may already have been executed.
GraphQLClient::Response GraphQLClient::executeWithRetry(const Request& request, bool mutation) {
    Response lastResponse;
    auto delay = pImpl_->retryConfig.initialDelay;
    const int maxRetries = mutation ? 0 : pImpl_->retryConfig.maxRetries;
    bool sent = false;
    
    for (int attempt = 0; attempt <= maxRetries; ++attempt) {
        if (attempt > 0) {
            // Wait before retry
            std::this_thread::sleep_for(delay);
            
            // Update delay for next retry (exponential backoff)
            delay = std::chrono::milliseconds(
                static_cast<long>(delay.count() * pImpl_->retryConfig.backoffMultiplier)
            );
            
            if (delay > pImpl_->retryConfig.maxDelay) {
                delay = pImpl_->retryConfig.maxDelay;
            }
            
            pImpl_->retryCount++;
        }
        
        try {
            lastResponse = executeInternal(request, request.toJsonString(), mutation, sent);
            
            if (lastResponse.isSuccess()) {
                pImpl_->lastRequestSucceeded = true;
                return lastResponse;
            }
            
            // Don't retry on redirects (never followed) or client errors (4xx)
            if (lastResponse.statusCode >= 300 && lastResponse.statusCode < 500) {
                pImpl_->failedRequests++;
                pImpl_->lastRequestSucceeded = false;
                return lastResponse;
            }
            
        } catch (const EncryptedTransportException&) {
            // Fail closed: the transport keys are missing, so the request never reached the
            // network and never will. Surface it now instead of burning the backoff budget.
            throw;
        } catch (const std::exception& e) {
            lastResponse.error = e.what();
            lastResponse.statusCode = 0;
        }
    }
    
    pImpl_->failedRequests++;
    pImpl_->lastRequestSucceeded = false;
    
    if (!lastResponse.error.has_value()) {
        lastResponse.error = "Request failed after " + 
                            std::to_string(maxRetries) + " retries";
    }
    
    return lastResponse;
}

// CURL callbacks
size_t GraphQLClient::writeCallback(char* ptr, size_t size, size_t nmemb, void* userdata) {
    std::string* response = static_cast<std::string*>(userdata);
    size_t totalSize = size * nmemb;
    response->append(ptr, totalSize);
    return totalSize;
}

size_t GraphQLClient::headerCallback(char* buffer, size_t size, size_t nitems, void* userdata) {
    auto* headers = static_cast<std::unordered_map<std::string, std::string>*>(userdata);
    size_t totalSize = size * nitems;
    
    std::string header(buffer, totalSize);
    size_t colonPos = header.find(':');
    
    if (colonPos != std::string::npos) {
        std::string name = header.substr(0, colonPos);
        std::string value = header.substr(colonPos + 1);
        
        // Trim whitespace
        value.erase(0, value.find_first_not_of(" \t\r\n"));
        value.erase(value.find_last_not_of(" \t\r\n") + 1);
        
        (*headers)[name] = value;
    }
    
    return totalSize;
}

curl_slist* GraphQLClient::setupRequestHeaders(CURL* curl, bool once) {
    struct curl_slist* headers = nullptr;
    
    // Add content type
    headers = curl_slist_append(headers, "Content-Type: application/json");
    headers = curl_slist_append(headers, "Accept: application/json");
    if (once) {
        headers = curl_slist_append(headers, "Expect:");   // never send Expect: 100-continue
    }
    
    // Add authorization token if present (the validator reads the X-Auth-Token header,
    // not Authorization: Bearer — matches the JS/TS/all-SDK convention).
    if (pImpl_->authToken.has_value()) {
        std::string authHeader = "X-Auth-Token: " + pImpl_->authToken.value();
        headers = curl_slist_append(headers, authHeader.c_str());
        sodium_memzero(authHeader.data(), authHeader.size());
    }
    
    // Add custom headers
    for (const auto& [name, value] : pImpl_->customHeaders) {
        std::string header = name;
        header += ": ";
        header += value;
        headers = curl_slist_append(headers, header.c_str());
    }
    
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    return headers;
}

GraphQLClient::Response GraphQLClient::executeInternal(const Request& request, const std::string& body,
                                                       bool once, bool& sent) {
    pImpl_->totalRequests++;
    
    CURL* curl = pImpl_->getCurlHandle();
    if (!curl) {
        throw GraphQLException("Failed to initialize CURL handle");
    }
    
    // Ensure curl handle is returned to pool
    auto curlCleanup = [this](CURL* handle) {
        pImpl_->returnCurlHandle(handle);
    };
    std::unique_ptr<CURL, decltype(curlCleanup)> curlGuard(curl, curlCleanup);
    
    Response response;
    std::string responseBody;
    std::unordered_map<std::string, std::string> responseHeaders;
    
    // Set URL
    curl_easy_setopt(curl, CURLOPT_URL, pImpl_->uri.c_str());
    
    // Set POST data — PQ-transport Phase E: wrap in the ML-KEM CipherHash envelope when encryption
    // is enabled and the operation isn't bypassed (the validator decrypts it). Encrypt the FULL
    // body string (the validator recovers it as a JSON string value → parses the inner request).
    // Decide the bypass FIRST, then demand the keys: a bypassed operation (`__schema`, `ContinuId`,
    // `AccessToken`, U-isotope `ProposeMolecule`) must still go out in plaintext or the auth
    // bootstrap would deadlock encrypting to a server pubkey it has not learned yet. Anything else
    // on an encryption-enabled client fails closed rather than silently downgrading to plaintext
    // (matches PHP Cipher.php / Kotlin HttpClient).
    bool encryptedRequest = false;
    std::string postData;
    if (pImpl_->cipherEnabled && shouldEncryptRequest(request)) {
        if (!pImpl_->cipherWallet) {
            throw EncryptedTransportException("Authorized wallet missing.");
        }
        // An empty advertised key counts as missing (parity with JS/TS `!serverPubkey`); it is
        // also the only way this branch is reachable through the public setCipherContext, which
        // always populates the optional.
        if (!pImpl_->serverPubKey.has_value() || pImpl_->serverPubKey->empty()) {
            throw EncryptedTransportException("Server public key missing.");
        }
        std::string envelope = pImpl_->cipherWallet->encryptStringML(body, pImpl_->serverPubKey.value());
        Request wrapped;
        wrapped.query = CIPHER_HASH_QUERY;
        wrapped.variables = nlohmann::json{{"Hash", envelope}};
        postData = wrapped.toJsonString();
        encryptedRequest = true;
    } else {
        postData = body;
    }
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, postData.c_str());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, postData.length());
    
    // Set callbacks
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, writeCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &responseBody);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, headerCallback);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &responseHeaders);
    
    // Set timeout
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, pImpl_->timeout);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, pImpl_->timeout / 3);
    
    // Set verbose mode
    curl_easy_setopt(curl, CURLOPT_VERBOSE, pImpl_->verbose ? 1L : 0L);
    
    if (once) {
        // libcurl resends a request by itself when a reused connection closes without a reply, when
        // an HTTP/2 stream is refused, and when `Expect: 100-continue` is answered with 417. A new
        // HTTP/1.1 connection without Expect (setupRequestHeaders) rules out all three, and keeps
        // an idle connection the validator has already closed from losing the request.
        curl_easy_setopt(curl, CURLOPT_FRESH_CONNECT, 1L);
        curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);
#if LIBCURL_VERSION_NUM >= 0x075000
        curl_easy_setopt(curl, CURLOPT_PREREQFUNCTION, allowOneRequest);
        curl_easy_setopt(curl, CURLOPT_PREREQDATA, &sent);
#endif
    } else {
        // Enable HTTP/2
        curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_2_0);
    }
    
    // Never follow a redirect: the token, the recovery secret and the answer that decides where the
    // client signs must not pass to another host.
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    
    // SSL/TLS options (verifySSL=false allows self-signed dev validators)
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, pImpl_->verifySSL ? 1L : 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, pImpl_->verifySSL ? 2L : 0L);
    
    // Set headers. The list lives until the request is done; the pooled handle then forgets it
    // and the list is freed (it leaked on every request before). Each header string is wiped
    // first: one of them carries the auth token.
    auto headersCleanup = [curl](curl_slist* list) {
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, nullptr);
        for (curl_slist* item = list; item != nullptr; item = item->next) {
            if (item->data != nullptr) {
                sodium_memzero(item->data, std::strlen(item->data));
            }
        }
        curl_slist_free_all(list);
    };
    std::unique_ptr<curl_slist, decltype(headersCleanup)> headers(setupRequestHeaders(curl, once), headersCleanup);
    
    // Perform request
    CURLcode res = curl_easy_perform(curl);
#if LIBCURL_VERSION_NUM < 0x075000
    // Without the callback only these errors prove that nothing was sent.
    sent = res != CURLE_COULDNT_RESOLVE_HOST && res != CURLE_COULDNT_RESOLVE_PROXY
        && res != CURLE_COULDNT_CONNECT && res != CURLE_URL_MALFORMAT && res != CURLE_UNSUPPORTED_PROTOCOL
        && res != CURLE_SSL_CONNECT_ERROR && res != CURLE_PEER_FAILED_VERIFICATION;
#endif
    
    if (res != CURLE_OK) {
        response.statusCode = 0;
        response.error = "CURL error: " + std::string(curl_easy_strerror(res));
        return response;
    }
    
    // Get HTTP status code
    long httpCode = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &httpCode);
    response.statusCode = static_cast<int>(httpCode);
    response.body = responseBody;
    response.headers = responseHeaders;

    // PQ-transport Phase E: a reply to a request this client wrapped in the CipherHash envelope is
    // accepted only as a decryptable envelope or as an errors-only reply (`data` absent, null or
    // `{}`, so the validator's `errors` stay visible). Anything else fails closed: a plaintext
    // `data` reply would let whoever sits between client and validator answer an encrypted request.
    // The validator never sends one (every success is re-encrypted; a failure is `data: null` plus
    // `errors`). Same rule as PHP Libraries/Cipher.php and the C SDK. The validator encrypts the
    // response OBJECT, so decryptMyMessageML returns the raw inner GraphQL response JSON, which
    // replaces the body for normal parsing. EncryptedTransportException, not GraphQLException:
    // executeWithRetry rethrows it at once instead of retrying.
    if (encryptedRequest && pImpl_->cipherWallet) {
        const nlohmann::json reply = nlohmann::json::parse(response.body, nullptr, false);
        if (reply.is_discarded()) {
            // A non-2xx non-JSON body is an HTTP error; the normal handling below reports it.
            if (response.statusCode >= 200 && response.statusCode < 300) {
                throw EncryptedTransportException("CipherHash: reply is not valid JSON");
            }
        } else if (reply.is_object() && reply.contains("data")) {
            const nlohmann::json& data = reply["data"];
            const bool enveloped = data.is_object() && data.contains("CipherHash")
                && data["CipherHash"].is_object() && data["CipherHash"].contains("hash")
                && data["CipherHash"]["hash"].is_string();
            if (enveloped) {
                std::string decrypted;
                try {
                    decrypted = pImpl_->cipherWallet->decryptMyMessageML(
                        data["CipherHash"]["hash"].get<std::string>());
                } catch (const std::exception&) {
                    throw EncryptedTransportException("CipherHash: reply could not be decrypted");
                }
                if (decrypted.empty()) {
                    throw EncryptedTransportException("CipherHash: reply could not be decrypted");
                }
                response.body = std::move(decrypted);
            } else if (!data.is_null() && !(data.is_object() && data.empty())) {
                throw EncryptedTransportException("CipherHash: plaintext reply to an encrypted request");
            }
        }
    }

    // Check for GraphQL errors in response
    try {
        nlohmann::json jsonResponse = response.toJson();
        if (jsonResponse.contains("errors") && jsonResponse["errors"].is_array()) {
            response.error = jsonResponse["errors"].dump();
        }
    } catch (const std::exception&) {
        // Ignore JSON parsing errors here - the body might not be JSON
    }
    
    return response;
}

void GraphQLClient::setAuthToken(const std::string& token) {
    if (pImpl_->authToken) {
        sodium_memzero(pImpl_->authToken->data(), pImpl_->authToken->size());
    }
    pImpl_->authToken = token;
}

void GraphQLClient::setEncryption(bool encrypt) {
    pImpl_->cipherEnabled = encrypt;
}

bool GraphQLClient::isEncrypted() const noexcept {
    return pImpl_->cipherEnabled;
}

void GraphQLClient::setCipherContext(std::shared_ptr<KnishIO::Wallet> wallet, const std::string& serverPubKey) {
    // Check before storing anything: a refused key (and the wallet paired with it) never lands.
    if (pImpl_->validatorKeyFingerprint.has_value()) {
        if (serverPubKey.empty()) {
            throw EncryptedTransportException("Validator sent no ML-KEM key; a fingerprint is pinned");
        }
        if (kemFingerprint(serverPubKey) != pImpl_->validatorKeyFingerprint.value()) {
            throw EncryptedTransportException("Validator ML-KEM key does not match the pinned fingerprint");
        }
    }
    pImpl_->cipherWallet = std::move(wallet);
    pImpl_->serverPubKey = serverPubKey;
}

void GraphQLClient::setValidatorKeyFingerprint(const std::optional<std::string>& fingerprint) {
    if (fingerprint.has_value()) {
        pImpl_->validatorKeyFingerprint = checkedValidatorKeyFingerprint(fingerprint.value());
    } else {
        pImpl_->validatorKeyFingerprint.reset();
    }
}

std::string GraphQLClient::checkedValidatorKeyFingerprint(const std::string& fingerprint) {
    if (fingerprint.size() != 64
        || !std::all_of(fingerprint.begin(), fingerprint.end(),
                        [](unsigned char c) { return std::isxdigit(c) != 0; })) {
        throw EncryptedTransportException("validatorKeyFingerprint must be 64 hex characters");
    }
    std::string lowered = fingerprint;
    std::transform(lowered.begin(), lowered.end(), lowered.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return lowered;
}

void GraphQLClient::clearAuthToken() {
    if (pImpl_->authToken.has_value()) {
        // Securely clear the token
        sodium_memzero(const_cast<char*>(pImpl_->authToken->data()), 
                      pImpl_->authToken->size());
        pImpl_->authToken.reset();
    }
}

void GraphQLClient::setHeader(const std::string& name, const std::string& value) {
    pImpl_->customHeaders[name] = value;
}

void GraphQLClient::removeHeader(const std::string& name) {
    pImpl_->customHeaders.erase(name);
}

std::string GraphQLClient::getUri() const {
    return pImpl_->uri;
}

void GraphQLClient::setUri(const std::string& uri) {
    pImpl_->uri = uri;
}

void GraphQLClient::setRetryConfig(const RetryConfig& config) {
    pImpl_->retryConfig = config;
}

void GraphQLClient::setVerbose(bool enable) {
    pImpl_->verbose = enable;
}

void GraphQLClient::setVerifySSL(bool verify) {
    pImpl_->verifySSL = verify;
}

bool GraphQLClient::isConnected() const noexcept {
    return pImpl_->lastRequestSucceeded.load();
}

std::unordered_map<std::string, size_t> GraphQLClient::getStats() const {
    std::lock_guard<std::mutex> lock(pImpl_->statsMutex);
    return {
        {"total_requests", pImpl_->totalRequests.load()},
        {"failed_requests", pImpl_->failedRequests.load()},
        {"retry_count", pImpl_->retryCount.load()},
        {"success_rate", pImpl_->totalRequests > 0 
            ? (pImpl_->totalRequests - pImpl_->failedRequests) * 100 / pImpl_->totalRequests
            : 0}
    };
}

} // namespace http
} // namespace knishio