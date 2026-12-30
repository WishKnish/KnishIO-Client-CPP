#pragma once

#include <string>
#include <memory>
#include <chrono>
#include <future>
#include <optional>
#include <unordered_map>
#include <curl/curl.h>
#include "third_party/nlohmann/json.hpp"

// PQ-transport (Phase E): the auth source wallet (AUTH, or USER when the login was signed from the
// ContinuID pointer) that en/decrypts the ML-KEM CipherHash envelope.
namespace KnishIO { class Wallet; }

namespace knishio {
namespace http {

/**
 * HTTP client for GraphQL communication with Knish.IO nodes
 * 
 * This class provides a thread-safe, asynchronous interface for
 * sending GraphQL queries and mutations to distributed ledger nodes.
 * It handles retry logic, load balancing, and response parsing.
 * 
 * @note Uses libcurl for HTTP communication and JsonCpp for JSON parsing
 */
class GraphQLClient {
public:
    /**
     * HTTP response structure
     */
    struct Response {
        int statusCode;                                    ///< HTTP status code
        std::string body;                                  ///< Response body
        std::unordered_map<std::string, std::string> headers; ///< Response headers
        std::optional<std::string> error;                  ///< Error message if failed
        
        [[nodiscard]] bool isSuccess() const noexcept {
            return statusCode >= 200 && statusCode < 300;
        }
        
        [[nodiscard]] nlohmann::json toJson() const;
    };
    
    /**
     * GraphQL request structure
     */
    struct Request {
        std::string query;                                 ///< GraphQL query string
        std::optional<nlohmann::json> variables;           ///< Query variables
        std::optional<std::string> operationName;          ///< Operation name
        
        [[nodiscard]] std::string toJsonString() const;
    };
    
    /**
     * Configuration for retry behavior
     */
    struct RetryConfig {
        int maxRetries = 3;                               ///< Maximum retry attempts
        std::chrono::milliseconds initialDelay{1000};     ///< Initial retry delay
        double backoffMultiplier = 2.0;                   ///< Exponential backoff multiplier
        std::chrono::milliseconds maxDelay{30000};        ///< Maximum retry delay
    };
    
    /**
     * Constructor
     * @param uri The GraphQL endpoint URI
     * @param timeout Timeout in milliseconds for requests
     * @param maxRetries Maximum number of retry attempts
     */
    GraphQLClient(const std::string& uri, 
                  long timeout = 30000,
                  int maxRetries = 3);
    
    /**
     * Destructor - cleanup CURL resources
     */
    ~GraphQLClient();
    
    // Delete copy operations (CURL handles are not copyable)
    GraphQLClient(const GraphQLClient&) = delete;
    GraphQLClient& operator=(const GraphQLClient&) = delete;
    
    // Allow move operations
    GraphQLClient(GraphQLClient&&) noexcept;
    GraphQLClient& operator=(GraphQLClient&&) noexcept;
    
    /**
     * Execute a GraphQL query
     * @param query The GraphQL query string
     * @param variables Optional query variables
     * @return Future containing the response
     */
    [[nodiscard]] std::future<Response> query(
        const std::string& query,
        const std::optional<nlohmann::json>& variables = std::nullopt);
    
    /**
     * Execute a GraphQL mutation. It is sent once: no retry, no redirect and no resend by libcurl,
     * because after a lost reply the validator may already have executed it.
     * @param mutation The GraphQL mutation string
     * @param variables Optional mutation variables
     * @return Future containing the response
     */
    [[nodiscard]] std::future<Response> mutate(
        const std::string& mutation,
        const std::optional<nlohmann::json>& variables = std::nullopt);
    
    /** The reply to dispatch(), and whether the validator may have received the request. */
    struct Dispatch {
        Response response;
        bool sent = false;                                 ///< false: no byte of the request left this host
    };

    /**
     * Send a mutation once, like mutate(), with GraphQL request `extensions`, and report whether it
     * can have reached the validator. An unusable reply is returned in response.error. Throws
     * EncryptedTransportException only when the encrypted transport refused to send it.
     */
    [[nodiscard]] Dispatch dispatch(const std::string& mutation,
                                    const nlohmann::json& variables,
                                    const nlohmann::json& extensions);
    
    /**
     * Execute a raw GraphQL request. A document with a mutation is sent once, like mutate().
     * @param request The request to execute
     * @return Future containing the response
     */
    [[nodiscard]] std::future<Response> execute(const Request& request);
    
    /**
     * Set authorization token
     * @param token The authorization token
     */
    void setAuthToken(const std::string& token);
    
    /**
     * Clear authorization token
     */
    void clearAuthToken();

    /**
     * PQ-transport (Phase E): toggle the ML-KEM CipherHash encrypted transport.
     * @param encrypt True to wrap requests in CipherHash + decrypt responses.
     */
    void setEncryption(bool encrypt);

    /** Whether requests are wrapped in the CipherHash envelope. */
    [[nodiscard]] bool isEncrypted() const noexcept;

    /**
     * PQ-transport (Phase E): supply the decrypting wallet (the auth source wallet) + the
     * validator's advertised ML-KEM public key (base64). Set once at auth.
     * With a pinned fingerprint (setValidatorKeyFingerprint) the key must strictly base64-decode
     * to bytes whose lowercase hex SHA-256 equals the pin; otherwise this throws
     * EncryptedTransportException and stores neither the wallet nor the key. An empty key counts
     * as absent and is refused too while a fingerprint is pinned.
     */
    void setCipherContext(std::shared_ptr<KnishIO::Wallet> wallet, const std::string& serverPubKey);

    /**
     * Pin the validator's ML-KEM public key: the lowercase hex SHA-256 of the raw key bytes (the
     * validator's kem_fingerprint). Accepts 64 hex characters in either case; std::nullopt clears
     * the pin. Throws EncryptedTransportException for any other value.
     */
    void setValidatorKeyFingerprint(const std::optional<std::string>& fingerprint);

    /**
     * The lowercased fingerprint when `fingerprint` is 64 hex characters; throws
     * EncryptedTransportException("validatorKeyFingerprint must be 64 hex characters") otherwise.
     */
    [[nodiscard]] static std::string checkedValidatorKeyFingerprint(const std::string& fingerprint);
    
    /**
     * Set custom header
     * @param name Header name
     * @param value Header value
     */
    void setHeader(const std::string& name, const std::string& value);
    
    /**
     * Remove custom header
     * @param name Header name to remove
     */
    void removeHeader(const std::string& name);
    
    /**
     * Get the current URI
     * @return The GraphQL endpoint URI
     */
    [[nodiscard]] std::string getUri() const;
    
    /**
     * Set a new URI
     * @param uri The new GraphQL endpoint URI
     */
    void setUri(const std::string& uri);
    
    /**
     * Set retry configuration
     * @param config The retry configuration
     */
    void setRetryConfig(const RetryConfig& config);
    
    /**
     * Enable or disable verbose logging
     * @param enable True to enable verbose logging
     */
    void setVerbose(bool enable);

    /**
     * Enable or disable TLS certificate verification (disable for self-signed dev validators)
     * @param verify True (default) verifies the peer + host; false skips verification
     */
    void setVerifySSL(bool verify);

    /**
     * Check if the client is connected (last request succeeded)
     * @return True if the last request succeeded
     */
    [[nodiscard]] bool isConnected() const noexcept;
    
    /**
     * Get statistics about requests
     * @return Map of statistics (total_requests, failed_requests, etc.)
     */
    [[nodiscard]] std::unordered_map<std::string, size_t> getStats() const;
    
private:
    // Private implementation (pImpl idiom)
    class Impl;
    std::unique_ptr<Impl> pImpl_;
    
    // Internal methods
    // Sends `body`, the JSON of `request`. With `once` libcurl issues at most one HTTP request and
    // `sent` is set when it may have left this host, also when executeInternal then throws.
    [[nodiscard]] Response executeInternal(const Request& request, const std::string& body, bool once, bool& sent);
    [[nodiscard]] Response executeWithRetry(const Request& request, bool mutation);
    
    // CURL callback functions
    static size_t writeCallback(char* ptr, size_t size, size_t nmemb, void* userdata);
    static size_t headerCallback(char* buffer, size_t size, size_t nitems, void* userdata);
    
    void initializeCurl();
    void cleanupCurl();
    // Builds and installs the request headers; the caller owns the returned list (curl_slist_free_all).
    [[nodiscard]] curl_slist* setupRequestHeaders(CURL* curl, bool once);
    [[nodiscard]] Response parseCurlResponse(CURL* curl, const std::string& responseBody,
                                            const std::unordered_map<std::string, std::string>& headers);
};

/**
 * Exception thrown for GraphQL-specific errors
 */
class GraphQLException : public std::runtime_error {
public:
    explicit GraphQLException(const std::string& message)
        : std::runtime_error("GraphQL Error: " + message) {}
    
    GraphQLException(const std::string& message, int httpStatus)
        : std::runtime_error("GraphQL Error (HTTP " + std::to_string(httpStatus) + "): " + message),
          httpStatus_(httpStatus) {}
    
    [[nodiscard]] std::optional<int> getHttpStatus() const noexcept {
        return httpStatus_;
    }
    
private:
    std::optional<int> httpStatus_;
};

/**
 * Thrown when the encrypted transport (PQ-transport Phase E) cannot be honoured, so the client
 * fails closed instead of downgrading to plaintext:
 *  - an encryption-enabled client is asked to send a non-bypassed operation but the ML-KEM
 *    transport keys are missing (the request never reaches the network);
 *  - the reply to a request this client wrapped in the CipherHash envelope breaks the encrypted
 *    transport: a 2xx body that is not JSON, an envelope that does not decrypt for this wallet,
 *    or plaintext `data` (only an errors-only reply with `data` absent, null or `{}` passes).
 * Distinct from GraphQLException so the retry loop can surface it immediately: no amount of
 * retrying supplies a wallet or a validator public key, or makes a bad reply trustworthy.
 */
class EncryptedTransportException : public GraphQLException {
public:
    explicit EncryptedTransportException(const std::string& message)
        : GraphQLException(message) {}
};

} // namespace http
} // namespace knishio