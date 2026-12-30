/**
 * @file fault_validator.h
 * @brief A loopback validator that stores what it is sent and can lose or spoil its replies.
 *
 * Unlike loopback_validator.h it keeps connections open (so a client can reuse them), remembers
 * every molecule by hash with a status and the recovery digest it came with, moves the ContinuID
 * head when it accepts or rejects one, answers a repeated hash like the validator does, and implements
 * RecoverMolecule and moleculeStatus. Tokens can expire, and requests that need one get HTTP 401
 * without it. A fault replaces the reply AFTER the request took effect, except a refusal (HTTP 400,
 * 401, 403, 404, 413, 429), which is answered instead of executing the request.
 * Requests in the CipherHash envelope are decrypted, and their replies encrypted. POSIX only.
 */
#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <cctype>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <map>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "Wallet.h"
#include "third_party/nlohmann/json.hpp"
#include "utility.h"

extern "C" int mlkem1024_enc_derand(uint8_t* ct, uint8_t* ss, const uint8_t* pk, const uint8_t* coins);

namespace knishio_fault {

using nlohmann::json;

// What to send instead of the normal reply. An empty body keeps the normal one.
struct Fault {
    int status = 200;
    std::optional<std::string> body;
    bool addErrors = false;  // keep the normal data and add GraphQL errors
    bool drop = false;       // close the connection without a reply
    bool truncate = false;   // announce the whole body, send half of it
    int delayMs = 0;
    std::string headers;     // extra header lines, each ending in CRLF
};

inline Fault dropped() { Fault f; f.drop = true; return f; }
inline Fault reply(std::string body, int status = 200) { Fault f; f.status = status; f.body = std::move(body); return f; }
inline Fault httpStatus(int status) { return reply(R"({"data":null,"errors":[{"message":"stub"}]})", status); }

inline bool isRefusal(int status) {
    return status == 400 || status == 401 || status == 403 || status == 404 || status == 413 || status == 429;
}

struct Stored {
    std::string status;
    std::string reason;
    std::string digest;
};

struct Post {
    json request;                  // decrypted
    std::string headers;           // lower case
    bool encrypted = false;
    bool reusedConnection = false;
};

// The one-time position of a proposed molecule: that of its first atom.
inline std::string signingPosition(const Post& proposal) {
    return proposal.request["variables"]["molecule"]["atoms"][0].value("position", "");
}

// A signing position that carried two different molecules, i.e. a one-time key used twice; "" if none.
inline std::string reusedPosition(const std::vector<Post>& proposals) {
    std::map<std::string, std::string> hashes;
    for (const auto& post : proposals) {
        const std::string hash = post.request["variables"]["molecule"]["molecularHash"];
        const auto entry = hashes.try_emplace(signingPosition(post), hash).first;
        if (!entry->first.empty() && entry->second != hash) return entry->first;
    }
    return {};
}

class Validator {
public:
    Validator() : wallet_(std::string(2048, 'e'), "USER") {
        ::signal(SIGPIPE, SIG_IGN);
        startListening();
        sockaddr_in addr{};
        socklen_t len = sizeof(addr);
        ::getsockname(listenFd_, reinterpret_cast<sockaddr*>(&addr), &len);
        port_ = ntohs(addr.sin_port);
        acceptThread_ = std::thread([this] { acceptLoop(); });
    }

    ~Validator() {
        {
            const std::lock_guard<std::mutex> lock(mutex_);
            stopping_ = true;
            for (const int fd : open_) ::shutdown(fd, SHUT_RDWR);
        }
        wake_.notify_all();
        acceptThread_.join();
        for (auto& thread : connections_) thread.join();
        if (listenFd_ >= 0) ::close(listenFd_);
    }

    Validator(const Validator&) = delete;
    Validator& operator=(const Validator&) = delete;

    [[nodiscard]] std::string uri(const std::string& host = "127.0.0.1") const {
        return "http://" + host + ":" + std::to_string(port_) + "/graphql";
    }

    // The head of the one bundle this stub serves (null = none).
    void setHead(json head) { const Lock lock(mutex_); head_ = std::move(head); }
    [[nodiscard]] json head() const { const Lock lock(mutex_); return head_; }

    // Faults for every ContinuId / ProposeMolecule / RecoverMolecule / Balance reply until cleared.
    void failHead(std::optional<Fault> fault) { const Lock lock(mutex_); headFault_ = std::move(fault); }
    void failPropose(std::optional<Fault> fault) { const Lock lock(mutex_); proposeFault_ = std::move(fault); }
    void failRecover(std::optional<Fault> fault) { const Lock lock(mutex_); recoverFault_ = std::move(fault); }
    void failBalance(std::optional<Fault> fault) { const Lock lock(mutex_); balanceFault_ = std::move(fault); }

    // The status new molecules get: "accepted", "rejected" or "pending". `store` false = the request
    // is lost before it takes effect.
    void decide(std::string status, std::string reason = {}, bool store = true) {
        const Lock lock(mutex_);
        verdict_ = std::move(status);
        reason_ = std::move(reason);
        store_ = store;
    }
    // The next ContinuId read is answered, but no new connection is accepted from then on.
    void goDownAfterHeadRead() { const Lock lock(mutex_); downAfterHead_ = true; }
    void comeUp() {
        Lock lock(mutex_);
        down_ = false;
        wake_.wait(lock, [this] { return listenFd_ >= 0; });
    }
    // The ML-KEM key later logins are given (std::nullopt = the real one).
    void advertiseKey(std::optional<std::string> key) { const Lock lock(mutex_); advertisedKey_ = std::move(key); }
    // Whether a rejection moves the head to the molecule's I atom, as the validator normally does.
    void moveHeadOnRejection(bool on) { const Lock lock(mutex_); rejectionMovesHead_ = on; }
    void setStatus(const std::string& hash, const std::string& status) { const Lock lock(mutex_); stored_[hash].status = status; }
    [[nodiscard]] std::map<std::string, Stored> stored() const { const Lock lock(mutex_); return stored_; }

    // A validator that predates RecoverMolecule (and moleculeStatus, unless `keepsStatus`).
    void setOld(bool keepsStatus = false) { const Lock lock(mutex_); recoverKnown_ = false; statusKnown_ = keepsStatus; }
    void closeAfterReply(bool on) { const Lock lock(mutex_); closeAfterReply_ = on; }

    // No token issued so far is accepted any more.
    void expireTokens() { const Lock lock(mutex_); tokens_.clear(); }
    std::string issueToken() { const Lock lock(mutex_); return newToken(""); }

    [[nodiscard]] std::vector<Post> posts(const std::string& operation) const {
        const Lock lock(mutex_);
        std::vector<Post> out;
        for (const auto& post : posts_) {
            if (post.request.value("query", "").find(operation) != std::string::npos) out.push_back(post);
        }
        return out;
    }
    [[nodiscard]] std::vector<Post> proposals() const { return posts("ProposeMolecule("); }

private:
    using Lock = std::unique_lock<std::mutex>;

    static sockaddr_in loopback(uint16_t port) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        return addr;
    }

    void startListening() {
        listenFd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        ::setsockopt(listenFd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr = loopback(port_);
        if (::bind(listenFd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(listenFd_, 16) != 0) {
            throw std::runtime_error("fault validator: cannot listen on loopback");
        }
    }

    void acceptLoop() {
        while (true) {
            {
                const Lock lock(mutex_);
                if (stopping_) return;
                if (down_ && listenFd_ >= 0) {
                    ::close(listenFd_);
                    listenFd_ = -1;
                    wake_.notify_all();
                } else if (!down_ && listenFd_ < 0) {
                    startListening();
                    wake_.notify_all();
                }
            }
            pollfd ready{listenFd_, POLLIN, 0};   // a negative fd only waits
            if (::poll(&ready, 1, 10) <= 0) continue;
            const int fd = ::accept(listenFd_, nullptr, nullptr);
            if (fd < 0) continue;
            const Lock lock(mutex_);
            if (stopping_) {
                ::close(fd);
                return;
            }
            open_.push_back(fd);
            connections_.emplace_back([this, fd] {
                serve(fd);
                const Lock closing(mutex_);
                std::erase(open_, fd);
                ::close(fd);
            });
        }
    }

    void serve(int fd) {
        std::string buffer;
        for (bool reused = false;; reused = true) {
            char chunk[8192];
            size_t end = 0;
            while ((end = buffer.find("\r\n\r\n")) == std::string::npos) {
                const ssize_t n = ::recv(fd, chunk, sizeof(chunk), 0);
                if (n <= 0) return;
                buffer.append(chunk, static_cast<size_t>(n));
            }
            std::string headers = buffer.substr(0, end);
            for (auto& c : headers) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            const auto length = headers.find("content-length:");
            const size_t size = length == std::string::npos ? 0 : std::stoul(headers.substr(length + 15));
            buffer.erase(0, end + 4);
            if (headers.find("expect: 100-continue") != std::string::npos) {
                sendAll(fd, "HTTP/1.1 100 Continue\r\n\r\n");
            }
            while (buffer.size() < size) {
                const ssize_t n = ::recv(fd, chunk, sizeof(chunk), 0);
                if (n <= 0) return;
                buffer.append(chunk, static_cast<size_t>(n));
            }
            const std::string body = buffer.substr(0, size);
            buffer.erase(0, size);
            if (!answer(fd, headers, body, reused)) return;
        }
    }

    // False: the connection ends here.
    bool answer(int fd, const std::string& headers, const std::string& text, bool reused) {
        Lock lock(mutex_);
        Post post;
        post.headers = headers;
        post.reusedConnection = reused;
        post.request = json::parse(text, nullptr, false);
        if (post.request.is_discarded()) post.request = json::object();
        std::string token;
        if (const auto at = headers.find("x-auth-token: "); at != std::string::npos) {
            token = headers.substr(at + 14, headers.find("\r\n", at) - at - 14);
        }
        const bool signedIn = tokens_.count(token) != 0;
        if (post.request.value("query", "").find("CipherHash") != std::string::npos) {
            post.encrypted = true;
            const std::string plain = wallet_.decryptMyMessageML(post.request["variables"]["Hash"].get<std::string>());
            post.request = json::parse(json::parse(plain).get<std::string>());
        }
        posts_.push_back(post);

        const std::string query = post.request.value("query", "");
        json variables = post.request.value("variables", json::object());
        std::optional<Fault> fault;
        json data;
        json errors;
        if (query.find("ContinuId(") != std::string::npos) {
            data["ContinuId"] = head_;
            fault = headFault_;
            if (downAfterHead_) {
                downAfterHead_ = false;
                down_ = true;
                wake_.wait(lock, [this] { return listenFd_ < 0 || stopping_; });
            }
        } else if (query.find("ProposeMolecule(") != std::string::npos) {
            if (proposeFault_.has_value() && isRefusal(proposeFault_->status)) {
                fault = proposeFault_;
            } else if (signedIn || post.request["variables"]["molecule"]["atoms"][0]["isotope"] == "U") {
                data["ProposeMolecule"] = propose(post.request);
                fault = proposeFault_;
            } else {
                fault = httpStatus(401);
            }
        } else if (query.find("RecoverMolecule(") != std::string::npos) {
            const std::string hash = variables.value("molecularHash", "");
            const std::string digest =
                shake256Hex("knishio-recovery:v1:" + hash + ":" + variables.value("recoverySecret", ""), 256);
            const auto it = stored_.find(hash);
            const bool match = it != stored_.end() && it->second.digest == digest;
            data["RecoverMolecule"] = match ? report(hash, it->second) : json(nullptr);
            if (!recoverKnown_) errors = unknownField("RecoverMolecule", "MutationRoot");
            fault = recoverFault_;
        } else if (query.find("moleculeStatus(") != std::string::npos) {
            const std::string hash = variables.value("hash", "");
            const auto it = stored_.find(hash);
            data["moleculeStatus"] = it != stored_.end() ? report(hash, it->second) : json(nullptr);
            if (!statusKnown_) errors = unknownField("moleculeStatus", "QueryRoot");
            if (!signedIn) fault = httpStatus(401);
        } else if (query.find("Balance(") != std::string::npos) {
            data["Balance"] = nullptr;
            fault = balanceFault_;
        }
        if (post.encrypted && !signedIn) fault = httpStatus(401);
        json envelope = errors.is_null() ? json{{"data", data}} : json{{"data", nullptr}, {"errors", errors}};
        std::string body = envelope.dump();

        const Fault how = fault.value_or(Fault{});
        if (how.addErrors) {
            envelope["errors"] = json::array({{{"message", "a warning"}}});
            body = envelope.dump();
        }
        if (how.delayMs > 0) {
            wake_.wait_for(lock, std::chrono::milliseconds(how.delayMs), [this] { return stopping_; });
        }
        if (how.drop) return false;
        if (how.body.has_value()) body = *how.body;
        // A fault body goes out as it is when it is no JSON (an unreadable reply), else encrypted too.
        if (post.encrypted && how.status == 200 && json::accept(body)) body = encrypt(body, tokens_[token]);
        const bool close = closeAfterReply_ || how.truncate;
        const std::string announced = std::to_string(body.size());
        if (how.truncate) body.resize(body.size() / 2);
        lock.unlock();
        sendAll(fd, "HTTP/1.1 " + std::to_string(how.status) + " X\r\nContent-Type: application/json\r\nContent-Length: "
                        + announced + "\r\n" + how.headers + (close ? "Connection: close\r\n" : "") + "\r\n" + body);
        return !close;
    }

    json propose(const json& request) {
        const json& molecule = request["variables"]["molecule"];
        const std::string hash = molecule["molecularHash"];
        json result = {{"molecularHash", hash}, {"status", verdict_}, {"payload", nullptr}, {"createdAt", "0"},
                       {"reason", reason_.empty() ? json(nullptr) : json(reason_)}};
        if (stored_.count(hash) != 0) {
            result["status"] = "rejected";
            result["reason"] = "Molecule with this hash already exists";
            return result;
        }
        if (!store_) return result;
        const json extensions = request.value("extensions", json::object());
        stored_[hash] = Stored{verdict_, reason_, extensions.value("knishioRecovery", "")};
        if (verdict_ != "accepted" && (verdict_ != "rejected" || !rejectionMovesHead_)) return result;

        const json& first = molecule["atoms"][0];
        if (first["isotope"] == "U" && verdict_ == "accepted") {
            std::string key;
            for (const auto& meta : first["meta"]) {
                if (meta["key"] == "walletPubkey") key = meta["value"];
            }
            result["payload"] = json{{"token", newToken(key)}, {"key", advertisedKey_.value_or(toBase64(wallet_.mlkem_public_key))}}.dump();
        }
        // An unproven login (not from the head) does not move an existing head.
        if (first["isotope"] == "U" && !head_.is_null() && first["position"] != head_["position"]) return result;
        for (const auto& atom : molecule["atoms"]) {
            if (atom["isotope"] == "I") {
                head_ = {{"position", atom["position"]}, {"address", atom["walletAddress"]}, {"tokenSlug", "USER"},
                         {"bundleHash", molecule["bundle"]}, {"pubkey", nullptr}, {"characters", "BASE64"}};
            }
        }
        return result;
    }

    static json report(const std::string& hash, const Stored& stored) {
        return {{"molecularHash", hash}, {"status", stored.status},
                {"reason", stored.reason.empty() ? json(nullptr) : json(stored.reason)}};
    }

    static json unknownField(const std::string& field, const std::string& type) {
        return json::array({{{"message", "Unknown field \"" + field + "\" on type \"" + type + "\"."}}});
    }

    std::string newToken(const std::string& clientKey) {
        const std::string token = "fault-jwt-" + std::to_string(++issued_);
        tokens_[token] = clientKey;
        return token;
    }

    // The CipherHash reply: like the validator, the plaintext is the GraphQL response object itself.
    std::string encrypt(const std::string& body, const std::string& clientKey) {
        const std::vector<uint8_t> key = fromBase64(clientKey);
        std::vector<uint8_t> cipherText(1568), secret(32), coins(32), sealed(12 + body.size() + 16);
        RAND_bytes(coins.data(), 32);
        RAND_bytes(sealed.data(), 12);
        if (key.size() != 1568 || mlkem1024_enc_derand(cipherText.data(), secret.data(), key.data(), coins.data()) != 0) {
            throw std::runtime_error("fault validator: cannot encrypt to the client");
        }
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        int len = 0;
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, secret.data(), sealed.data());
        EVP_EncryptUpdate(ctx, sealed.data() + 12, &len, reinterpret_cast<const uint8_t*>(body.data()),
                          static_cast<int>(body.size()));
        EVP_EncryptFinal_ex(ctx, sealed.data() + 12 + len, &len);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, sealed.data() + 12 + body.size());
        EVP_CIPHER_CTX_free(ctx);
        const json map = {{wallet_.hashShare(clientKey),
                           {{"cipherText", toBase64(cipherText)}, {"encryptedMessage", toBase64(sealed)}}}};
        return json{{"data", {{"CipherHash", {{"hash", map.dump()}}}}}}.dump();
    }

    static void sendAll(int fd, const std::string& data) {
        size_t sent = 0;
        while (sent < data.size()) {
            const ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, 0);
            if (n <= 0) return;
            sent += static_cast<size_t>(n);
        }
    }

    KnishIO::Wallet wallet_;   // the validator's ML-KEM identity
    int listenFd_ = -1;
    uint16_t port_ = 0;
    std::thread acceptThread_;
    std::vector<std::thread> connections_;
    std::vector<int> open_;

    mutable std::mutex mutex_;
    std::condition_variable wake_;
    bool stopping_ = false;
    std::vector<Post> posts_;
    std::map<std::string, Stored> stored_;
    json head_ = nullptr;
    std::map<std::string, std::string> tokens_;   // token -> the session's ML-KEM key
    int issued_ = 0;
    std::string verdict_ = "accepted";
    std::string reason_;
    bool store_ = true;
    bool recoverKnown_ = true;
    bool statusKnown_ = true;
    bool closeAfterReply_ = false;
    bool rejectionMovesHead_ = true;
    bool downAfterHead_ = false;
    bool down_ = false;
    std::optional<std::string> advertisedKey_;
    std::optional<Fault> headFault_, proposeFault_, recoverFault_, balanceFault_;
};

}  // namespace knishio_fault
