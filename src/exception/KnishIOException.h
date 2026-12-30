#pragma once

#include <stdexcept>
#include <string>

namespace knishio {

/**
 * Base exception class for all KnishIO SDK exceptions
 */
class KnishIOException : public std::runtime_error {
public:
    explicit KnishIOException(const std::string& message)
        : std::runtime_error("[KnishIO] " + message) {}
    
    KnishIOException(const std::string& message, int errorCode)
        : std::runtime_error("[KnishIO] " + message + " (Error Code: " + std::to_string(errorCode) + ")"),
          errorCode_(errorCode) {}
    
    [[nodiscard]] int getErrorCode() const noexcept {
        return errorCode_;
    }
    
protected:
    int errorCode_ = 0;
};

/**
 * Exception thrown when cryptographic operations fail
 */
class CryptoException : public KnishIOException {
public:
    explicit CryptoException(const std::string& message)
        : KnishIOException("Crypto Error: " + message) {}
};

/**
 * Exception thrown when wallet operations fail
 */
class WalletException : public KnishIOException {
public:
    explicit WalletException(const std::string& message)
        : KnishIOException("Wallet Error: " + message) {}
};

/**
 * Exception thrown when molecule validation fails
 */
class MoleculeException : public KnishIOException {
public:
    explicit MoleculeException(const std::string& message)
        : KnishIOException("Molecule Error: " + message) {}
};

/**
 * Thrown when a molecule's OTS signature or molecular hash is not well-formed
 */
class SignatureMalformedException : public MoleculeException {
public:
    explicit SignatureMalformedException(const std::string& message = "OTS malformed")
        : MoleculeException(message) {}
};

/**
 * Thrown when a molecule's OTS signature does not match the signing wallet address
 */
class SignatureMismatchException : public MoleculeException {
public:
    explicit SignatureMismatchException(const std::string& message = "OTS mismatch")
        : MoleculeException(message) {}
};

/**
 * Exception thrown when authentication fails
 */
class AuthenticationException : public KnishIOException {
public:
    explicit AuthenticationException(const std::string& message)
        : KnishIOException("Authentication Error: " + message) {}
};

/**
 * Exception thrown when network operations fail
 */
class NetworkException : public KnishIOException {
public:
    explicit NetworkException(const std::string& message)
        : KnishIOException("Network Error: " + message) {}
    
    NetworkException(const std::string& message, int httpStatus)
        : KnishIOException("Network Error: " + message, httpStatus) {}
};

/**
 * Thrown when the bundle's ContinuID head could not be read, so nothing was signed or sent. A
 * bundle without a head is not an error: the validator answers that with an explicit null.
 */
class ContinuIdException : public KnishIOException {
public:
    explicit ContinuIdException(const std::string& message)
        : KnishIOException("ContinuID Error: " + message) {}
};

/**
 * Exception thrown when validation fails
 */
class ValidationException : public KnishIOException {
public:
    explicit ValidationException(const std::string& message)
        : KnishIOException("Validation Error: " + message) {}
};

} // namespace knishio