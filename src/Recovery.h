#pragma once

#include <cstdint>
#include <exception>
#include <string>

#include "third_party/nlohmann/json.hpp"

namespace knishio {

/**
 * What is needed to find out, later and even without a session, what became of one signed molecule
 * whose reply was lost, or to send one that the validator refused or that could not be sent. Get it from Response::getRecoveryHandle() and pass it to
 * KnishIOClient::resolveOutcome() or KnishIOClient::resubmit().
 *
 * It holds a secret and a signed molecule: store it as you would store a credential, and never log it.
 */
struct RecoveryHandle {
    std::string molecularHash;    ///< Hash computed locally before the molecule was sent
    std::string recoverySecret;   ///< 64 hex characters; only its digest was sent with the molecule
    std::string uri;              ///< Validator endpoint the molecule was sent to
    std::string cellSlug;         ///< Cell of the molecule (empty = none)
    nlohmann::json molecule;      ///< The exact signed MoleculeInput that was sent

    /**
     * The digest sent with the molecule:
     * SHAKE256("knishio-recovery:v1:" + molecularHash + ":" + recoverySecret, 256 bits), hex.
     */
    [[nodiscard]] std::string digest() const;

    /** JSON text for the caller's protected storage. It contains the recovery secret. */
    [[nodiscard]] std::string serialize() const;

    /** The handle serialize() wrote. Throws ValidationException for anything else. */
    [[nodiscard]] static RecoveryHandle deserialize(const std::string& text);
};

/**
 * The recovery handle of a molecule that was signed but not sent, when an operation threw because of
 * it (the encrypted transport refused, or a local check failed); otherwise nullptr. Valid as long as
 * `error`.
 */
[[nodiscard]] const RecoveryHandle* recoveryHandleOf(const std::exception& error) noexcept;

/** What the validator says about a molecule. Only Accepted and Rejected are final. */
enum class MoleculeOutcome : std::uint8_t {
    Accepted,
    Rejected,
    Pending,   ///< Admitted, not decided yet: ask again later
    Unknown    ///< The validator could not tell. This is not a rejection.
};

struct ResolvedOutcome {
    MoleculeOutcome outcome = MoleculeOutcome::Unknown;
    std::string reason;   ///< The validator's rejection reason, or why the outcome is still unknown
};

} // namespace knishio
