#pragma once

#include <utility>

#include "Recovery.h"

namespace knishio {
namespace response {

// Internal: gives a response the recovery handle of a signed molecule whose outcome is unknown, which
// the validator refused to execute, or which was not sent. A second base of the returned object rather than a member of Response, so the layout of
// the public response classes stays as released.
class RecoveryCarrier {
public:
    RecoveryCarrier(RecoveryHandle handle, bool outcomeUnknown)
        : handle_(std::move(handle)), outcomeUnknown_(outcomeUnknown) {}
    virtual ~RecoveryCarrier() = default;
    RecoveryCarrier(const RecoveryCarrier&) = default;
    RecoveryCarrier& operator=(const RecoveryCarrier&) = default;
    RecoveryCarrier(RecoveryCarrier&&) = default;
    RecoveryCarrier& operator=(RecoveryCarrier&&) = default;

    [[nodiscard]] const RecoveryHandle& handle() const noexcept { return handle_; }
    [[nodiscard]] bool outcomeUnknown() const noexcept { return outcomeUnknown_; }

private:
    RecoveryHandle handle_;
    bool outcomeUnknown_;
};

template <class R>
class Recoverable final : public R, public RecoveryCarrier {
public:
    Recoverable(RecoveryHandle handle, bool outcomeUnknown) : RecoveryCarrier(std::move(handle), outcomeUnknown) {}
};

// The same for an exception thrown between signing and sending.
template <class E>
class Unsent final : public E, public RecoveryCarrier {
public:
    Unsent(const E& error, RecoveryHandle handle) : E(error), RecoveryCarrier(std::move(handle), false) {}
};

} // namespace response
} // namespace knishio
