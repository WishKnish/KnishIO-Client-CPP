#include "Recovery.h"

#include "exception/KnishIOException.h"
#include "response/UnknownOutcome.h"
#include "utility.h"

namespace knishio {

std::string RecoveryHandle::digest() const {
    return shake256Hex("knishio-recovery:v1:" + molecularHash + ":" + recoverySecret, 256);
}

std::string RecoveryHandle::serialize() const {
    return nlohmann::json{
        {"molecularHash", molecularHash},
        {"recoverySecret", recoverySecret},
        {"uri", uri},
        {"cellSlug", cellSlug.empty() ? nlohmann::json(nullptr) : nlohmann::json(cellSlug)},
        {"molecule", molecule}
    }.dump();
}

RecoveryHandle RecoveryHandle::deserialize(const std::string& text) {
    // The library's own parse and type errors can quote the text, which holds the secret.
    const nlohmann::json json = nlohmann::json::parse(text, nullptr, false);
    const auto field = [&json](const char* key) -> std::string {
        const auto it = json.find(key);
        return it != json.end() && it->is_string() ? it->get<std::string>() : std::string();
    };
    RecoveryHandle handle;
    handle.molecularHash = field("molecularHash");
    handle.recoverySecret = field("recoverySecret");
    handle.uri = field("uri");
    handle.cellSlug = field("cellSlug");
    if (const auto it = json.find("molecule"); it != json.end()) {
        handle.molecule = *it;
    }
    if (handle.molecularHash.empty() || handle.recoverySecret.empty() || handle.uri.empty()
        || !handle.molecule.is_object()) {
        throw ValidationException("Not a serialized recovery handle");
    }
    return handle;
}

const RecoveryHandle* recoveryHandleOf(const std::exception& error) noexcept {
    const auto* carrier = dynamic_cast<const response::RecoveryCarrier*>(&error);
    return carrier != nullptr ? &carrier->handle() : nullptr;
}

} // namespace knishio
