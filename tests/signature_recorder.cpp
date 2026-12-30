#include "signature_recorder.h"

#include <map>
#include <mutex>

// Molecule.h's other includes first, so that the macros below touch only the class and its source.
#include <sodium.h>
#include <algorithm>
#include <chrono>
#include <cmath>
#include <regex>
#include <stdexcept>
#include "AtomsNotFoundException.h"
#include "Wallet.h"
#include "crypto_bigint.h"
#include "exception/KnishIOException.h"
#include "kcore_bridge.h"
#include "third_party/nlohmann/json.hpp"
#include "utility.h"

// The class gets a second method for the original body ...
#define sign signOriginal(const std::string &secret, bool anonymous, bool compressed); std::string sign
#include "Molecule.h"
#undef sign
// ... which the SDK's definition of sign() becomes.
#define sign signOriginal
#include "../src/Molecule.cpp"
#undef sign

namespace {
std::mutex mutex;
std::vector<signature_recorder::Signature> signatures;
std::function<void()> hook;
}  // namespace

std::string KnishIO::Molecule::sign(const std::string &secret, bool anonymous, bool compressed) {
    std::function<void()> before;
    {
        const std::lock_guard<std::mutex> lock(mutex);
        before = hook;
    }
    if (before) before();
    std::string last = signOriginal(secret, anonymous, compressed);
    const std::lock_guard<std::mutex> lock(mutex);
    signatures.push_back({atoms.front().position, molecularHash});
    return last;
}

namespace signature_recorder {

std::vector<Signature> all() {
    const std::lock_guard<std::mutex> lock(mutex);
    return signatures;
}

void clear() {
    const std::lock_guard<std::mutex> lock(mutex);
    signatures.clear();
}

void beforeSign(std::function<void()> next) {
    const std::lock_guard<std::mutex> lock(mutex);
    hook = std::move(next);
}

std::string reusedPosition() {
    std::map<std::string, std::string> hashes;
    for (const auto &signature : all()) {
        const auto entry = hashes.try_emplace(signature.position, signature.molecularHash).first;
        if (entry->second != signature.molecularHash) return entry->first;
    }
    return {};
}

}  // namespace signature_recorder
