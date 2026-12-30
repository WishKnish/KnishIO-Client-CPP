/**
 * @file signature_recorder.h
 * @brief Every signature Molecule::sign makes in this process: its one-time position and hash.
 *
 * signature_recorder.cpp compiles the SDK's own src/Molecule.cpp with sign() wrapped. Link it with
 * the static library, which then leaves out its own copy; the SDK itself needs no test hook.
 */
#pragma once

#include <functional>
#include <string>
#include <vector>

namespace signature_recorder {

struct Signature {
    std::string position;
    std::string molecularHash;
};

std::vector<Signature> all();
void clear();
// Called by every sign() before it signs, on the signing thread; {} = none.
void beforeSign(std::function<void()> hook);
// A position signed for two different molecules, or "" if there is none.
std::string reusedPosition();

}  // namespace signature_recorder
