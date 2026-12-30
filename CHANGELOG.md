# Changelog

All notable changes to the KnishIO Client C++ SDK are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
This SDK has **no package registry**: it is distributed as source, and a release
is a git tag (`CMakeLists.txt` `project(... VERSION ...)` is the version of
record). GitHub Releases are being set up separately.
Conventions for tags, commits, and these entries: `docs/SDK-RELEASE-CONVENTIONS.md`
in the KnishIOClientSDK monorepo.

This file was backfilled on 2026-07-27 from the repository's own tag and commit
history rather than written at release time; where the history does not
substantiate a detail, the entry says so instead of guessing.

## [Unreleased]

### Upgrade notes

- `isSuccess()` on a write response is now the same as `isAccepted()` / `isCreated()`. It used to be
  true for a rejected molecule, for GraphQL errors and, on `createToken`, for every failure. A
  rejection also sets `getError()`. Query responses are unchanged.
- Writes are no longer retried: `maxRetries` applies to queries only.
- HTTP redirects are no longer followed, for queries either: configure the validator's final URL. A
  redirect used to pass the auth token to the host it named.
- A login whose ContinuID pointer is malformed, is not a USER wallet of the bundle or is not derived
  from the secret now returns an error. It used to sign from a fresh AUTH wallet.
- After a write that could not be sent (connection refused, unknown host) or was refused with HTTP
  400, 401, 403, 404, 413 or 429 (an expired session, a rate limit), the next write no longer signs a
  new molecule at the same position: it returns an error. Send the first molecule with `resubmit()`,
  which also signs in if needed.

### Added

- Recovery of a write or login that was lost, rejected, refused or could not be sent: `Response::isOutcomeUnknown()` and
  `getRecoveryHandle()`, `KnishIOClient::resolveOutcome()` (asks the validator, needs no session) and
  `KnishIOClient::resubmit()` (sends the identical signed molecule once; without a live session it
  first signs in for that one request, from a fresh AUTH wallet). The handle
  (`knishio::RecoveryHandle`, `Recovery.h`) can be stored with `serialize()`. It contains a secret,
  of which only a digest is sent with the molecule (GraphQL `extensions.knishioRecovery`).
  Validators without recovery support ignore the digest; there `resolveOutcome()` uses the session's
  `moleculeStatus` if they have it and otherwise reports `Unknown`.
- `recoveryHandleOf(exception)`: the same handle when an operation throws after signing.
- `ContinuIdException`, and `GraphQLClient::dispatch()` and `isEncrypted()`.
- Validator key pin: `Config::validatorKeyFingerprint`, `Builder::validatorKeyFingerprint()` and
  `GraphQLClient::setValidatorKeyFingerprint()` (64 hex characters, the lowercase hex SHA-256 of the
  validator's raw ML-KEM public key, as the validator computes its `kem_fingerprint`). With a pin
  set, `setCipherContext` throws `EncryptedTransportException` for a key that is absent, not
  canonical base64 or of another fingerprint, and the sign-in rethrows it before the token is
  stored. Without it, any key is accepted as before.

### Fixed

- A failed ContinuID read (HTTP error, GraphQL errors, malformed reply, timeout, lost connection) no
  longer counts as a bundle without a ContinuID: the write throws `ContinuIdException` and signs
  nothing. Only an explicit null from the validator permits a first write from a fresh position.
- A mutation is sent once: no retry, no redirect and no resend by libcurl when a reused connection
  closes. Up to five copies of a write were sent before, and a stored write could be reported as
  rejected with "already exists". Each mutation opens its own HTTP/1.1 connection for this.
- A lost or unusable reply to a write is reported as an unknown outcome with the locally computed
  molecular hash. A pointer-signed login falls back to an AUTH wallet only after a rejection.
- Within one process, the clients sign at most one molecule with each one-time key, also when two calls
  run at the same time or two clients use the same secret. Once a client has signed a molecule, no
  other one is signed at that position as long as the process runs, whether the molecule was accepted,
  rejected, refused, lost or never sent; the next write signs at the position the validator reports
  then. Other processes and restarts are not covered: store the recovery handle for them. Invalid input is found
  before signing (`Molecule::checkUnsigned`), so it spends no position.
- `createToken` carries the submission's error.

## [2.5.0] — 2026-12-08

### Added

- ML-DSA-87 (FIPS 204) signatures: `src/MlDsa.h` (installed) with `KnishIO::MlDsa87::publicKeyFromSeed`,
  `sign` (pure, hedged: fresh randomness per signature; the private key is the 32-byte seed),
  `signDeterministic` (FIPS 204 deterministic variant, `rnd` = 32 zero bytes; FIPS 204 recommends
  hedged signing where side channels are a concern) and `verify`. Sign and verify take an optional
  context string (default empty; at most `MlDsa87::CONTEXT_MAX_BYTES` = 255 bytes, longer throws
  `std::invalid_argument` on sign and gives `false` on verify). The experimental
  `Wallet::mldsaPublicKey()` / `Wallet::signMlDsa()` (hedged, empty context) derive the seed as
  SHAKE256 over `"KnishIO-ML-DSA-87|"` + the wallet key (`std::runtime_error` for a wallet without a
  key); the derivation is not a protocol commitment. The backend is the vendored
  `external/mldsa-native` submodule (v2.1.0, `c9999d77`, portable C), or kcore when built with
  `KNISHIO_USE_KCORE=ON` against kcore 0.3.0 or later. The new `MldsaVectors` test checks the shared
  cross-SDK vectors (`tests/fixtures/mldsa-vectors.json`: key generation, deterministic, fixed-`rnd`
  and context signatures, verification, wallet identity, NIST ACVP key-generation and verification
  samples), and the new `mldsa_cli` test helper exposes the API to the cross-SDK ML-DSA matrix.
  Clones need `git submodule update --init` for the new submodule. No molecule or wire format uses
  ML-DSA.

### Changed

- Built and tested with Knish.IO Crypto Core 0.5.0 when `KNISHIO_USE_KCORE=ON` (was 0.2.1). CI and
  the prebuilt release packages link the sha256-pinned 0.5.0 packages, so ML-DSA-87 runs in kcore
  there (the configure log prints `kcore: ML-DSA-87 through kcore`). The `find_package` minimum
  stays 0.2.1. kcore 0.5.0's native libraries embed a statically linked OpenSSL 3.5.9 libcrypto
  (only `kcore_*` symbols are exported); the release packages ship its licence and kcore's NOTICE
  under `share/licenses/knishio-crypto-core/` (`LICENSE-openssl.txt`, `NOTICE`).

## [2.4.0] — 2026-11-17

### Upgrade notes

- Breaking: `TokenUnit::metas` is `nlohmann::ordered_json` (see Changed).
- Units with served metas sign their metas (they signed `{}`), and metas that are not JSON fail the
  call (see Fixed).
- `transferToken` and `burnToken` take the amount from `units` (see Fixed).

### Added

- CMake option `KNISHIO_ENABLE_SANITIZERS` (default `OFF`) builds every target, the tests
  included, with AddressSanitizer and UndefinedBehaviorSanitizer (`-fsanitize=address
  -fsanitize=undefined`, compile and link) under GCC, Clang and AppleClang; any other compiler
  stops the configure with an error.

### Changed

- Breaking: `TokenUnit::metas` is `nlohmann::ordered_json` (it was
  `std::map<std::string, std::string>`, which could hold neither non-string values nor the key
  order JS signs). `TokenUnit{id, name, {}}` still builds a unit with `{}` metas. New:
  `TokenUnit::fromGraphQL`, `TokenUnit::toData`, `tokenUnitsFromGraphQL`, `tokenUnitsJson` and
  `jsKeyOrder` (`TokenUnit.h`).

### Fixed

- `KnishIOClient::transferToken` and `transferTokens` dropped the source wallet's batch id: the
  source and remainder atoms carried none, and a recipient without a caller batch id got none.
  The source now takes the batch id of the Balance response, the remainder keeps it, and a
  recipient gets the caller's batch id or, when the source has one, a fresh 64-character id (one
  per recipient in `transferTokens`), as JS does. Transfers of a stackable (batched) token now
  sign different bytes than before; fungible transfers are unchanged. Test `ClientOperations`
  pins both molecular hashes to the JS SDK's.
- `KnishIOClient::transferToken` and `burnToken` ignored stackable `units` when computing the
  amount: units with amount 0 sent a recipient (or burn) value of `"0"`, and units together with
  an amount were accepted. As JS does, the amount is now the unit count, and units with an amount
  throw `KnishIOException("Stackable tokens with unit IDs cannot have an amount!")` before any
  request. Callers passing an amount with units must pass 0. Test: `PhaseBMolecules`.
- Stackable units with metas signed `{}`: the validator serves a unit's `metas` as a JSON string,
  and the client kept metas only when they arrived as an object, and then only its string values,
  in sorted key order. As JS's `TokenUnit.createFromGraphQL` does, a non-empty metas string is
  now parsed (`""`, `"null"` and null become `{}`), and every `tokenUnits` value (transfers,
  burns, buffer withdrawals, replenishment, fusion and its `fusedTokenUnits`) is written as
  `JSON.stringify` writes it: array-index keys first in ascending order, then the other keys in
  document order, recursively. Metas that are not JSON make the operation throw instead of
  signing the wallet without its units. Molecules with units whose metas are not empty now sign
  different bytes than before; units with `{}` metas are unchanged. Numbers keep nlohmann's
  text (`1.0`, `1e+16`), which differs from JS for fractions and exponents. Test:
  `PhaseBMolecules`.

### Security

- The auth token was left in freed memory: `KnishIOClient` replaced its stored token and dropped
  its local copy without wiping them, and `GraphQLClient` did not wipe the token it replaced in
  `setAuthToken`, the one it held when destroyed, or the `X-Auth-Token` header strings of each
  request. Every one of these copies is now wiped with `sodium_memzero` before it is freed.

## [2.3.1] — 2026-11-13

### Added

- `Wallet::createShadow(bundle, token = "USER", batchId = {}, mlkemParameterSet = 1024,
  otsVersion = 1)` builds a wallet for a bundle whose secret the client does not hold: it sets the
  bundle, token, batch id, ML-KEM parameter set and OTS version and derives no key, position,
  address, NaCl or ML-KEM keypair (JS `Wallet.create` without a secret). An empty bundle, a
  parameter set other than 768 or 1024, or an OTS version other than 1 or 2 throws
  `std::invalid_argument`.

### Changed

- The recipient wallets of `transferToken`, `transferTokens`, `burnToken` (the all-zeros burn
  target), `withdrawBufferToken` and `fuseToken` to another bundle no longer derive a full key
  (WOTS+ key and address, NaCl and ML-KEM keypairs) from the sender's secret only to clear its
  position and address; they are `Wallet::createShadow` wallets. The proposed molecules are byte
  for byte the same (test `ClientOperations` pins their molecular hashes).

### Security

- `KnishIOClient::setSecret` left the replaced secret in memory: a shorter new secret was copied
  over the old one, leaving its tail in the buffer until it was freed, and a longer one freed the
  old buffer without wiping it. It now wipes the stored secret before replacing it (an argument
  that aliases the stored secret is copied first). It also no longer derives an unused USER wallet
  from every secret it is given (the `authWallet` member is removed).

## [2.3.0] — 2026-11-12

### Upgrade notes

- `KnishIOClient::createToken` takes a different argument list, `generateBatchId` replaces the old
  batch-ID helper, and `createMolecule` returns `std::unique_ptr<Molecule>` (see Changed).
- A reply to a request sent in the CipherHash envelope is accepted only as an encrypted envelope; a
  plaintext reply now fails (see Security).

### Added

- Test `kcore_parity_vectors` (`tests/kcore_parity_vectors.cpp`) reads the shared kcore parity
  vectors (`tests/fixtures/kcore-parity-vectors.json`, vendored from the monorepo master): 16 full
  signed molecules (metadata, value transfer, token creation, wallet creation) at OTS versions 1
  and 2, with unique and with colliding `createdAt` values. Each must hash and pass `verifyOts`,
  and re-signing it must reproduce `molecularHash` and every `otsFragment` byte for byte. It runs
  in both the pure build and the `KNISHIO_USE_KCORE=ON` build (CI `gate` and `gate-kcore`); a
  missing fixture fails the test.

### Changed

- `OtsV2Vectors` reads the vendored `tests/fixtures/ots-v2-vectors.json` (it read the monorepo
  master, which a standalone checkout does not have, so CI reported it skipped) and fails when the
  file is missing. `ServedMolecules` also fails instead of skipping when a fixture is missing.
- Breaking: `KnishIOClient::createToken(token, amount, meta, batchId = "", units = {})` takes the
  meta as an ordered `std::vector<std::pair<std::string, std::string>>` (the `std::unordered_map`
  was hashed in bucket order) and a batch id. Callers that passed `units` fourth pass `""` before
  them.
- `KnishIOClient::generateBatchId(molecularHash, index)` replaces
  `generateBatchId(const Molecule&)`.
- `KnishIOClient::createMolecule` returns `std::unique_ptr<Molecule>` and copies the
  `const Wallet*` it is given (it returned a raw pointer and deleted the caller's wallet).
- `README.md` documents the API the headers declare (its examples compile against the installed
  headers; it named methods and headers that do not exist) and lists the JS operations this SDK
  does not implement.
- `-DKNISHIO_USE_KCORE=ON` requires KnishIO-Crypto-Core 0.2.1 or a later 0.x release (`find_package`
  minimum was 0.2.0); CI and the release builds link the sha256-pinned 0.2.1 packages. Crypto-Core
  0.2.1 zeroes ML-KEM secrets, WOTS+ chain preimages and Keccak state on the stack before each call
  returns. Outputs and the ABI are unchanged.

### Removed

- `self-test-compatible.o` (a prebuilt object file) and `test_client.cpp` (scratch code that did
  not compile) are no longer tracked; `.gitignore` no longer lists `/external/`, which holds the
  tracked `external/mlkem-native` submodule.

### Fixed

- `Molecule::verify` and `Molecule::check` apply the JS reference checks they lacked: the
  ContinuID atom (now in `verify` too), the V batch-id chain, the M/T/C/U/I/R/P/A isotope rules
  (token, index, policy, rule and meta checks) and the V-transfer rules (every V atom in the token
  of `atoms[0]`, no negative value and no transfer to the signing address after `atoms[0]`).
  Molecules with a negative recipient, a self-transfer, mixed tokens, a forged isotope token or a
  malformed policy or rule verified until now. `MoleculeCheckRules` is the regression test.
- `Atom::hashAtoms` hashes the atoms in index order and `Molecule::jsonToObject` sorts them by
  index, as JS does, so a molecule served with its atoms out of order verifies. `jsonToObject`
  accepts atoms without a position or address (burn, shadow-recipient, withdraw and fusion
  atoms, including those from `toJson()`) and null `position`, `walletAddress`, `isotope` and
  `token`; `Atom::hashAtoms({})` throws `AtomsNotFoundException`.
- Signed bytes now equal the JS reference; no other SDK produced the bytes these molecules had
  before. A token-creation C atom and a wallet-creation or shadow-wallet-claim C atom carry the
  wallet's `batchId`; a stackable `createToken` names its batch in a `batchId` meta; the U atom of
  an authorization carries only `encrypt` and `walletPubkey` (no `pubkey` or `characters`); every
  wallet a client creates uses the client's ML-KEM parameter set (token creation, transfers, burns
  and buffer deposits used ML-KEM-1024 on a 768 client); a balance or amount above 2^31 − 1, up to
  2^53 − 1, no longer throws `std::out_of_range`; `generateBatchId` is SHAKE256 of the molecular
  hash and index (it was BLAKE2b over the clock). `SignedAtomParity` pins digests printed by the
  JS SDK for the same inputs.
- `setSecret` accepts any non-empty secret (it rejected non-hex secrets such as passphrases);
  `createMolecule` gives the molecule its source and remainder wallets and bundle, so it signs at
  the source wallet's OTS version (it signed at version 1); `queryWallets` applies its `token`
  filter; `Wallet::decryptMyMessage` decrypts (the NaCl key pair was stored public/private
  swapped and then overwritten by the ML-KEM key); `ResponseRequestAuthorization::getPublicKey`
  reads the validator key from payload `key`; `QueryBalance::createResponse` reads `Balance` under
  `data` and `ResponseBalance` accepts null fields; the HTTP header list is freed after each
  request (it leaked on every request). `ClientOperations` is the regression test.

### Security

- The reply to a request the client sent in the `CipherHash` envelope is accepted only if it is an
  envelope that decrypts for the client's wallet, or an errors-only reply (`data` absent, `null` or
  `{}`, so the validator's `errors` stay visible). Plaintext `data`, an envelope that does not
  decrypt and a 2xx body that is not JSON now throw `EncryptedTransportException`
  (`CipherHash: plaintext reply to an encrypted request`, `CipherHash: reply could not be
  decrypted`, `CipherHash: reply is not valid JSON`), which is not retried; until now such a reply
  was returned as if the validator had sent it. The PHP and C SDKs already applied this rule. The
  plaintext bootstrap operations (`__schema`, `ContinuId`, `AccessToken`, U-isotope
  `ProposeMolecule`) are unaffected. `EncryptedReplyRule` is the regression test.
- The WOTS+ signing key, its chunks and every intermediate chain value are wiped after signing,
  on error paths too (including kcore's chain buffer); `MemorySecretStorageProvider` wipes a
  secret when it is replaced, deleted, cleared or destroyed; AES-256-GCM decryption wipes the
  plaintext when the tag does not verify.

## [2.2.1] — 2026-10-27

### Added

- CI generates a CycloneDX SBOM from `.github/sbom-components.json`: the mlkem-native submodule, the
  KnishIO-Crypto-Core release packages bundled into the binary tarballs, the vendored nlohmann/json 3.11.3 and
  Keccak sources and the consumer-provided system libraries. `sbom.sh` checks the file against the submodule
  gitlink, the vendored files' SHA-256 and the publish workflow's pins, and OSV scans the pinned upstream
  commits on every push and weekly. Each GitHub Release attaches it as `knishio-client-cpp-<version>.cdx.json`.

### Changed

- `charsetBaseConvert` (the base-16 to base-17 conversion behind `Atom::hashAtoms` molecular
  hashes) is reimplemented as first-party long division over 32-bit limbs. Its output is
  unchanged: a differential run of 2,817 conversions against the previous implementation,
  cross-checked with Python's arbitrary-precision integers, produced identical strings. It now
  also rejects `baseFrom != 16` ("Only base 16 input is supported") and `baseTo == 1` ("Base must
  be between 2 and 256"), inputs the previous implementation ignored or never finished on.

### Removed

- The vendored `src/third_party/BigInt/` (Rossi/Vinokur `BigInt`, GPL-2.0-or-later). It was used
  only by `charsetBaseConvert`. `src/Molecule.cpp` and `src/Wallet.cpp` included its header
  without using it.

## [2.2.0] — 2026-10-21

### Changed

- `KnishIOClient` defaults to OTS version 2 and ML-KEM-1024. It creates keys and signs at OTS
  version 2 (was 1); ML-KEM-1024 stays the post-quantum transport parameter set, as it has been
  by default since 1.0.0 (ML-KEM-768 remains the opt-in step-back). An identity a version-2
  client signs for moves to version 2 and stays there, so the client needs a validator that
  accepts version 2 (0.8.0 or later). Pass `Builder().otsVersion(1)` (or set
  `Config::otsVersion = 1`) to keep version 1. Standalone `Wallet` construction still defaults to
  version 1.

## [2.1.0] — 2026-10-16

### Added

- `Molecule::verifyFromServerData` verifies a molecule exactly as a validator's GraphQL API
  serves it: RFC 3339 timestamps, `metasJson`, atoms carrying any version, and molecules served
  without their atom versions. It returns a `ServedVerification` (`molecularHash`, `verified`,
  `error`) and never throws; `Molecule::fromServerData` builds the molecule and
  `Molecule::toSignedTimestamp` normalizes a served `createdAt` to epoch milliseconds.
- `Atom::version` (optional). `Atom::jsonToObject` reads `version` and `index`, and
  `Molecule::toJson` writes `version` only when it is set, so molecules this SDK signs are
  unchanged. When every atom carries a version, `Atom::hashAtoms` hashes the structured view
  that `Atom::version4ViewJson` returns; the shared `version4-hash-vectors.json` cases pass.

## [2.0.0] — 2026-10-13

### Added

- Opt-in OTS v2 one-time signatures (64 chains, 8192-hex key, 5464-char base64 signature):
  - `Wallet(secret, token, position, saltLength, mlkemParameterSet, otsVersion = 1)` and the
    public `Wallet::ots_version` member (1 or 2);
  - `Wallet::generateWalletKey(secret, token, position, otsVersion = 1)` and
    `Wallet::checkedOtsVersion(otsVersion)`; any other version throws `std::invalid_argument`
    (`KnishIO: unsupported OTS version <n>; expected 1 or 2.`);
  - `Molecule::signingOtsVersion()`: the source wallet's version, or 1 without one.
    `Molecule::sign` derives its key at that version.
- `knishio::SignatureMalformedException` and `knishio::SignatureMismatchException`, both
  derived from `MoleculeException`.
- `knishio::WalletCrypto::isSignableHash(hash)`: true for exactly 64 characters of `[0-9a-g]`.
- `tests/ots_v2_vectors.cpp`, registered as `OtsV2RoundTrip` (always runs) and `OtsV2Vectors`
  (the shared OTS v2 vectors; skipped with exit code 77 in a standalone checkout).
- **Client-level OTS version.** `KnishIOClient::Config::otsVersion` and
  `KnishIOClient::Builder::otsVersion(int)` (1 default, or 2; any other value throws
  `std::invalid_argument`), and `KnishIOClient::getOtsVersion()`. Keys the client creates from
  its secret (the first source wallet, the AUTH wallet, `createWallet`, token, credited and
  claim wallets) use it. Registered as the always-running `OtsV2Client` test.
- `Wallet::detectOtsVersion(secret, token, position, address, preferred)`: the OTS version
  whose derived address equals `address`, or `std::nullopt`. `Wallet::setOtsVersion()` for a
  wallet that holds no key; changing a keyed wallet's version throws `std::logic_error`
  (`KnishIO: cannot change the OTS version of a keyed wallet.`).

### Changed

- With `KNISHIO_USE_KCORE=ON`, OTS v2 wallet addresses are computed by kcore
  (`kcore_wots_address_v2`); the option now requires `KnishIOCryptoCore` 0.2.0. Test
  `OtsV2AddressEquivalence` checks v1 and v2 addresses against the reference computation.
- `Molecule::verifyOts` returns `void` and verifies v1 and v2 signatures (2048 or 8192 hex, or
  their strict base64 form). It throws `SignatureMalformedException` for a molecular hash that
  is not 64 characters of `[0-9a-g]` or a malformed signature, and `SignatureMismatchException`
  when the signature does not match `atoms[0].walletAddress`. Callers that tested its `bool`
  result must catch these instead. `Molecule::verify` still returns `false` on either.
- `Molecule::check` lets both exceptions propagate unchanged, and
  `KnishIOClient::submitMolecule` rethrows any `MoleculeException` unchanged.
- `Molecule::sign` throws `SignatureMalformedException` when the molecular hash is not 64
  characters of `[0-9a-g]`.
- `Wallet::generateWalletKey` hashes a non-hex secret (SHAKE256, 1024 bits) or non-hex position
  (SHAKE256, 256 bits) instead of rejecting it, matching the other SDKs. An empty secret or
  position still throws `std::invalid_argument`.
- Remainder, ContinuID and buffer wallets that `KnishIOClient` builds alongside a source wallet
  take the higher of the source wallet's and the client's OTS version; burn wallets use the
  source wallet's version.
- A client set to `otsVersion(2)` creates the ContinuID head, token remainders and deposit buffer
  of every molecule it signs at version 2, so an identity created at version 1 moves to version 2
  on its next sign-in or molecule. A client at version 1 keeps a version 2 identity at version 2.
- Wallets the ledger returns for this client (the ContinuID head the USER-signed operations
  sign from and the login pointer, and the balance wallets transfers, burns, buffer deposits
  and withdrawals, replenishment and fusion use) are used at the OTS version their address was
  derived at. Those operations throw `WalletException` (`KnishIO: wallet <address> is not
  derived from this secret at position <position> under OTS version 1 or 2.`) when neither
  version derives the address; the login pointer falls back to an AUTH wallet as before.
- Hex and character-class checks cast to `unsigned char` before calling `std::isxdigit`.

### Notes

- 2.0.0 is a major release: `Molecule::verifyOts` returns `void` instead of `bool` and reports a
  failed check by throwing `SignatureMalformedException` or `SignatureMismatchException` (see
  Changed). The shared library's SOVERSION follows the major version, so it is now
  `libknishio-client-cpp.so.2` (`libknishio-client-cpp.2.dylib` on macOS); programs linked
  against 1.x must be rebuilt.

## [1.3.1] — 2026-10-09

### Fixed

- The self-test's negative (anti-cheating) section ran no checks: it printed a skip, and
  `cpp-results.json` reported `negativeCases` as `skipped: true, testCount: 0`. It now runs
  three cases, each passing only on its own rejection:
  - an unsigned transfer (empty molecular hash) must fail `Molecule::verifyMolecularHash`;
  - a signed transfer whose hash has one character changed must fail it, after its
    uncorrupted control verified;
  - a signed −1000/+500/+100 transfer must fail `Molecule::verifyTokenIsotopeV`, while its
    hash and one-time signature verify.

  `Molecule::verify` must reject all three. `negativeCases` now reports `testCount: 3`. The
  library is unchanged.

## [1.3.0] — 2026-10-04

### Added

- `KNISHIO_USE_KCORE` CMake option (default OFF). When ON, the SDK links the KnishIO Crypto Core
  (`find_package(KnishIOCryptoCore 0.1.0)`, `KnishIO::kcore-static`) and uses it for the WOTS+
  wallet address, the signing and verification chain loops, and ML-KEM-1024/768 keypair,
  encapsulation and decapsulation. Only 2048/128-character lowercase hex with counts 0..64 goes
  to kcore; anything else, or a kcore failure on the WOTS+ paths, runs the existing code, so a
  verification verdict never depends on the build option.
- `KnishIOClient::createMeta(metaType, metaId, meta)`: proposes an M-isotope meta molecule plus
  ContinuID, signed by the USER wallet at the live ContinuID position. Test `CreateMetaMolecule`.
- CI job `gate-kcore`: the build, `cpp_self_test` and ctest with `KNISHIO_USE_KCORE=ON` against
  the sha256-pinned kcore 0.1.0 linux-x64-gnu release package, on every push. The job also
  asserts that configure reports `kcore: KnishIOCryptoCore 0.1.0`.
- Thread-safety contract (README "Thread safety"; `KnishIOClient` class comment): a
  `KnishIOClient` instance is not thread-safe, so use one per thread or guard a shared one with a
  mutex; Wallet and Molecule signing/verification on separate objects are thread-safe.
  Documentation only, no behaviour change.

### Changed

- The prebuilt release packages (`linux-x86_64`, `macos-arm64`) are built with
  `KNISHIO_USE_KCORE=ON` against the sha256-pinned kcore 0.1.0 package for their platform
  (linux-x64-gnu, darwin-universal) and bundle it in the same prefix: `include/kcore.h`,
  `lib/libkcore.*`, `lib/cmake/KnishIOCryptoCore/`, and kcore's `LICENSE` under
  `share/licenses/knishio-crypto-core/`. The installed `KnishIOClientCPPConfig.cmake` finds kcore
  from that prefix. The source tarball and source builds keep `KNISHIO_USE_KCORE` OFF by default.

### Notes

- The bundled kcore includes its shared library (`libkcore.so*` / `libkcore*.dylib`) next to
  `libkcore.a`, although the SDK links kcore statically: kcore's exported CMake targets import
  both `KnishIO::kcore` and `KnishIO::kcore-static` and check that every referenced file exists,
  so `find_package(KnishIOCryptoCore)` fails without it.

## [1.2.4] — 2026-09-29

### Fixed

- createToken sends tokenUnits as [id, name, metas] triples (a bare id becomes [id, id, {}]), the
  form every other unit operation already uses; pinned by the create_token_units vector.

## [1.2.3] — 2026-09-28

### Fixed

- `replenishToken(token, amount, units)` is new: it mints more supply of an existing token with a
  `token` C atom whose meta `action` is `add`, signed from the ContinuID pointer like
  `createToken`, plus the ContinuID atom. The atom credits the identity's existing wallet for the
  token (or a new one) and names it in the metas `address`, `position`, `pubkey` and, when the
  wallet has one, `batchId`; stackable units ride as `tokenUnits` triples and set the value.
  Validator 0.6.0 and later accept it from the token's creator for supply `infinite` or
  `replenishable`. The C++ SDK had no replenish.
- `fuseToken(bundleHash, tokenSlug, newTokenUnitId, fusedTokenUnitIds)` is new: it fuses two or
  more stackable units into one new unit with V (source, the fused units), V (burn, all fused
  units but the last), F (the new unit, whose `fusedTokenUnits` meta lists the fused units) and V
  (the kept units) — the molecule validator 0.6.0 and later accept. The C++ SDK had no fusion.
- `withdrawBufferToken()` debits the bundle's buffer wallet (`Balance(type: "buffer")`) and puts
  the remainder at a fresh position. It debited the highest-balance regular wallet and credited
  the remainder back to the signing position, behind a spent one-time key; validator 0.6.1
  rejects both. An optional `sourceWallet` selects the buffer wallet.
- Every molecule a client operation builds now passes `Molecule::check()` before it is sent: a
  USER-signed molecule without its ContinuID atom throws `AtomsNotFoundException`, a failed hash,
  conservation or signature check `KnishIOException`, and nothing is sent. `proposeMolecule()`,
  the raw path for a caller-built molecule, sends it unchecked (it ran `Molecule::verify()` before).
- `queryWallets()` returns each wallet's `tokenUnits` and `batchId`.
- Release packaging (14285f4): the release package installs a self-contained header tree under
  `include/knishio` (1.2.2 installed headers that included the uninstalled `TokenUnit.h` and
  subdirectory paths flattening had destroyed); the CMake package config exports
  `KnishIO::ClientCPP` and `KnishIO::ClientCPPStatic` and finds every dependency they link; the
  GitHub Release gains `knishio-client-cpp-<ver>-src.tar.gz`, which carries the
  `external/mlkem-native` submodule the GitHub source archive omits; and CI builds a consumer
  against the relocated package (every header alone, plain `-I/-L`, `find_package`) before any
  Release exists.
- The source tarball pins symlink member modes to `0777`, so it is byte-identical whether it is
  built on macOS or Linux.

## [1.2.2] — 2026-09-26

### Fixed

- A returning user's login is now signed from the ContinuID pointer with the USER wallet
  registered there, so validator 0.5.0 and later issue a proven token and the user keeps read
  and subscription access to permissioned and private cells. `requestAuthToken()` queries
  `ContinuId(bundle, token: USER)` first; a first login, or one with no usable pointer, is
  unchanged. A rejected pointer-signed login falls back once to the previous unproven login, so
  one call sends at most two authorization molecules. `ProvenRelogin` is the regression test.

### Security

- `Molecule::verifyOts()` no longer honours a `signingWallet` meta on atoms[0]: it compares the
  address recovered from the one-time signature with atoms[0]'s `walletAddress` only. Since 1.2.1
  a molecule that claimed one wallet's address, carried another wallet's signature and named that
  signer in the meta passed `Molecule::verify()`, so an offline verifier using it (as knishproof
  does with the TS and Rust SDKs) reported it valid and attributed it to the claimed wallet.
  Validator 0.5.0 and later reject the meta on every isotope. `SigningWalletForgery` is the
  regression test, on a fixture shared byte-for-byte by all eight SDKs.

### Notes

- Tests only: test: count only peers that pass, and report what the self-test did not check (612b3a3).
- Tests only: test: default-initialize the self-test result members GCC and clang flagged (888a029).

## [1.2.1] — 2026-09-23

### Changed

- `Molecule::sign(secret, anonymous = false, compressed = true)` base64-compresses the 2048-hex
  one-time signature to 1368 characters before splitting it across the atoms, as every other
  SDK's 1.2.x does. Existing two-argument calls compile unchanged.
- `Molecule::enumerate()` and `Molecule::normalize()` return `std::vector<int8_t>` instead of
  `std::vector<char>`; code that names the element type switches to `int8_t` or `auto`. These
  installed-header changes ship in a patch release to keep the C++ SDK in step with the fleet's
  1.2.x.

### Fixed

- Signatures are byte-identical to the other seven SDKs': 684 + 684 base64 characters on the
  frozen `wotsSignedMetadataMolecule` vector, where 1.2.0 emitted 1024 + 1024 hex characters that
  no other SDK accepts.
- Where plain `char` is unsigned (aarch64), `enumerate()` and `normalize()` turned the −8..8 hash
  symbols into 248..255, so no verifier accepted a signature made there, this SDK's own included.
- Splitting the 2048-character signature across n atoms used `std::round` for the chunk size,
  which produced more chunks than atoms whenever `ceil(2048 / round(2048 / n)) > n`; the extra
  chunks were written past the end of the atom list (undefined behaviour). Up to 64 atoms that
  happens at 21 sizes: 6, 11, 14, 17, 20, 22, 23, 24, 28, 30, 31, 33, 34, 37, 40, 51, 52, 55, 58,
  60 and 62. It now uses integer ceiling division, as the JS reference and the C SDK do.
- `Molecule::verifyOts()` base64-decodes a signature that is not 2048 hex characters and rejects
  one that does not decode to 2048, the JS reference rule; 1.2.0's rejected every compressed
  signature, that is, every other SDK's. It also honours a `signingWallet` address in atoms[0]'s
  meta, as the JS reference and the Rust validator do.
- The SDK builds on Linux with libstdc++ (missing `<memory>` and `<cmath>` includes, and
  `std::fabsl`).
- `normalize()`'s documentation no longer claims the scheme reveals exactly half the key.

### Security

- In 1.2.0 and earlier `Molecule::verify()` did not check the one-time signature, so a molecule
  with a forged or corrupted signature passed it; `KnishIOClient` uses it as its pre-send check.
  It now requires a valid one-time signature.

### Notes

- CI and the publish workflow now run `ctest`. Until this release they built the unit tests
  without running them, so `WotsSignatureParity` (the regression test for the signature fixes
  above), `LegacyMlkem768Compat` and the other ctest entries ran only locally. `CipherHashLive`
  reports Skipped, not Passed, when `CIPHERHASH_TEST_URL` is unset.
- Evidence: the aarch64 edge-kit rig (stock Ubuntu 22.04, no network). In its round 2 all seven
  other SDKs accept this SDK's molecules; in its round 3 this SDK rejects all seven peers'
  molecules whose signature had one character changed.

## [1.2.0] — 2026-09-20

### Added

- `http::EncryptedTransportException` (derives `GraphQLException`) in
  `include/http/GraphQLClient.h`.

### Changed

- `http::GraphQLClient` **fails closed**: `EncryptedTransportException("Authorized wallet
  missing.")` / `("Server public key missing.")` instead of sending the request in plaintext, with
  the bypass set decided first. The retry loop and `KnishIOClient` rethrow it immediately — no
  amount of retrying supplies a missing key.

### Notes

- Both live CipherHash cases (`tests/cipherhash_live_test.cpp`) passed against
  `testnet.knish.io` on 2026-09-20 at ML-KEM-1024 and ML-KEM-768, including the validator
  refusing a plaintext query from an `encrypt=true` session.

## [1.1.0] — 2026-09-12

### Added

- **Hardware-compatible envelope secret storage layer** (`knishio::storage`, `KnishIO::storage`) adhering to the cross-SDK envelope specification:
  - `SecretEnvelope`: AES-256-GCM authenticated encryption with PBKDF2-HMAC-SHA256 key derivation (100,000 iterations, 16-byte random salt, 12-byte random IV, 16-byte authentication tag appended to ciphertext, standard padded Base64 encoding).
  - Cross-SDK `SecretStorageMetadata` wire format with required camelCase keys (`bundleHash`, `createdAt`, `hardwareBacked`, `providerType`) and optional `label` (omitted when empty, never null). Deserialization tolerates legacy `snake_case` keys for backwards compatibility.
  - `SecretStorageProvider` interface with `AesGcmSecretStorageProvider` (software envelope encryption) and `MemorySecretStorageProvider` (in-memory provider for testing).
  - `StorageBackend` pluggable persistence interface with `MemoryStorageBackend` and `FileStorageBackend` (atomic write via temporary file + rename, 0600 restrictive file permissions).
  - `SecureMemory`: RAII wrappers (`SecureBytes`, `SecureString`), scoped helpers (`withSecureBytes`, `withSecureString`), buffer zeroization (`zeroizeBytes`, `zeroizeString`), and constant-time comparisons (`constantTimeEquals`).
  - `SecretStorageException` with typed factory methods (`notFound`, `decryptionFailed`, `unavailable`).
  - Comprehensive unit and cross-platform vector test suite (`test_secret_storage`) verifying frozen TypeScript envelope decryption (`cross-sdk-pass` -> `MASTER-SECRET-CROSS-SDK-PROBE`), camelCase metadata key enforcement, round trip, wrong passphrase rejection, and corruption detection.
  - Secret recovery contract support (`RECOVERY_KEY_PREFIX = "knishio:recovery:"`):
    - Extended `StorageOptions` with `recoveryPassphrase` (`std::optional<std::string>`) and `allowUnrecoverable` (`bool`, default `false`).
    - Added `recoverSecret(bundleHash, recoveryPassphrase, options)` to `SecretStorageProvider` interface.
    - In `AesGcmSecretStorageProvider` and `MemorySecretStorageProvider`: dual-sealing of secondary recovery envelope under `recoveryPassphrase` (`providerType: "aes-gcm"`, `hardwareBacked: false`) to `knishio:recovery:<bundleHash>`, atomic deletion of both primary and recovery keys in `deleteSecret`, exclusion of recovery keys from `listSecrets()`, and zero-leak re-enrollment in `recoverSecret()`.
    - Comprehensive recovery unit tests in `test_secret_storage` covering primary/recovery storage, list filtering, primary loss simulation, fail-closed bad-passphrase rejection, byte-identical restoration under fresh ciphertext, and cascade deletion.

## [1.0.0] — 2026-09-10

### Added

- A wallet now decrypts records addressed to **its own ML-KEM-768 identity even when configured at
  ML-KEM-1024**, by deriving that identity on demand from the same 64-byte wallet seed. The seed is
  parameter-set-independent, so both identities belong to one wallet; only the final
  `keypair_derand` call differs. Reading pre-bump 768 records therefore needs no configuration
  change and no second wallet. `Wallet::mlkemDecryptToString()` dispatches on the decoded
  ciphertext's length (1088 → ML-KEM-768, 1568 → ML-KEM-1024) and the derived private key is
  zeroized when it leaves the decrypting scope — it is never cached on the wallet.
- `Wallet::decryptMyMessageML()` tries both identities' `CipherHash` map keys, so a `CipherHash`
  envelope a pre-bump peer addressed to `hashShare(our_768_pubkey)` is found rather than missed.

  Encapsulation and the advertised public key are unchanged and remain single-set: inbound is
  permissive, outbound is strict. Reading a 768 record you own downgrades nothing — its
  confidentiality was fixed at 768 by the sender — whereas permissive outbound would be a real
  downgrade vector.

### Changed

- **ML-KEM-1024 is the default parameter set** for the post-quantum transport, replacing
  ML-KEM-768. `Wallet`'s fifth constructor argument (`mlkemParameterSet`) and
  `KnishIOClient::Builder::mlKemParameterSet()` select it (`1024` default, `768` step-back).
- `Wallet::encryptMessageML()` is strict and **throws** `std::invalid_argument` on a wrong-length
  recipient key rather than silently downgrading to whatever the peer advertised.

### Removed

- The four backward-compatibility shims on `Wallet`: `encryptMessageML768()`,
  `decryptMessageML768()`, `encryptStringML768()` and `decryptMyMessageML768()`. Use
  `encryptMessageML()`, `decryptMessageML()`, `encryptStringML()` and `decryptMyMessageML()`. No
  aliases are retained.

### Fixed

- The self-test's cross-SDK validation result is counted in the exit-code tally. `total_tests` was
  12 while the tally summed eleven booleans, so the binary printed success and exited 0 even when
  every peer molecule failed to validate or decrypt.
- The self-test's default shared-results directory is `../shared-test-results`, one level lower
  than the previous `../../shared-test-results`, so it now matches the SDK-root-relative
  convention the fixture lookups in the same file already use. The orchestrated cross-SDK run
  overrides this with `KNISHIO_SHARED_RESULTS` and is unaffected either way; the default matters
  only for a standalone run, which resolves it against the process working directory.
- `Wallet::mlkemDecryptToString()` verifies the length of the ML-KEM private key before
  decapsulating. `mlkem768_dec`/`mlkem1024_dec` read 2,400/3,168 bytes from the pointer they are
  given, and the secret key was passed unchecked, so a wallet constructed without a secret — which
  leaves the key vector empty — caused an out-of-bounds read off a zero-length buffer rather than a
  clean failure. Both the configured-parameter-set path (pre-existing) and the new sibling-identity
  path now throw `std::invalid_argument` instead.

### Notes

- The ML-KEM-1024 cutover is a breaking API change, so it takes the 1.0.0 line.
- **Session-snapshot parameter-set persistence does not apply to this SDK.** The sibling SDKs gained
  it in this release; C++ has no `AuthToken` at all — `class AuthToken;` is forward-declared in
  `src/KnishIOClient.h` and never defined, and `KnishIOClient` holds the JWT as
  `std::optional<std::string>`. There is no snapshot to carry a parameter set.
- A frozen pre-bump ML-KEM-768 auth molecule (`vectors.legacyMlkem768AuthMolecule` in
  `cross-platform-test-vectors.json`) is validated by this SDK from a 1024-default build
  (`tests/legacy_mlkem768_compat.cpp`, CTest `LegacyMlkem768Compat`), so the compatibility claim
  rests on a signed artifact rather than on parameter-set-independent hashing. That leg covers
  `Molecule::verify()` — molecular hash plus isotope-V conservation. `Molecule::verify()`
  deliberately does not call `verifyOts()`, which needs the sender's wallet and is not wired in;
  this release does not change that.

## [0.9.4] — 2026-08-17

### Security

- **ML-KEM-768 encapsulation now draws its randomness from the platform CSPRNG.** It
  previously used the mlkem-native *test* RNG stub (`external/mlkem-native/test/notrandombytes/notrandombytes.c`,
  a SURF PRNG seeded with a compile-time constant — the digits of π), which was compiled
  into the shipped library and supplied the only `randombytes()` in the link. Because ML-KEM
  derandomizes K-PKE (`r = G(m ‖ H(ek))`), the 32-byte message `m` is the sole entropy in an
  encapsulation — so every process replayed the same sequence of ciphertexts and shared
  secrets, making the AES-256-GCM key of any *sent* message recoverable by an attacker.
  `src/Wallet.cpp` (`encryptMessageML768`) now generates `m` with OpenSSL `RAND_bytes` and
  calls the derandomized `crypto_kem_enc_derand`; `MLK_CONFIG_NO_RANDOMIZED_API` compiles out
  the randomized path (and the stub) entirely, and `notrandombytes.c` is removed from the
  build. Decapsulation, key generation, and cross-SDK parity are byte-unchanged (self-test
  10/10, Cross-SDK ✅, 6 frozen molecular hashes intact). A new cross-process determinism test
  (`tests/mlkem_encaps_entropy.cpp`, CTest `MlkemEncapsEntropy`) fails on the old behavior and
  passes on the fix.

## [0.9.3] — 2026-08-05

### Added

- Classical NaCl cross-platform parity vectors asserted in the test suite.

### Changed — cross-SDK gauntlet reporting integrity

- The self-test now publishes cross-validation **coverage**, not just a verdict:
  `crossValidation.{ran,targetsExpected,targetsValidated}` and `runId` sit alongside
  `crossSdkCompatible` in the results file. The boolean alone could not distinguish
  "validated every peer, all passed" from "validated nothing and so found no failures".
- `crossSdkCompatible` now defaults to **false** and must be earned. It was `true`, so every early return out of cross-validation published a pass.
- Cross-validation **fails** instead of reporting "compatible" when the shared results
  directory is missing or holds no peer results. Absence of evidence is not evidence of
  compatibility.
- Round 1 no longer asserts a cross-SDK verdict it cannot have; it records that no
  cross-validation ran.
- A coverage floor is required before a pass: every expected peer must have been validated,
  in addition to no individual check having failed.
- Each peer is now checked for all 7 required molecule types. The validation loop iterates
  the molecule keys that are **present**, so an omitted molecule was indistinguishable from
  a validated one.
- The Round-2 molecule preserve-block gains a drift guard. It is itemized, and in
  Round-2-only mode it is the sole source of the molecules this SDK republishes, so a
  type missing from it is republished empty and destroys Round 1's work.

Contract for these fields: `sdks/canonical-test-keys.json` in the KnishIOClientSDK
monorepo. Audit: `docs/audits/REPORTING-INTEGRITY-2026-08-05.md`.

## [0.9.2] — 2026-07-12

Coordinated dependency-security release across all 8 SDKs. Release record:
`docs/sdk-release-0.9.2-execution-2026-07-12.md` (monorepo).

### Security

- `mlkem-native` bumped to v1.2.0, picking up upstream zeroization and an
  x86-64 assembly overread fix.

### Changed

- `nlohmann/json` bumped to 3.11.3.
- `SDK_VERSION` constants bumped alongside the CMake project version.

### Fixed

- Round-2 self-test results are preserved rather than clobbered, which had made
  cross-SDK validation flaky when rounds ran in parallel.

### Notes

- `0.9.1` was staged in `CMakeLists.txt` on 2026-06-30 (an actionable message for
  the ML-KEM key-size guard) but was never tagged. That change ships in `0.9.2`.

## [0.9.0] — 2026-06-29

Coordinated `0.9.0` across all 8 SDKs, marking the post-quantum ML-KEM transport
milestone. Runbook: `docs/sdk-release-audit-2026-06-29.md` (monorepo).

### Added

- **ML-KEM768 CipherHash encrypted transport** (PQ Phase E), backed by
  `mlkem-native` vendored as a git submodule at `external/mlkem-native` — clone
  with `--recursive`.
- Live wiring of the whole client: `GraphQLClient` transport with TLS and
  `X-Auth-Token`, `initAuthorization` / `requestAuthToken` → live JWT,
  `proposeMolecule`, `createToken`, `createWallet`, `claimShadowWallet`, and
  batched/shadow `transferToken` — all accepted by a live validator.
- Stackable (NFT) support: `TokenUnit`, `Wallet::splitUnits`, `tokenUnits`
  emission on `initValue` and in `createToken`, `tokenUnits` exposed on
  `queryBalance`, and a multi-recipient stackable transfer builder.
- `burnToken` as a canonical 3-V-atom zero-sum molecule.
- Buffer family: builders, the `isotopeV` bypass, and client wrappers, with
  `testBufferFamily` driven off `canonical-patent-vectors.json`.
- `tokenCreation`, `walletCreation`, and `shadowWalletClaim` cross-SDK parity
  (7/8 each), plus the `mlkem768` keygen + decrypt vector and a "decrypt their
  message" ML-KEM768 cross-validation.
- A clang-tidy lint gate (`bugprone-*` / `performance-*`, warnings-as-errors) and
  the repo's first CI workflow — build, self-test, and lint, born-enforced.

### Changed

- AES-256-GCM migrated from libsodium to the OpenSSL EVP interface: portable, and
  no longer gated on AES-NI.
- The classical NaCl path is documented as non-PQ in `crypto.cpp` / `crypto.h`.

### Fixed

- The build now produces a real shared `.dylib` (the `SHARED` keyword had been
  omitted).
- SHAKE256 empty-input handling, and correction of bogus test vectors (14/14).
- Response getters corrected to the actual `ProposeMolecule` payload shapes.
- Missing `<cstdint>`, `<cstring>`, and `<optional>` includes.
- Debug output on stderr stripped from library code.

### Notes

- Local version `0.8.1` was staged on 2026-06-15 (the tokenCreation /
  walletCreation / shadowWalletClaim parity work) but was never tagged; it
  reaches consumers here.

## [0.8.0] — 2026-06-14

First release of the modern C++ SDK line. The manifest had carried `1.0.0` since
the 2025-10-08 omnibus catch-up commit; it was set **down** to `0.8.0` to join the
coordinated SDK version line, which is the honest description of the SDK's
maturity at that point.

### Fixed

- Molecule construction and the ML-KEM seed reconciled to the JS reference,
  bringing the C++ SDK into 4-SDK parity.

## Earlier releases

`0.1.37` (2019) predates this SDK's modern line entirely. See the git history.

[Unreleased]: https://github.com/WishKnish/KnishIO-Client-CPP/compare/2.5.0...HEAD
[2.5.0]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/2.5.0
[2.4.0]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/2.4.0
[2.3.1]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/2.3.1
[2.3.0]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/2.3.0
[2.2.1]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/2.2.1
[2.2.0]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/2.2.0
[2.1.0]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/2.1.0
[2.0.0]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/2.0.0
[1.3.1]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/1.3.1
[1.3.0]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/1.3.0
[1.2.4]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/1.2.4
[1.2.3]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/1.2.3
[1.2.2]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/1.2.2
[1.2.1]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/1.2.1
[1.2.0]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/1.2.0
[1.1.0]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/1.1.0
[1.0.0]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/1.0.0
[0.9.4]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/0.9.4
[0.9.3]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/0.9.3
[0.9.2]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/0.9.2
[0.9.0]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/0.9.0
[0.8.0]: https://github.com/WishKnish/KnishIO-Client-CPP/releases/tag/0.8.0
