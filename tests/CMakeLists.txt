# KnishIO Client C++ SDK Tests
# 
# This CMake file builds the test suite for the KnishIO Client C++ SDK

cmake_minimum_required(VERSION 3.20)

# Enable testing
include(CTest)

# Find dependencies for testing
find_package(Threads REQUIRED)

# Test sources
set(TEST_SOURCES
    shake256_validation.cpp
)

# Create SHAKE256 validation test
add_executable(test_shake256_validation shake256_validation.cpp)
target_link_libraries(test_shake256_validation 
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)

target_compile_features(test_shake256_validation PRIVATE cxx_std_20)

# Add test properties
set_target_properties(test_shake256_validation PROPERTIES
    OUTPUT_NAME "shake256_validation"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)

# Register the test with CTest
add_test(
    NAME SHAKE256Validation
    COMMAND test_shake256_validation
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)

# Set test properties
set_tests_properties(SHAKE256Validation PROPERTIES
    LABELS "cryptography;validation;core"
    TIMEOUT 60
    # The target is `test_shake256_validation` but OUTPUT_NAME renames the binary to
    # `shake256_validation`; use the target-file genex so REQUIRED_FILES points at the
    # actual built path (a bare target name was looked up as a literal file → "Not Run").
    REQUIRED_FILES $<TARGET_FILE:test_shake256_validation>
)

# PQ-transport (Phase E): live ML-KEM CipherHash round-trip test. Gated at runtime on
# CIPHERHASH_TEST_URL: unset, it exits 77 and ctest reports it Skipped, not Passed.
add_executable(cipherhash_live_test cipherhash_live_test.cpp)
target_link_libraries(cipherhash_live_test
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(cipherhash_live_test PRIVATE cxx_std_20)
set_target_properties(cipherhash_live_test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME CipherHashLive
    COMMAND cipherhash_live_test
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(CipherHashLive PROPERTIES
    LABELS "integration;network;pq-transport"
    TIMEOUT 60
    SKIP_RETURN_CODE 77
)

# Live OTS version migration test. Gated at runtime on OTS_MIGRATION_TEST_URL: unset, it exits 77
# and ctest reports it Skipped, not Passed.
add_executable(ots_migration_live_test ots_migration_live_test.cpp)
target_link_libraries(ots_migration_live_test
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(ots_migration_live_test PRIVATE cxx_std_20)
set_target_properties(ots_migration_live_test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME OtsMigrationLive
    COMMAND ots_migration_live_test
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(OtsMigrationLive PROPERTIES
    LABELS "integration;network"
    TIMEOUT 120
    SKIP_RETURN_CODE 77
)

# PQ-transport (Phase E): an encryption-enabled client must fail CLOSED when the ML-KEM transport
# keys are missing, while still letting the (unencryptable) auth-bootstrap operations through.
# No validator needed — the URI is a closed loopback port.
add_executable(encrypted_transport_fail_closed encrypted_transport_fail_closed.cpp)
target_link_libraries(encrypted_transport_fail_closed
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(encrypted_transport_fail_closed PRIVATE cxx_std_20)
set_target_properties(encrypted_transport_fail_closed PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME EncryptedTransportFailClosed
    COMMAND encrypted_transport_fail_closed
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(EncryptedTransportFailClosed PROPERTIES
    LABELS "pq-transport;security;unit"
    TIMEOUT 60
    REQUIRED_FILES $<TARGET_FILE:encrypted_transport_fail_closed>
)

# PQ-transport (Phase E): the reply to a request the client wrapped in the CipherHash envelope is
# accepted only as a decryptable envelope or an errors-only reply; plaintext data, an undecryptable
# envelope and a non-JSON 200 body fail closed. Driven against the loopback stub validator.
add_executable(encrypted_reply_rule encrypted_reply_rule.cpp)
target_link_libraries(encrypted_reply_rule
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(encrypted_reply_rule PRIVATE cxx_std_20)
set_target_properties(encrypted_reply_rule PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME EncryptedReplyRule
    COMMAND encrypted_reply_rule
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(EncryptedReplyRule PROPERTIES
    LABELS "pq-transport;security;unit"
    TIMEOUT 60
    REQUIRED_FILES $<TARGET_FILE:encrypted_reply_rule>
)

# Prove-the-gate: ML-KEM encapsulation must draw its message m from a fresh CSPRNG,
# not the mlkem-native test RNG stub. Cross-process determinism = the bug.
# See run_encaps_entropy_twice.cmake.
add_executable(mlkem_encaps_entropy mlkem_encaps_entropy.cpp)
target_link_libraries(mlkem_encaps_entropy
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(mlkem_encaps_entropy PRIVATE cxx_std_20)
set_target_properties(mlkem_encaps_entropy PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME MlkemEncapsEntropy
    COMMAND ${CMAKE_COMMAND} -DEXE=$<TARGET_FILE:mlkem_encaps_entropy>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/run_encaps_entropy_twice.cmake
)
set_tests_properties(MlkemEncapsEntropy PROPERTIES
    LABELS "crypto;rng;pq"
    TIMEOUT 60
    REQUIRED_FILES $<TARGET_FILE:mlkem_encaps_entropy>
)

# A 1024-default build must still READ pre-bump ML-KEM-768 records (dual-identity inbound
# decryption, both hash shares on the map-addressed path) and must still validate a frozen
# pre-bump signed 768 auth molecule. Fixture path is baked in so the test does not depend on
# the working directory; KNISHIO_CROSS_PLATFORM_VECTORS still overrides it.
add_executable(legacy_mlkem768_compat legacy_mlkem768_compat.cpp)
target_link_libraries(legacy_mlkem768_compat
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(legacy_mlkem768_compat PRIVATE cxx_std_20)
target_compile_definitions(legacy_mlkem768_compat PRIVATE
    KNISHIO_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/cross-platform-test-vectors.json"
)
set_target_properties(legacy_mlkem768_compat PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME LegacyMlkem768Compat
    COMMAND legacy_mlkem768_compat
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(LegacyMlkem768Compat PROPERTIES
    LABELS "crypto;pq;compatibility;vectors"
    TIMEOUT 120
    REQUIRED_FILES $<TARGET_FILE:legacy_mlkem768_compat>
)

# ML-DSA-87 against the shared cross-SDK vectors vendored at fixtures/mldsa-vectors.json (a
# missing file fails): keygen, exact deterministic and fixed-rnd signatures through the internal
# sign-with-rnd entry point, verification, and the wallet identity rule. The backend check makes
# the kcore lane prove it signed with kcore.
add_executable(mldsa_vectors mldsa_vectors.cpp)
target_link_libraries(mldsa_vectors
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(mldsa_vectors PRIVATE cxx_std_20)
target_compile_definitions(mldsa_vectors PRIVATE
    KNISHIO_MLDSA_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/mldsa-vectors.json"
)
if(KNISHIO_USE_KCORE AND KNISHIO_KCORE_HAS_MLDSA)
    target_compile_definitions(mldsa_vectors PRIVATE KNISHIO_EXPECT_MLDSA_BACKEND="kcore")
else()
    target_compile_definitions(mldsa_vectors PRIVATE KNISHIO_EXPECT_MLDSA_BACKEND="mldsa-native")
endif()
set_target_properties(mldsa_vectors PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME MldsaVectors
    COMMAND mldsa_vectors
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(MldsaVectors PROPERTIES
    LABELS "crypto;pq;vectors;parity;signature"
    TIMEOUT 120
    REQUIRED_FILES $<TARGET_FILE:mldsa_vectors>
)

# The WOTS+ one-time signature must be byte-compatible with the other seven SDKs in BOTH
# directions: C++ must produce the 1368-char base64 form they produce (chunked with ceil, so
# chunks == atoms), and accept the signatures they emit — including the uncompressed 2048-hex
# form the JS reference, the C SDK and the Rust validator all still accept. Fixture path is
# baked in; KNISHIO_CROSS_PLATFORM_VECTORS still overrides it.
add_executable(wots_signature_parity wots_signature_parity.cpp)
target_link_libraries(wots_signature_parity
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(wots_signature_parity PRIVATE cxx_std_20)
target_compile_definitions(wots_signature_parity PRIVATE
    KNISHIO_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/cross-platform-test-vectors.json"
)
set_target_properties(wots_signature_parity PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME WotsSignatureParity
    COMMAND wots_signature_parity
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(WotsSignatureParity PROPERTIES
    LABELS "crypto;signature;vectors;parity"
    TIMEOUT 120
    REQUIRED_FILES $<TARGET_FILE:wots_signature_parity>
)

# OTS v2 (64-chain WOTS+). OtsV2RoundTrip always runs. OtsV2Vectors reads the vendored copy of the
# shared OTS v2 vectors in tests/fixtures/ (KNISHIO_OTS_V2_VECTORS overrides the path); a missing
# or unreadable file fails the test.
add_executable(ots_v2_vectors ots_v2_vectors.cpp)
target_link_libraries(ots_v2_vectors
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(ots_v2_vectors PRIVATE cxx_std_20)
target_compile_definitions(ots_v2_vectors PRIVATE
    KNISHIO_OTS_V2_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/ots-v2-vectors.json"
)
set_target_properties(ots_v2_vectors PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME OtsV2RoundTrip
    COMMAND ots_v2_vectors roundtrip
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(OtsV2RoundTrip PROPERTIES
    LABELS "crypto;signature;ots"
    TIMEOUT 120
    REQUIRED_FILES $<TARGET_FILE:ots_v2_vectors>
)
add_test(
    NAME OtsV2Vectors
    COMMAND ots_v2_vectors vectors
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(OtsV2Vectors PROPERTIES
    LABELS "crypto;signature;vectors;ots"
    TIMEOUT 120
    REQUIRED_FILES $<TARGET_FILE:ots_v2_vectors>
)

# kcore parity: the shared kcore parity vectors (16 full signed molecules), read from the vendored
# copy in tests/fixtures/ (KNISHIO_KCORE_PARITY_VECTORS overrides the path). Each case must verify
# and re-sign to the same molecularHash and otsFragments on the backend this build links, so the
# test runs in both the pure and the KNISHIO_USE_KCORE=ON build. A missing fixture fails.
add_executable(kcore_parity_vectors kcore_parity_vectors.cpp)
target_link_libraries(kcore_parity_vectors
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(kcore_parity_vectors PRIVATE cxx_std_20)
target_compile_definitions(kcore_parity_vectors PRIVATE
    KNISHIO_KCORE_PARITY_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/kcore-parity-vectors.json"
)
if(KNISHIO_USE_KCORE)
    # Lets the test ask kcore itself to answer at runtime (the SDK library hides its kcore copy).
    target_link_libraries(kcore_parity_vectors PRIVATE KnishIO::kcore-static)
    target_compile_definitions(kcore_parity_vectors PRIVATE KNISHIO_HAVE_KCORE=1)
endif()
set_target_properties(kcore_parity_vectors PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME kcore_parity_vectors
    COMMAND kcore_parity_vectors
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(kcore_parity_vectors PROPERTIES
    LABELS "crypto;signature;vectors;kcore"
    TIMEOUT 120
    REQUIRED_FILES $<TARGET_FILE:kcore_parity_vectors>
)

# Served-molecule verification (Molecule::verifyFromServerData) and the shared Version4 hash
# vectors, read from the vendored copies in tests/fixtures/ (KNISHIO_SERVED_MOLECULES and
# KNISHIO_VERSION4_VECTORS override the paths); a missing file fails the test.
add_executable(served_molecules served_molecules.cpp)
target_link_libraries(served_molecules
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(served_molecules PRIVATE cxx_std_20)
target_compile_definitions(served_molecules PRIVATE
    KNISHIO_SERVED_MOLECULES_PATH="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/served-molecules.json"
    KNISHIO_VERSION4_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/version4-hash-vectors.json"
)
set_target_properties(served_molecules PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME ServedMolecules
    COMMAND served_molecules
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(ServedMolecules PROPERTIES
    LABELS "molecule;served;vectors"
    TIMEOUT 120
    REQUIRED_FILES $<TARGET_FILE:served_molecules>
)

# Client-level OTS version: the client option, version detection for the client's own ledger
# wallets, and the wallets the client signs from, driven against the loopback stub validator.
add_test(
    NAME OtsV2Client
    COMMAND ots_v2_vectors client
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(OtsV2Client PROPERTIES
    LABELS "crypto;signature;ots;unit"
    TIMEOUT 120
    REQUIRED_FILES $<TARGET_FILE:ots_v2_vectors>
)
add_test(
    NAME OtsV2AddressEquivalence
    COMMAND ots_v2_vectors address
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(OtsV2AddressEquivalence PROPERTIES
    LABELS "crypto;ots;unit"
    TIMEOUT 120
    REQUIRED_FILES $<TARGET_FILE:ots_v2_vectors>
)

# The OTS check compares the recovered address with atoms[0].walletAddress only. The shared
# cross-SDK forgery fixture (built by JS 1.2.1) carries a molecule that claims a victim's
# address, is signed by another wallet, and names that signer in a `signingWallet` meta: it must
# fail verification. Fixture path is baked in, beside this file.
add_executable(signing_wallet_forgery signing_wallet_forgery.cpp)
target_link_libraries(signing_wallet_forgery
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(signing_wallet_forgery PRIVATE cxx_std_20)
target_compile_definitions(signing_wallet_forgery PRIVATE
    KNISHIO_FORGERY_FIXTURE_PATH="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/signing-wallet-forgery.json"
)
set_target_properties(signing_wallet_forgery PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME SigningWalletForgery
    COMMAND signing_wallet_forgery
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(SigningWalletForgery PROPERTIES
    LABELS "crypto;signature;security"
    TIMEOUT 60
    REQUIRED_FILES $<TARGET_FILE:signing_wallet_forgery>
)

# A returning user's login must be signed from the ContinuID pointer with the USER wallet
# registered there (validator 0.5.0 proven re-auth), falling back once to the AUTH path when that
# is rejected. The client has no transport seam, so the test stubs the validator with a loopback
# HTTP server and inspects the molecules the real requestAuthToken proposes. No network.
add_executable(proven_relogin proven_relogin.cpp)
target_link_libraries(proven_relogin
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(proven_relogin PRIVATE cxx_std_20)
set_target_properties(proven_relogin PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME ProvenRelogin
    COMMAND proven_relogin
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(ProvenRelogin PROPERTIES
    LABELS "auth;continuid;unit"
    TIMEOUT 120
    REQUIRED_FILES $<TARGET_FILE:proven_relogin>
)

# Phase B molecules: the token_replenish, stackable_fusion_conservation and
# buffer_withdraw_fresh_remainder vectors built with the SDK's own builders, and replenishToken,
# fuseToken, withdrawBufferToken and the pre-submit check against a loopback validator stub.
# No network.
add_executable(phaseb_molecules phaseb_molecules.cpp)
target_link_libraries(phaseb_molecules
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(phaseb_molecules PRIVATE cxx_std_20)
target_compile_definitions(phaseb_molecules PRIVATE
    KNISHIO_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/canonical-patent-vectors.json"
)
set_target_properties(phaseb_molecules PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME PhaseBMolecules
    COMMAND phaseb_molecules
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(PhaseBMolecules PROPERTIES
    LABELS "replenish;fusion;buffer;vectors;unit"
    TIMEOUT 120
    REQUIRED_FILES $<TARGET_FILE:phaseb_molecules>
)

# KnishIOClient::createMeta builds an M-isotope atom (metaType, metaId, meta) from the USER wallet
# plus the ContinuID atom; built, signed and verified offline. No network.
add_executable(create_meta_molecule create_meta_molecule.cpp)
target_link_libraries(create_meta_molecule
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(create_meta_molecule PRIVATE cxx_std_20)
set_target_properties(create_meta_molecule PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME CreateMetaMolecule
    COMMAND create_meta_molecule
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(CreateMetaMolecule PROPERTIES
    LABELS "meta;molecule;unit"
    TIMEOUT 60
    REQUIRED_FILES $<TARGET_FILE:create_meta_molecule>
)

# Molecule::verify / Molecule::check follow JS CheckMolecule (ContinuID, batchId, the M/T/C/U/I/R/P/A
# isotope rules, the V-transfer rules), atoms are hashed and parsed in index order, and atoms without
# a position or address parse back. Signed offline. No network.
add_executable(molecule_check_rules molecule_check_rules.cpp)
target_link_libraries(molecule_check_rules
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(molecule_check_rules PRIVATE cxx_std_20)
set_target_properties(molecule_check_rules PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME MoleculeCheckRules
    COMMAND molecule_check_rules
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(MoleculeCheckRules PROPERTIES
    LABELS "molecule;verify;unit"
    TIMEOUT 120
    REQUIRED_FILES $<TARGET_FILE:molecule_check_rules>
)

# Signed atoms equal the JS reference: digest literals printed by the JS SDK for pinned inputs
# (token creation, shadow-wallet claim, a 2^53-1 transfer, authorization, batch id), plus the
# molecules createToken and requestAuthToken send to the loopback stub validator. No network.
add_executable(signed_atom_parity signed_atom_parity.cpp)
target_link_libraries(signed_atom_parity
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(signed_atom_parity PRIVATE cxx_std_20)
set_target_properties(signed_atom_parity PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME SignedAtomParity
    COMMAND signed_atom_parity
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(SignedAtomParity PROPERTIES
    LABELS "molecule;vectors;parity;unit"
    TIMEOUT 120
    REQUIRED_FILES $<TARGET_FILE:signed_atom_parity>
)

# Client, wallet and response methods: a passphrase secret, createMolecule's wallets and OTS
# version, queryWallets' token filter, decryptMyMessage, the authorization response's validator
# key and QueryBalance's response. Loopback stub validator; no network.
add_executable(client_operations client_operations.cpp)
target_link_libraries(client_operations
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
)
target_compile_features(client_operations PRIVATE cxx_std_20)
set_target_properties(client_operations PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME ClientOperations
    COMMAND client_operations
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(ClientOperations PROPERTIES
    LABELS "client;unit"
    TIMEOUT 120
    REQUIRED_FILES $<TARGET_FILE:client_operations>
)

# Writes against a loopback validator that loses or spoils its replies (fault_validator.h).
# WriteFaults: failed ContinuID reads, single dispatch, agreeing results. WriteRecovery: unknown
# outcomes, recovery handles, resolveOutcome and resubmit. No network.
foreach(_write_test "WriteFaults;write_faults" "WriteRecovery;write_recovery")
    list(GET _write_test 0 _name)
    list(GET _write_test 1 _target)
    add_executable(${_target} ${_target}.cpp)
    target_link_libraries(${_target}
        PRIVATE knishio-client-cpp-static
        PRIVATE Threads::Threads
        PRIVATE OpenSSL::Crypto
    )
    target_compile_features(${_target} PRIVATE cxx_std_20)
    set_target_properties(${_target} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
    )
    add_test(NAME ${_name} COMMAND ${_target} WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
    set_tests_properties(${_name} PROPERTIES
        LABELS "client;recovery;unit"
        TIMEOUT 240
        REQUIRED_FILES $<TARGET_FILE:${_target}>
    )
endforeach()

# WriteRecovery counts signatures, not only requests: src/Molecule.cpp is compiled into the test with
# sign() wrapped, with the static library's own compile definitions.
target_sources(write_recovery PRIVATE signature_recorder.cpp)
target_compile_definitions(write_recovery PRIVATE
    $<TARGET_PROPERTY:knishio-client-cpp-static,COMPILE_DEFINITIONS>)
if(KNISHIO_USE_KCORE)
    target_link_libraries(write_recovery PRIVATE KnishIO::kcore-static)
endif()

# Secret Storage envelope encryption tests
add_executable(test_secret_storage test_secret_storage.cpp)
target_link_libraries(test_secret_storage
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
    PRIVATE OpenSSL::Crypto
    PRIVATE PkgConfig::SODIUM
)
target_compile_features(test_secret_storage PRIVATE cxx_std_20)
target_compile_definitions(test_secret_storage PRIVATE
    KNISHIO_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/cross-platform-test-vectors.json"
)
set_target_properties(test_secret_storage PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
add_test(
    NAME SecretStorage
    COMMAND test_secret_storage
    WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
set_tests_properties(SecretStorage PROPERTIES
    LABELS "crypto;storage;envelope;vectors"
    TIMEOUT 60
    REQUIRED_FILES $<TARGET_FILE:test_secret_storage>
)
add_executable(secret_storage_cli secret_storage_cli.cpp)
target_link_libraries(secret_storage_cli
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
    PRIVATE OpenSSL::Crypto
    PRIVATE PkgConfig::SODIUM
)
target_compile_features(secret_storage_cli PRIVATE cxx_std_20)
set_target_properties(secret_storage_cli PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
# ML-DSA-87 command-line helper for the cross-SDK matrix (scripts/mldsa-matrix.sh).
add_executable(mldsa_cli mldsa_cli.cpp)
target_link_libraries(mldsa_cli
    PRIVATE knishio-client-cpp
    PRIVATE Threads::Threads
    PRIVATE OpenSSL::Crypto
    PRIVATE PkgConfig::SODIUM
)
target_compile_features(mldsa_cli PRIVATE cxx_std_20)
set_target_properties(mldsa_cli PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)

# Unit tests (if we add them later)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/unit_tests.cpp")
    add_executable(unit_tests unit_tests.cpp)
    target_link_libraries(unit_tests 
        PRIVATE knishio-client-cpp
        PRIVATE Threads::Threads
    )
    target_compile_features(unit_tests PRIVATE cxx_std_20)
    add_test(NAME UnitTests COMMAND unit_tests)
    set_tests_properties(UnitTests PROPERTIES
        LABELS "unit;core"
        TIMEOUT 30
    )
endif()

# Integration tests (if we add them later)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/integration_tests.cpp")
    add_executable(integration_tests integration_tests.cpp)
    target_link_libraries(integration_tests 
        PRIVATE knishio-client-cpp
        PRIVATE Threads::Threads
    )
    target_compile_features(integration_tests PRIVATE cxx_std_20)
    add_test(NAME IntegrationTests COMMAND integration_tests)
    set_tests_properties(IntegrationTests PROPERTIES
        LABELS "integration;network"
        TIMEOUT 120
    )
endif()

# Performance benchmarks (if we add them later)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/benchmarks.cpp")
    add_executable(benchmarks benchmarks.cpp)
    target_link_libraries(benchmarks 
        PRIVATE knishio-client-cpp
        PRIVATE Threads::Threads
    )
    target_compile_features(benchmarks PRIVATE cxx_std_20)
    add_test(NAME Benchmarks COMMAND benchmarks)
    set_tests_properties(Benchmarks PROPERTIES
        LABELS "performance;benchmark"
        TIMEOUT 300
    )
endif()

# Custom test targets
add_custom_target(test_all
    COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure --parallel 4
    DEPENDS test_shake256_validation
    COMMENT "Running all KnishIO tests"
)

add_custom_target(test_crypto
    COMMAND ${CMAKE_CTEST_COMMAND} -L cryptography --output-on-failure
    DEPENDS test_shake256_validation
    COMMENT "Running cryptography validation tests"
)

add_custom_target(test_verbose
    COMMAND ${CMAKE_CTEST_COMMAND} --verbose --output-on-failure
    DEPENDS test_shake256_validation
    COMMENT "Running all KnishIO tests with verbose output"
)

# Test data files (if needed)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_data")
    file(COPY test_data DESTINATION "${CMAKE_CURRENT_BINARY_DIR}")
endif()

# Print test configuration
message(STATUS "KnishIO Test Configuration:")
message(STATUS "  SHAKE256 validation test: enabled")
message(STATUS "  Test output directory: ${CMAKE_CURRENT_BINARY_DIR}")
message(STATUS "  CTest command: ${CMAKE_CTEST_COMMAND}")
message(STATUS "")