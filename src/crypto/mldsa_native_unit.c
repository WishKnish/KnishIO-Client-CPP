/*
 * KnishIO compilation unit for the vendored mldsa-native (FIPS 204), ML-DSA-87 only, portable C.
 * A single-level build: the API symbols are mldsa87_keypair_internal, mldsa87_signature_internal
 * and mldsa87_verify (see src/MlDsa.cpp). Defining MLD_CONFIG_MULTILEVEL_BUILD would rename
 * them to mldsa8787_*.
 *
 * The configuration file is named relative to mldsa/src/common.h, the only file that includes it,
 * so the build needs no -I for mldsa-native. Every other mldsa-native include is relative and
 * quoted, so the mlkem-native include directories on the library target (which hold headers of
 * the same names, e.g. sys.h and common.h) are never searched for them.
 */

#ifndef MLD_CONFIG_NAMESPACE_PREFIX
#define MLD_CONFIG_NAMESPACE_PREFIX mldsa87
#endif

/* The SDK supplies the seed and the signing randomness itself (src/MlDsa.cpp), so
 * mldsa-native needs no randombytes() and exports only the internal API plus verification. */
#ifndef MLD_CONFIG_NO_RANDOMIZED_API
#define MLD_CONFIG_NO_RANDOMIZED_API
#endif

#ifndef MLD_CONFIG_PARAMETER_SET
#define MLD_CONFIG_PARAMETER_SET 87
#endif

#ifndef MLD_CONFIG_FILE
#define MLD_CONFIG_FILE "../mldsa_native_config.h"
#endif

#include "../../external/mldsa-native/mldsa/mldsa_native.c"
