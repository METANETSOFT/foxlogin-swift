// Fox Login: the small C surface of the vendored mldsa-native (ML-DSA-44 only) that the
// Swift SDK calls. See mldsa-native/VENDORED.md.
#ifndef FOXLOGIN_MLDSA44_H
#define FOXLOGIN_MLDSA44_H

#include <stddef.h>
#include <stdint.h>

#define FOXLOGIN_MLDSA44_PUBLICKEYBYTES 1312
#define FOXLOGIN_MLDSA44_SECRETKEYBYTES 2560
#define FOXLOGIN_MLDSA44_BYTES 2420

/// FIPS 204 Algorithm 3 (pure ML-DSA.Verify) with ML-DSA-44 and an empty context.
/// Returns 1 when `sig` is a valid signature of `msg` under `pk`, 0 otherwise (also for
/// wrong lengths).
int foxlogin_mldsa44_verify(const uint8_t *sig, size_t siglen, const uint8_t *msg,
                            size_t msglen, const uint8_t *pk, size_t pklen);

/// Test support: FIPS 204 ML-DSA.KeyGen_internal from a 32-byte seed. Returns 0 on success.
int foxlogin_mldsa44_keypair_from_seed(uint8_t pk[FOXLOGIN_MLDSA44_PUBLICKEYBYTES],
                                       uint8_t sk[FOXLOGIN_MLDSA44_SECRETKEYBYTES],
                                       const uint8_t seed[32]);

/// Test support: deterministic pure ML-DSA-44 signing (empty context, rnd = 0^32).
/// Returns 0 on success.
int foxlogin_mldsa44_sign_deterministic(uint8_t sig[FOXLOGIN_MLDSA44_BYTES],
                                        const uint8_t *msg, size_t msglen,
                                        const uint8_t sk[FOXLOGIN_MLDSA44_SECRETKEYBYTES]);

#endif
