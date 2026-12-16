// Fox Login: single compilation unit for the vendored mldsa-native, ML-DSA-44 only.
#pragma GCC diagnostic ignored "-Wunused-function"
// Configuration on top of the upstream default mldsa_native_config.h (unchanged):
// - ML-DSA-44, portable C only (no native backends are vendored);
// - every upstream function is static, so only the three foxlogin_* functions are exported
//   and nothing clashes with another copy of mldsa-native in the same binary;
// - no randomized API, so no randombytes() is needed: verification needs no randomness and
//   the test-support signer is deterministic.
#define MLD_CONFIG_PARAMETER_SET 44
#define MLD_CONFIG_NAMESPACE_PREFIX foxlogin_mldsa_upstream
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
#define MLD_CONFIG_EXTERNAL_API_QUALIFIER static
#define MLD_CONFIG_NO_RANDOMIZED_API

#include "mldsa-native/mldsa/mldsa_native.c"
#include "mldsa-native/mldsa/mldsa_native.h"

#include "foxlogin_mldsa44.h"

#include <string.h>

int foxlogin_mldsa44_verify(const uint8_t *sig, size_t siglen, const uint8_t *msg,
                            size_t msglen, const uint8_t *pk, size_t pklen) {
  if (sig == NULL || pk == NULL || (msg == NULL && msglen != 0)) return 0;
  if (siglen != FOXLOGIN_MLDSA44_BYTES || pklen != FOXLOGIN_MLDSA44_PUBLICKEYBYTES) return 0;
  return foxlogin_mldsa_upstream_verify(sig, msg, msglen, NULL, 0, pk) == 0 ? 1 : 0;
}

int foxlogin_mldsa44_keypair_from_seed(uint8_t pk[FOXLOGIN_MLDSA44_PUBLICKEYBYTES],
                                       uint8_t sk[FOXLOGIN_MLDSA44_SECRETKEYBYTES],
                                       const uint8_t seed[32]) {
  return foxlogin_mldsa_upstream_keypair_internal(pk, sk, seed);
}

int foxlogin_mldsa44_sign_deterministic(uint8_t sig[FOXLOGIN_MLDSA44_BYTES],
                                        const uint8_t *msg, size_t msglen,
                                        const uint8_t sk[FOXLOGIN_MLDSA44_SECRETKEYBYTES]) {
  // FIPS 204 pure ML-DSA: M' = 0x00 || ctxlen (0) || M, signed with rnd = 0^32.
  uint8_t rnd[32];
  uint8_t pre[2] = {0, 0};
  memset(rnd, 0, sizeof rnd);
  return foxlogin_mldsa_upstream_signature_internal(sig, msg, msglen, pre, sizeof pre, rnd, sk,
                                                    0);
}
