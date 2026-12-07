/*
 * SLH-DSA (FIPS 205) - minimal standalone implementation.
 *
 * Supports exactly two parameter sets:
 *   SLH-DSA-SHA2-256s   (id-slh-dsa-sha2-256s,  OID 2.16.840.1.101.3.4.3.24)
 *   SLH-DSA-SHAKE-256s  (id-slh-dsa-shake-256s, OID 2.16.840.1.101.3.4.3.30)
 *
 * Pure SLH-DSA only (no HashSLH-DSA / pre-hash variants).
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef SLH_DSA_H
#define SLH_DSA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SLH_DSA_SHA2_256S    0
#define SLH_DSA_SHAKE_256S   1
#define SLH_DSA_BLAKE2B_256S   2   /* experimental, non-standard */
#define SLH_DSA_SKEIN_256S     3   /* experimental, non-standard */

#define SLH_DSA_N          32
#define SLH_DSA_PK_BYTES   64
#define SLH_DSA_SK_BYTES   128
#define SLH_DSA_SIG_BYTES  29792
#define SLH_DSA_SEED_BYTES 96

/* Human readable algorithm name, or NULL for an unknown id. */
const char *slh_dsa_name(int alg);

/*
 * Key generation.
 *   seed = SK.seed || SK.prf || PK.seed  (3 * 32 bytes)
 *   sk   = SK.seed || SK.prf || PK.seed || PK.root
 *   pk   = PK.seed || PK.root
 * Returns 0 on success, -1 on error (bad alg id or RNG failure).
 */
int slh_dsa_keypair(int alg, uint8_t pk[SLH_DSA_PK_BYTES],
                    uint8_t sk[SLH_DSA_SK_BYTES]);
int slh_dsa_keypair_from_seed(int alg, uint8_t pk[SLH_DSA_PK_BYTES],
                              uint8_t sk[SLH_DSA_SK_BYTES],
                              const uint8_t seed[SLH_DSA_SEED_BYTES]);
int slh_dsa_keypair_from_parts(int alg, uint8_t pk[SLH_DSA_PK_BYTES],
                               uint8_t sk[SLH_DSA_SK_BYTES],
                               const uint8_t sk_seed[SLH_DSA_N],
                               const uint8_t sk_prf[SLH_DSA_N],
                               const uint8_t pk_seed[SLH_DSA_N]);

/*
 * Signing.  |ctx|/|ctxlen| is the optional FIPS 205 context string
 * (ctxlen <= 255); pass ctx = NULL, ctxlen = 0 for the usual empty context.
 * slh_dsa_sign() is the randomized ("hedged") variant; the _deterministic
 * variant fixes opt_rand = PK.seed as defined in FIPS 205.
 * Returns 0 on success, -1 on error.
 */
int slh_dsa_sign(int alg, uint8_t sig[SLH_DSA_SIG_BYTES],
                 const uint8_t *m, size_t mlen,
                 const uint8_t *ctx, size_t ctxlen,
                 const uint8_t sk[SLH_DSA_SK_BYTES]);
int slh_dsa_sign_deterministic(int alg, uint8_t sig[SLH_DSA_SIG_BYTES],
                               const uint8_t *m, size_t mlen,
                               const uint8_t *ctx, size_t ctxlen,
                               const uint8_t sk[SLH_DSA_SK_BYTES]);

/*
 * Verification.  Returns 0 if the signature is valid, -1 otherwise.
 */
int slh_dsa_verify(int alg, const uint8_t sig[SLH_DSA_SIG_BYTES],
                   const uint8_t *m, size_t mlen,
                   const uint8_t *ctx, size_t ctxlen,
                   const uint8_t pk[SLH_DSA_PK_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* SLH_DSA_H */
