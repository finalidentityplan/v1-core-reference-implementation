/*
 * Internal hash-layer interface shared by the SLH-DSA core and the two
 * hash backends.  Not part of the public API.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef SLH_HASH_H
#define SLH_HASH_H

#include <stddef.h>
#include <stdint.h>

#define SLH_N               32
#define SLH_ADRS_BYTES      32
#define SLH_FORS_MSG_BYTES  39
#define SLH_TREE_BYTES      7
#define SLH_LEAF_BYTES      1
#define SLH_DGST_BYTES      (SLH_FORS_MSG_BYTES + SLH_TREE_BYTES + SLH_LEAF_BYTES)

typedef struct slh_ctx slh_ctx;

/*
 * Hash function set for one instantiation (SHA2 or SHAKE).
 *
 * PRF(PK.seed, SK.seed, ADRS)          -> prf_addr
 * F(PK.seed, ADRS, M1)                 -> thash(..., 1 block)
 * H(PK.seed, ADRS, M1 || M2)           -> thash(..., 2 blocks)
 * T(PK.seed, ADRS, M)                  -> thash(..., inblocks blocks)
 * H_msg(R, PK.seed, PK.root, C, M)     -> h_msg
 * PRF_msg(SK.prf, opt_rand, C, M)      -> prf_msg
 */
typedef struct slh_hash_ops {
    void (*prf_addr)(uint8_t out[SLH_N], const slh_ctx *ctx,
                     const uint8_t adrs[SLH_ADRS_BYTES]);
    void (*thash)(uint8_t out[SLH_N], const uint8_t *in, unsigned inblocks,
                  const slh_ctx *ctx, const uint8_t adrs[SLH_ADRS_BYTES]);
    void (*h_msg)(uint8_t out[SLH_DGST_BYTES], const uint8_t r[SLH_N],
                  const uint8_t pk[2 * SLH_N],
                  const uint8_t *ctx_str, size_t ctxlen,
                  const uint8_t *m, size_t mlen);
    void (*prf_msg)(uint8_t out[SLH_N], const uint8_t sk_prf[SLH_N],
                    const uint8_t opt_rand[SLH_N],
                    const uint8_t *ctx_str, size_t ctxlen,
                    const uint8_t *m, size_t mlen);
} slh_hash_ops;

struct slh_ctx {
    const slh_hash_ops *ops;
    uint8_t pub_seed[SLH_N];
    uint8_t sk_seed[SLH_N];
    /* SHA2 only: PK.seed already absorbed into a full compression block. */
    uint8_t state_seeded[40];
    uint8_t state_seeded_512[72];
};

/* Backend initialisers: set ctx->ops and any precomputed state. */
void slh_sha2_ctx_init(slh_ctx *ctx);
void slh_shake_ctx_init(slh_ctx *ctx);
void slh_blake2b_ctx_init(slh_ctx *ctx);   /* experimental, non-standard */
void slh_skein_ctx_init(slh_ctx *ctx);     /* experimental, non-standard */

#endif /* SLH_HASH_H */
