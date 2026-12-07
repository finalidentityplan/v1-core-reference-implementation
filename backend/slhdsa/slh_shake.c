/*
 * SLH-DSA-SHAKE-256s hash backend (FIPS 205, Section 11.1).
 *
 *   PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed || ADRS || SK.seed, 32)
 *   F(PK.seed, ADRS, M1)        = SHAKE256(PK.seed || ADRS || M1, 32)
 *   H(PK.seed, ADRS, M1 || M2)  = SHAKE256(PK.seed || ADRS || M1 || M2, 32)
 *   T(PK.seed, ADRS, M)         = SHAKE256(PK.seed || ADRS || M, 32)
 *   H_msg(R, PK.seed, PK.root, C, M)
 *       = SHAKE256(R || PK.seed || PK.root ||
 *                  toByte(0,1) || toByte(|C|,1) || C || M, 47)
 *   PRF_msg(SK.prf, opt_rand, C, M)
 *       = SHAKE256(SK.prf || opt_rand ||
 *                  toByte(0,1) || toByte(|C|,1) || C || M, 32)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <string.h>

#include "slh_hash.h"
#include "sha3.h"

static void shake_absorb_prefix(shake256_ctx *c,
                                const uint8_t *ctx_str, size_t ctxlen)
{
    static const uint8_t domain[2] = { 0, 0 };   /* pure SLH-DSA, empty ctx */

    if (ctxlen > 0) {
        uint8_t pre[2 + 255];

        pre[0] = 0;
        pre[1] = (uint8_t)ctxlen;
        memcpy(pre + 2, ctx_str, ctxlen);
        shake256_absorb(c, pre, 2 + ctxlen);
    } else {
        shake256_absorb(c, domain, sizeof domain);
    }
}

static void shake_prf_addr(uint8_t out[SLH_N], const slh_ctx *ctx,
                           const uint8_t adrs[SLH_ADRS_BYTES])
{
    shake256_ctx c;

    shake256_init(&c);
    shake256_absorb(&c, ctx->pub_seed, SLH_N);
    shake256_absorb(&c, adrs, SLH_ADRS_BYTES);
    shake256_absorb(&c, ctx->sk_seed, SLH_N);
    shake256_finalize(&c);
    shake256_squeeze(out, SLH_N, &c);
}

static void shake_thash(uint8_t out[SLH_N], const uint8_t *in,
                        unsigned inblocks, const slh_ctx *ctx,
                        const uint8_t adrs[SLH_ADRS_BYTES])
{
    shake256_ctx c;

    shake256_init(&c);
    shake256_absorb(&c, ctx->pub_seed, SLH_N);
    shake256_absorb(&c, adrs, SLH_ADRS_BYTES);
    shake256_absorb(&c, in, (size_t)inblocks * SLH_N);
    shake256_finalize(&c);
    shake256_squeeze(out, SLH_N, &c);
}

static void shake_h_msg(uint8_t out[SLH_DGST_BYTES], const uint8_t r[SLH_N],
                        const uint8_t pk[2 * SLH_N],
                        const uint8_t *ctx_str, size_t ctxlen,
                        const uint8_t *m, size_t mlen)
{
    shake256_ctx c;

    shake256_init(&c);
    shake256_absorb(&c, r, SLH_N);
    shake256_absorb(&c, pk, 2 * SLH_N);
    shake_absorb_prefix(&c, ctx_str, ctxlen);
    shake256_absorb(&c, m, mlen);
    shake256_finalize(&c);
    shake256_squeeze(out, SLH_DGST_BYTES, &c);
}

static void shake_prf_msg(uint8_t out[SLH_N], const uint8_t sk_prf[SLH_N],
                          const uint8_t opt_rand[SLH_N],
                          const uint8_t *ctx_str, size_t ctxlen,
                          const uint8_t *m, size_t mlen)
{
    shake256_ctx c;

    shake256_init(&c);
    shake256_absorb(&c, sk_prf, SLH_N);
    shake256_absorb(&c, opt_rand, SLH_N);
    shake_absorb_prefix(&c, ctx_str, ctxlen);
    shake256_absorb(&c, m, mlen);
    shake256_finalize(&c);
    shake256_squeeze(out, SLH_N, &c);
}

static const slh_hash_ops shake_ops = {
    shake_prf_addr,
    shake_thash,
    shake_h_msg,
    shake_prf_msg
};

void slh_shake_ctx_init(slh_ctx *ctx)
{
    ctx->ops = &shake_ops;
}
