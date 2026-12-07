/*
 * SLH-DSA-Skein-512-256s hash backend (EXPERIMENTAL, non-standard).
 *
 * This is the FIPS 205 SHAKE instantiation (Section 11.1) with SHAKE256
 * replaced by Skein-512 (Skein v1.3, 512-bit state, 512-bit output):
 *
 *   PRF(PK.seed, SK.seed, ADRS)
 *       = Trunc_32( Skein-512( PK.seed || ADRS || SK.seed ) )
 *   F(PK.seed, ADRS, M1)
 *       = Trunc_32( Skein-512( PK.seed || ADRS || M1 ) )
 *   H(PK.seed, ADRS, M2)
 *       = Trunc_32( Skein-512( PK.seed || ADRS || M2 ) )
 *   T_l(PK.seed, ADRS, M_l)
 *       = Trunc_32( Skein-512( PK.seed || ADRS || M_l ) )
 *   PRF_msg(SK.prf, opt_rand, C, M)
 *       = Trunc_32( Skein-512( SK.prf || opt_rand ||
 *                              toByte(0,1) || toByte(|C|,1) || C || M ) )
 *   H_msg(R, PK.seed, PK.root, C, M)
 *       = Trunc_47( Skein-512( R || PK.seed || PK.root ||
 *                              toByte(0,1) || toByte(|C|,1) || C || M ) )
 *
 * Skein's UBI mode carries a position and final-block flag in its tweak, so
 * it is not vulnerable to Merkle-Damgard length extension.  All six hash
 * functions use plain Skein; no HMAC layer is used.  This keeps the
 * PRF_msg construction identical to the SHAKE template, with only the
 * underlying hash function replaced.
 *
 * Skein was a SHA-3 finalist but is NOT standardized (no FIPS/ISO/RFC).
 * See SKEIN-VARIANT.md.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <string.h>

#include "slh_hash.h"
#include "skein.h"

static void skein_absorb_prefix(skein_ctx *c,
                                const uint8_t *ctx_str, size_t ctxlen)
{
    static const uint8_t domain[2] = { 0, 0 };   /* pure SLH-DSA, empty ctx */

    if (ctxlen > 0) {
        uint8_t pre[2 + 255];

        pre[0] = 0;
        pre[1] = (uint8_t)ctxlen;
        memcpy(pre + 2, ctx_str, ctxlen);
        skein_update(c, pre, 2 + ctxlen);
    } else {
        skein_update(c, domain, sizeof domain);
    }
}

static void skein_prf_addr(uint8_t out[SLH_N], const slh_ctx *ctx,
                           const uint8_t adrs[SLH_ADRS_BYTES])
{
    skein_ctx c;
    uint8_t h[SKEIN_OUTPUT_BYTES];

    skein_init(&c);
    skein_update(&c, ctx->pub_seed, SLH_N);
    skein_update(&c, adrs, SLH_ADRS_BYTES);
    skein_update(&c, ctx->sk_seed, SLH_N);
    skein_final(&c, h);

    memcpy(out, h, SLH_N);
}

static void skein_thash(uint8_t out[SLH_N], const uint8_t *in,
                        unsigned inblocks, const slh_ctx *ctx,
                        const uint8_t adrs[SLH_ADRS_BYTES])
{
    skein_ctx c;
    uint8_t h[SKEIN_OUTPUT_BYTES];

    skein_init(&c);
    skein_update(&c, ctx->pub_seed, SLH_N);
    skein_update(&c, adrs, SLH_ADRS_BYTES);
    skein_update(&c, in, (size_t)inblocks * SLH_N);
    skein_final(&c, h);

    memcpy(out, h, SLH_N);
}

static void skein_h_msg(uint8_t out[SLH_DGST_BYTES], const uint8_t r[SLH_N],
                        const uint8_t pk[2 * SLH_N],
                        const uint8_t *ctx_str, size_t ctxlen,
                        const uint8_t *m, size_t mlen)
{
    skein_ctx c;
    uint8_t h[SKEIN_OUTPUT_BYTES];

    skein_init(&c);
    skein_update(&c, r, SLH_N);
    skein_update(&c, pk, 2 * SLH_N);
    skein_absorb_prefix(&c, ctx_str, ctxlen);
    skein_update(&c, m, mlen);
    skein_final(&c, h);

    memcpy(out, h, SLH_DGST_BYTES);
}

static void skein_prf_msg(uint8_t out[SLH_N], const uint8_t sk_prf[SLH_N],
                          const uint8_t opt_rand[SLH_N],
                          const uint8_t *ctx_str, size_t ctxlen,
                          const uint8_t *m, size_t mlen)
{
    uint8_t pre[2 + 255];
    uint8_t h[SKEIN_OUTPUT_BYTES];
    skein_ctx c;
    size_t prelen;

    pre[0] = 0;
    pre[1] = (uint8_t)ctxlen;
    if (ctxlen > 0)
        memcpy(pre + 2, ctx_str, ctxlen);
    prelen = 2 + ctxlen;

    skein_init(&c);
    skein_update(&c, sk_prf, SLH_N);
    skein_update(&c, opt_rand, SLH_N);
    skein_update(&c, pre, prelen);
    skein_update(&c, m, mlen);
    skein_final(&c, h);

    memcpy(out, h, SLH_N);
}

static const slh_hash_ops skein_ops = {
    skein_prf_addr,
    skein_thash,
    skein_h_msg,
    skein_prf_msg
};

void slh_skein_ctx_init(slh_ctx *ctx)
{
    ctx->ops = &skein_ops;
}
