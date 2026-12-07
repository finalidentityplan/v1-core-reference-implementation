/*
 * SLH-DSA-BLAKE2b-256s hash backend (EXPERIMENTAL, non-standard).
 *
 * This is the FIPS 205 SHAKE instantiation (Section 11.1) with SHAKE256
 * replaced by BLAKE2b-47:
 *
 *   PRF(PK.seed, SK.seed, ADRS)
 *       = Trunc_32(BLAKE2b-47(PK.seed || ADRS || SK.seed))
 *   F(PK.seed, ADRS, M1)
 *       = Trunc_32(BLAKE2b-47(PK.seed || ADRS || M1))
 *   H(PK.seed, ADRS, M2)
 *       = Trunc_32(BLAKE2b-47(PK.seed || ADRS || M2))
 *   T_l(PK.seed, ADRS, M_l)
 *       = Trunc_32(BLAKE2b-47(PK.seed || ADRS || M_l))
 *   PRF_msg(SK.prf, opt_rand, C, M)
 *       = Trunc_32(BLAKE2b-47(SK.prf || opt_rand ||
 *                               toByte(0,1) || toByte(|C|,1) || C || M))
 *   H_msg(R, PK.seed, PK.root, C, M)
 *       = BLAKE2b-47(R || PK.seed || PK.root ||
 *                    toByte(0,1) || toByte(|C|,1) || C || M)
 *
 * BLAKE2b is used with digest_size = 47 (the 256s H_msg output length) and
 * no key/salt/personalization.  The 32-byte PRF/F/H/T outputs are prefixes
 * of that same 47-byte digest, mirroring the XOF property of SHAKE256:
 * SHAKE256(x,32) is a prefix of SHAKE256(x,47).
 *
 * This is NOT FIPS 205: BLAKE2b is not one of the approved instantiations.
 * See BLAKE2B-VARIANT.md for the security discussion.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <string.h>

#include "slh_hash.h"
#include "blake2b.h"

static void blake2b_absorb_prefix(blake2b_state *s,
                                  const uint8_t *ctx_str, size_t ctxlen)
{
    static const uint8_t domain[2] = { 0, 0 };   /* pure SLH-DSA, empty ctx */

    if (ctxlen > 0) {
        uint8_t pre[2 + 255];

        pre[0] = 0;
        pre[1] = (uint8_t)ctxlen;
        memcpy(pre + 2, ctx_str, ctxlen);
        blake2b_update(s, pre, 2 + ctxlen);
    } else {
        blake2b_update(s, domain, sizeof domain);
    }
}

static void blake2b_prf_addr(uint8_t out[SLH_N], const slh_ctx *ctx,
                             const uint8_t adrs[SLH_ADRS_BYTES])
{
    blake2b_state s;
    uint8_t h[BLAKE2B_DIGEST_BYTES];

    blake2b_init(&s, BLAKE2B_DIGEST_BYTES);
    blake2b_update(&s, ctx->pub_seed, SLH_N);
    blake2b_update(&s, adrs, SLH_ADRS_BYTES);
    blake2b_update(&s, ctx->sk_seed, SLH_N);
    blake2b_final(&s, h, BLAKE2B_DIGEST_BYTES);

    memcpy(out, h, SLH_N);
}

static void blake2b_thash(uint8_t out[SLH_N], const uint8_t *in,
                          unsigned inblocks, const slh_ctx *ctx,
                          const uint8_t adrs[SLH_ADRS_BYTES])
{
    blake2b_state s;
    uint8_t h[BLAKE2B_DIGEST_BYTES];

    blake2b_init(&s, BLAKE2B_DIGEST_BYTES);
    blake2b_update(&s, ctx->pub_seed, SLH_N);
    blake2b_update(&s, adrs, SLH_ADRS_BYTES);
    blake2b_update(&s, in, (size_t)inblocks * SLH_N);
    blake2b_final(&s, h, BLAKE2B_DIGEST_BYTES);

    memcpy(out, h, SLH_N);
}

static void blake2b_h_msg(uint8_t out[SLH_DGST_BYTES], const uint8_t r[SLH_N],
                          const uint8_t pk[2 * SLH_N],
                          const uint8_t *ctx_str, size_t ctxlen,
                          const uint8_t *m, size_t mlen)
{
    blake2b_state s;
    uint8_t h[BLAKE2B_DIGEST_BYTES];

    blake2b_init(&s, BLAKE2B_DIGEST_BYTES);
    blake2b_update(&s, r, SLH_N);
    blake2b_update(&s, pk, 2 * SLH_N);
    blake2b_absorb_prefix(&s, ctx_str, ctxlen);
    blake2b_update(&s, m, mlen);
    blake2b_final(&s, h, BLAKE2B_DIGEST_BYTES);

    memcpy(out, h, SLH_DGST_BYTES);
}

static void blake2b_prf_msg(uint8_t out[SLH_N], const uint8_t sk_prf[SLH_N],
                            const uint8_t opt_rand[SLH_N],
                            const uint8_t *ctx_str, size_t ctxlen,
                            const uint8_t *m, size_t mlen)
{
    blake2b_state s;
    uint8_t h[BLAKE2B_DIGEST_BYTES];

    blake2b_init(&s, BLAKE2B_DIGEST_BYTES);
    blake2b_update(&s, sk_prf, SLH_N);
    blake2b_update(&s, opt_rand, SLH_N);
    blake2b_absorb_prefix(&s, ctx_str, ctxlen);
    blake2b_update(&s, m, mlen);
    blake2b_final(&s, h, BLAKE2B_DIGEST_BYTES);

    memcpy(out, h, SLH_N);
}

static const slh_hash_ops blake2b_ops = {
    blake2b_prf_addr,
    blake2b_thash,
    blake2b_h_msg,
    blake2b_prf_msg
};

void slh_blake2b_ctx_init(slh_ctx *ctx)
{
    ctx->ops = &blake2b_ops;
}
