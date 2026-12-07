/*
 * SLH-DSA-SHA2-256s hash backend (FIPS 205, Section 11.2).
 *
 *   PRF(PK.seed, SK.seed, ADRS)
 *       = SHA-256(PK.seed || toByte(0,32) || ADRSc || SK.seed)
 *   F(PK.seed, ADRS, M1)
 *       = SHA-256(PK.seed || toByte(0,32) || ADRSc || M1)
 *   H(PK.seed, ADRS, M1 || M2)
 *       = SHA-512(PK.seed || toByte(0,96) || ADRSc || M1 || M2)
 *   T(PK.seed, ADRS, M)
 *       = SHA-512(PK.seed || toByte(0,96) || ADRSc || M)
 *   H_msg(R, PK.seed, PK.root, C, M)
 *       = MGF1-SHA-512(R || PK.seed || SHA-512(R || PK.seed || PK.root ||
 *                     toByte(0,1) || toByte(|C|,1) || C || M), 47)
 *   PRF_msg(SK.prf, opt_rand, C, M)
 *       = Trunc_32(HMAC-SHA-512(SK.prf, opt_rand || toByte(0,1) ||
 *                               toByte(|C|,1) || C || M))
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdint.h>
#include <string.h>

#include "slh_hash.h"
#include "sha2.h"

#define MAX_INBLOCKS 67          /* WOTS+ public key (len = 67) */
#define MGF1_MAX_IN  128         /* seed is R || PK.seed || 64-byte digest */

static void store32_be(uint8_t *p, uint32_t x)
{
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

/* 32-byte FIPS 205 address -> 22-byte compressed address (Section 11.2). */
static void adrsc_22(uint8_t out[22], const uint8_t a[SLH_ADRS_BYTES])
{
    out[0] = a[3];
    memcpy(out + 1, a + 8, 8);
    memcpy(out + 9, a + 19, 13);
}

/* Minimal streaming wrapper around the incremental SHA-512 API. */
struct sha512_stream {
    uint8_t state[72];
    uint8_t buf[SHA512_BLOCK_BYTES];
    size_t pos;
};

static void s512_init(struct sha512_stream *s)
{
    sha512_inc_init(s->state);
    s->pos = 0;
}

static void s512_update(struct sha512_stream *s, const uint8_t *in, size_t len)
{
    while (len > 0) {
        size_t take = SHA512_BLOCK_BYTES - s->pos;

        if (take > len)
            take = len;
        memcpy(s->buf + s->pos, in, take);
        s->pos += take;
        in += take;
        len -= take;
        if (s->pos == SHA512_BLOCK_BYTES) {
            sha512_inc_blocks(s->state, s->buf, 1);
            s->pos = 0;
        }
    }
}

static void s512_final(uint8_t out[SHA512_OUTPUT_BYTES],
                       struct sha512_stream *s)
{
    sha512_inc_finalize(out, s->state, s->buf, s->pos);
}

static void mgf1_512(uint8_t *out, size_t outlen,
                     const uint8_t *in, size_t inlen)
{
    uint8_t inbuf[MGF1_MAX_IN + 4];
    uint8_t outbuf[SHA512_OUTPUT_BYTES];
    uint32_t counter = 0;

    memcpy(inbuf, in, inlen);

    while (outlen > 0) {
        size_t take = outlen < SHA512_OUTPUT_BYTES ? outlen
                                                   : SHA512_OUTPUT_BYTES;

        store32_be(inbuf + inlen, counter++);
        sha512(outbuf, inbuf, inlen + 4);
        memcpy(out, outbuf, take);
        out += take;
        outlen -= take;
    }
}

/* PRF(F(.*)): PK.seed has already been absorbed into the seeded state. */
static void sha2_prf_addr(uint8_t out[SLH_N], const slh_ctx *ctx,
                          const uint8_t adrs[SLH_ADRS_BYTES])
{
    uint8_t state[40];
    uint8_t buf[22 + SLH_N];
    uint8_t digest[SHA256_OUTPUT_BYTES];

    memcpy(state, ctx->state_seeded, sizeof state);
    adrsc_22(buf, adrs);
    memcpy(buf + 22, ctx->sk_seed, SLH_N);

    sha256_inc_finalize(digest, state, buf, sizeof buf);
    memcpy(out, digest, SLH_N);
}

static void sha2_thash(uint8_t out[SLH_N], const uint8_t *in,
                       unsigned inblocks, const slh_ctx *ctx,
                       const uint8_t adrs[SLH_ADRS_BYTES])
{
    uint8_t buf[22 + MAX_INBLOCKS * SLH_N];
    size_t inlen = 22 + (size_t)inblocks * SLH_N;

    adrsc_22(buf, adrs);
    memcpy(buf + 22, in, (size_t)inblocks * SLH_N);

    if (inblocks == 1) {
        /* F: single block, SHA-256 */
        uint8_t state[40];
        uint8_t digest[SHA256_OUTPUT_BYTES];

        memcpy(state, ctx->state_seeded, sizeof state);
        sha256_inc_finalize(digest, state, buf, inlen);
        memcpy(out, digest, SLH_N);
    } else {
        /* H and T: SHA-512 */
        uint8_t state[72];
        uint8_t digest[SHA512_OUTPUT_BYTES];

        memcpy(state, ctx->state_seeded_512, sizeof state);
        sha512_inc_finalize(digest, state, buf, inlen);
        memcpy(out, digest, SLH_N);
    }
}

static void sha2_h_msg(uint8_t out[SLH_DGST_BYTES], const uint8_t r[SLH_N],
                       const uint8_t pk[2 * SLH_N],
                       const uint8_t *ctx_str, size_t ctxlen,
                       const uint8_t *m, size_t mlen)
{
    struct sha512_stream s;
    uint8_t digest[SHA512_OUTPUT_BYTES];
    uint8_t seed[2 * SLH_N + SHA512_OUTPUT_BYTES];
    uint8_t pre[2 + 255];

    s512_init(&s);
    s512_update(&s, r, SLH_N);
    s512_update(&s, pk, 2 * SLH_N);
    pre[0] = 0;                                  /* pure SLH-DSA */
    pre[1] = (uint8_t)ctxlen;
    if (ctxlen > 0)
        memcpy(pre + 2, ctx_str, ctxlen);
    s512_update(&s, pre, 2 + ctxlen);
    s512_update(&s, m, mlen);
    s512_final(digest, &s);

    memcpy(seed, r, SLH_N);
    memcpy(seed + SLH_N, pk, SLH_N);             /* PK.seed */
    memcpy(seed + 2 * SLH_N, digest, SHA512_OUTPUT_BYTES);

    mgf1_512(out, SLH_DGST_BYTES, seed, sizeof seed);
}

static void sha2_prf_msg(uint8_t out[SLH_N], const uint8_t sk_prf[SLH_N],
                         const uint8_t opt_rand[SLH_N],
                         const uint8_t *ctx_str, size_t ctxlen,
                         const uint8_t *m, size_t mlen)
{
    struct sha512_stream s;
    uint8_t pad[SHA512_BLOCK_BYTES];
    uint8_t inner[SHA512_OUTPUT_BYTES];
    uint8_t digest[SHA512_OUTPUT_BYTES];
    uint8_t pre[2 + 255];
    unsigned int i;

    /* inner = SHA-512((SK.prf ^ ipad) || opt_rand || 00 || |C| || C || M) */
    for (i = 0; i < SLH_N; i++)
        pad[i] = sk_prf[i] ^ 0x36;
    memset(pad + SLH_N, 0x36, sizeof pad - SLH_N);

    s512_init(&s);
    s512_update(&s, pad, sizeof pad);
    s512_update(&s, opt_rand, SLH_N);
    pre[0] = 0;
    pre[1] = (uint8_t)ctxlen;
    if (ctxlen > 0)
        memcpy(pre + 2, ctx_str, ctxlen);
    s512_update(&s, pre, 2 + ctxlen);
    s512_update(&s, m, mlen);
    s512_final(inner, &s);

    /* outer = SHA-512((SK.prf ^ opad) || inner) */
    for (i = 0; i < sizeof pad; i++)
        pad[i] ^= 0x36 ^ 0x5c;

    s512_init(&s);
    s512_update(&s, pad, sizeof pad);
    s512_update(&s, inner, sizeof inner);
    s512_final(digest, &s);

    memcpy(out, digest, SLH_N);
}

static const slh_hash_ops sha2_ops = {
    sha2_prf_addr,
    sha2_thash,
    sha2_h_msg,
    sha2_prf_msg
};

void slh_sha2_ctx_init(slh_ctx *ctx)
{
    uint8_t block[SHA512_BLOCK_BYTES];

    ctx->ops = &sha2_ops;

    /* Pre-absorb PK.seed || toByte(0, 64-32) for SHA-256 and
     * PK.seed || toByte(0, 128-32) for SHA-512. */
    memset(block, 0, sizeof block);
    memcpy(block, ctx->pub_seed, SLH_N);

    sha256_inc_init(ctx->state_seeded);
    sha256_inc_blocks(ctx->state_seeded, block, 1);

    sha512_inc_init(ctx->state_seeded_512);
    sha512_inc_blocks(ctx->state_seeded_512, block, 1);
}
