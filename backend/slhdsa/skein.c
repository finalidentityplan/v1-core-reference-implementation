/*
 * Skein-512-512 hash (Skein v1.3), 512-bit output.
 *
 * Skein-512 is a UBI construction over the Threefish-512 tweakable block
 * cipher.  Threefish-512 has 72 rounds and injects a subkey every 4 rounds.
 *
 * The round function is macro-unrolled with scalar variables so the compiler
 * keeps the eight state words in registers; this is essential for the many
 * short hashes SLH-DSA performs.
 *
 * Written from the public Skein v1.3 specification; validated against the
 * official Skein KAT files and the public-domain reference implementation.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "skein.h"

#define ROTL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

/* Threefish-512 key-schedule parity constant C240. */
#define SKEIN_KS_PARITY 0x1BD11BDAA9FC1A22ULL

/* UBI tweak fields (bits 64..127 of the 128-bit tweak). */
#define T1_TYPE(t)   ((uint64_t)(t) << 56)
#define T1_FIRST     (1ULL << 62)
#define T1_FINAL     (1ULL << 63)

#define TYPE_CFG 4
#define TYPE_MSG 48
#define TYPE_OUT 63

/* Skein-512-512 IV: chaining value after the standard configuration block. */
static const uint64_t SKEIN_IV512[8] = {
    0x4903ADFF749C51CEULL, 0x0D95DE399746DF03ULL,
    0x8FD1934127C79BCEULL, 0x9A255629FF352CB1ULL,
    0x5DB62599DF6CA7B0ULL, 0xEABE394CA9D5C3F4ULL,
    0x991112C71A75B523ULL, 0xAE18A40B660FCC33ULL
};

static uint64_t load64_le(const uint8_t *p)
{
    return ((uint64_t)p[0]) | ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static void store64_le(uint8_t *p, uint64_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32);
    p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48);
    p[7] = (uint8_t)(v >> 56);
}

/* Threefish-512: 72 rounds, one 128-bit subkey every 4 rounds.  The
 * permutation after each round is folded into the pair order (as in the
 * reference implementation), so no state words are moved. */
static void threefish512_encrypt(uint64_t v[8], const uint64_t key[9],
                                 const uint64_t t[3])
{
    uint64_t X0 = v[0], X1 = v[1], X2 = v[2], X3 = v[3];
    uint64_t X4 = v[4], X5 = v[5], X6 = v[6], X7 = v[7];

#define MIX(x, y, r) \
    do { (x) += (y); (y) = ROTL64((y), (r)) ^ (x); } while (0)

#define RND(a, b, c, d, e, f, g, h, r0, r1, r2, r3) \
    do { \
        MIX(X##a, X##b, r0); \
        MIX(X##c, X##d, r1); \
        MIX(X##e, X##f, r2); \
        MIX(X##g, X##h, r3); \
    } while (0)

#define INJECT(s) \
    do { \
        X0 += key[((s) + 0) % 9]; \
        X1 += key[((s) + 1) % 9]; \
        X2 += key[((s) + 2) % 9]; \
        X3 += key[((s) + 3) % 9]; \
        X4 += key[((s) + 4) % 9]; \
        X5 += key[((s) + 5) % 9] + t[(s) % 3]; \
        X6 += key[((s) + 6) % 9] + t[((s) + 1) % 3]; \
        X7 += key[((s) + 7) % 9] + (s); \
    } while (0)

    /* 8 rounds + two subkey injections; each group uses rotation rows 0..7 */
#define ROUND8(R) \
    do { \
        RND(0, 1, 2, 3, 4, 5, 6, 7, 46, 36, 19, 37); \
        RND(2, 1, 4, 7, 6, 5, 0, 3, 33, 27, 14, 42); \
        RND(4, 1, 6, 3, 0, 5, 2, 7, 17, 49, 36, 39); \
        RND(6, 1, 0, 7, 2, 5, 4, 3, 44,  9, 54, 56); \
        INJECT(2 * (R) + 1); \
        RND(0, 1, 2, 3, 4, 5, 6, 7, 39, 30, 34, 24); \
        RND(2, 1, 4, 7, 6, 5, 0, 3, 13, 50, 10, 17); \
        RND(4, 1, 6, 3, 0, 5, 2, 7, 25, 29, 39, 43); \
        RND(6, 1, 0, 7, 2, 5, 4, 3,  8, 35, 56, 22); \
        INJECT(2 * (R) + 2); \
    } while (0)

    INJECT(0);

    ROUND8(0);
    ROUND8(1);
    ROUND8(2);
    ROUND8(3);
    ROUND8(4);
    ROUND8(5);
    ROUND8(6);
    ROUND8(7);
    ROUND8(8);

    v[0] = X0; v[1] = X1; v[2] = X2; v[3] = X3;
    v[4] = X4; v[5] = X5; v[6] = X6; v[7] = X7;

#undef ROUND8
#undef INJECT
#undef RND
#undef MIX
}

static void skein_start_type(skein_ctx *c, uint64_t type, int final)
{
    c->t[0] = 0;
    c->t[1] = T1_FIRST | T1_TYPE(type) | (final ? T1_FINAL : 0);
}

/* UBI: absorb one 64-byte block, advancing the tweak position by byte_add. */
static void skein_ubi_block(skein_ctx *c, const uint8_t block[64],
                            uint64_t byte_add)
{
    uint64_t w[8], key[9], t[3], v[8];
    int i;

    c->t[0] += byte_add;
    t[0] = c->t[0];
    t[1] = c->t[1];
    t[2] = t[0] ^ t[1];

    for (i = 0; i < 8; i++)
        w[i] = load64_le(block + 8 * i);

    /* Threefish key = current chaining value; key[8] = parity */
    key[8] = SKEIN_KS_PARITY;
    for (i = 0; i < 8; i++) {
        key[i] = c->x[i];
        key[8] ^= key[i];
    }

    for (i = 0; i < 8; i++)
        v[i] = w[i];

    threefish512_encrypt(v, key, t);

    /* Matyas-Meyer-Oseas feed-forward */
    for (i = 0; i < 8; i++)
        c->x[i] = v[i] ^ w[i];

    c->t[1] &= ~T1_FIRST;
}

void skein_init(skein_ctx *c)
{
    memset(c, 0, sizeof *c);
    memcpy(c->x, SKEIN_IV512, sizeof c->x);
    skein_start_type(c, TYPE_MSG, 0);
}

void skein_update(skein_ctx *c, const uint8_t *in, size_t inlen)
{
    while (inlen > 0) {
        size_t n;

        if (c->curlen == SKEIN_BLOCK_BYTES) {
            skein_ubi_block(c, c->buf, SKEIN_BLOCK_BYTES);
            c->curlen = 0;
        }

        n = SKEIN_BLOCK_BYTES - c->curlen;
        if (n > inlen)
            n = inlen;
        memcpy(c->buf + c->curlen, in, n);
        c->curlen += n;
        in += n;
        inlen -= n;
    }
}

void skein_final(skein_ctx *c, uint8_t out[SKEIN_OUTPUT_BYTES])
{
    int i;

    c->t[1] |= T1_FINAL;
    if (c->curlen < SKEIN_BLOCK_BYTES)
        memset(c->buf + c->curlen, 0, SKEIN_BLOCK_BYTES - c->curlen);
    skein_ubi_block(c, c->buf, c->curlen);

    /* Output transform: one UBI block of zeros, type OUT, position 8. */
    skein_start_type(c, TYPE_OUT, 1);
    memset(c->buf, 0, sizeof c->buf);
    skein_ubi_block(c, c->buf, 8);

    for (i = 0; i < 8; i++)
        store64_le(out + 8 * i, c->x[i]);
}

void skein(uint8_t out[SKEIN_OUTPUT_BYTES], const uint8_t *in, size_t inlen)
{
    skein_ctx c;

    skein_init(&c);
    skein_update(&c, in, inlen);
    skein_final(&c, out);
}
