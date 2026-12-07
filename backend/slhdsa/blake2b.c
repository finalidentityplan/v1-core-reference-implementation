/*
 * BLAKE2b, sequential (non-tree) mode, no key, salt or personalization.
 * The digest length is a parameter (1..64 bytes).
 *
 * Based on the public-domain reference implementation by Jean-Philippe
 * Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn and Christian Winnerlein
 * (RFC 7693).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "blake2b.h"

#define ROTR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

static const uint64_t blake2b_iv[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static const uint8_t blake2b_sigma[12][16] = {
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
    { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
    {  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
    {  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
    {  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
    { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
    { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
    {  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
    { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 },
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 }
};

static uint64_t load64_le(const uint8_t *p)
{
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) |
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

static void increment_counter(blake2b_state *s, uint64_t inc)
{
    s->t[0] += inc;
    if (s->t[0] < inc)
        s->t[1]++;
}

#define G(r, i, a, b, c, d)                                          \
    do {                                                             \
        a = a + b + m[blake2b_sigma[r][2 * (i) + 0]];                \
        d = ROTR64(d ^ a, 32);                                       \
        c = c + d;                                                   \
        b = ROTR64(b ^ c, 24);                                       \
        a = a + b + m[blake2b_sigma[r][2 * (i) + 1]];                \
        d = ROTR64(d ^ a, 16);                                       \
        c = c + d;                                                   \
        b = ROTR64(b ^ c, 63);                                       \
    } while (0)

#define ROUND(r)                                                     \
    do {                                                             \
        G(r, 0, v[0], v[4], v[8],  v[12]);                           \
        G(r, 1, v[1], v[5], v[9],  v[13]);                           \
        G(r, 2, v[2], v[6], v[10], v[14]);                           \
        G(r, 3, v[3], v[7], v[11], v[15]);                           \
        G(r, 4, v[0], v[5], v[10], v[15]);                           \
        G(r, 5, v[1], v[6], v[11], v[12]);                           \
        G(r, 6, v[2], v[7], v[8],  v[13]);                           \
        G(r, 7, v[3], v[4], v[9],  v[14]);                           \
    } while (0)

static void blake2b_compress(blake2b_state *s, const uint8_t block[128])
{
    uint64_t m[16];
    uint64_t v[16];
    int i, r;

    for (i = 0; i < 16; i++)
        m[i] = load64_le(block + 8 * i);
    for (i = 0; i < 8; i++)
        v[i] = s->h[i];
    for (i = 0; i < 8; i++)
        v[i + 8] = blake2b_iv[i];

    v[12] ^= s->t[0];
    v[13] ^= s->t[1];
    v[14] ^= s->f[0];
    v[15] ^= s->f[1];

    for (r = 0; r < 12; r++)
        ROUND(r);

    for (i = 0; i < 8; i++)
        s->h[i] ^= v[i] ^ v[i + 8];
}

void blake2b_init(blake2b_state *s, size_t outlen)
{
    memset(s, 0, sizeof *s);
    memcpy(s->h, blake2b_iv, sizeof s->h);
    /* Parameter block word 0: digest_length=outlen, key_length=0, fanout=1,
     * depth=1. */
    s->h[0] ^= 0x01010000ULL ^ (uint64_t)outlen;
    s->outlen = outlen;
}

void blake2b_update(blake2b_state *s, const uint8_t *in, size_t inlen)
{
    if (inlen > 0) {
        size_t left = s->buflen;
        size_t fill = BLAKE2B_BLOCK_BYTES - left;

        if (inlen > fill) {
            s->buflen = 0;
            memcpy(s->buf + left, in, fill);
            increment_counter(s, BLAKE2B_BLOCK_BYTES);
            blake2b_compress(s, s->buf);

            in += fill;
            inlen -= fill;
            while (inlen > BLAKE2B_BLOCK_BYTES) {
                increment_counter(s, BLAKE2B_BLOCK_BYTES);
                blake2b_compress(s, in);
                in += BLAKE2B_BLOCK_BYTES;
                inlen -= BLAKE2B_BLOCK_BYTES;
            }
        }
        memcpy(s->buf + s->buflen, in, inlen);
        s->buflen += inlen;
    }
}

void blake2b_final(blake2b_state *s, uint8_t *out, size_t outlen)
{
    uint8_t buffer[BLAKE2B_MAX_DIGEST_BYTES];
    int i;

    increment_counter(s, (uint64_t)s->buflen);
    s->f[0] = ~(uint64_t)0;
    memset(s->buf + s->buflen, 0, BLAKE2B_BLOCK_BYTES - s->buflen);
    blake2b_compress(s, s->buf);

    for (i = 0; i < 8; i++)
        store64_le(buffer + 8 * i, s->h[i]);
    memcpy(out, buffer, outlen);
}

void blake2b(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
    blake2b_state s;

    blake2b_init(&s, outlen);
    blake2b_update(&s, in, inlen);
    blake2b_final(&s, out, outlen);
}
