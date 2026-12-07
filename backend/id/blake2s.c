#include "blake2s.h"

#include <string.h>

static const uint32_t BLAKE2S_IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

static const uint8_t BLAKE2S_SIGMA[10][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
    {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3},
    {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4},
    { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8},
    { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13},
    { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9},
    {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11},
    {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10},
    { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7, 1, 4,10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0}
};

typedef struct {
    uint32_t h[8];
    uint64_t t;
    uint8_t buf[64];
    size_t buflen;
} blake2s_ctx;

static uint32_t load32_le(const uint8_t *p)
{
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t x)
{
    p[0] = (uint8_t)x;
    p[1] = (uint8_t)(x >> 8);
    p[2] = (uint8_t)(x >> 16);
    p[3] = (uint8_t)(x >> 24);
}

static uint32_t rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

#define B2S_G(a, b, c, d, x, y)                   \
    do {                                          \
        (a) = (a) + (b) + (x);                    \
        (d) = rotr32((d) ^ (a), 16);              \
        (c) = (c) + (d);                          \
        (b) = rotr32((b) ^ (c), 12);              \
        (a) = (a) + (b) + (y);                    \
        (d) = rotr32((d) ^ (a), 8);               \
        (c) = (c) + (d);                          \
        (b) = rotr32((b) ^ (c), 7);               \
    } while (0)

static void blake2s_compress(blake2s_ctx *ctx, const uint8_t block[64], int last)
{
    uint32_t m[16];
    uint32_t v[16];
    unsigned r;
    unsigned i;

    for (i = 0; i < 16; i++) {
        m[i] = load32_le(block + 4u * i);
    }
    for (i = 0; i < 8; i++) {
        v[i] = ctx->h[i];
        v[i + 8] = BLAKE2S_IV[i];
    }
    v[12] ^= (uint32_t)ctx->t;
    v[13] ^= (uint32_t)(ctx->t >> 32);
    if (last) {
        v[14] = ~v[14];
    }

    for (r = 0; r < 10; r++) {
        const uint8_t *s = BLAKE2S_SIGMA[r];
        B2S_G(v[0], v[4], v[8],  v[12], m[s[0]],  m[s[1]]);
        B2S_G(v[1], v[5], v[9],  v[13], m[s[2]],  m[s[3]]);
        B2S_G(v[2], v[6], v[10], v[14], m[s[4]],  m[s[5]]);
        B2S_G(v[3], v[7], v[11], v[15], m[s[6]],  m[s[7]]);
        B2S_G(v[0], v[5], v[10], v[15], m[s[8]],  m[s[9]]);
        B2S_G(v[1], v[6], v[11], v[12], m[s[10]], m[s[11]]);
        B2S_G(v[2], v[7], v[8],  v[13], m[s[12]], m[s[13]]);
        B2S_G(v[3], v[4], v[9],  v[14], m[s[14]], m[s[15]]);
    }

    for (i = 0; i < 8; i++) {
        ctx->h[i] ^= v[i] ^ v[i + 8];
    }
}

static void blake2s_init(blake2s_ctx *ctx)
{
    unsigned i;
    memset(ctx, 0, sizeof(*ctx));
    for (i = 0; i < 8; i++) {
        ctx->h[i] = BLAKE2S_IV[i];
    }
    /* depth=1, fanout=1, keylen=0, digest length=32 */
    ctx->h[0] ^= 0x01010000u ^ 32u;
}

static void blake2s_update(blake2s_ctx *ctx, const uint8_t *in, size_t len)
{
    while (len > 0) {
        size_t take;

        if (ctx->buflen == sizeof(ctx->buf)) {
            ctx->t += 64u;
            blake2s_compress(ctx, ctx->buf, 0);
            ctx->buflen = 0;
        }
        take = sizeof(ctx->buf) - ctx->buflen;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buf + ctx->buflen, in, take);
        ctx->buflen += take;
        in += take;
        len -= take;
    }
}

static void blake2s_final(blake2s_ctx *ctx, uint8_t out[32])
{
    unsigned i;

    ctx->t += (uint64_t)ctx->buflen;
    memset(ctx->buf + ctx->buflen, 0, sizeof(ctx->buf) - ctx->buflen);
    blake2s_compress(ctx, ctx->buf, 1);
    for (i = 0; i < 8; i++) {
        store32_le(out + 4u * i, ctx->h[i]);
    }
    memset(ctx, 0, sizeof(*ctx));
}

int zako_blake2s_256(uint8_t out[32], const void *data, size_t len)
{
    blake2s_ctx ctx;

    if (out == NULL || (data == NULL && len != 0)) {
        return -1;
    }
    blake2s_init(&ctx);
    blake2s_update(&ctx, (const uint8_t *)data, len);
    blake2s_final(&ctx, out);
    return 0;
}

int zako_blake2s_abc_selftest(void)
{
    static const uint8_t expected[32] = {
        0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2,
        0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb, 0x45, 0x2f,
        0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29,
        0x4d, 0x99, 0x9b, 0x4c, 0x86, 0x67, 0x59, 0x82
    };
    uint8_t out[32];

    if (zako_blake2s_256(out, "abc", 3) != 0) {
        return -1;
    }
    return memcmp(out, expected, sizeof(out)) == 0 ? 0 : -1;
}
