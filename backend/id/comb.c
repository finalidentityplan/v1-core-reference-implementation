#include "comb.h"

#include <stdlib.h>
#include <string.h>

#define COMB_STRIDE (ZAKO_COMB_MAX_K + 1u)
#define COMB_SLOTS (ZAKO_COMB_N * COMB_STRIDE)

static zako_bigint *g_comb;

static zako_bigint *comb_slot(unsigned n, unsigned k)
{
    if (g_comb == NULL || n >= ZAKO_COMB_N || k > ZAKO_COMB_MAX_K) {
        return NULL;
    }
    return &g_comb[(size_t)n * COMB_STRIDE + (size_t)k];
}

int zako_comb_init(void)
{
    unsigned n;
    unsigned k;

    if (g_comb != NULL) {
        return 0;
    }
    g_comb = calloc(COMB_SLOTS, sizeof(*g_comb));
    if (g_comb == NULL) {
        return -1;
    }

    /* Pascal's triangle over fixed-width unsigned integers.  All values are
     * below C(2048,44) < 2^303, so ten 32-bit limbs cannot overflow. */
    for (n = 0; n < ZAKO_COMB_N; n++) {
        zako_bigint *c = comb_slot(n, 0);
        c->limb[0] = 1u;
    }
    for (n = 1; n < ZAKO_COMB_N; n++) {
        unsigned kmax = n < ZAKO_COMB_MAX_K ? n : ZAKO_COMB_MAX_K;
        for (k = 1; k <= kmax; k++) {
            const zako_bigint *a = comb_slot(n - 1, k - 1);
            const zako_bigint *b = comb_slot(n - 1, k);
            zako_bigint *c = comb_slot(n, k);
            if (zako_bi_add(a, b, c) != 0) {
                zako_comb_shutdown();
                return -1;
            }
        }
    }
    return 0;
}

void zako_comb_shutdown(void)
{
    free(g_comb);
    g_comb = NULL;
}

const zako_bigint *zako_comb_get(unsigned n, unsigned k)
{
    return comb_slot(n, k);
}

void zako_bi_zero(zako_bigint *a)
{
    memset(a, 0, sizeof(*a));
}

void zako_bi_set_u32(zako_bigint *a, uint32_t value)
{
    zako_bi_zero(a);
    a->limb[0] = value;
}

int zako_bi_is_zero(const zako_bigint *a)
{
    unsigned i;
    for (i = 0; i < ZAKO_COMB_LIMBS; i++) {
        if (a->limb[i] != 0) {
            return 0;
        }
    }
    return 1;
}

int zako_bi_cmp(const zako_bigint *a, const zako_bigint *b)
{
    int i;
    for (i = (int)ZAKO_COMB_LIMBS - 1; i >= 0; i--) {
        if (a->limb[i] < b->limb[i]) return -1;
        if (a->limb[i] > b->limb[i]) return 1;
    }
    return 0;
}

int zako_bi_add(const zako_bigint *a, const zako_bigint *b, zako_bigint *out)
{
    zako_bigint tmp;
    uint64_t carry = 0;
    unsigned i;

    for (i = 0; i < ZAKO_COMB_LIMBS; i++) {
        uint64_t sum = (uint64_t)a->limb[i] + (uint64_t)b->limb[i] + carry;
        tmp.limb[i] = (uint32_t)sum;
        carry = sum >> 32;
    }
    if (carry != 0) {
        return -1;
    }
    *out = tmp;
    return 0;
}

int zako_bi_sub(const zako_bigint *a, const zako_bigint *b, zako_bigint *out)
{
    zako_bigint tmp;
    uint64_t borrow = 0;
    unsigned i;

    if (zako_bi_cmp(a, b) < 0) {
        return -1;
    }
    for (i = 0; i < ZAKO_COMB_LIMBS; i++) {
        uint64_t ai = a->limb[i];
        uint64_t sub = (uint64_t)b->limb[i] + borrow;
        tmp.limb[i] = (uint32_t)(ai - sub);
        borrow = ai < sub ? 1u : 0u;
    }
    if (borrow != 0) {
        return -1;
    }
    *out = tmp;
    return 0;
}

void zako_bi_from_be37(zako_bigint *out, const uint8_t in[37])
{
    uint8_t bytes[37];
    unsigned i;

    /* Copy first so in == out (or overlapping storage) is harmless. */
    memcpy(bytes, in, sizeof(bytes));
    zako_bi_zero(out);
    for (i = 0; i < 37; i++) {
        unsigned q = 36u - i; /* byte offset from the least-significant end */
        out->limb[q >> 2] |= (uint32_t)bytes[i] << ((q & 3u) * 8u);
    }
    memset(bytes, 0, sizeof(bytes));
}

int zako_bi_to_be37(const zako_bigint *a, uint8_t out[37])
{
    unsigned q;

    if (!zako_bi_fits_296(a)) {
        return -1;
    }
    for (q = 0; q < 37; q++) {
        out[36u - q] = (uint8_t)(a->limb[q >> 2] >> ((q & 3u) * 8u));
    }
    return 0;
}

int zako_bi_fits_296(const zako_bigint *a)
{
    return (a->limb[9] >> 8) == 0;
}

int zako_bi_bitlen(const zako_bigint *a)
{
    int i;
    for (i = (int)ZAKO_COMB_LIMBS - 1; i >= 0; i--) {
        uint32_t v = a->limb[i];
        if (v != 0) {
            int bits = 0;
            while (v != 0) {
                bits++;
                v >>= 1;
            }
            return i * 32 + bits;
        }
    }
    return 0;
}

int zako_bi_rank(const uint16_t c[ZAKO_K_TOTAL], zako_bigint *out)
{
    zako_bigint acc;
    int prev = -1;
    unsigned j;

    zako_bi_zero(&acc);
    for (j = 0; j < ZAKO_K_TOTAL; j++) {
        const zako_bigint *term;
        if (c[j] >= ZAKO_M || (int)c[j] <= prev) {
            return -1;
        }
        prev = (int)c[j];
        term = zako_comb_get(c[j], j + 1u);
        if (term == NULL || zako_bi_add(&acc, term, &acc) != 0) {
            return -1;
        }
    }
    *out = acc;
    return 0;
}

int zako_bi_unrank(const zako_bigint *r, uint16_t out[ZAKO_K_TOTAL])
{
    zako_bigint rem;
    int j;

    if (r == NULL || out == NULL) {
        return -1;
    }
    rem = *r;
    for (j = (int)ZAKO_K_TOTAL; j >= 1; j--) {
        unsigned lo = (unsigned)(j - 1);
        unsigned hi = ZAKO_M - 1u;
        while (lo < hi) {
            unsigned mid = lo + (hi - lo + 1u) / 2u;
            const zako_bigint *cand = zako_comb_get(mid, (unsigned)j);
            if (cand != NULL && zako_bi_cmp(cand, &rem) <= 0) {
                lo = mid;
            } else {
                hi = mid - 1u;
            }
        }
        {
            const zako_bigint *term = zako_comb_get(lo, (unsigned)j);
            if (term == NULL || zako_bi_sub(&rem, term, &rem) != 0) {
                return -1;
            }
        }
        out[j - 1] = (uint16_t)lo;
    }
    if (!zako_bi_is_zero(&rem)) {
        return -1;
    }
    return 0;
}

int zako_comb_legal_bound(zako_bigint *out)
{
    const zako_bigint *c = zako_comb_get(ZAKO_M, ZAKO_K_DATA);
    zako_bigint tmp;
    uint32_t carry = 0;
    unsigned i;

    if (c == NULL) {
        return -1;
    }
    for (i = 0; i < ZAKO_COMB_LIMBS; i++) {
        uint64_t x = ((uint64_t)c->limb[i] << 16) | carry;
        tmp.limb[i] = (uint32_t)x;
        carry = (uint32_t)(x >> 32);
    }
    if (carry != 0) {
        return -1;
    }
    *out = tmp;
    return 0;
}
