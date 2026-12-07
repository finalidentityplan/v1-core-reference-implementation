#include "zako.h"

#include <string.h>

#include "blake2s.h"
#include "comb.h"
#include "permgen.h"
#include "wordlist.h"
#include "zako_perm.h"

static int g_initialized;

static int perm_tables_valid(void)
{
    uint8_t seen[ZAKO_PERM_LEN];
    unsigned i;

    memset(seen, 0, sizeof(seen));
    for (i = 0; i < ZAKO_PERM_LEN; i++) {
        uint16_t p = ZAKO_PERM[i];
        uint16_t inv = ZAKO_INV[i];
        if (p >= ZAKO_PERM_LEN || inv >= ZAKO_PERM_LEN) {
            return -1;
        }
        if (seen[p] != 0) {
            return -1;
        }
        seen[p] = 1;
        if (ZAKO_INV[p] != (uint16_t)i) {
            return -1;
        }
    }
    return 0;
}

int zako_init(void)
{
    if (g_initialized) {
        return ZAKO_OK;
    }
    if (perm_tables_valid() != 0 || zako_wordlist_validate() != 0) {
        return ZAKO_ERR_INTERNAL;
    }
    if (zako_comb_init() != 0) {
        return ZAKO_ERR_NOMEM;
    }
    g_initialized = 1;
    return ZAKO_OK;
}

void zako_shutdown(void)
{
    if (g_initialized) {
        zako_comb_shutdown();
        g_initialized = 0;
    }
}

void zako_permute_bits(const uint8_t in[ZAKO_M_BYTES],
                       uint8_t out[ZAKO_M_BYTES])
{
    uint8_t tmp[ZAKO_M_BYTES];
    unsigned i;

    memset(tmp, 0, sizeof(tmp));
    for (i = 0; i < ZAKO_PERM_LEN; i++) {
        uint16_t p = ZAKO_PERM[i];
        if (((in[i >> 3] >> (i & 7u)) & 1u) != 0) {
            tmp[p >> 3] |= (uint8_t)(1u << (p & 7u));
        }
    }
    memcpy(out, tmp, sizeof(tmp));
}

void zako_inv_permute_bits(const uint8_t in[ZAKO_M_BYTES],
                           uint8_t out[ZAKO_M_BYTES])
{
    uint8_t tmp[ZAKO_M_BYTES];
    unsigned i;

    memset(tmp, 0, sizeof(tmp));
    for (i = 0; i < ZAKO_PERM_LEN; i++) {
        uint16_t p = ZAKO_INV[i];
        if (((in[i >> 3] >> (i & 7u)) & 1u) != 0) {
            tmp[p >> 3] |= (uint8_t)(1u << (p & 7u));
        }
    }
    memcpy(out, tmp, sizeof(tmp));
}

int zako_encode(const uint8_t H[ZAKO_H_BYTES],
                const uint8_t E[ZAKO_E_BYTES],
                uint16_t out_indices[ZAKO_K_TOTAL])
{
    uint8_t digest[32];
    uint8_t m[ZAKO_M_BYTES];
    uint8_t permuted[ZAKO_M_BYTES];
    zako_bigint n;
    const zako_bigint *total;

    if (!g_initialized) {
        return ZAKO_ERR_STATE;
    }
    if (H == NULL || E == NULL || out_indices == NULL) {
        return ZAKO_ERR_ARG;
    }

    memcpy(m, H, ZAKO_H_BYTES);
    memcpy(m + ZAKO_H_BYTES, E, ZAKO_E_BYTES);
    if (zako_blake2s_256(digest, m, ZAKO_H_BYTES + ZAKO_E_BYTES) != 0) {
        return ZAKO_ERR_INTERNAL;
    }
    m[ZAKO_H_BYTES + ZAKO_E_BYTES] = digest[0];
    m[ZAKO_H_BYTES + ZAKO_E_BYTES + 1] = digest[1];

    zako_permute_bits(m, permuted);
    zako_bi_from_be37(&n, permuted);

    total = zako_comb_get(ZAKO_M, ZAKO_K_TOTAL);
    if (total == NULL || zako_bi_cmp(&n, total) >= 0) {
        return ZAKO_ERR_INTERNAL;
    }
    if (zako_bi_unrank(&n, out_indices) != 0) {
        return ZAKO_ERR_INTERNAL;
    }
    memset(digest, 0, sizeof(digest));
    memset(m, 0, sizeof(m));
    memset(permuted, 0, sizeof(permuted));
    return ZAKO_OK;
}

static void sort_indices(uint16_t a[ZAKO_K_TOTAL])
{
    unsigned i;
    for (i = 1; i < ZAKO_K_TOTAL; i++) {
        uint16_t v = a[i];
        unsigned j = i;
        while (j > 0 && a[j - 1] > v) {
            a[j] = a[j - 1];
            j--;
        }
        a[j] = v;
    }
}

int zako_decode(const uint16_t indices[ZAKO_K_TOTAL],
                uint8_t out_H[ZAKO_H_BYTES],
                uint8_t out_E[ZAKO_E_BYTES])
{
    uint16_t c[ZAKO_K_TOTAL];
    uint8_t permuted[ZAKO_M_BYTES];
    uint8_t m[ZAKO_M_BYTES];
    uint8_t digest[32];
    volatile uint8_t diff;
    zako_bigint n;
    zako_bigint bound;
    unsigned i;

    if (!g_initialized) {
        return ZAKO_ERR_STATE;
    }
    if (indices == NULL || out_H == NULL || out_E == NULL) {
        return ZAKO_ERR_ARG;
    }

    for (i = 0; i < ZAKO_K_TOTAL; i++) {
        if (indices[i] >= ZAKO_M) {
            return ZAKO_INVALID;
        }
        c[i] = indices[i];
    }
    sort_indices(c);
    for (i = 1; i < ZAKO_K_TOTAL; i++) {
        if (c[i] == c[i - 1]) {
            return ZAKO_INVALID;
        }
    }

    if (zako_bi_rank(c, &n) != 0) {
        return ZAKO_ERR_INTERNAL;
    }

    /* Spec section 4.1 step 5. */
    if (zako_comb_legal_bound(&bound) != 0) {
        return ZAKO_ERR_INTERNAL;
    }
    if (zako_bi_cmp(&n, &bound) >= 0) {
        return ZAKO_INVALID;
    }

    /* Required correction: M is exactly 37 bytes (296 bits).  The section
     * 4.1 bound is 2^296.288, so a rank in [2^296, bound) cannot be
     * serialized as 37 bytes.  Such a phrase is invalid. */
    if (!zako_bi_fits_296(&n)) {
        return ZAKO_INVALID;
    }

    if (zako_bi_to_be37(&n, permuted) != 0) {
        return ZAKO_ERR_INTERNAL;
    }
    zako_inv_permute_bits(permuted, m);

    if (zako_blake2s_256(digest, m, ZAKO_H_BYTES + ZAKO_E_BYTES) != 0) {
        return ZAKO_ERR_INTERNAL;
    }

    diff = (uint8_t)(digest[0] ^ m[ZAKO_M_BYTES - 2u]);
    diff |= (uint8_t)(digest[1] ^ m[ZAKO_M_BYTES - 1u]);
    if (diff != 0) {
        memset(digest, 0, sizeof(digest));
        memset(m, 0, sizeof(m));
        return ZAKO_INVALID;
    }

    memcpy(out_H, m, ZAKO_H_BYTES);
    memcpy(out_E, m + ZAKO_H_BYTES, ZAKO_E_BYTES);
    memset(digest, 0, sizeof(digest));
    memset(m, 0, sizeof(m));
    memset(permuted, 0, sizeof(permuted));
    return ZAKO_OK;
}
