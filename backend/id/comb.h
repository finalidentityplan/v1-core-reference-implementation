#ifndef ZAKO_COMB_H
#define ZAKO_COMB_H

#include <stdint.h>

#include "zako.h"

#define ZAKO_COMB_LIMBS 10u       /* 320 bits; C(2048,44) needs 303 */
#define ZAKO_COMB_MAX_K 44u
#define ZAKO_COMB_N 2049u

typedef struct {
    uint32_t limb[ZAKO_COMB_LIMBS];  /* little-endian 32-bit limbs */
} zako_bigint;

int zako_comb_init(void);
void zako_comb_shutdown(void);

/* C(n,k), 0 <= n <= 2048, 0 <= k <= 44.  Returns NULL for bad args. */
const zako_bigint *zako_comb_get(unsigned n, unsigned k);

void zako_bi_zero(zako_bigint *a);
void zako_bi_set_u32(zako_bigint *a, uint32_t value);
int zako_bi_is_zero(const zako_bigint *a);
int zako_bi_cmp(const zako_bigint *a, const zako_bigint *b);
int zako_bi_add(const zako_bigint *a, const zako_bigint *b, zako_bigint *out);
int zako_bi_sub(const zako_bigint *a, const zako_bigint *b, zako_bigint *out);
void zako_bi_from_be37(zako_bigint *out, const uint8_t in[37]);
int zako_bi_to_be37(const zako_bigint *a, uint8_t out[37]);
int zako_bi_fits_296(const zako_bigint *a);
int zako_bi_bitlen(const zako_bigint *a);

int zako_bi_rank(const uint16_t c[ZAKO_K_TOTAL], zako_bigint *out);
int zako_bi_unrank(const zako_bigint *r, uint16_t out[ZAKO_K_TOTAL]);

/* C(2048,40) * 2^16, the range check from spec section 4.1 step 5. */
int zako_comb_legal_bound(zako_bigint *out);

#endif
