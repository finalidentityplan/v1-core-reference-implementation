/*
 * SHAKE256 (FIPS 202) with a minimal incremental sponge interface.
 *
 * Keccak-f[1600] follows the public-domain "tiny_sha3" implementation by
 * Markku-Juhani O. Saarinen; the sponge wrapper is written for this project.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef SLH_SHA3_H
#define SLH_SHA3_H

#include <stddef.h>
#include <stdint.h>

#define SHAKE256_RATE 136

typedef struct {
    uint64_t s[25];
    size_t pos;
} shake256_ctx;

void shake256_init(shake256_ctx *c);
void shake256_absorb(shake256_ctx *c, const uint8_t *in, size_t inlen);
void shake256_finalize(shake256_ctx *c);
void shake256_squeeze(uint8_t *out, size_t outlen, shake256_ctx *c);

/* One-shot helper. */
void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

#endif /* SLH_SHA3_H */
