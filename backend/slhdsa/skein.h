/*
 * Skein-512-512 hash (Skein v1.3), 512-bit output.
 *
 * Skein-512 is the SHA-3 finalist by Ferguson, Lucks, Schneier, Whiting,
 * Bellare, Kohno, Callas and Walker.  It is a UBI (Unique Block Iteration)
 * construction over the Threefish-512 tweakable block cipher:
 *
 *     H_i = E_{H_{i-1}, T_i}(M_i) XOR M_i
 *
 * with a configuration block, a message phase and an output transform.
 * Threefish-512 has 72 rounds; a subkey is injected every 4 rounds.
 *
 * This is a compact sequential implementation of the standard 512-bit
 * variant (configuration "SHA3", version 1, output length 512 bits,
 * sequential tree mode).  It supports byte-aligned messages only, which is
 * all SLH-DSA needs.
 *
 * Algorithm by the Skein team; this implementation is written from the
 * public specification and the public-domain reference code.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef SLH_SKEIN_H
#define SLH_SKEIN_H

#include <stddef.h>
#include <stdint.h>

#define SKEIN_BLOCK_BYTES  64
#define SKEIN_OUTPUT_BYTES 64

typedef struct {
    uint64_t x[8];                        /* chaining value */
    uint64_t t[2];                        /* UBI tweak: position, type/flags */
    uint8_t buf[SKEIN_BLOCK_BYTES];
    size_t curlen;
} skein_ctx;

void skein_init(skein_ctx *c);
void skein_update(skein_ctx *c, const uint8_t *in, size_t inlen);
void skein_final(skein_ctx *c, uint8_t out[SKEIN_OUTPUT_BYTES]);
void skein(uint8_t out[SKEIN_OUTPUT_BYTES], const uint8_t *in, size_t inlen);

#endif /* SLH_SKEIN_H */
