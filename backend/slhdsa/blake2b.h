/*
 * BLAKE2b, sequential (non-tree) mode, no key, salt or personalization.
 * The digest length is a parameter (1..64 bytes).
 *
 * Based on the public-domain reference implementation by Jean-Philippe
 * Aumasson, Samuel Neves, Zooko Wilcox-O'Hearn and Christian Winnerlein
 * (RFC 7693).
 *
 * The experimental SLH-DSA-BLAKE2b-256s variant uses BLAKE2B_DIGEST_BYTES
 * (47) as its digest size; the 32-byte tree hashes are prefixes of that
 * same digest.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef SLH_BLAKE2B_H
#define SLH_BLAKE2B_H

#include <stddef.h>
#include <stdint.h>

#define BLAKE2B_BLOCK_BYTES      128
#define BLAKE2B_MAX_DIGEST_BYTES 64
#define BLAKE2B_DIGEST_BYTES     47   /* SLH-DSA-BLAKE2b-256s digest size */

typedef struct {
    uint64_t h[8];
    uint64_t t[2];
    uint64_t f[2];
    uint8_t buf[BLAKE2B_BLOCK_BYTES];
    size_t buflen;
    size_t outlen;
} blake2b_state;

/* outlen must be in 1..64. */
void blake2b_init(blake2b_state *s, size_t outlen);
void blake2b_update(blake2b_state *s, const uint8_t *in, size_t inlen);
void blake2b_final(blake2b_state *s, uint8_t *out, size_t outlen);

void blake2b(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

#endif /* SLH_BLAKE2B_H */
