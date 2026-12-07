/*
 * SHA-256 / SHA-512 primitives used by the SHA2 instantiation of SLH-DSA.
 *
 * Based on the public-domain SUPERCOP code (crypto_hash/sha512/ref by
 * D. J. Bernstein), as shipped with the SPHINCS+ reference implementation.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef SLH_SHA2_H
#define SLH_SHA2_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_BLOCK_BYTES  64
#define SHA256_OUTPUT_BYTES 32
#define SHA512_BLOCK_BYTES  128
#define SHA512_OUTPUT_BYTES 64

/* Incremental API: state buffers are 40 (SHA-256) and 72 (SHA-512) bytes
 * and hold the chaining value followed by the byte counter. */
void sha256_inc_init(uint8_t *state);
void sha256_inc_blocks(uint8_t *state, const uint8_t *in, size_t inblocks);
void sha256_inc_finalize(uint8_t *out, uint8_t *state,
                         const uint8_t *in, size_t inlen);
void sha256(uint8_t *out, const uint8_t *in, size_t inlen);

void sha512_inc_init(uint8_t *state);
void sha512_inc_blocks(uint8_t *state, const uint8_t *in, size_t inblocks);
void sha512_inc_finalize(uint8_t *out, uint8_t *state,
                         const uint8_t *in, size_t inlen);
void sha512(uint8_t *out, const uint8_t *in, size_t inlen);

#endif /* SLH_SHA2_H */
