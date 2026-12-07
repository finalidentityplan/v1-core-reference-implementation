/*
 * Internal definitions for the Final Identity Plan core reference
 * implementation. Not part of the public ABI.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef FIP1_INTERNAL_H
#define FIP1_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "fip1.h"

#define FIP1_VARIANT_COUNT 4u
#define FIP1_TEMP_BYTES    64u
#define FIP1_SEED_BYTES    96u
#define FIP1_DOMAIN_BYTES  8u

extern const uint8_t fip1_domain_crt[FIP1_DOMAIN_BYTES];
extern const uint8_t fip1_domain_sig[FIP1_DOMAIN_BYTES];
extern const uint8_t fip1_domain_cha[FIP1_DOMAIN_BYTES];

struct fip1_identity {
    uint8_t entropy[FIP1_ENTROPY_BYTES];
    uint8_t sk[FIP1_VARIANT_COUNT][FIP1_SK_BYTES];
    uint8_t pk_set[FIP1_PK_SET_BYTES];
};

struct fip1_certificate {
    uint8_t raw[FIP1_CERT_MAX_BYTES];
    size_t raw_len;

    const uint8_t *H;          /* raw + 8 */
    const uint8_t *Z;          /* raw + 136 */
    size_t Z_len;

    const uint8_t *pk_set;     /* Z + 0 */
    uint64_t not_before;
    uint64_t not_after;

    const uint8_t *metadata;   /* Z + 274 */
    uint16_t metadata_len;
    size_t metadata_count;
};

/* Hashes. */
void fip1_multihash(uint8_t out[FIP1_MULTIHASH_BYTES],
                    const uint8_t *in, size_t in_len);
void fip1_message_hash(uint8_t out[FIP1_MULTIHASH_BYTES],
                       const uint8_t *data, size_t data_len);
void fip1_certificate_h(uint8_t out[FIP1_MULTIHASH_BYTES],
                        const uint8_t *Z, size_t Z_len);

/* KDF / key generation. */
fip1_status fip1_internal_derive_identity(
    const uint8_t entropy[FIP1_ENTROPY_BYTES],
    struct fip1_identity *identity);

/* SLH-DSA wrappers over the four backends. */
fip1_status fip1_internal_sign_all(
    const struct fip1_identity *identity,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    int deterministic,
    uint8_t sigs[FIP1_SIG_SET_BYTES]);

fip1_status fip1_internal_verify_all(
    const uint8_t pk_set[FIP1_PK_SET_BYTES],
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t sigs[FIP1_SIG_SET_BYTES]);

/* Certificate. */
fip1_status fip1_internal_build_z(
    const uint8_t pk_set[FIP1_PK_SET_BYTES],
    uint64_t not_before,
    uint64_t not_after,
    const uint8_t *metadata, uint16_t metadata_len,
    uint8_t *Z, size_t Z_cap, size_t *Z_len);

fip1_status fip1_internal_parse_certificate(
    const uint8_t *raw, size_t raw_len,
    struct fip1_certificate *cert);

fip1_status fip1_internal_metadata_validate(
    const uint8_t *metadata, size_t metadata_len);

fip1_status fip1_internal_metadata_count(
    const uint8_t *metadata, size_t metadata_len, size_t *count);

/* Packages. */
fip1_status fip1_internal_active_package(
    const struct fip1_identity *identity,
    const struct fip1_certificate *cert,
    const uint8_t *data, size_t data_len,
    int deterministic,
    uint8_t *package, size_t package_cap, size_t *package_len);

fip1_status fip1_internal_challenge_package(
    const struct fip1_identity *identity,
    const struct fip1_certificate *cert,
    const uint8_t nonce[FIP1_NONCE_BYTES],
    const uint8_t r[FIP1_R_BYTES],
    int deterministic,
    uint8_t *package, size_t package_cap, size_t *package_len);

fip1_status fip1_internal_verify_active(
    const struct fip1_certificate *cert,
    const uint8_t *data, size_t data_len,
    const uint8_t *package, size_t package_len,
    bool *valid);

fip1_status fip1_internal_verify_challenge(
    const struct fip1_certificate *cert,
    const uint8_t nonce[FIP1_NONCE_BYTES],
    const uint8_t *package, size_t package_len,
    bool *valid);

/* Test-only deterministic hooks. Not in fip1.h. */
fip1_status fip1_test_sign_active_deterministic(
    const struct fip1_identity *identity,
    const struct fip1_certificate *cert,
    const uint8_t *data, size_t data_len,
    uint8_t *package, size_t package_cap, size_t *package_len);

fip1_status fip1_test_respond_with_r(
    const struct fip1_identity *identity,
    const struct fip1_certificate *cert,
    const uint8_t nonce[FIP1_NONCE_BYTES],
    const uint8_t r[FIP1_R_BYTES],
    uint8_t *package, size_t package_cap, size_t *package_len);

#endif /* FIP1_INTERNAL_H */
