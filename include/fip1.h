/*
 * Final Identity Plan - core reference implementation public API.
 *
 * Status: experimental draft. Not audited. Not a standard.
 *
 * This header is the only public core API. The shell (Base32, Data Matrix,
 * icon rendering, paper layout) and trust-store integration are out of scope.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef FIP1_H
#define FIP1_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FIP1_ENTROPY_BYTES           35u
#define FIP1_MNEMONIC_WORDS          44u
#define FIP1_WORD_BYTES              16u

#define FIP1_PK_BYTES                64u
#define FIP1_SK_BYTES                128u
#define FIP1_PK_SET_BYTES            256u
#define FIP1_SIG_BYTES               29792u
#define FIP1_SIG_SET_BYTES           119168u
#define FIP1_MULTIHASH_BYTES         128u
#define FIP1_METADATA_MAX            512u

#define FIP1_CERT_BASE_BYTES         410u
#define FIP1_CERT_MAX_BYTES          922u
#define FIP1_ACTIVE_PACKAGE_BYTES    119432u
#define FIP1_CHALLENGE_PACKAGE_BYTES 119368u
#define FIP1_NONCE_BYTES             32u
#define FIP1_R_BYTES                 32u

typedef enum {
    FIP1_OK = 0,
    FIP1_ERR_ARG = 1,
    FIP1_ERR_FORMAT = 2,
    FIP1_ERR_CHECKSUM = 3,
    FIP1_ERR_HASH = 4,
    FIP1_ERR_SIGNATURE = 5,
    FIP1_ERR_RNG = 6,
    FIP1_ERR_NOMEM = 7,
    FIP1_ERR_UNSUPPORTED = 8
} fip1_status;

typedef struct fip1_identity fip1_identity;
typedef struct fip1_certificate fip1_certificate;

typedef struct {
    const char *prefix;   /* exactly two 'A'..'Z' characters */
    const char *value;    /* NUL-terminated; must not contain NUL */
} fip1_metadata_entry;

typedef struct {
    uint64_t not_before;
    uint64_t not_after;
    const fip1_metadata_entry *entries;
    size_t entry_count;
} fip1_certificate_options;

typedef struct {
    uint8_t H[FIP1_MULTIHASH_BYTES];
    uint8_t pk_set[FIP1_PK_SET_BYTES];

    uint64_t not_before;
    uint64_t not_after;

    uint16_t metadata_len;
    uint8_t metadata[FIP1_METADATA_MAX];

    size_t raw_len;
} fip1_certificate_info;

/* Identity lifecycle. */
fip1_status fip1_identity_create(fip1_identity **out);

fip1_status fip1_identity_import_entropy(
    const uint8_t entropy[FIP1_ENTROPY_BYTES],
    fip1_identity **out);

fip1_status fip1_identity_export_entropy(
    const fip1_identity *identity,
    uint8_t entropy[FIP1_ENTROPY_BYTES]);

fip1_status fip1_identity_import_mnemonic(
    const char *const words[FIP1_MNEMONIC_WORDS],
    fip1_identity **out);

fip1_status fip1_identity_export_mnemonic(
    const fip1_identity *identity,
    char words[FIP1_MNEMONIC_WORDS][FIP1_WORD_BYTES]);

void fip1_identity_destroy(fip1_identity *identity);

/* Private operations. Both require the matching certificate. */
fip1_status fip1_identity_sign(
    const fip1_identity *identity,
    const fip1_certificate *cert,
    const uint8_t *data,
    size_t data_len,
    uint8_t *package,
    size_t package_cap,
    size_t *package_len);

fip1_status fip1_identity_respond(
    const fip1_identity *identity,
    const fip1_certificate *cert,
    const uint8_t nonce[FIP1_NONCE_BYTES],
    uint8_t *package,
    size_t package_cap,
    size_t *package_len);

/* Certificate lifecycle. */
fip1_status fip1_certificate_create(
    const fip1_identity *identity,
    const fip1_certificate_options *options,
    fip1_certificate **out);

fip1_status fip1_certificate_import(
    const uint8_t *raw,
    size_t raw_len,
    fip1_certificate **out);

fip1_status fip1_certificate_export(
    const fip1_certificate *cert,
    uint8_t *raw,
    size_t raw_cap,
    size_t *raw_len);

fip1_status fip1_certificate_get_info(
    const fip1_certificate *cert,
    fip1_certificate_info *info);

fip1_status fip1_certificate_metadata_count(
    const fip1_certificate *cert,
    size_t *count);

fip1_status fip1_certificate_metadata_at(
    const fip1_certificate *cert,
    size_t index,
    char prefix[3],
    const uint8_t **value,
    size_t *value_len);

void fip1_certificate_destroy(fip1_certificate *cert);

/* Public-data verification. */
fip1_status fip1_certificate_verify_signature(
    const fip1_certificate *cert,
    const uint8_t *data,
    size_t data_len,
    const uint8_t *package,
    size_t package_len,
    bool *valid);

fip1_status fip1_certificate_verify_challenge(
    const fip1_certificate *cert,
    const uint8_t nonce[FIP1_NONCE_BYTES],
    const uint8_t *package,
    size_t package_len,
    bool *valid);

#ifdef __cplusplus
}
#endif

#endif /* FIP1_H */
