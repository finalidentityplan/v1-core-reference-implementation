/*
 * Final Identity Plan - core reference implementation.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "fip1_internal.h"

#include <stdlib.h>
#include <string.h>

#include "blake2b.h"
#include "randombytes.h"
#include "secure_mem.h"
#include "sha2.h"
#include "sha3.h"
#include "skein.h"
#include "slh_dsa.h"
#include "slh_kdf.h"
#include "zako.h"

const uint8_t fip1_domain_crt[FIP1_DOMAIN_BYTES] = {
    'F', 'I', 'P', '0', '1', 'C', 'R', 'T'
};
const uint8_t fip1_domain_sig[FIP1_DOMAIN_BYTES] = {
    'F', 'I', 'P', '0', '1', 'S', 'I', 'G'
};
const uint8_t fip1_domain_cha[FIP1_DOMAIN_BYTES] = {
    'F', 'I', 'P', '0', '1', 'C', 'H', 'A'
};

static const int fip1_algs[FIP1_VARIANT_COUNT] = {
    SLH_DSA_SHA2_256S,
    SLH_DSA_SHAKE_256S,
    SLH_DSA_BLAKE2B_256S,
    SLH_DSA_SKEIN_256S
};

static void fip1_put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void fip1_put_le64(uint8_t *p, uint64_t v)
{
    unsigned i;
    for (i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8u * i));
}

static uint16_t fip1_get_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}

static uint64_t fip1_get_le64(const uint8_t *p)
{
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < 8; i++)
        v |= (uint64_t)p[i] << (8u * i);
    return v;
}

static int fip1_memeq(const void *a, const void *b, size_t n)
{
    return memcmp(a, b, n) == 0;
}

void fip1_multihash(uint8_t out[FIP1_MULTIHASH_BYTES],
                    const uint8_t *in, size_t in_len)
{
    uint8_t tmp[64];

    sha256(out, in, in_len);
    shake256(out + 32, 32, in, in_len);
    blake2b(tmp, 47, in, in_len);
    memcpy(out + 64, tmp, 32);
    skein(tmp, in, in_len);
    memcpy(out + 96, tmp, 32);
    secure_wipe(tmp, sizeof tmp);
}

void fip1_message_hash(uint8_t out[FIP1_MULTIHASH_BYTES],
                       const uint8_t *data, size_t data_len)
{
    fip1_multihash(out, data, data_len);
}

void fip1_certificate_h(uint8_t out[FIP1_MULTIHASH_BYTES],
                        const uint8_t *Z, size_t Z_len)
{
    uint8_t buf[FIP1_DOMAIN_BYTES + FIP1_CERT_MAX_BYTES];

    if (Z_len > FIP1_CERT_MAX_BYTES)
        Z_len = FIP1_CERT_MAX_BYTES;
    memcpy(buf, fip1_domain_crt, FIP1_DOMAIN_BYTES);
    memcpy(buf + FIP1_DOMAIN_BYTES, Z, Z_len);
    fip1_multihash(out, buf, FIP1_DOMAIN_BYTES + Z_len);
    secure_wipe(buf, sizeof buf);
}

static fip1_status fip1_status_from_zako(int st)
{
    switch (st) {
    case ZAKO_OK:
        return FIP1_OK;
    case ZAKO_INVALID:
        return FIP1_ERR_CHECKSUM;
    case ZAKO_ERR_ARG:
        return FIP1_ERR_ARG;
    case ZAKO_ERR_NOMEM:
        return FIP1_ERR_NOMEM;
    default:
        return FIP1_ERR_UNSUPPORTED;
    }
}

fip1_status fip1_internal_derive_identity(
    const uint8_t entropy[FIP1_ENTROPY_BYTES],
    struct fip1_identity *identity)
{
    uint8_t seed[FIP1_SEED_BYTES];
    uint8_t pk[FIP1_PK_BYTES];
    uint8_t sk[FIP1_SK_BYTES];
    struct fip1_identity tmp;
    unsigned v;

    if (entropy == NULL || identity == NULL)
        return FIP1_ERR_ARG;
    memset(&tmp, 0, sizeof tmp);
    memcpy(tmp.entropy, entropy, FIP1_ENTROPY_BYTES);

    for (v = 0; v < FIP1_VARIANT_COUNT; v++) {
        if (slh_kdf_derive_seed(fip1_algs[v], entropy, seed) != 0 ||
            slh_dsa_keypair_from_seed(fip1_algs[v], pk, sk, seed) != 0) {
            secure_wipe(&tmp, sizeof tmp);
            secure_wipe(seed, sizeof seed);
            secure_wipe(pk, sizeof pk);
            secure_wipe(sk, sizeof sk);
            return FIP1_ERR_UNSUPPORTED;
        }
        memcpy(tmp.pk_set + v * FIP1_PK_BYTES, pk, FIP1_PK_BYTES);
        memcpy(tmp.sk[v], sk, FIP1_SK_BYTES);
        secure_wipe(seed, sizeof seed);
        secure_wipe(pk, sizeof pk);
        secure_wipe(sk, sizeof sk);
    }
    *identity = tmp;
    secure_wipe(&tmp, sizeof tmp);
    return FIP1_OK;
}

static fip1_status fip1_identity_alloc(
    const uint8_t entropy[FIP1_ENTROPY_BYTES],
    fip1_identity **out)
{
    fip1_identity *identity;
    fip1_status st;

    if (out == NULL)
        return FIP1_ERR_ARG;
    *out = NULL;
    identity = (fip1_identity *)calloc(1, sizeof *identity);
    if (identity == NULL)
        return FIP1_ERR_NOMEM;
    st = fip1_internal_derive_identity(entropy, identity);
    if (st != FIP1_OK) {
        secure_wipe(identity, sizeof *identity);
        free(identity);
        return st;
    }
    *out = identity;
    return FIP1_OK;
}

fip1_status fip1_identity_create(fip1_identity **out)
{
    uint8_t entropy[FIP1_ENTROPY_BYTES];
    fip1_status st;

    if (out == NULL)
        return FIP1_ERR_ARG;
    *out = NULL;
    if (randombytes(entropy, sizeof entropy) != 0)
        return FIP1_ERR_RNG;
    st = fip1_identity_alloc(entropy, out);
    secure_wipe(entropy, sizeof entropy);
    return st;
}

fip1_status fip1_identity_import_entropy(
    const uint8_t entropy[FIP1_ENTROPY_BYTES],
    fip1_identity **out)
{
    if (entropy == NULL || out == NULL)
        return FIP1_ERR_ARG;
    return fip1_identity_alloc(entropy, out);
}

fip1_status fip1_identity_export_entropy(
    const fip1_identity *identity,
    uint8_t entropy[FIP1_ENTROPY_BYTES])
{
    if (identity == NULL || entropy == NULL)
        return FIP1_ERR_ARG;
    memcpy(entropy, identity->entropy, FIP1_ENTROPY_BYTES);
    return FIP1_OK;
}

fip1_status fip1_identity_import_mnemonic(
    const char *const words[FIP1_MNEMONIC_WORDS],
    fip1_identity **out)
{
    uint16_t indices[FIP1_MNEMONIC_WORDS];
    uint8_t H[33];
    uint8_t E[2];
    uint8_t entropy[FIP1_ENTROPY_BYTES];
    int rc;
    fip1_status st;

    if (words == NULL || out == NULL)
        return FIP1_ERR_ARG;
    *out = NULL;
    rc = zako_init();
    if (rc != ZAKO_OK)
        return fip1_status_from_zako(rc);
    rc = zako_words_to_indices(words, indices);
    if (rc != ZAKO_OK)
        return fip1_status_from_zako(rc);
    rc = zako_decode(indices, H, E);
    if (rc != ZAKO_OK) {
        secure_wipe(indices, sizeof indices);
        return fip1_status_from_zako(rc);
    }
    memcpy(entropy, H, sizeof H);
    memcpy(entropy + sizeof H, E, sizeof E);
    st = fip1_identity_alloc(entropy, out);
    secure_wipe(indices, sizeof indices);
    secure_wipe(H, sizeof H);
    secure_wipe(E, sizeof E);
    secure_wipe(entropy, sizeof entropy);
    return st;
}

fip1_status fip1_identity_export_mnemonic(
    const fip1_identity *identity,
    char words[FIP1_MNEMONIC_WORDS][FIP1_WORD_BYTES])
{
    uint16_t indices[FIP1_MNEMONIC_WORDS];
    const char *src[FIP1_MNEMONIC_WORDS];
    int rc;
    unsigned i;

    if (identity == NULL || words == NULL)
        return FIP1_ERR_ARG;
    rc = zako_init();
    if (rc != ZAKO_OK)
        return fip1_status_from_zako(rc);
    rc = zako_encode(identity->entropy, identity->entropy + 33, indices);
    if (rc != ZAKO_OK) {
        secure_wipe(indices, sizeof indices);
        return fip1_status_from_zako(rc);
    }
    zako_indices_to_words(indices, src);
    for (i = 0; i < FIP1_MNEMONIC_WORDS; i++) {
        size_t n = strlen(src[i]);
        if (n + 1 > FIP1_WORD_BYTES) {
            secure_wipe(indices, sizeof indices);
            secure_wipe(words, FIP1_MNEMONIC_WORDS * FIP1_WORD_BYTES);
            return FIP1_ERR_FORMAT;
        }
        memset(words[i], 0, FIP1_WORD_BYTES);
        memcpy(words[i], src[i], n + 1);
    }
    secure_wipe(indices, sizeof indices);
    return FIP1_OK;
}

void fip1_identity_destroy(fip1_identity *identity)
{
    if (identity == NULL)
        return;
    secure_wipe(identity, sizeof *identity);
    free(identity);
}

fip1_status fip1_internal_sign_all(
    const struct fip1_identity *identity,
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    int deterministic,
    uint8_t sigs[FIP1_SIG_SET_BYTES])
{
    unsigned v;
    int rc;

    if (identity == NULL || sigs == NULL)
        return FIP1_ERR_ARG;
    if (ctx_len > 255 || (ctx_len > 0 && ctx == NULL))
        return FIP1_ERR_ARG;
    for (v = 0; v < FIP1_VARIANT_COUNT; v++) {
        uint8_t *slot = sigs + v * FIP1_SIG_BYTES;
        rc = deterministic
            ? slh_dsa_sign_deterministic(fip1_algs[v], slot, msg, msg_len,
                                         ctx, ctx_len, identity->sk[v])
            : slh_dsa_sign(fip1_algs[v], slot, msg, msg_len,
                           ctx, ctx_len, identity->sk[v]);
        if (rc != 0)
            return FIP1_ERR_UNSUPPORTED;
    }
    return FIP1_OK;
}

fip1_status fip1_internal_verify_all(
    const uint8_t pk_set[FIP1_PK_SET_BYTES],
    const uint8_t *msg, size_t msg_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t sigs[FIP1_SIG_SET_BYTES])
{
    unsigned v;

    if (pk_set == NULL || sigs == NULL)
        return FIP1_ERR_ARG;
    if (ctx_len > 255 || (ctx_len > 0 && ctx == NULL))
        return FIP1_ERR_ARG;
    for (v = 0; v < FIP1_VARIANT_COUNT; v++) {
        if (slh_dsa_verify(fip1_algs[v],
                           sigs + v * FIP1_SIG_BYTES,
                           msg, msg_len, ctx, ctx_len,
                           pk_set + v * FIP1_PK_BYTES) != 0)
            return FIP1_ERR_SIGNATURE;
    }
    return FIP1_OK;
}

static fip1_status fip1_internal_metadata_scan(
    const uint8_t *metadata, size_t metadata_len, size_t *count)
{
    size_t off = 0;
    size_t n = 0;

    if (metadata_len > FIP1_METADATA_MAX)
        return FIP1_ERR_FORMAT;
    while (off < metadata_len) {
        size_t p;
        if (metadata_len - off < 4)
            return FIP1_ERR_FORMAT;
        if (metadata[off] < 'A' || metadata[off] > 'Z' ||
            metadata[off + 1] < 'A' || metadata[off + 1] > 'Z')
            return FIP1_ERR_FORMAT;
        p = off + 2;
        while (p < metadata_len && metadata[p] != 0)
            p++;
        if (p >= metadata_len || p == off + 2)
            return FIP1_ERR_FORMAT;
        off = p + 1;
        n++;
    }
    if (n > FIP1_METADATA_MAX / 4)
        return FIP1_ERR_FORMAT;
    if (count != NULL)
        *count = n;
    return FIP1_OK;
}

fip1_status fip1_internal_metadata_validate(
    const uint8_t *metadata, size_t metadata_len)
{
    if (metadata == NULL && metadata_len != 0)
        return FIP1_ERR_ARG;
    return fip1_internal_metadata_scan(metadata, metadata_len, NULL);
}

fip1_status fip1_internal_metadata_count(
    const uint8_t *metadata, size_t metadata_len, size_t *count)
{
    if ((metadata == NULL && metadata_len != 0) || count == NULL)
        return FIP1_ERR_ARG;
    return fip1_internal_metadata_scan(metadata, metadata_len, count);
}

fip1_status fip1_internal_build_z(
    const uint8_t pk_set[FIP1_PK_SET_BYTES],
    uint64_t not_before,
    uint64_t not_after,
    const uint8_t *metadata, uint16_t metadata_len,
    uint8_t *Z, size_t Z_cap, size_t *Z_len)
{
    size_t need = 274u + metadata_len;

    if (pk_set == NULL || Z == NULL || Z_len == NULL)
        return FIP1_ERR_ARG;
    if (metadata_len > FIP1_METADATA_MAX ||
        (metadata == NULL && metadata_len != 0))
        return FIP1_ERR_ARG;
    if (not_before > not_after)
        return FIP1_ERR_ARG;
    if (fip1_internal_metadata_validate(metadata, metadata_len) != FIP1_OK)
        return FIP1_ERR_FORMAT;
    if (Z_cap < need)
        return FIP1_ERR_ARG;
    memcpy(Z, pk_set, FIP1_PK_SET_BYTES);
    fip1_put_le64(Z + 256, not_before);
    fip1_put_le64(Z + 264, not_after);
    fip1_put_le16(Z + 272, metadata_len);
    if (metadata_len != 0)
        memcpy(Z + 274, metadata, metadata_len);
    *Z_len = need;
    return FIP1_OK;
}

fip1_status fip1_internal_parse_certificate(
    const uint8_t *raw, size_t raw_len,
    struct fip1_certificate *cert)
{
    uint8_t H[FIP1_MULTIHASH_BYTES];
    size_t metadata_len;
    size_t count = 0;
    fip1_status st;

    if (raw == NULL || cert == NULL)
        return FIP1_ERR_ARG;
    if (raw_len < FIP1_CERT_BASE_BYTES || raw_len > FIP1_CERT_MAX_BYTES)
        return FIP1_ERR_FORMAT;
    if (!fip1_memeq(raw, fip1_domain_crt, FIP1_DOMAIN_BYTES))
        return FIP1_ERR_FORMAT;

    metadata_len = fip1_get_le16(raw + 136 + 272);
    if (metadata_len > FIP1_METADATA_MAX)
        return FIP1_ERR_FORMAT;
    if (raw_len != 410u + metadata_len)
        return FIP1_ERR_FORMAT;

    st = fip1_internal_metadata_scan(raw + 136 + 274, metadata_len, &count);
    if (st != FIP1_OK)
        return st;
    fip1_certificate_h(H, raw + 136, raw_len - 136);
    if (!fip1_memeq(H, raw + 8, sizeof H)) {
        secure_wipe(H, sizeof H);
        return FIP1_ERR_HASH;
    }
    secure_wipe(H, sizeof H);

    memset(cert, 0, sizeof *cert);
    memcpy(cert->raw, raw, raw_len);
    cert->raw_len = raw_len;
    cert->H = cert->raw + 8;
    cert->Z = cert->raw + 136;
    cert->Z_len = raw_len - 136;
    cert->pk_set = cert->Z;
    cert->not_before = fip1_get_le64(cert->Z + 256);
    cert->not_after = fip1_get_le64(cert->Z + 264);
    cert->metadata = cert->Z + 274;
    cert->metadata_len = (uint16_t)metadata_len;
    cert->metadata_count = count;
    return FIP1_OK;
}

fip1_status fip1_certificate_create(
    const fip1_identity *identity,
    const fip1_certificate_options *options,
    fip1_certificate **out)
{
    uint8_t metadata[FIP1_METADATA_MAX];
    size_t metadata_len = 0;
    uint8_t Z[274 + FIP1_METADATA_MAX];
    size_t Z_len = 0;
    uint8_t raw[FIP1_CERT_MAX_BYTES];
    fip1_certificate *cert;
    size_t i;
    fip1_status st;

    if (identity == NULL || options == NULL || out == NULL)
        return FIP1_ERR_ARG;
    *out = NULL;
    if (options->entry_count > 0 && options->entries == NULL)
        return FIP1_ERR_ARG;
    for (i = 0; i < options->entry_count; i++) {
        const char *prefix = options->entries[i].prefix;
        const char *value = options->entries[i].value;
        size_t value_len;
        if (prefix == NULL || value == NULL ||
            prefix[0] < 'A' || prefix[0] > 'Z' ||
            prefix[1] < 'A' || prefix[1] > 'Z' || prefix[2] != '\0')
            return FIP1_ERR_ARG;
        value_len = strlen(value);
        if (value_len == 0 || metadata_len + 3 + value_len > sizeof metadata)
            return FIP1_ERR_FORMAT;
        metadata[metadata_len++] = (uint8_t)prefix[0];
        metadata[metadata_len++] = (uint8_t)prefix[1];
        memcpy(metadata + metadata_len, value, value_len);
        metadata_len += value_len;
        metadata[metadata_len++] = 0;
    }

    st = fip1_internal_build_z(identity->pk_set, options->not_before,
                               options->not_after, metadata,
                               (uint16_t)metadata_len, Z, sizeof Z, &Z_len);
    if (st != FIP1_OK)
        return st;

    memcpy(raw, fip1_domain_crt, FIP1_DOMAIN_BYTES);
    fip1_certificate_h(raw + 8, Z, Z_len);
    memcpy(raw + 136, Z, Z_len);

    cert = (fip1_certificate *)calloc(1, sizeof *cert);
    if (cert == NULL)
        return FIP1_ERR_NOMEM;
    st = fip1_internal_parse_certificate(raw, 136 + Z_len, cert);
    if (st != FIP1_OK) {
        free(cert);
        return st;
    }
    *out = cert;
    return FIP1_OK;
}

fip1_status fip1_certificate_import(
    const uint8_t *raw, size_t raw_len, fip1_certificate **out)
{
    fip1_certificate *cert;
    fip1_status st;

    if (raw == NULL || out == NULL)
        return FIP1_ERR_ARG;
    *out = NULL;
    cert = (fip1_certificate *)calloc(1, sizeof *cert);
    if (cert == NULL)
        return FIP1_ERR_NOMEM;
    st = fip1_internal_parse_certificate(raw, raw_len, cert);
    if (st != FIP1_OK) {
        free(cert);
        return st;
    }
    *out = cert;
    return FIP1_OK;
}

fip1_status fip1_certificate_export(
    const fip1_certificate *cert, uint8_t *raw, size_t raw_cap, size_t *raw_len)
{
    if (cert == NULL || raw == NULL || raw_len == NULL)
        return FIP1_ERR_ARG;
    if (raw_cap < cert->raw_len)
        return FIP1_ERR_ARG;
    memcpy(raw, cert->raw, cert->raw_len);
    *raw_len = cert->raw_len;
    return FIP1_OK;
}

fip1_status fip1_certificate_get_info(
    const fip1_certificate *cert, fip1_certificate_info *info)
{
    if (cert == NULL || info == NULL)
        return FIP1_ERR_ARG;
    memset(info, 0, sizeof *info);
    memcpy(info->H, cert->H, sizeof info->H);
    memcpy(info->pk_set, cert->pk_set, sizeof info->pk_set);
    info->not_before = cert->not_before;
    info->not_after = cert->not_after;
    info->metadata_len = cert->metadata_len;
    if (cert->metadata_len != 0)
        memcpy(info->metadata, cert->metadata, cert->metadata_len);
    info->raw_len = cert->raw_len;
    return FIP1_OK;
}

fip1_status fip1_certificate_metadata_count(
    const fip1_certificate *cert, size_t *count)
{
    if (cert == NULL || count == NULL)
        return FIP1_ERR_ARG;
    *count = cert->metadata_count;
    return FIP1_OK;
}

fip1_status fip1_certificate_metadata_at(
    const fip1_certificate *cert, size_t index,
    char prefix[3], const uint8_t **value, size_t *value_len)
{
    size_t off = 0;
    size_t n = 0;

    if (cert == NULL || prefix == NULL || value == NULL || value_len == NULL)
        return FIP1_ERR_ARG;
    while (off < cert->metadata_len) {
        size_t p = off + 2;
        while (p < cert->metadata_len && cert->metadata[p] != 0)
            p++;
        if (n == index) {
            prefix[0] = (char)cert->metadata[off];
            prefix[1] = (char)cert->metadata[off + 1];
            prefix[2] = '\0';
            *value = cert->metadata + off + 2;
            *value_len = p - (off + 2);
            return FIP1_OK;
        }
        off = p + 1;
        n++;
    }
    return FIP1_ERR_ARG;
}

void fip1_certificate_destroy(fip1_certificate *cert)
{
    free(cert);
}

static fip1_status fip1_check_identity_cert(
    const fip1_identity *identity, const fip1_certificate *cert)
{
    if (identity == NULL || cert == NULL)
        return FIP1_ERR_ARG;
    if (!fip1_memeq(identity->pk_set, cert->pk_set, FIP1_PK_SET_BYTES))
        return FIP1_ERR_ARG;
    return FIP1_OK;
}

fip1_status fip1_internal_active_package(
    const fip1_identity *identity,
    const fip1_certificate *cert,
    const uint8_t *data, size_t data_len,
    int deterministic,
    uint8_t *package, size_t package_cap, size_t *package_len)
{
    uint8_t m[FIP1_MULTIHASH_BYTES];
    uint8_t msg[FIP1_DOMAIN_BYTES + FIP1_MULTIHASH_BYTES];
    fip1_status st;

    if (package == NULL || package_len == NULL || (data == NULL && data_len != 0))
        return FIP1_ERR_ARG;
    if (package_cap < FIP1_ACTIVE_PACKAGE_BYTES)
        return FIP1_ERR_ARG;
    st = fip1_check_identity_cert(identity, cert);
    if (st != FIP1_OK)
        return st;
    fip1_message_hash(m, data, data_len);
    memcpy(msg, fip1_domain_sig, FIP1_DOMAIN_BYTES);
    memcpy(msg + FIP1_DOMAIN_BYTES, m, sizeof m);
    memcpy(package, fip1_domain_sig, FIP1_DOMAIN_BYTES);
    memcpy(package + 8, cert->H, FIP1_MULTIHASH_BYTES);
    memcpy(package + 136, m, sizeof m);
    st = fip1_internal_sign_all(identity, msg, sizeof msg, NULL, 0,
                                deterministic, package + 264);
    secure_wipe(m, sizeof m);
    secure_wipe(msg, sizeof msg);
    if (st != FIP1_OK)
        return st;
    *package_len = FIP1_ACTIVE_PACKAGE_BYTES;
    return FIP1_OK;
}

fip1_status fip1_identity_sign(
    const fip1_identity *identity,
    const fip1_certificate *cert,
    const uint8_t *data, size_t data_len,
    uint8_t *package, size_t package_cap, size_t *package_len)
{
    return fip1_internal_active_package(identity, cert, data, data_len,
                                        0, package, package_cap, package_len);
}

fip1_status fip1_internal_challenge_package(
    const fip1_identity *identity,
    const fip1_certificate *cert,
    const uint8_t nonce[FIP1_NONCE_BYTES],
    const uint8_t r[FIP1_R_BYTES],
    int deterministic,
    uint8_t *package, size_t package_cap, size_t *package_len)
{
    uint8_t msg[FIP1_DOMAIN_BYTES + FIP1_NONCE_BYTES + FIP1_R_BYTES];
    fip1_status st;

    if (nonce == NULL || r == NULL || package == NULL ||
        package_len == NULL || (package_cap < FIP1_CHALLENGE_PACKAGE_BYTES))
        return FIP1_ERR_ARG;
    st = fip1_check_identity_cert(identity, cert);
    if (st != FIP1_OK)
        return st;
    memcpy(msg, fip1_domain_cha, FIP1_DOMAIN_BYTES);
    memcpy(msg + 8, nonce, FIP1_NONCE_BYTES);
    memcpy(msg + 40, r, FIP1_R_BYTES);
    memcpy(package, fip1_domain_cha, FIP1_DOMAIN_BYTES);
    memcpy(package + 8, cert->H, FIP1_MULTIHASH_BYTES);
    memcpy(package + 136, nonce, FIP1_NONCE_BYTES);
    memcpy(package + 168, r, FIP1_R_BYTES);
    st = fip1_internal_sign_all(identity, msg, sizeof msg, NULL, 0,
                                deterministic, package + 200);
    secure_wipe(msg, sizeof msg);
    if (st != FIP1_OK)
        return st;
    *package_len = FIP1_CHALLENGE_PACKAGE_BYTES;
    return FIP1_OK;
}

fip1_status fip1_identity_respond(
    const fip1_identity *identity,
    const fip1_certificate *cert,
    const uint8_t nonce[FIP1_NONCE_BYTES],
    uint8_t *package, size_t package_cap, size_t *package_len)
{
    uint8_t r[FIP1_R_BYTES];
    fip1_status st;

    if (identity == NULL || cert == NULL || nonce == NULL ||
        package == NULL || package_len == NULL)
        return FIP1_ERR_ARG;
    if (randombytes(r, sizeof r) != 0)
        return FIP1_ERR_RNG;
    st = fip1_internal_challenge_package(identity, cert, nonce, r, 0,
                                         package, package_cap, package_len);
    secure_wipe(r, sizeof r);
    return st;
}

fip1_status fip1_internal_verify_active(
    const struct fip1_certificate *cert,
    const uint8_t *data, size_t data_len,
    const uint8_t *package, size_t package_len,
    bool *valid)
{
    uint8_t m[FIP1_MULTIHASH_BYTES];
    uint8_t msg[FIP1_DOMAIN_BYTES + FIP1_MULTIHASH_BYTES];
    fip1_status st;

    if (valid == NULL)
        return FIP1_ERR_ARG;
    *valid = false;
    if (cert == NULL || package == NULL || (data == NULL && data_len != 0))
        return FIP1_ERR_ARG;
    if (package_len != FIP1_ACTIVE_PACKAGE_BYTES)
        return FIP1_ERR_FORMAT;
    if (!fip1_memeq(package, fip1_domain_sig, FIP1_DOMAIN_BYTES))
        return FIP1_ERR_FORMAT;
    if (!fip1_memeq(package + 8, cert->H, FIP1_MULTIHASH_BYTES))
        return FIP1_ERR_FORMAT;
    fip1_message_hash(m, data, data_len);
    if (!fip1_memeq(package + 136, m, sizeof m)) {
        secure_wipe(m, sizeof m);
        return FIP1_ERR_FORMAT;
    }
    memcpy(msg, fip1_domain_sig, FIP1_DOMAIN_BYTES);
    memcpy(msg + FIP1_DOMAIN_BYTES, m, sizeof m);
    st = fip1_internal_verify_all(cert->pk_set, msg, sizeof msg, NULL, 0,
                                  package + 264);
    secure_wipe(m, sizeof m);
    secure_wipe(msg, sizeof msg);
    if (st == FIP1_ERR_SIGNATURE)
        return FIP1_OK;
    if (st != FIP1_OK)
        return st;
    *valid = true;
    return FIP1_OK;
}

fip1_status fip1_internal_verify_challenge(
    const struct fip1_certificate *cert,
    const uint8_t nonce[FIP1_NONCE_BYTES],
    const uint8_t *package, size_t package_len,
    bool *valid)
{
    uint8_t msg[FIP1_DOMAIN_BYTES + FIP1_NONCE_BYTES + FIP1_R_BYTES];
    fip1_status st;

    if (valid == NULL)
        return FIP1_ERR_ARG;
    *valid = false;
    if (cert == NULL || nonce == NULL || package == NULL)
        return FIP1_ERR_ARG;
    if (package_len != FIP1_CHALLENGE_PACKAGE_BYTES)
        return FIP1_ERR_FORMAT;
    if (!fip1_memeq(package, fip1_domain_cha, FIP1_DOMAIN_BYTES))
        return FIP1_ERR_FORMAT;
    if (!fip1_memeq(package + 8, cert->H, FIP1_MULTIHASH_BYTES))
        return FIP1_ERR_FORMAT;
    if (!fip1_memeq(package + 136, nonce, FIP1_NONCE_BYTES))
        return FIP1_ERR_FORMAT;
    memcpy(msg, fip1_domain_cha, FIP1_DOMAIN_BYTES);
    memcpy(msg + 8, nonce, FIP1_NONCE_BYTES);
    memcpy(msg + 40, package + 168, FIP1_R_BYTES);
    st = fip1_internal_verify_all(cert->pk_set, msg, sizeof msg, NULL, 0,
                                  package + 200);
    secure_wipe(msg, sizeof msg);
    if (st == FIP1_ERR_SIGNATURE)
        return FIP1_OK;
    if (st != FIP1_OK)
        return st;
    *valid = true;
    return FIP1_OK;
}

fip1_status fip1_certificate_verify_signature(
    const fip1_certificate *cert,
    const uint8_t *data, size_t data_len,
    const uint8_t *package, size_t package_len,
    bool *valid)
{
    return fip1_internal_verify_active(cert, data, data_len,
                                       package, package_len, valid);
}

fip1_status fip1_certificate_verify_challenge(
    const fip1_certificate *cert,
    const uint8_t nonce[FIP1_NONCE_BYTES],
    const uint8_t *package, size_t package_len,
    bool *valid)
{
    return fip1_internal_verify_challenge(cert, nonce, package, package_len,
                                          valid);
}

fip1_status fip1_test_sign_active_deterministic(
    const struct fip1_identity *identity,
    const struct fip1_certificate *cert,
    const uint8_t *data, size_t data_len,
    uint8_t *package, size_t package_cap, size_t *package_len)
{
    return fip1_internal_active_package(identity, cert, data, data_len,
                                        1, package, package_cap, package_len);
}

fip1_status fip1_test_respond_with_r(
    const struct fip1_identity *identity,
    const struct fip1_certificate *cert,
    const uint8_t nonce[FIP1_NONCE_BYTES],
    const uint8_t r[FIP1_R_BYTES],
    uint8_t *package, size_t package_cap, size_t *package_len)
{
    return fip1_internal_challenge_package(identity, cert, nonce, r, 1,
                                           package, package_cap, package_len);
}
