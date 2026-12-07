/* Deterministic K=0 vector test for the core API. */
#include "fip1.h"
#include "fip1_internal.h"
#include "fip1_vectors.h"

#include <stdio.h>
#include <string.h>

#include "sha2.h"

static int failures;

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s\n", msg); failures++; } \
} while (0)

static size_t from_hex(uint8_t *out, size_t cap, const char *hex)
{
    size_t n = strlen(hex);
    size_t i;
    if (n % 2 != 0 || n / 2 > cap) return 0;
    for (i = 0; i < n / 2; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return 0;
        out[i] = (uint8_t)v;
    }
    return n / 2;
}

int main(void)
{
    static const uint8_t data[] = "core reference test vector";
    fip1_metadata_entry entries[3] = {
        { "NM", "Alice" },
        { "UR", "https://example.com/final-identity-plan" },
        { "DS", "core reference test vector" }
    };
    fip1_certificate_options options;
    fip1_identity *id = NULL;
    fip1_certificate *cert = NULL;
    uint8_t entropy[FIP1_ENTROPY_BYTES];
    uint8_t expected_cert[FIP1_CERT_MAX_BYTES];
    uint8_t expected_pk[FIP1_PK_SET_BYTES];
    uint8_t expected_H[FIP1_MULTIHASH_BYTES];
    uint8_t cert_raw[FIP1_CERT_MAX_BYTES];
    uint8_t active[FIP1_ACTIVE_PACKAGE_BYTES];
    uint8_t challenge[FIP1_CHALLENGE_PACKAGE_BYTES];
    uint8_t nonce[FIP1_NONCE_BYTES], r[FIP1_R_BYTES];
    uint8_t digest[32];
    size_t cert_len = 0, active_len = 0, challenge_len = 0;
    char phrase[FIP1_MNEMONIC_WORDS][FIP1_WORD_BYTES];
    char joined[1024];
    size_t used = 0;
    unsigned i;

    memset(&options, 0, sizeof options);
    options.not_before = FIP1_VEC_NOT_BEFORE;
    options.not_after = FIP1_VEC_NOT_AFTER;
    options.entries = entries;
    options.entry_count = 3;

    CHECK(from_hex(entropy, sizeof entropy, FIP1_VEC_ENTROPY_HEX) ==
          FIP1_ENTROPY_BYTES, "entropy hex");
    CHECK(from_hex(expected_pk, sizeof expected_pk, FIP1_VEC_PK_SET_HEX) ==
          FIP1_PK_SET_BYTES, "pk_set hex");
    CHECK(from_hex(expected_cert, sizeof expected_cert,
                   FIP1_VEC_CERTIFICATE_HEX) == 489, "cert hex");
    CHECK(from_hex(expected_H, sizeof expected_H, FIP1_VEC_H_HEX) ==
          FIP1_MULTIHASH_BYTES, "H hex");
    CHECK(from_hex(nonce, sizeof nonce, FIP1_VEC_NONCE_HEX) ==
          FIP1_NONCE_BYTES, "nonce hex");
    CHECK(from_hex(r, sizeof r, FIP1_VEC_R_HEX) == FIP1_R_BYTES, "r hex");

    CHECK(fip1_identity_import_entropy(entropy, &id) == FIP1_OK,
          "import entropy");
    CHECK(memcmp(id->pk_set, expected_pk, sizeof expected_pk) == 0,
          "pk_set vector");

    CHECK(fip1_identity_export_mnemonic(id, phrase) == FIP1_OK,
          "export mnemonic");
    for (i = 0; i < FIP1_MNEMONIC_WORDS; i++) {
        size_t n = strlen(phrase[i]);
        if (used + n + (i ? 1 : 0) + 1 > sizeof joined) {
            CHECK(0, "mnemonic buffer");
            break;
        }
        if (i) joined[used++] = ' ';
        memcpy(joined + used, phrase[i], n);
        used += n;
    }
    if (used < sizeof joined) joined[used] = '\0';
    CHECK(strcmp(joined, FIP1_VEC_MNEMONIC) == 0, "mnemonic vector");

    CHECK(fip1_certificate_create(id, &options, &cert) == FIP1_OK,
          "create certificate");
    CHECK(fip1_certificate_export(cert, cert_raw, sizeof cert_raw,
                                  &cert_len) == FIP1_OK, "export certificate");
    CHECK(cert_len == 489, "certificate length vector");
    CHECK(memcmp(cert_raw, expected_cert, cert_len) == 0,
          "certificate bytes vector");
    CHECK(memcmp(cert_raw + 8, expected_H, sizeof expected_H) == 0,
          "H vector");

    CHECK(fip1_test_sign_active_deterministic(id, cert, data, sizeof data - 1,
                                              active, sizeof active,
                                              &active_len) == FIP1_OK,
          "deterministic active sign");
    CHECK(active_len == FIP1_ACTIVE_PACKAGE_BYTES, "active length");
    sha256(digest, active, active_len);
    {
        uint8_t want[32];
        CHECK(from_hex(want, sizeof want,
                       FIP1_VEC_ACTIVE_PACKAGE_SHA256) == 32,
              "active hash hex");
        CHECK(memcmp(digest, want, sizeof want) == 0, "active package vector");
    }

    CHECK(fip1_test_respond_with_r(id, cert, nonce, r,
                                   challenge, sizeof challenge,
                                   &challenge_len) == FIP1_OK,
          "deterministic challenge");
    CHECK(challenge_len == FIP1_CHALLENGE_PACKAGE_BYTES, "challenge length");
    sha256(digest, challenge, challenge_len);
    {
        uint8_t want[32];
        CHECK(from_hex(want, sizeof want,
                       FIP1_VEC_CHALLENGE_PACKAGE_SHA256) == 32,
              "challenge hash hex");
        CHECK(memcmp(digest, want, sizeof want) == 0,
              "challenge package vector");
    }

    fip1_certificate_destroy(cert);
    fip1_identity_destroy(id);

    if (failures == 0) {
        printf("core vector test: PASS\n");
        return 0;
    }
    printf("core vector test: FAIL (%d)\n", failures);
    return 1;
}
