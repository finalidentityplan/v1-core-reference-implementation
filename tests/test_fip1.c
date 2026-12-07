/* Core API self-test and regression test. */
#include "fip1.h"
#include "fip1_internal.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s\n", msg); failures++; } \
} while (0)

static const uint8_t zero_entropy[FIP1_ENTROPY_BYTES];

int main(void)
{
    fip1_identity *id = NULL, *id2 = NULL;
    fip1_certificate *cert = NULL, *cert2 = NULL;
    uint8_t entropy[FIP1_ENTROPY_BYTES];
    char phrase[FIP1_MNEMONIC_WORDS][FIP1_WORD_BYTES];
    const char *words[FIP1_MNEMONIC_WORDS];
    uint8_t cert_raw[FIP1_CERT_MAX_BYTES], cert_raw2[FIP1_CERT_MAX_BYTES];
    size_t cert_len = 0, cert_len2 = 0;
    fip1_certificate_info info;
    uint8_t active[FIP1_ACTIVE_PACKAGE_BYTES];
    uint8_t challenge[FIP1_CHALLENGE_PACKAGE_BYTES];
    size_t active_len = 0, challenge_len = 0;
    bool valid = false;
    static const uint8_t data[] = "core reference test vector";
    static const uint8_t nonce[FIP1_NONCE_BYTES] = { 0x42 };
    static const uint8_t r[FIP1_R_BYTES] = { 0x24 };
    fip1_metadata_entry entries[3] = {
        { "NM", "Alice" },
        { "UR", "https://example.com/final-identity-plan" },
        { "DS", "core reference test vector" }
    };
    fip1_certificate_options options;
    size_t i;
    fip1_status st;

    memset(&options, 0, sizeof options);
    options.not_before = 1767225600ULL; /* 2026-01-01 */
    options.not_after = 1798761600ULL;  /* 2027-01-01 */
    options.entries = entries;
    options.entry_count = 3;

    CHECK(fip1_identity_import_entropy(zero_entropy, &id) == FIP1_OK,
          "import zero entropy");
    CHECK(id != NULL, "identity non-null");
    CHECK(fip1_identity_export_entropy(id, entropy) == FIP1_OK,
          "export entropy");
    CHECK(memcmp(entropy, zero_entropy, sizeof entropy) == 0,
          "zero entropy round-trip");

    CHECK(fip1_identity_export_mnemonic(id, phrase) == FIP1_OK,
          "export mnemonic");
    for (i = 0; i < FIP1_MNEMONIC_WORDS; i++)
        words[i] = phrase[i];
    CHECK(fip1_identity_import_mnemonic(words, &id2) == FIP1_OK,
          "import mnemonic");
    CHECK(fip1_identity_export_entropy(id2, entropy) == FIP1_OK,
          "export entropy 2");
    CHECK(memcmp(entropy, zero_entropy, sizeof entropy) == 0,
          "mnemonic round-trip");

    {
        fip1_identity *bad_id = NULL;
        const char *bad_words[FIP1_MNEMONIC_WORDS];
        for (i = 0; i < FIP1_MNEMONIC_WORDS; i++)
            bad_words[i] = words[i];
        bad_words[0] = "notaword";
        CHECK(fip1_identity_import_mnemonic(bad_words, &bad_id) != FIP1_OK &&
              bad_id == NULL, "reject invalid mnemonic");
    }

    {
        fip1_metadata_entry bad[1] = { { "nm", "x" } };
        fip1_certificate_options bad_opts = options;
        fip1_certificate *bad_cert = NULL;
        bad_opts.entries = bad;
        bad_opts.entry_count = 1;
        CHECK(fip1_certificate_create(id, &bad_opts, &bad_cert) == FIP1_ERR_ARG &&
              bad_cert == NULL, "reject lowercase metadata prefix");
    }

    CHECK(fip1_certificate_create(id, &options, &cert) == FIP1_OK,
          "create certificate");
    CHECK(cert != NULL, "certificate non-null");
    CHECK(fip1_certificate_export(cert, cert_raw, sizeof cert_raw, &cert_len) == FIP1_OK,
          "export certificate");
    CHECK(cert_len == 410 + 79, "certificate length");

    CHECK(fip1_certificate_get_info(cert, &info) == FIP1_OK,
          "certificate info");
    CHECK(info.metadata_len == 79, "metadata length");
    CHECK(info.not_before == options.not_before, "not_before");
    CHECK(info.not_after == options.not_after, "not_after");
    CHECK(info.raw_len == cert_len, "raw length");

    CHECK(fip1_certificate_import(cert_raw, cert_len, &cert2) == FIP1_OK,
          "import certificate");
    CHECK(fip1_certificate_export(cert2, cert_raw2, sizeof cert_raw2, &cert_len2) == FIP1_OK,
          "export certificate 2");
    CHECK(cert_len2 == cert_len && memcmp(cert_raw, cert_raw2, cert_len) == 0,
          "certificate byte round-trip");

    CHECK(fip1_certificate_metadata_count(cert2, &i) == FIP1_OK && i == 3,
          "metadata count");
    {
        char prefix[3];
        const uint8_t *value = NULL;
        size_t value_len = 0;
        CHECK(fip1_certificate_metadata_at(cert2, 1, prefix, &value, &value_len) == FIP1_OK,
              "metadata at");
        CHECK(memcmp(prefix, "UR", 3) == 0 && value_len == 39 &&
              memcmp(value, "https://example.com/final-identity-plan",
                     value_len) == 0, "metadata value");
    }

    CHECK(fip1_test_sign_active_deterministic(id, cert, data, sizeof data - 1,
                                              active, sizeof active,
                                              &active_len) == FIP1_OK,
          "deterministic active sign");
    CHECK(active_len == FIP1_ACTIVE_PACKAGE_BYTES, "active length");
    CHECK(fip1_certificate_verify_signature(cert, data, sizeof data - 1,
                                            active, active_len, &valid) == FIP1_OK &&
          valid, "verify active");

    valid = true;
    CHECK(fip1_certificate_verify_signature(cert, data, sizeof data - 2,
                                            active, active_len, &valid) == FIP1_ERR_FORMAT ||
          !valid, "reject wrong data");

    active[8] ^= 1;
    CHECK(fip1_certificate_verify_signature(cert, data, sizeof data - 1,
                                            active, active_len, &valid) == FIP1_ERR_FORMAT,
          "reject wrong package H");
    active[8] ^= 1;

    CHECK(fip1_test_respond_with_r(id, cert, nonce, r,
                                   challenge, sizeof challenge,
                                   &challenge_len) == FIP1_OK,
          "deterministic challenge");
    CHECK(challenge_len == FIP1_CHALLENGE_PACKAGE_BYTES, "challenge length");
    CHECK(fip1_certificate_verify_challenge(cert, nonce, challenge, challenge_len,
                                            &valid) == FIP1_OK && valid,
          "verify challenge");

    challenge[136] ^= 1;
    CHECK(fip1_certificate_verify_challenge(cert, nonce, challenge, challenge_len,
                                            &valid) == FIP1_ERR_FORMAT,
          "reject wrong nonce");
    challenge[136] ^= 1;
    challenge[168] ^= 1;
    CHECK(fip1_certificate_verify_challenge(cert, nonce, challenge, challenge_len,
                                            &valid) == FIP1_OK && !valid,
          "reject wrong r");
    challenge[168] ^= 1;

    {
        fip1_certificate *bad = NULL;
        cert_raw[8] ^= 1;
        CHECK(fip1_certificate_import(cert_raw, cert_len, &bad) == FIP1_ERR_HASH,
              "reject wrong certificate H");
        CHECK(bad == NULL, "bad certificate handle null");
        cert_raw[8] ^= 1;

        CHECK(fip1_certificate_import(cert_raw, cert_len - 1, &bad) == FIP1_ERR_FORMAT,
              "reject truncated certificate");
        CHECK(fip1_certificate_import(cert_raw, cert_len + 1, &bad) == FIP1_ERR_FORMAT,
              "reject extended certificate");
    }

    fip1_identity_destroy(id2);
    id2 = NULL;
    CHECK(fip1_identity_create(&id2) == FIP1_OK, "random identity create");

    CHECK(fip1_identity_sign(id, cert, data, sizeof data - 1,
                             active, sizeof active, &active_len) == FIP1_OK,
          "randomized active sign");
    CHECK(fip1_certificate_verify_signature(cert, data, sizeof data - 1,
                                            active, active_len, &valid) == FIP1_OK &&
          valid, "verify randomized active");

    st = fip1_test_sign_active_deterministic(id, cert, data, sizeof data - 1,
                                             active, sizeof active, &active_len);
    CHECK(st == FIP1_OK, "second deterministic sign");

    {
        char big[510];
        fip1_metadata_entry one[1];
        fip1_certificate_options max_opts;
        fip1_certificate *max_cert = NULL;
        fip1_certificate *empty_cert = NULL;
        uint8_t max_raw[FIP1_CERT_MAX_BYTES];
        size_t max_len = 0;
        fip1_certificate_info max_info;
        size_t count = 0;

        memset(big, 'A', sizeof big - 1);
        big[sizeof big - 1] = '\0';
        one[0].prefix = "ZZ";
        one[0].value = big;
        memset(&max_opts, 0, sizeof max_opts);
        max_opts.not_before = 1;
        max_opts.not_after = 2;
        max_opts.entries = one;
        max_opts.entry_count = 1;
        CHECK(fip1_certificate_create(id, &max_opts, &max_cert) == FIP1_OK,
              "max metadata certificate");
        CHECK(fip1_certificate_export(max_cert, max_raw, sizeof max_raw,
                                      &max_len) == FIP1_OK &&
              max_len == FIP1_CERT_MAX_BYTES, "max certificate length");
        CHECK(fip1_certificate_get_info(max_cert, &max_info) == FIP1_OK &&
              max_info.metadata_len == FIP1_METADATA_MAX, "max metadata len");
        CHECK(fip1_certificate_metadata_count(max_cert, &count) == FIP1_OK &&
              count == 1, "max metadata count");
        fip1_certificate_destroy(max_cert);

        memset(&max_opts, 0, sizeof max_opts);
        max_opts.not_before = 1;
        max_opts.not_after = 2;
        CHECK(fip1_certificate_create(id, &max_opts, &empty_cert) == FIP1_OK,
              "empty metadata certificate");
        CHECK(fip1_certificate_export(empty_cert, max_raw, sizeof max_raw,
                                      &max_len) == FIP1_OK &&
              max_len == FIP1_CERT_BASE_BYTES, "empty certificate length");
        fip1_certificate_destroy(empty_cert);
    }

    fip1_certificate_destroy(cert2);
    fip1_certificate_destroy(cert);
    fip1_identity_destroy(id2);
    fip1_identity_destroy(id);

    if (failures == 0) {
        printf("core self-test: PASS\n");
        return 0;
    }
    printf("core self-test: FAIL (%d)\n", failures);
    return 1;
}
