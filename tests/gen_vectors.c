/* Generate deterministic K=0 core test vectors (JSON). */
#include "fip1.h"
#include "fip1_internal.h"

#include <stdio.h>
#include <string.h>

#include "sha2.h"

static void print_hex(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) printf("%02x", p[i]);
}

int main(void)
{
    static const uint8_t entropy[FIP1_ENTROPY_BYTES];
    static const uint8_t data[] = "core reference test vector";
    static const uint8_t nonce[FIP1_NONCE_BYTES] = { 0x42 };
    static const uint8_t r[FIP1_R_BYTES] = { 0x24 };
    fip1_metadata_entry entries[3] = {
        { "NM", "Alice" },
        { "UR", "https://example.com/final-identity-plan" },
        { "DS", "core reference test vector" }
    };
    fip1_certificate_options options;
    fip1_identity *id = NULL;
    fip1_certificate *cert = NULL;
    char phrase[FIP1_MNEMONIC_WORDS][FIP1_WORD_BYTES];
    uint8_t cert_raw[FIP1_CERT_MAX_BYTES];
    size_t cert_len = 0;
    uint8_t active[FIP1_ACTIVE_PACKAGE_BYTES];
    uint8_t challenge[FIP1_CHALLENGE_PACKAGE_BYTES];
    size_t active_len = 0, challenge_len = 0;
    uint8_t digest[32];
    unsigned i;

    memset(&options, 0, sizeof options);
    options.not_before = 1767225600ULL;
    options.not_after = 1798761600ULL;
    options.entries = entries;
    options.entry_count = 3;

    if (fip1_identity_import_entropy(entropy, &id) != FIP1_OK ||
        fip1_identity_export_mnemonic(id, phrase) != FIP1_OK ||
        fip1_certificate_create(id, &options, &cert) != FIP1_OK ||
        fip1_certificate_export(cert, cert_raw, sizeof cert_raw, &cert_len) != FIP1_OK ||
        fip1_test_sign_active_deterministic(id, cert, data, sizeof data - 1,
                                            active, sizeof active, &active_len) != FIP1_OK ||
        fip1_test_respond_with_r(id, cert, nonce, r,
                                 challenge, sizeof challenge, &challenge_len) != FIP1_OK) {
        fprintf(stderr, "vector generation failed\n");
        return 1;
    }

    printf("{\n");
    printf("  \"entropy_hex\": \"");
    print_hex(entropy, sizeof entropy);
    printf("\",\n  \"mnemonic\": \"");
    for (i = 0; i < FIP1_MNEMONIC_WORDS; i++)
        printf("%s%s", i ? " " : "", phrase[i]);
    printf("\",\n  \"pk_set_hex\": \"");
    print_hex(id->pk_set, sizeof id->pk_set);
    printf("\",\n  \"certificate_hex\": \"");
    print_hex(cert_raw, cert_len);
    printf("\",\n  \"H_hex\": \"");
    print_hex(cert_raw + 8, FIP1_MULTIHASH_BYTES);
    printf("\",\n  \"not_before\": %llu,\n  \"not_after\": %llu,\n",
           (unsigned long long)options.not_before,
           (unsigned long long)options.not_after);
    printf("  \"metadata\": [\n");
    for (i = 0; i < 3; i++) {
        printf("    {\"prefix\": \"%s\", \"value\": \"%s\"}%s\n",
               entries[i].prefix, entries[i].value, i == 2 ? "" : ",");
    }
    printf("  ],\n");

    sha256(digest, active, active_len);
    printf("  \"active_package_sha256\": \"");
    print_hex(digest, sizeof digest);
    printf("\",\n  \"active_package_len\": %zu,\n", active_len);

    sha256(digest, challenge, challenge_len);
    printf("  \"challenge_package_sha256\": \"");
    print_hex(digest, sizeof digest);
    printf("\",\n  \"challenge_package_len\": %zu,\n", challenge_len);
    printf("  \"nonce_hex\": \"");
    print_hex(nonce, sizeof nonce);
    printf("\",\n  \"r_hex\": \"");
    print_hex(r, sizeof r);
    printf("\",\n  \"data_utf8\": \"%s\"\n", data);
    printf("}\n");

    fip1_certificate_destroy(cert);
    fip1_identity_destroy(id);
    return 0;
}
