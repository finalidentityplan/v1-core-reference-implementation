#ifndef ZAKO_H
#define ZAKO_H

#include <stddef.h>
#include <stdint.h>

/*
 * ZAKO-44/1 -- position-independent 44-word codec.
 *
 * Secret:  H (33 bytes, 264 bits) || E (2 bytes, 16 bits)
 * Check:   C = first 2 bytes of BLAKE2s(H || E)
 * Payload: M = H || E || C (37 bytes = 296 bits), bit-permuted with PERM,
 *          then interpreted as a big-endian integer and unranked into a
 *          44-element combination of 0..2047.
 *
 * The word order is not significant; the codec sorts the indices before
 * ranking.  There is no external state.
 */

#define ZAKO_M 2048u
#define ZAKO_K_DATA 40u
#define ZAKO_K_TOTAL 44u
#define ZAKO_H_BYTES 33u
#define ZAKO_E_BYTES 2u
#define ZAKO_C_BYTES 2u
#define ZAKO_M_BYTES 37u
#define ZAKO_N_BITS 296u
#define ZAKO_PERM_LEN 296u

typedef enum zako_status {
    ZAKO_OK = 0,
    ZAKO_INVALID = 1,  /* structurally valid call, phrase is not a codeword */
    ZAKO_ERR_ARG = 2,  /* caller error */
    ZAKO_ERR_STATE = 3,
    ZAKO_ERR_NOMEM = 4,
    ZAKO_ERR_INTERNAL = 5
} zako_status;

/* Initialize the combinadic table and validate the frozen tables.
 * Not thread-safe; call once before any other operation. */
int zako_init(void);
void zako_shutdown(void);

/* Encode 33+2 random-looking secret bytes into 44 sorted word indices. */
int zako_encode(const uint8_t H[ZAKO_H_BYTES],
                const uint8_t E[ZAKO_E_BYTES],
                uint16_t out_indices[ZAKO_K_TOTAL]);

/* Validate 44 word indices in any order.  On success, writes the recovered
 * H and E.  Outputs are untouched on failure. */
int zako_decode(const uint16_t indices[ZAKO_K_TOTAL],
                uint8_t out_H[ZAKO_H_BYTES],
                uint8_t out_E[ZAKO_E_BYTES]);

/* Wordlist access (embedded BIP39 English list). */
const char *zako_word(unsigned index);
int zako_word_index(const char *word, uint16_t *out_index);

int zako_words_to_indices(const char *const words[ZAKO_K_TOTAL],
                          uint16_t out_indices[ZAKO_K_TOTAL]);
void zako_indices_to_words(const uint16_t indices[ZAKO_K_TOTAL],
                           const char *out_words[ZAKO_K_TOTAL]);

/* Test/audit helpers for the 296-bit bit permutation. */
void zako_permute_bits(const uint8_t in[ZAKO_M_BYTES],
                       uint8_t out[ZAKO_M_BYTES]);
void zako_inv_permute_bits(const uint8_t in[ZAKO_M_BYTES],
                           uint8_t out[ZAKO_M_BYTES]);

/* Recompute the frozen permutation with ChaCha20 and compare with PERM.
 * Returns ZAKO_OK if identical.  Used by selftest and the audit tool. */
int zako_check_perm_generation(void);

/* Runs the complete in-process acceptance suite.  Prints PASS/FAIL lines.
 * Returns 0 if every test passes, 1 otherwise. */
int zako_selftest(void);

#endif /* ZAKO_H */
