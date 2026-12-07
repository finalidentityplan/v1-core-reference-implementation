#include "zako.h"
#include "wordlist.h"

#include <string.h>

#include "zako_words.h"

unsigned zako_wordlist_count(void)
{
    return ZAKO_WORD_COUNT;
}

int zako_wordlist_validate(void)
{
    unsigned i;

    if (ZAKO_WORD_COUNT != ZAKO_M) {
        return -1;
    }
    for (i = 0; i < ZAKO_WORD_COUNT; i++) {
        const char *w = ZAKO_WORDS[i];
        const char *p;

        if (w == NULL || w[0] == '\0') {
            return -1;
        }
        if (i > 0 && strcmp(ZAKO_WORDS[i - 1], w) >= 0) {
            return -1; /* not strictly sorted => duplicate or wrong order */
        }
        for (p = w; *p != '\0'; p++) {
            if (*p < 'a' || *p > 'z') {
                return -1;
            }
        }
    }
    return 0;
}

const char *zako_word(unsigned index)
{
    if (index >= ZAKO_WORD_COUNT) {
        return NULL;
    }
    return ZAKO_WORDS[index];
}

int zako_word_index(const char *word, uint16_t *out_index)
{
    unsigned lo = 0;
    unsigned hi = ZAKO_WORD_COUNT;

    if (word == NULL || out_index == NULL) {
        return ZAKO_ERR_ARG;
    }
    while (lo < hi) {
        unsigned mid = lo + (hi - lo) / 2u;
        int cmp = strcmp(word, ZAKO_WORDS[mid]);
        if (cmp == 0) {
            *out_index = (uint16_t)mid;
            return ZAKO_OK;
        }
        if (cmp < 0) {
            hi = mid;
        } else {
            lo = mid + 1u;
        }
    }
    return ZAKO_INVALID;
}

int zako_words_to_indices(const char *const words[ZAKO_K_TOTAL],
                          uint16_t out_indices[ZAKO_K_TOTAL])
{
    uint8_t seen[ZAKO_M];
    unsigned i;

    if (words == NULL || out_indices == NULL) {
        return ZAKO_ERR_ARG;
    }
    memset(seen, 0, sizeof(seen));
    for (i = 0; i < ZAKO_K_TOTAL; i++) {
        uint16_t index;
        int rc = zako_word_index(words[i], &index);
        if (rc != ZAKO_OK) {
            return ZAKO_INVALID;
        }
        if (seen[index] != 0) {
            return ZAKO_INVALID;
        }
        seen[index] = 1;
        out_indices[i] = index;
    }
    return ZAKO_OK;
}

void zako_indices_to_words(const uint16_t indices[ZAKO_K_TOTAL],
                           const char *out_words[ZAKO_K_TOTAL])
{
    unsigned i;
    for (i = 0; i < ZAKO_K_TOTAL; i++) {
        out_words[i] = zako_word(indices[i]);
    }
}
