#ifndef ZAKO_BLAKE2S_H
#define ZAKO_BLAKE2S_H

#include <stddef.h>
#include <stdint.h>

/* Unkeyed BLAKE2s-256, per RFC 7693. */
int zako_blake2s_256(uint8_t out[32], const void *data, size_t len);
int zako_blake2s_abc_selftest(void);

#endif
