/*
 * OS randomness for key generation and hedged signing.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef SLH_RANDOMBYTES_H
#define SLH_RANDOMBYTES_H

#include <stddef.h>
#include <stdint.h>

int randombytes(uint8_t *out, size_t len);

#endif /* SLH_RANDOMBYTES_H */
