/*
 * OS randomness for key generation and hedged signing.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stddef.h>
#include <stdint.h>

#include "randombytes.h"

#if defined(__linux__)

#include <errno.h>
#include <sys/random.h>

int randombytes(uint8_t *out, size_t len)
{
    while (len > 0) {
        ssize_t n = getrandom(out, len, 0);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        out += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

#else

#include <stdio.h>

int randombytes(uint8_t *out, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    size_t n;

    if (f == NULL)
        return -1;
    n = fread(out, 1, len, f);
    fclose(f);
    return n == len ? 0 : -1;
}

#endif
