/*
 * Small process/memory hardening helpers.
 * SPDX-License-Identifier: Apache-2.0
 */
#define _POSIX_C_SOURCE 200809L

#include "secure_mem.h"

#include <stdint.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/mman.h>
#include <sys/prctl.h>
#elif defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#endif

void harden_process(void)
{
    struct rlimit rl;

    umask(0077);
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    (void)setrlimit(RLIMIT_CORE, &rl);

#if defined(__linux__)
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
}

void secure_wipe(void *p, size_t n)
{
    volatile unsigned char *v = (volatile unsigned char *)p;

    if (p == NULL)
        return;
    while (n-- > 0)
        *v++ = 0;
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#endif
}

int secure_lock(void *p, size_t n)
{
    int rc = 0;

    if (p == NULL || n == 0)
        return 0;

#if defined(_POSIX_MEMLOCK) && _POSIX_MEMLOCK > 0
    if (mlock(p, n) != 0)
        rc = -1;
#endif

#if defined(__linux__) && defined(MADV_DONTDUMP)
    {
        long ps = sysconf(_SC_PAGESIZE);
        if (ps > 0) {
            uintptr_t a = (uintptr_t)p & ~((uintptr_t)ps - 1);
            uintptr_t e = ((uintptr_t)p + n + (uintptr_t)ps - 1) &
                          ~((uintptr_t)ps - 1);
            if (madvise((void *)a, (size_t)(e - a), MADV_DONTDUMP) != 0)
                rc = -1;
        }
    }
#endif
    return rc;
}

void secure_unlock(void *p, size_t n)
{
    if (p == NULL || n == 0)
        return;
#if defined(_POSIX_MEMLOCK) && _POSIX_MEMLOCK > 0
    (void)munlock(p, n);
#else
    (void)p;
    (void)n;
#endif
}
