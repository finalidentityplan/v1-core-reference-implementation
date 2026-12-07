/*
 * Small process/memory hardening helpers.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef SECURE_MEM_H
#define SECURE_MEM_H

#include <stddef.h>

/* Best-effort process hardening: umask 077, no core dumps, no ptrace
 * (Linux PR_SET_DUMPABLE=0).  Never fatal. */
void harden_process(void);

/* Overwrite n bytes with a compiler barrier so the wipe is not optimized
 * away.  Safe with n == 0 and p == NULL (no-op). */
void secure_wipe(void *p, size_t n);

/* Best-effort mlock + MADV_DONTDUMP for a buffer.  Returns 0 on success,
 * -1 if one of the optional mechanisms failed.  Never fatal. */
int secure_lock(void *p, size_t n);

/* Best-effort munlock.  Call after secure_wipe(). */
void secure_unlock(void *p, size_t n);

#endif /* SECURE_MEM_H */
