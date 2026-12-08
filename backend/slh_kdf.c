/*
 * KDF for the ZAKO-SLH-256s identity plan (64-byte-temp version).
 * SPDX-License-Identifier: Apache-2.0
 */
#include "slh_kdf.h"

#include <string.h>

#include "slh_dsa.h"
#include "sha2.h"
#include "sha3.h"
#include "blake2b.h"
#include "skein.h"
#include "secure_mem.h"

/* Labels: [variant][0..3 = temps a..d, 4..6 = SK_prf/SK_seed/PK_seed] */
static const uint8_t LABELS[4][7][2] = {
    { { 0x00, 0x01 }, { 0x02, 0x03 }, { 0x04, 0x05 }, { 0x06, 0x07 },
      { 0x08, 0x09 }, { 0x0A, 0x0B }, { 0x0C, 0x0D } },
    { { 0x10, 0x11 }, { 0x12, 0x13 }, { 0x14, 0x15 }, { 0x16, 0x17 },
      { 0x18, 0x19 }, { 0x1A, 0x1B }, { 0x1C, 0x1D } },
    { { 0x20, 0x21 }, { 0x22, 0x23 }, { 0x24, 0x25 }, { 0x26, 0x27 },
      { 0x28, 0x29 }, { 0x2A, 0x2B }, { 0x2C, 0x2D } },
    { { 0x30, 0x31 }, { 0x32, 0x33 }, { 0x34, 0x35 }, { 0x36, 0x37 },
      { 0x38, 0x39 }, { 0x3A, 0x3B }, { 0x3C, 0x3D } }
};

/* 64-byte single-hash outputs. */
static void hash64_j(int j, uint8_t out[64], const uint8_t *in, size_t inlen)
{
    switch (j) {
    case 0:
        sha512(out, in, inlen);
        break;
    case 1:
        shake256(out, 64, in, inlen);
        break;
    case 2:
        blake2b(out, 64, in, inlen);
        break;
    case 3:
        skein(out, in, inlen);
        break;
    default:
        memset(out, 0, 64);
        break;
    }
}

static int alg_index(int alg)
{
    switch (alg) {
    case SLH_DSA_SHA2_256S:    return 0;
    case SLH_DSA_SHAKE_256S:   return 1;
    case SLH_DSA_BLAKE2B_256S: return 2;
    case SLH_DSA_SKEIN_256S:   return 3;
    default:                   return -1;
    }
}

static void derive_variant(int v, const uint8_t K[SLH_KDF_K_BYTES],
                           uint8_t sk_prf[32], uint8_t sk_seed[32],
                           uint8_t pk_seed[32])
{
    uint8_t temps[4][SLH_KDF_TEMP_BYTES];
    uint8_t in[1 + SLH_KDF_K_BYTES + 1];
    uint8_t fin[1 + 4 * SLH_KDF_TEMP_BYTES + 1];
    uint8_t out64[SLH_KDF_TEMP_BYTES];
    int j, k;

    for (j = 0; j < 4; j++) {
        in[0] = LABELS[v][j][0];
        memcpy(in + 1, K, SLH_KDF_K_BYTES);
        in[1 + SLH_KDF_K_BYTES] = LABELS[v][j][1];
        hash64_j(j, temps[j], in, sizeof in);
    }
    memcpy(fin + 1, temps, sizeof temps);
    for (k = 0; k < 3; k++) {
        fin[0] = LABELS[v][4 + k][0];
        fin[1 + sizeof temps] = LABELS[v][4 + k][1];
        hash64_j(v, out64, fin, sizeof fin);
        memcpy(k == 0 ? sk_prf : k == 1 ? sk_seed : pk_seed, out64, 32);
        secure_wipe(out64, sizeof out64);
    }
    secure_wipe(temps, sizeof temps);
    secure_wipe(in, sizeof in);
    secure_wipe(fin, sizeof fin);
}

int slh_kdf_derive(int alg, const uint8_t K[SLH_KDF_K_BYTES],
                   uint8_t sk_prf[32], uint8_t sk_seed[32],
                   uint8_t pk_seed[32])
{
    int v = alg_index(alg);

    if (v < 0 || K == NULL || sk_prf == NULL || sk_seed == NULL ||
        pk_seed == NULL)
        return -1;
    derive_variant(v, K, sk_prf, sk_seed, pk_seed);
    return 0;
}

int slh_kdf_derive_seed(int alg, const uint8_t K[SLH_KDF_K_BYTES],
                        uint8_t seed[96])
{
    uint8_t sk_prf[32], sk_seed[32], pk_seed[32];

    if (seed == NULL)
        return -1;
    if (slh_kdf_derive(alg, K, sk_prf, sk_seed, pk_seed) != 0)
        return -1;

    memcpy(seed, sk_seed, 32);
    memcpy(seed + 32, sk_prf, 32);
    memcpy(seed + 64, pk_seed, 32);

    secure_wipe(sk_prf, sizeof sk_prf);
    secure_wipe(sk_seed, sizeof sk_seed);
    secure_wipe(pk_seed, sizeof pk_seed);
    return 0;
}
