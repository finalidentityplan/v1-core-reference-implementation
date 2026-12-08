/*
 * KDF for the ZAKO-SLH-256s identity plan (64-byte-temp version).
 *
 *   K (35 bytes, 280 bits) -> 16 temps -> 12 outputs
 *
 * For variant v in {sha2, shake, blake2b, skein} and j in {a,b,c,d}:
 *   temp_{v,j} = H_j_64( label_lo || K || label_hi )      # 64-byte single output
 *   SK_prf_v   = H_v_64( label_lo || temps || label_hi )[:32]
 *   SK_seed_v  = H_v_64( ... )[:32]
 *   PK_seed_v  = H_v_64( ... )[:32]
 *
 * H_a = SHA-512, H_b = SHAKE256-64, H_c = BLAKE2b-64, H_d = Skein-512-512.
 * K (280 bits) maps injectively into the 512-bit temp, so a leaked temp does
 * not narrow K to a small candidate set.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef SLH_KDF_H
#define SLH_KDF_H

#include <stdint.h>

#define SLH_KDF_K_BYTES   35
#define SLH_KDF_OUT_BYTES 32
#define SLH_KDF_TEMP_BYTES 64

int slh_kdf_derive(int alg, const uint8_t K[SLH_KDF_K_BYTES],
                   uint8_t sk_prf[SLH_KDF_OUT_BYTES],
                   uint8_t sk_seed[SLH_KDF_OUT_BYTES],
                   uint8_t pk_seed[SLH_KDF_OUT_BYTES]);

int slh_kdf_derive_seed(int alg, const uint8_t K[SLH_KDF_K_BYTES],
                        uint8_t seed[96]);

#endif /* SLH_KDF_H */
