/*
 * SLH-DSA (FIPS 205) core for the 256s parameter set.
 *
 * Structure follows the public-domain SPHINCS+ reference implementation
 * (sphincs.org), specialised to n=32, h=64, d=8, a=14, k=22, w=16 and
 * updated to FIPS 205:
 *   - pure-mode domain separation  00 || ctxlen || ctx || M
 *   - FORS indices taken MSB-first  (FIPS 205 Algorithm 4, base_2^b)
 *   - hash functions dispatched at run time to the SHA2 / SHAKE backend
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdint.h>
#include <string.h>

#include "slh_dsa.h"
#include "slh_hash.h"
#include "randombytes.h"

/* ---- 256s parameters ---------------------------------------------------- */
#define N               32
#define FULL_HEIGHT     64
#define D               8
#define TREE_HEIGHT     (FULL_HEIGHT / D)     /* 8  */
#define FORS_HEIGHT     14
#define FORS_TREES      22
#define WOTS_W          16
#define WOTS_LOGW       4
#define WOTS_LEN1       64
#define WOTS_LEN2       3
#define WOTS_LEN        (WOTS_LEN1 + WOTS_LEN2)   /* 67 */
#define WOTS_BYTES      (WOTS_LEN * N)            /* 2144 */
#define FORS_MSG_BYTES  39
#define FORS_BYTES      ((FORS_HEIGHT + 1) * FORS_TREES * N)  /* 10560 */
#define DGST_BYTES      47
#define TREE_BYTES      7
#define PK_BYTES        64
#define SK_BYTES        128
#define SIG_BYTES       29792
#define SEED_BYTES      96

/* ADRS types (FIPS 205, Section 4.3) */
#define ADRS_WOTS       0
#define ADRS_WOTSPK     1
#define ADRS_HASHTREE   2
#define ADRS_FORSTREE   3
#define ADRS_FORSPK     4
#define ADRS_WOTSPRF    5
#define ADRS_FORSPRF    6

/* ------------------------------------------------------------------------
 * Address manipulation.
 *
 * Internally every address is the 32-byte uncompressed FIPS 205 form:
 *   layer     0..3     tree     4..15   (only 8..15 carry a value)
 *   type     16..19    keypair 20..23
 *   chain    24..27    hash    28..31  (tree height / index reuse these)
 * The SHA2 backend compresses it to 22 bytes when hashing.
 * ------------------------------------------------------------------------ */
static void store32_be(uint8_t *p, uint32_t x)
{
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

static void store64_be(uint8_t *p, uint64_t x)
{
    store32_be(p, (uint32_t)(x >> 32));
    store32_be(p + 4, (uint32_t)x);
}

static void adrs_set_layer(uint8_t a[SLH_ADRS_BYTES], uint32_t layer)
{
    store32_be(a, layer);
}

static void adrs_set_tree(uint8_t a[SLH_ADRS_BYTES], uint64_t tree)
{
    store64_be(a + 8, tree);              /* bytes 4..7 stay zero */
}

static void adrs_set_type(uint8_t a[SLH_ADRS_BYTES], uint32_t type)
{
    store32_be(a + 16, type);
}

static void adrs_set_keypair(uint8_t a[SLH_ADRS_BYTES], uint32_t keypair)
{
    store32_be(a + 20, keypair);
}

static void adrs_copy_subtree(uint8_t out[SLH_ADRS_BYTES],
                              const uint8_t in[SLH_ADRS_BYTES])
{
    memcpy(out, in, 16);
}

static void adrs_copy_keypair(uint8_t out[SLH_ADRS_BYTES],
                              const uint8_t in[SLH_ADRS_BYTES])
{
    memcpy(out, in, 16);
    memcpy(out + 20, in + 20, 4);
}

static void adrs_set_chain(uint8_t a[SLH_ADRS_BYTES], uint32_t chain)
{
    store32_be(a + 24, chain);
}

static void adrs_set_hash(uint8_t a[SLH_ADRS_BYTES], uint32_t hash)
{
    store32_be(a + 28, hash);
}

static void adrs_set_tree_height(uint8_t a[SLH_ADRS_BYTES], uint32_t height)
{
    store32_be(a + 24, height);
}

static void adrs_set_tree_index(uint8_t a[SLH_ADRS_BYTES], uint32_t index)
{
    store32_be(a + 28, index);
}

/* ------------------------------------------------------------------------
 * Small helpers
 * ------------------------------------------------------------------------ */
static unsigned long long bytes_to_ull(const uint8_t *in, unsigned int inlen)
{
    unsigned long long v = 0;
    unsigned int i;

    for (i = 0; i < inlen; i++)
        v = (v << 8) | in[i];
    return v;
}

static void secure_wipe(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;

    while (n-- > 0)
        *v++ = 0;
}

/* ------------------------------------------------------------------------
 * Hash layer wrappers
 * ------------------------------------------------------------------------ */
static void prf_addr(uint8_t out[N], const slh_ctx *ctx,
                     const uint8_t adrs[SLH_ADRS_BYTES])
{
    ctx->ops->prf_addr(out, ctx, adrs);
}

static void thash(uint8_t out[N], const uint8_t *in, unsigned inblocks,
                  const slh_ctx *ctx, const uint8_t adrs[SLH_ADRS_BYTES])
{
    ctx->ops->thash(out, in, inblocks, ctx, adrs);
}

/* ------------------------------------------------------------------------
 * WOTS+
 * ------------------------------------------------------------------------ */
/* Algorithm 5: chain(X, i, s, PK.seed, ADRS) */
static void gen_chain(uint8_t *out, const uint8_t *in,
                      uint32_t start, uint32_t steps,
                      const slh_ctx *ctx, uint8_t adrs[SLH_ADRS_BYTES])
{
    uint32_t i;

    memcpy(out, in, N);
    for (i = start; i < start + steps && i < WOTS_W; i++) {
        adrs_set_hash(adrs, i);
        thash(out, out, 1, ctx, adrs);
    }
}

/* MSB-first base-w conversion (log_w divides 8). */
static void base_w(uint32_t *output, int out_len, const uint8_t *input)
{
    int in = 0, out = 0, bits = 0;
    uint8_t total = 0;

    for (; out < out_len; out++) {
        if (bits == 0) {
            total = input[in++];
            bits = 8;
        }
        bits -= WOTS_LOGW;
        output[out] = (uint32_t)(total >> bits) & (WOTS_W - 1);
    }
}

static void wots_checksum(uint32_t *csum_base_w, const uint32_t *msg_base_w)
{
    uint32_t csum = 0;
    uint8_t csum_bytes[2];
    unsigned int i;

    for (i = 0; i < WOTS_LEN1; i++)
        csum += (WOTS_W - 1) - msg_base_w[i];

    /* left-align the 12 checksum bits in 16 */
    csum <<= (8 - ((WOTS_LEN2 * WOTS_LOGW) % 8)) % 8;
    csum_bytes[0] = (uint8_t)(csum >> 8);
    csum_bytes[1] = (uint8_t)csum;

    base_w(csum_base_w, WOTS_LEN2, csum_bytes);
}

/* Algorithm 7 (lengths part): message -> chain steps */
static void chain_lengths(uint32_t lengths[WOTS_LEN], const uint8_t *msg)
{
    base_w(lengths, WOTS_LEN1, msg);
    wots_checksum(lengths + WOTS_LEN1, lengths);
}

/* Algorithm 8: wots_PKFromSig */
static void wots_pk_from_sig(uint8_t *pk, const uint8_t *sig,
                             const uint8_t *msg, const slh_ctx *ctx,
                             uint8_t adrs[SLH_ADRS_BYTES])
{
    uint32_t lengths[WOTS_LEN];
    uint32_t i;

    chain_lengths(lengths, msg);
    for (i = 0; i < WOTS_LEN; i++) {
        adrs_set_chain(adrs, i);
        gen_chain(pk + i * N, sig + i * N,
                  lengths[i], WOTS_W - 1 - lengths[i], ctx, adrs);
    }
}

struct leaf_info {
    uint8_t *wots_sig;
    uint32_t wots_sign_leaf;
    const uint32_t *wots_steps;
    uint8_t leaf_addr[SLH_ADRS_BYTES];
    uint8_t pk_addr[SLH_ADRS_BYTES];
};

/* Algorithm 6 + 7: generate a WOTS+ leaf; also emit the signature when this
 * leaf is the one being signed. */
static void wots_gen_leaf(uint8_t *dest, const slh_ctx *ctx,
                          uint32_t leaf_idx, void *v_info)
{
    struct leaf_info *info = (struct leaf_info *)v_info;
    uint8_t pk_buffer[WOTS_BYTES];
    uint32_t wots_k_mask;
    uint32_t i;

    wots_k_mask = (leaf_idx == info->wots_sign_leaf) ? 0 : (uint32_t)~0u;

    adrs_set_keypair(info->leaf_addr, leaf_idx);
    adrs_set_keypair(info->pk_addr, leaf_idx);

    for (i = 0; i < WOTS_LEN; i++) {
        uint8_t *buffer = pk_buffer + i * N;
        uint32_t wots_k = info->wots_steps[i] | wots_k_mask;
        uint32_t k;

        adrs_set_chain(info->leaf_addr, i);
        adrs_set_hash(info->leaf_addr, 0);
        adrs_set_type(info->leaf_addr, ADRS_WOTSPRF);
        prf_addr(buffer, ctx, info->leaf_addr);

        adrs_set_type(info->leaf_addr, ADRS_WOTS);
        for (k = 0;; k++) {
            if (k == wots_k)
                memcpy(info->wots_sig + i * N, buffer, N);
            if (k == WOTS_W - 1)
                break;
            adrs_set_hash(info->leaf_addr, k);
            thash(buffer, buffer, 1, ctx, info->leaf_addr);
        }
    }

    thash(dest, pk_buffer, WOTS_LEN, ctx, info->pk_addr);
}

/* ------------------------------------------------------------------------
 * Merkle tree (XMSS subtree)
 * ------------------------------------------------------------------------ */

/* TreeHash: compute root and the authentication path for leaf_idx. */
static void treehashx1(uint8_t *root, uint8_t *auth_path, const slh_ctx *ctx,
                       uint32_t leaf_idx, uint32_t idx_offset,
                       uint32_t tree_height,
                       void (*gen_leaf)(uint8_t *, const slh_ctx *, uint32_t,
                                        void *),
                       uint8_t tree_addr[SLH_ADRS_BYTES], void *info)
{
    uint8_t stack[FORS_HEIGHT * N];
    uint8_t current[2 * N];
    uint32_t idx;
    uint32_t max_idx = (uint32_t)((1u << tree_height) - 1);

    for (idx = 0;; idx++) {
        uint32_t internal_idx_offset;
        uint32_t internal_idx;
        uint32_t internal_leaf;
        uint32_t h;

        gen_leaf(current + N, ctx, idx + idx_offset, info);

        internal_idx_offset = idx_offset;
        internal_idx = idx;
        internal_leaf = leaf_idx;

        for (h = 0;; h++, internal_idx >>= 1, internal_leaf >>= 1) {
            if (h == tree_height) {
                memcpy(root, current + N, N);
                return;
            }

            if ((internal_idx ^ internal_leaf) == 1)
                memcpy(auth_path + h * N, current + N, N);

            if ((internal_idx & 1) == 0 && idx < max_idx)
                break;

            internal_idx_offset >>= 1;
            adrs_set_tree_height(tree_addr, h + 1);
            adrs_set_tree_index(tree_addr,
                                internal_idx / 2 + internal_idx_offset);

            memcpy(current, stack + h * N, N);
            thash(current + N, current, 2, ctx, tree_addr);
        }

        memcpy(stack + h * N, current + N, N);
    }
}

/* Algorithm 11 (partial): compute a root from a leaf and auth path. */
static void compute_root(uint8_t *root, const uint8_t *leaf,
                         uint32_t leaf_idx, uint32_t idx_offset,
                         const uint8_t *auth_path, uint32_t tree_height,
                         const slh_ctx *ctx, uint8_t addr[SLH_ADRS_BYTES])
{
    uint8_t buffer[2 * N];
    uint32_t i;

    if (leaf_idx & 1) {
        memcpy(buffer + N, leaf, N);
        memcpy(buffer, auth_path, N);
    } else {
        memcpy(buffer, leaf, N);
        memcpy(buffer + N, auth_path, N);
    }
    auth_path += N;

    for (i = 0; i < tree_height - 1; i++) {
        leaf_idx >>= 1;
        idx_offset >>= 1;
        adrs_set_tree_height(addr, i + 1);
        adrs_set_tree_index(addr, leaf_idx + idx_offset);

        if (leaf_idx & 1) {
            thash(buffer + N, buffer, 2, ctx, addr);
            memcpy(buffer, auth_path, N);
        } else {
            thash(buffer, buffer, 2, ctx, addr);
            memcpy(buffer + N, auth_path, N);
        }
        auth_path += N;
    }

    leaf_idx >>= 1;
    idx_offset >>= 1;
    adrs_set_tree_height(addr, tree_height);
    adrs_set_tree_index(addr, leaf_idx + idx_offset);
    thash(root, buffer, 2, ctx, addr);
}

/* Algorithm 12: xmss_sign (WOTS signature + auth path). */
static void merkle_sign(uint8_t *sig, uint8_t *root, const slh_ctx *ctx,
                        uint8_t wots_addr[SLH_ADRS_BYTES],
                        uint8_t tree_addr[SLH_ADRS_BYTES], uint32_t idx_leaf)
{
    uint8_t *auth_path = sig + WOTS_BYTES;
    struct leaf_info info;
    uint32_t steps[WOTS_LEN];

    memset(&info, 0, sizeof info);
    info.wots_sig = sig;
    chain_lengths(steps, root);
    info.wots_steps = steps;

    adrs_set_type(tree_addr, ADRS_HASHTREE);
    adrs_set_type(info.pk_addr, ADRS_WOTSPK);
    adrs_copy_subtree(info.leaf_addr, wots_addr);
    adrs_copy_subtree(info.pk_addr, wots_addr);

    info.wots_sign_leaf = idx_leaf;

    treehashx1(root, auth_path, ctx, idx_leaf, 0, TREE_HEIGHT,
               wots_gen_leaf, tree_addr, &info);
}

/* Root of the top-most XMSS tree (used by key generation). */
static void merkle_gen_root(uint8_t *root, const slh_ctx *ctx)
{
    uint8_t auth_path[TREE_HEIGHT * N + WOTS_BYTES];
    uint8_t top_tree_addr[SLH_ADRS_BYTES] = {0};
    uint8_t wots_addr[SLH_ADRS_BYTES] = {0};

    memset(root, 0, N);
    adrs_set_layer(top_tree_addr, D - 1);
    adrs_set_layer(wots_addr, D - 1);

    merkle_sign(auth_path, root, ctx, wots_addr, top_tree_addr, (uint32_t)~0u);
}

/* ------------------------------------------------------------------------
 * FORS
 * ------------------------------------------------------------------------ */
struct fors_info {
    uint8_t leaf_addr[SLH_ADRS_BYTES];
};

static void fors_gen_leaf(uint8_t *leaf, const slh_ctx *ctx,
                          uint32_t addr_idx, void *info)
{
    struct fors_info *fi = (struct fors_info *)info;

    adrs_set_tree_index(fi->leaf_addr, addr_idx);
    adrs_set_type(fi->leaf_addr, ADRS_FORSPRF);
    prf_addr(leaf, ctx, fi->leaf_addr);

    adrs_set_type(fi->leaf_addr, ADRS_FORSTREE);
    thash(leaf, leaf, 1, ctx, fi->leaf_addr);
}

/* FIPS 205 Algorithm 4: base_2^b, most-significant bit first. */
static void message_to_indices(uint32_t indices[FORS_TREES], const uint8_t *m)
{
    unsigned int i, j;
    unsigned int offset = 0;

    for (i = 0; i < FORS_TREES; i++) {
        indices[i] = 0;
        for (j = 0; j < FORS_HEIGHT; j++) {
            indices[i] = (indices[i] << 1) |
                         ((m[offset >> 3] >> (7 - (offset & 7))) & 1u);
            offset++;
        }
    }
}

/* Algorithm 16: fors_sign */
static void fors_sign(uint8_t *sig, uint8_t *pk, const uint8_t *m,
                      const slh_ctx *ctx,
                      const uint8_t fors_addr[SLH_ADRS_BYTES])
{
    uint32_t indices[FORS_TREES];
    uint8_t roots[FORS_TREES * N];
    uint8_t fors_tree_addr[SLH_ADRS_BYTES] = {0};
    uint8_t fors_pk_addr[SLH_ADRS_BYTES] = {0};
    struct fors_info fi;
    uint32_t idx_offset;
    unsigned int i;

    memset(&fi, 0, sizeof fi);
    adrs_copy_keypair(fors_tree_addr, fors_addr);
    adrs_copy_keypair(fi.leaf_addr, fors_addr);
    adrs_copy_keypair(fors_pk_addr, fors_addr);
    adrs_set_type(fors_pk_addr, ADRS_FORSPK);

    message_to_indices(indices, m);

    for (i = 0; i < FORS_TREES; i++) {
        idx_offset = (uint32_t)i * (1u << FORS_HEIGHT);

        adrs_set_tree_height(fors_tree_addr, 0);
        adrs_set_tree_index(fors_tree_addr, indices[i] + idx_offset);
        adrs_set_type(fors_tree_addr, ADRS_FORSPRF);
        prf_addr(sig, ctx, fors_tree_addr);       /* the included SK */
        adrs_set_type(fors_tree_addr, ADRS_FORSTREE);
        sig += N;

        treehashx1(roots + i * N, sig, ctx, indices[i], idx_offset,
                   FORS_HEIGHT, fors_gen_leaf, fors_tree_addr, &fi);
        sig += N * FORS_HEIGHT;
    }

    thash(pk, roots, FORS_TREES, ctx, fors_pk_addr);
}

/* Algorithm 17: fors_pkFromSig */
static void fors_pk_from_sig(uint8_t *pk, const uint8_t *sig, const uint8_t *m,
                             const slh_ctx *ctx,
                             const uint8_t fors_addr[SLH_ADRS_BYTES])
{
    uint32_t indices[FORS_TREES];
    uint8_t roots[FORS_TREES * N];
    uint8_t leaf[N];
    uint8_t fors_tree_addr[SLH_ADRS_BYTES] = {0};
    uint8_t fors_pk_addr[SLH_ADRS_BYTES] = {0};
    uint32_t idx_offset;
    unsigned int i;

    adrs_copy_keypair(fors_tree_addr, fors_addr);
    adrs_copy_keypair(fors_pk_addr, fors_addr);
    adrs_set_type(fors_tree_addr, ADRS_FORSTREE);
    adrs_set_type(fors_pk_addr, ADRS_FORSPK);

    message_to_indices(indices, m);

    for (i = 0; i < FORS_TREES; i++) {
        idx_offset = (uint32_t)i * (1u << FORS_HEIGHT);

        adrs_set_tree_height(fors_tree_addr, 0);
        adrs_set_tree_index(fors_tree_addr, indices[i] + idx_offset);

        thash(leaf, sig, 1, ctx, fors_tree_addr);
        sig += N;

        compute_root(roots + i * N, leaf, indices[i], idx_offset,
                     sig, FORS_HEIGHT, ctx, fors_tree_addr);
        sig += N * FORS_HEIGHT;
    }

    thash(pk, roots, FORS_TREES, ctx, fors_pk_addr);
}

/* ------------------------------------------------------------------------
 * Message hashing and top-level algorithms
 * ------------------------------------------------------------------------ */
static void gen_message_random(uint8_t r[N], const uint8_t *sk_prf,
                               const uint8_t *opt_rand,
                               const uint8_t *m, size_t mlen,
                               const uint8_t *ctx_str, size_t ctxlen,
                               const slh_ctx *ctx)
{
    ctx->ops->prf_msg(r, sk_prf, opt_rand, ctx_str, ctxlen, m, mlen);
}

static void hash_message(uint8_t digest[DGST_BYTES], uint64_t *tree,
                         uint32_t *leaf_idx, const uint8_t *r,
                         const uint8_t *pk, const uint8_t *m, size_t mlen,
                         const uint8_t *ctx_str, size_t ctxlen,
                         const slh_ctx *ctx)
{
    ctx->ops->h_msg(digest, r, pk, ctx_str, ctxlen, m, mlen);

    *tree = bytes_to_ull(digest + FORS_MSG_BYTES, TREE_BYTES) &
            ((((uint64_t)1) << (TREE_HEIGHT * (D - 1))) - 1);
    *leaf_idx = digest[FORS_MSG_BYTES + TREE_BYTES];
}

static int init_ctx(slh_ctx *ctx, int alg)
{
    if (alg == SLH_DSA_SHA2_256S) {
        slh_sha2_ctx_init(ctx);
        return 0;
    }
    if (alg == SLH_DSA_SHAKE_256S) {
        slh_shake_ctx_init(ctx);
        return 0;
    }
    if (alg == SLH_DSA_BLAKE2B_256S) {
        slh_blake2b_ctx_init(ctx);
        return 0;
    }
    if (alg == SLH_DSA_SKEIN_256S) {
        slh_skein_ctx_init(ctx);
        return 0;
    }
    return -1;
}

static int keypair_from_parts(int alg, uint8_t *pk, uint8_t *sk,
                              const uint8_t *sk_seed, const uint8_t *sk_prf,
                              const uint8_t *pk_seed)
{
    slh_ctx ctx;

    memset(&ctx, 0, sizeof ctx);
    memcpy(sk, sk_seed, N);
    memcpy(sk + N, sk_prf, N);
    memcpy(sk + 2 * N, pk_seed, N);
    memcpy(pk, pk_seed, N);

    memcpy(ctx.pub_seed, pk_seed, N);
    memcpy(ctx.sk_seed, sk_seed, N);
    if (init_ctx(&ctx, alg) != 0)
        return -1;

    merkle_gen_root(sk + 3 * N, &ctx);
    memcpy(pk + N, sk + 3 * N, N);

    secure_wipe(&ctx, sizeof ctx);
    return 0;
}

/* Shared body of randomized and deterministic signing. */
static int sign_internal(int alg, uint8_t *sig, const uint8_t *m, size_t mlen,
                         const uint8_t *ctx_str, size_t ctxlen,
                         const uint8_t *sk, int deterministic)
{
    slh_ctx ctx;
    const uint8_t *sk_prf = sk + N;
    const uint8_t *pk = sk + 2 * N;
    uint8_t opt_rand[N];
    uint8_t mhash[DGST_BYTES];
    uint8_t root[N];
    uint8_t wots_addr[SLH_ADRS_BYTES] = {0};
    uint8_t tree_addr[SLH_ADRS_BYTES] = {0};
    uint64_t tree;
    uint32_t idx_leaf;
    uint32_t i;
    int ret = 0;

    if (ctxlen > 255)
        return -1;

    memset(&ctx, 0, sizeof ctx);
    memcpy(ctx.sk_seed, sk, N);
    memcpy(ctx.pub_seed, pk, N);
    if (init_ctx(&ctx, alg) != 0)
        return -1;

    adrs_set_type(wots_addr, ADRS_WOTS);
    adrs_set_type(tree_addr, ADRS_HASHTREE);

    if (deterministic) {
        memcpy(opt_rand, pk, N);              /* FIPS 205 deterministic mode */
    } else if (randombytes(opt_rand, N) != 0) {
        ret = -1;
        goto out;
    }

    gen_message_random(sig, sk_prf, opt_rand, m, mlen, ctx_str, ctxlen, &ctx);
    hash_message(mhash, &tree, &idx_leaf, sig, pk, m, mlen,
                 ctx_str, ctxlen, &ctx);
    sig += N;

    adrs_set_tree(wots_addr, tree);
    adrs_set_keypair(wots_addr, idx_leaf);
    fors_sign(sig, root, mhash, &ctx, wots_addr);
    sig += FORS_BYTES;

    for (i = 0; i < D; i++) {
        adrs_set_layer(tree_addr, i);
        adrs_set_tree(tree_addr, tree);

        adrs_copy_subtree(wots_addr, tree_addr);
        adrs_set_keypair(wots_addr, idx_leaf);

        merkle_sign(sig, root, &ctx, wots_addr, tree_addr, idx_leaf);
        sig += WOTS_BYTES + TREE_HEIGHT * N;

        idx_leaf = (uint32_t)(tree & ((1u << TREE_HEIGHT) - 1));
        tree >>= TREE_HEIGHT;
    }

out:
    secure_wipe(&ctx, sizeof ctx);
    secure_wipe(opt_rand, sizeof opt_rand);
    return ret;
}

/* ------------------------------------------------------------------------
 * Public API
 * ------------------------------------------------------------------------ */
const char *slh_dsa_name(int alg)
{
    switch (alg) {
    case SLH_DSA_SHA2_256S:  return "SLH-DSA-SHA2-256s";
    case SLH_DSA_SHAKE_256S: return "SLH-DSA-SHAKE-256s";
    case SLH_DSA_BLAKE2B_256S: return "SLH-DSA-BLAKE2b-256s";
    case SLH_DSA_SKEIN_256S: return "SLH-DSA-Skein-512-256s";
    default:                 return NULL;
    }
}

int slh_dsa_keypair(int alg, uint8_t pk[SLH_DSA_PK_BYTES],
                    uint8_t sk[SLH_DSA_SK_BYTES])
{
    uint8_t seed[SEED_BYTES];

    if (randombytes(seed, sizeof seed) != 0)
        return -1;
    if (slh_dsa_keypair_from_seed(alg, pk, sk, seed) != 0) {
        secure_wipe(seed, sizeof seed);
        return -1;
    }
    secure_wipe(seed, sizeof seed);
    return 0;
}

int slh_dsa_keypair_from_seed(int alg, uint8_t pk[SLH_DSA_PK_BYTES],
                              uint8_t sk[SLH_DSA_SK_BYTES],
                              const uint8_t seed[SEED_BYTES])
{
    return keypair_from_parts(alg, pk, sk, seed, seed + N, seed + 2 * N);
}

int slh_dsa_keypair_from_parts(int alg, uint8_t pk[SLH_DSA_PK_BYTES],
                               uint8_t sk[SLH_DSA_SK_BYTES],
                               const uint8_t sk_seed[N],
                               const uint8_t sk_prf[N],
                               const uint8_t pk_seed[N])
{
    return keypair_from_parts(alg, pk, sk, sk_seed, sk_prf, pk_seed);
}

int slh_dsa_sign(int alg, uint8_t sig[SLH_DSA_SIG_BYTES],
                 const uint8_t *m, size_t mlen,
                 const uint8_t *ctx, size_t ctxlen,
                 const uint8_t sk[SLH_DSA_SK_BYTES])
{
    return sign_internal(alg, sig, m, mlen, ctx, ctxlen, sk, 0);
}

int slh_dsa_sign_deterministic(int alg, uint8_t sig[SLH_DSA_SIG_BYTES],
                               const uint8_t *m, size_t mlen,
                               const uint8_t *ctx, size_t ctxlen,
                               const uint8_t sk[SLH_DSA_SK_BYTES])
{
    return sign_internal(alg, sig, m, mlen, ctx, ctxlen, sk, 1);
}

int slh_dsa_verify(int alg, const uint8_t sig[SLH_DSA_SIG_BYTES],
                   const uint8_t *m, size_t mlen,
                   const uint8_t *ctx_str, size_t ctxlen,
                   const uint8_t pk[SLH_DSA_PK_BYTES])
{
    slh_ctx ctx;
    const uint8_t *pub_root = pk + N;
    uint8_t mhash[DGST_BYTES];
    uint8_t wots_pk[WOTS_BYTES];
    uint8_t root[N];
    uint8_t leaf[N];
    uint8_t wots_addr[SLH_ADRS_BYTES] = {0};
    uint8_t tree_addr[SLH_ADRS_BYTES] = {0};
    uint8_t wots_pk_addr[SLH_ADRS_BYTES] = {0};
    uint64_t tree;
    uint32_t idx_leaf;
    uint32_t i;
    int ret = -1;

    if (ctxlen > 255)
        return -1;

    memset(&ctx, 0, sizeof ctx);
    memcpy(ctx.pub_seed, pk, N);
    if (init_ctx(&ctx, alg) != 0)
        return -1;

    adrs_set_type(wots_addr, ADRS_WOTS);
    adrs_set_type(tree_addr, ADRS_HASHTREE);
    adrs_set_type(wots_pk_addr, ADRS_WOTSPK);

    hash_message(mhash, &tree, &idx_leaf, sig, pk, m, mlen,
                 ctx_str, ctxlen, &ctx);
    sig += N;

    adrs_set_tree(wots_addr, tree);
    adrs_set_keypair(wots_addr, idx_leaf);
    fors_pk_from_sig(root, sig, mhash, &ctx, wots_addr);
    sig += FORS_BYTES;

    for (i = 0; i < D; i++) {
        adrs_set_layer(tree_addr, i);
        adrs_set_tree(tree_addr, tree);

        adrs_copy_subtree(wots_addr, tree_addr);
        adrs_set_keypair(wots_addr, idx_leaf);
        adrs_copy_keypair(wots_pk_addr, wots_addr);

        wots_pk_from_sig(wots_pk, sig, root, &ctx, wots_addr);
        sig += WOTS_BYTES;

        thash(leaf, wots_pk, WOTS_LEN, &ctx, wots_pk_addr);
        compute_root(root, leaf, idx_leaf, 0, sig, TREE_HEIGHT,
                     &ctx, tree_addr);
        sig += TREE_HEIGHT * N;

        idx_leaf = (uint32_t)(tree & ((1u << TREE_HEIGHT) - 1));
        tree >>= TREE_HEIGHT;
    }

    if (memcmp(root, pub_root, N) == 0)
        ret = 0;

    secure_wipe(&ctx, sizeof ctx);
    return ret;
}
