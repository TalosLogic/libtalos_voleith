/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_epoch_bit.c - V6 forward-secure epoch key schedule for the base-GF(2)
 * (FIPS 202) ring-signature superset (out of circuit).  See rs_epoch_bit.h.
 *
 * Ported from rs_epoch_gf8.c: identical GGM / cover / advance / serialize
 * logic, with voleith_node_hash_bit_vt in place of voleith_node_hash_vt and
 * voleith_rs_bit_* in place of voleith_rs_*.  The tree is a binary GGM tree
 * with heap-indexed nodes (root = 1); each node expands to its two children
 * via one AES-CTR PRG call under the V6 IV, tweaked by the heap index.
 */

#include "rs_epoch_bit.h"

#include "../core/prg.h"
#include "../core/stack_scrub.h"
#include "../core/util.h"

#include <stdlib.h>
#include <string.h>

/* The 16-byte V6 PRG IV materialized from the header tag (no NUL). */
static const uint8_t EPOCH_PRG_IV[16] = VOLEITH_RS_EPOCH_BIT_PRG_IV_TAG;

#define SEED_MAX VOLEITH_RS_BIT_EPOCH_SEED_MAX_BYTES
#define NODE_MAX VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES

/* Depth (distance from the root) of a heap-indexed node: floor(log2(H)). */
static size_t
heap_depth(uint64_t heap)
{
    size_t d = 0;
    while (heap > 1u) {
        heap >>= 1;
        d++;
    }
    return d;
}

/*
 * Range of leaves a heap node covers.  A node at depth k (heap in
 * [2^k, 2^{k+1})) has index-in-level j = heap - 2^k and covers the
 * contiguous leaf block [j * size, (j+1) * size) with size = 2^{depth-k}.
 */
static void
heap_range(uint64_t heap, size_t depth_e, uint64_t *lo_out, uint64_t *size_out)
{
    size_t k = heap_depth(heap);
    uint64_t size = (uint64_t)1u << (depth_e - k);
    uint64_t j = heap - ((uint64_t)1u << k);
    *lo_out = j * size;
    *size_out = size;
}

/* Expand one node seed into its two children via the V6 PRG. */
static void
expand_node(int lambda, size_t sb, const uint8_t *parent_seed, uint64_t heap,
            uint8_t *left_out, uint8_t *right_out)
{
    voleith_prg_ctx_t prg;
    uint8_t out[2u * SEED_MAX];

    voleith_prg_init(&prg, parent_seed, lambda);
    voleith_prg_gen(&prg, out, EPOCH_PRG_IV, (uint32_t)heap, 2u * sb * 8u);
    voleith_prg_clear(&prg);

    memcpy(left_out, out, sb);
    memcpy(right_out, out + sb, sb);
    voleith_secure_zero(out, sizeof(out));
}

/*
 * PRG-walk from a start node down to the descendant whose leaf range begins
 * at left_edge and sits at target_depth.  For a leaf, target_depth ==
 * depth_e and left_edge == the leaf index.
 */
static void
derive_node(int lambda, size_t sb, size_t depth_e, const uint8_t *start_seed,
            uint64_t start_heap, size_t start_depth, uint64_t left_edge,
            size_t target_depth, uint8_t *out)
{
    uint8_t cur[SEED_MAX];
    uint8_t l[SEED_MAX];
    uint8_t r[SEED_MAX];
    uint64_t heap = start_heap;

    memcpy(cur, start_seed, sb);
    for (size_t k = start_depth; k < target_depth; k++) {
        unsigned bit = (unsigned)((left_edge >> (depth_e - k - 1u)) & 1u);
        expand_node(lambda, sb, cur, heap, l, r);
        memcpy(cur, bit ? r : l, sb);
        heap = 2u * heap + bit;
    }
    memcpy(out, cur, sb);

    voleith_secure_zero(cur, sizeof(cur));
    voleith_secure_zero(l, sizeof(l));
    voleith_secure_zero(r, sizeof(r));
}

/*
 * Tile [t, T) into maximal aligned power-of-two subtree blocks and emit
 * their heap indices, leaf-level first.  Returns the block count.
 */
static size_t
compute_cover(size_t depth_e, uint64_t t, uint64_t *heap_out)
{
    uint64_t T = (uint64_t)1u << depth_e;
    uint64_t lo = t;
    size_t n = 0;

    while (lo < T) {
        uint64_t size = 1u;
        while ((lo % (size << 1u)) == 0u && (lo + (size << 1u)) <= T)
            size <<= 1u;

        size_t log2size = 0;
        for (uint64_t s = size; s > 1u; s >>= 1u)
            log2size++;
        size_t k = depth_e - log2size;
        heap_out[n++] = ((uint64_t)1u << k) + (lo / size);

        lo += size;
    }
    return n;
}

int
voleith_rs_epoch_bit_state_init(voleith_rs_epoch_bit_state_t *st,
                                size_t depth_e, size_t epoch_sk_bytes,
                                const uint8_t *master_seed)
{
    if (st == NULL || master_seed == NULL)
        return -1;
    if (depth_e == 0 || depth_e > VOLEITH_RS_BIT_EPOCH_MAX_DEPTH)
        return -1;
    if (epoch_sk_bytes != 16u && epoch_sk_bytes != 32u)
        return -1;

    memset(st, 0, sizeof(*st));
    st->depth_e = depth_e;
    st->seed_bytes = epoch_sk_bytes;
    st->lambda = (int)(epoch_sk_bytes * 8u);
    st->T = (uint64_t)1u << depth_e;
    st->t = 0;

    st->n_cover = 1;
    st->cover_heap[0] = 1u; /* root */
    memcpy(st->cover_seed, master_seed, epoch_sk_bytes);
    return 0;
}

VOLEITH_SECRET_BODY static int
voleith_rs_epoch_bit_derive_sk_body(const voleith_rs_epoch_bit_state_t *st,
                                    uint64_t t, uint8_t *sk_out)
{
    voleith_builder_enter();
    if (st == NULL || sk_out == NULL)
        return -1;
    if (t < st->t || t >= st->T)
        return -1;

    size_t sb = st->seed_bytes;
    for (size_t i = 0; i < st->n_cover; i++) {
        uint64_t lo, size;
        heap_range(st->cover_heap[i], st->depth_e, &lo, &size);
        if (t >= lo && t < lo + size) {
            derive_node(st->lambda, sb, st->depth_e, st->cover_seed + i * sb,
                        st->cover_heap[i], heap_depth(st->cover_heap[i]), t,
                        st->depth_e, sk_out);
            return 0;
        }
    }
    return -1;
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
int
voleith_rs_epoch_bit_derive_sk(const voleith_rs_epoch_bit_state_t *st,
                               uint64_t t, uint8_t *sk_out)
{
    int rc;

    rc = voleith_rs_epoch_bit_derive_sk_body(st, t, sk_out);
    voleith_builder_leave();
    return rc;
}

int
voleith_rs_epoch_bit_state_advance(voleith_rs_epoch_bit_state_t *st,
                                   uint64_t target_t)
{
    if (st == NULL)
        return -1;
    if (target_t <= st->t || target_t >= st->T)
        return -1;

    size_t sb = st->seed_bytes;
    uint64_t new_heap[VOLEITH_RS_BIT_EPOCH_MAX_DEPTH + 1];
    uint8_t new_seed[(VOLEITH_RS_BIT_EPOCH_MAX_DEPTH + 1) * SEED_MAX];
    size_t new_n = compute_cover(st->depth_e, target_t, new_heap);

    for (size_t i = 0; i < new_n; i++) {
        uint64_t nlo, nsize;
        heap_range(new_heap[i], st->depth_e, &nlo, &nsize);
        size_t ndepth = heap_depth(new_heap[i]);

        size_t found = st->n_cover;
        for (size_t j = 0; j < st->n_cover; j++) {
            uint64_t olo, osize;
            heap_range(st->cover_heap[j], st->depth_e, &olo, &osize);
            if (olo <= nlo && nlo + nsize <= olo + osize) {
                found = j;
                break;
            }
        }
        if (found == st->n_cover) {
            voleith_secure_zero(new_seed, sizeof(new_seed));
            return -1;
        }

        derive_node(st->lambda, sb, st->depth_e, st->cover_seed + found * sb,
                    st->cover_heap[found], heap_depth(st->cover_heap[found]),
                    nlo, ndepth, new_seed + i * sb);
    }

    voleith_secure_zero(st->cover_seed, sizeof(st->cover_seed));
    memset(st->cover_heap, 0, sizeof(st->cover_heap));
    for (size_t i = 0; i < new_n; i++) {
        st->cover_heap[i] = new_heap[i];
        memcpy(st->cover_seed + i * sb, new_seed + i * sb, sb);
    }
    st->n_cover = new_n;
    st->t = target_t;

    voleith_secure_zero(new_seed, sizeof(new_seed));
    return 0;
}

void
voleith_rs_epoch_bit_state_clear(voleith_rs_epoch_bit_state_t *st)
{
    if (st == NULL)
        return;
    if (st->public_nodes != NULL) {
        voleith_secure_zero(st->public_nodes, st->public_nodes_len);
        free(st->public_nodes);
    }
    voleith_secure_zero(st, sizeof(*st));
}

/* ================================================================
 * Keygen: epoch tree build + public-node store.
 * ================================================================ */

static int
full_expand_leaf_nodes(int lambda, size_t sb, size_t depth_e,
                       const uint8_t *master,
                       const voleith_node_hash_bit_vt *ehash,
                       uint8_t *leaf_nodes)
{
    uint64_t T = (uint64_t)1u << depth_e;
    size_t W = ehash->node_bytes;
    uint8_t *seeds = calloc((size_t)(2u * T), sb);
    int rc = 0;

    if (seeds == NULL)
        return -1;

    memcpy(seeds + 1u * sb, master, sb); /* heap index 1 = root */
    for (uint64_t h = 1; h < T; h++)
        expand_node(lambda, sb, seeds + h * sb, h, seeds + (2u * h) * sb,
                    seeds + (2u * h + 1u) * sb);

    for (uint64_t leaf = 0; leaf < T; leaf++) {
        if (ehash->leaf_hash(seeds + (T + leaf) * sb, sb,
                             leaf_nodes + (size_t)leaf * W) != 0) {
            rc = -1;
            break;
        }
    }

    voleith_secure_zero(seeds, (size_t)(2u * T) * sb);
    free(seeds);
    return rc;
}

int
voleith_rs_epoch_bit_keygen(const voleith_rs_bit_config_t *cfg,
                            const uint8_t *master_seed,
                            const uint8_t *leaf_salt,
                            voleith_rs_epoch_bit_state_t *state_out,
                            uint8_t *epoch_root_out)
{
    if (cfg == NULL || master_seed == NULL || state_out == NULL ||
        epoch_root_out == NULL)
        return -1;

    memset(state_out, 0, sizeof(*state_out));

    if (voleith_rs_bit_config_validate(cfg) != 0)
        return -1;
    if (cfg->depth_e == 0)
        return -1;

    const voleith_node_hash_bit_vt *ehash =
        cfg->epoch_hash ? cfg->epoch_hash : cfg->membership.tree_hash;
    size_t d = cfg->depth_e;
    size_t sb = cfg->epoch_sk_bytes;
    size_t W = ehash->node_bytes;
    uint64_t T = (uint64_t)1u << d;
    uint8_t *leaf_nodes = NULL;

    if (voleith_rs_epoch_bit_state_init(state_out, d, sb, master_seed) != 0)
        goto fail;

    state_out->epoch_hash = ehash;
    state_out->node_bytes = W;
    if (voleith_rs_bit_config_fingerprint(cfg, state_out->cfg_fingerprint) != 0)
        goto fail;

    state_out->leaf_salt_bytes = cfg->leaf_salt_bytes;
    if (cfg->leaf_salt_bytes > 0) {
        if (leaf_salt == NULL ||
            cfg->leaf_salt_bytes > VOLEITH_RS_BIT_EPOCH_SALT_MAX_BYTES)
            goto fail;
        memcpy(state_out->leaf_salt, leaf_salt, cfg->leaf_salt_bytes);
    }

    leaf_nodes = malloc((size_t)T * W);
    if (leaf_nodes == NULL)
        goto fail;
    if (full_expand_leaf_nodes(state_out->lambda, sb, d, master_seed, ehash,
                               leaf_nodes) != 0)
        goto fail;

    state_out->public_nodes_len = (size_t)(2u * T - 1u) * W;
    state_out->public_nodes = malloc(state_out->public_nodes_len);
    if (state_out->public_nodes == NULL)
        goto fail;

    memcpy(state_out->public_nodes, leaf_nodes, (size_t)T * W);

    {
        size_t off = 0;
        uint64_t count = T;
        while (count > 1u) {
            size_t next_off = off + (size_t)count * W;
            for (uint64_t j = 0; j < count / 2u; j++) {
                if (ehash->inode_hash(
                        state_out->public_nodes + off + (2u * j) * W,
                        state_out->public_nodes + off + (2u * j + 1u) * W,
                        state_out->public_nodes + next_off + (size_t)j * W) !=
                    0)
                    goto fail;
            }
            off = next_off;
            count /= 2u;
        }
        memcpy(state_out->epoch_root, state_out->public_nodes + off, W);
        memcpy(epoch_root_out, state_out->public_nodes + off, W);
    }

    voleith_secure_zero(leaf_nodes, (size_t)T * W);
    free(leaf_nodes);
    return 0;

fail:
    if (leaf_nodes != NULL) {
        voleith_secure_zero(leaf_nodes, (size_t)T * W);
        free(leaf_nodes);
    }
    voleith_rs_epoch_bit_state_clear(state_out);
    return -1;
}

int
voleith_rs_epoch_bit_path(const voleith_rs_epoch_bit_state_t *st, uint64_t t,
                          uint8_t *siblings_out)
{
    if (st == NULL || siblings_out == NULL || st->public_nodes == NULL)
        return -1;
    if (t >= st->T)
        return -1;

    size_t W = st->node_bytes;
    size_t off = 0;
    uint64_t count = st->T;
    for (size_t k = 0; k < st->depth_e; k++) {
        uint64_t sib = (t >> k) ^ 1u;
        memcpy(siblings_out + k * W, st->public_nodes + off + (size_t)sib * W,
               W);
        off += (size_t)count * W;
        count /= 2u;
    }
    return 0;
}

/* ================================================================
 * Versioned on-disk serialization.
 * ================================================================ */

static void
store_be64(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)(v & 0xffu);
        v >>= 8;
    }
}

static uint64_t
load_be64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | p[i];
    return v;
}

size_t
voleith_rs_epoch_bit_state_serialized_len(
    const voleith_rs_epoch_bit_state_t *st)
{
    if (st == NULL || st->public_nodes == NULL)
        return 0;
    return (size_t)VOLEITH_RS_EPOCH_BIT_STATE_HEADER_BYTES +
           st->n_cover * (8u + st->seed_bytes) + st->leaf_salt_bytes +
           st->public_nodes_len;
}

int
voleith_rs_epoch_bit_state_serialize(const voleith_rs_epoch_bit_state_t *st,
                                     uint8_t *out, size_t out_len,
                                     size_t *written_out)
{
    static const uint8_t magic[4] = VOLEITH_RS_EPOCH_BIT_STATE_MAGIC;
    size_t need = voleith_rs_epoch_bit_state_serialized_len(st);
    size_t off = 0;

    if (st == NULL || out == NULL || st->public_nodes == NULL)
        return -1;
    if (need == 0 || out_len != need)
        return -1;

    memcpy(out + off, magic, 4);
    off += 4;
    out[off++] = (uint8_t)VOLEITH_RS_EPOCH_BIT_STATE_VERSION;
    memcpy(out + off, st->cfg_fingerprint,
           VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES);
    off += VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES;
    store_be64(out + off, st->t);
    off += 8;
    store_be64(out + off, (uint64_t)st->n_cover);
    off += 8;

    for (size_t i = 0; i < st->n_cover; i++) {
        store_be64(out + off, st->cover_heap[i]);
        off += 8;
        memcpy(out + off, st->cover_seed + i * st->seed_bytes, st->seed_bytes);
        off += st->seed_bytes;
    }

    if (st->leaf_salt_bytes > 0) {
        memcpy(out + off, st->leaf_salt, st->leaf_salt_bytes);
        off += st->leaf_salt_bytes;
    }

    memcpy(out + off, st->public_nodes, st->public_nodes_len);
    off += st->public_nodes_len;

    if (written_out != NULL)
        *written_out = off;
    return 0;
}

int
voleith_rs_epoch_bit_state_load(voleith_rs_epoch_bit_state_t *state_out,
                                const voleith_rs_bit_config_t *cfg,
                                const uint8_t *buf, size_t buf_len)
{
    static const uint8_t magic[4] = VOLEITH_RS_EPOCH_BIT_STATE_MAGIC;
    uint8_t fp[VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES];
    uint64_t expect_heap[VOLEITH_RS_BIT_EPOCH_MAX_DEPTH + 1];

    if (state_out == NULL || cfg == NULL || buf == NULL)
        return -1;

    memset(state_out, 0, sizeof(*state_out));

    if (voleith_rs_bit_config_validate(cfg) != 0 || cfg->depth_e == 0)
        return -1;
    if (voleith_rs_bit_config_fingerprint(cfg, fp) != 0)
        return -1;

    const voleith_node_hash_bit_vt *ehash =
        cfg->epoch_hash ? cfg->epoch_hash : cfg->membership.tree_hash;
    size_t d = cfg->depth_e;
    size_t sb = cfg->epoch_sk_bytes;
    size_t W = ehash->node_bytes;
    uint64_t T = (uint64_t)1u << d;
    size_t salt_bytes = cfg->leaf_salt_bytes;
    size_t public_len = (size_t)(2u * T - 1u) * W;

    if (buf_len < VOLEITH_RS_EPOCH_BIT_STATE_HEADER_BYTES)
        return -1;

    size_t off = 0;
    if (voleith_const_memcmp(buf + off, magic, 4) != 0)
        return -1;
    off += 4;
    if (buf[off] != (uint8_t)VOLEITH_RS_EPOCH_BIT_STATE_VERSION)
        return -1;
    off += 1;
    if (voleith_const_memcmp(buf + off, fp,
                             VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES) != 0)
        return -1;
    off += VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES;

    uint64_t t = load_be64(buf + off);
    off += 8;
    uint64_t cover_count = load_be64(buf + off);
    off += 8;

    if (t >= T)
        return -1;
    if (cover_count == 0 ||
        cover_count > (uint64_t)(VOLEITH_RS_BIT_EPOCH_MAX_DEPTH + 1))
        return -1;

    size_t expect_len = (size_t)VOLEITH_RS_EPOCH_BIT_STATE_HEADER_BYTES +
                        (size_t)cover_count * (8u + sb) + salt_bytes +
                        public_len;
    if (buf_len != expect_len)
        return -1;

    size_t expect_n = compute_cover(d, t, expect_heap);
    if ((uint64_t)expect_n != cover_count)
        return -1;

    state_out->depth_e = d;
    state_out->seed_bytes = sb;
    state_out->lambda = (int)(sb * 8u);
    state_out->T = T;
    state_out->t = t;
    state_out->n_cover = (size_t)cover_count;
    state_out->epoch_hash = ehash;
    state_out->node_bytes = W;
    state_out->leaf_salt_bytes = salt_bytes;
    memcpy(state_out->cfg_fingerprint, fp,
           VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES);

    for (size_t i = 0; i < cover_count; i++) {
        uint64_t heap = load_be64(buf + off);
        off += 8;
        if (heap != expect_heap[i]) {
            voleith_rs_epoch_bit_state_clear(state_out);
            return -1;
        }
        state_out->cover_heap[i] = heap;
        memcpy(state_out->cover_seed + i * sb, buf + off, sb);
        off += sb;
    }

    if (salt_bytes > 0) {
        if (salt_bytes > VOLEITH_RS_BIT_EPOCH_SALT_MAX_BYTES) {
            voleith_rs_epoch_bit_state_clear(state_out);
            return -1;
        }
        memcpy(state_out->leaf_salt, buf + off, salt_bytes);
        off += salt_bytes;
    }

    state_out->public_nodes_len = public_len;
    state_out->public_nodes = malloc(public_len);
    if (state_out->public_nodes == NULL) {
        voleith_rs_epoch_bit_state_clear(state_out);
        return -1;
    }
    memcpy(state_out->public_nodes, buf + off, public_len);

    memcpy(state_out->epoch_root,
           state_out->public_nodes + (size_t)(2u * T - 2u) * W, W);

    return 0;
}

/* ================================================================
 * Convenience signer.
 * ================================================================ */

int
voleith_rs_epoch_bit_sign(
    voleith_rs_bit_sig_t *sig_out, const voleith_rs_epoch_bit_state_t *state,
    const voleith_rs_bit_config_t *cfg, const voleith_params_t *params,
    const uint8_t *attrs, const voleith_rs_bit_path_t *path, const uint8_t *id,
    const uint8_t *rand, const voleith_rs_bit_public_t *pub, const uint8_t *m,
    size_t m_len, const voleith_threading_opts_t *opts, const uint8_t *seed)
{
    uint8_t fp[VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES];
    uint8_t sk_t[SEED_MAX];
    uint8_t *epoch_sibs = NULL;
    voleith_rs_bit_path_t local;
    int rc = -1;

    if (sig_out == NULL || state == NULL || cfg == NULL || params == NULL ||
        path == NULL || pub == NULL)
        return -1;
    sig_out->data = NULL;
    sig_out->len = 0;

    if (cfg->depth_e == 0)
        return -1;
    if (voleith_rs_bit_config_fingerprint(cfg, fp) != 0)
        return -1;
    if (voleith_const_memcmp(fp, state->cfg_fingerprint,
                             VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES) != 0)
        return -1;

    if (voleith_rs_epoch_bit_derive_sk(state, pub->epoch, sk_t) != 0)
        return -1;

    epoch_sibs = calloc(state->depth_e, state->node_bytes);
    if (epoch_sibs == NULL)
        goto out;
    if (voleith_rs_epoch_bit_path(state, pub->epoch, epoch_sibs) != 0)
        goto out;

    local = *path;
    local.epoch = pub->epoch;
    local.epoch_sk = sk_t;
    local.epoch_siblings = epoch_sibs;
    local.epoch_salt = state->leaf_salt_bytes > 0 ? state->leaf_salt : NULL;

    rc = voleith_rs_bit_sign(sig_out, cfg, params, NULL, attrs, &local, id,
                             rand, pub, m, m_len, opts, seed);

out:
    voleith_secure_zero(sk_t, sizeof(sk_t));
    /* The copy of the path holds the signer's leaf index. */
    voleith_secure_zero(&local, sizeof(local));
    if (epoch_sibs != NULL) {
        voleith_secure_zero(epoch_sibs, state->depth_e * state->node_bytes);
        free(epoch_sibs);
    }
    return rc;
}
