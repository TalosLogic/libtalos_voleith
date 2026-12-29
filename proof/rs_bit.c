/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_bit.c - composable base-GF(2) (FIPS 202) ring-signature superset
 * (data layer) implementation (V1/V2/V3/V4).  See rs_bit.h.
 */

#include "rs_bit.h"

#include "../circuits/merkle_bit_vt_helpers.h"
#include "../circuits/node_hash_bit_vt.h"
#include "../circuits/rs_bit_circuit.h"
#include "../circuits/rs_opener_dem_shake_bit.h"
#include "../core/ct_mask.h"
#include "../core/hash.h"
#include "../core/stack_scrub.h"
#include "../core/util.h"
#include "rs_opener_shake.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MAXW VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES

/* ================================================================
 * Module bitmap + validation.
 * ================================================================ */

uint8_t
voleith_rs_bit_module_bitmap(const voleith_rs_bit_config_t *cfg)
{
    uint8_t m = 0;
    if (cfg == NULL)
        return 0;
    if (cfg->membership.depth_r > 0)
        m |= VOLEITH_RS_BIT_MODULE_REVOCATION;
    if (cfg->scope_bytes > 0)
        m |= VOLEITH_RS_BIT_MODULE_NULLIFIER;
    if (cfg->attr_schema != NULL) {
        for (size_t i = 0; i < cfg->attr_schema->n_fields; i++)
            if (cfg->attr_schema->fields[i].pred !=
                VOLEITH_RS_BIT_ATTR_PRED_NONE) {
                m |= VOLEITH_RS_BIT_MODULE_PREDICATE;
                break;
            }
    }
    if (cfg->enable_commitment)
        m |= VOLEITH_RS_BIT_MODULE_COMMITMENT;
    if (cfg->depth_s > 0)
        m |= VOLEITH_RS_BIT_MODULE_SPENT_SET;
    if (cfg->depth_e > 0)
        m |= VOLEITH_RS_BIT_MODULE_EPOCH;
    if (cfg->enable_opener)
        m |= VOLEITH_RS_BIT_MODULE_OPENER;
    return m;
}

/* Effective nullifier / leaf-key width and the resolved epoch node hash. */
static size_t
key_bytes(const voleith_rs_bit_config_t *cfg)
{
    return cfg->depth_e > 0 ? cfg->epoch_sk_bytes : cfg->membership.sk_bytes;
}

static const voleith_node_hash_bit_vt *
epoch_vt_of(const voleith_rs_bit_config_t *cfg)
{
    return cfg->epoch_hash ? cfg->epoch_hash : cfg->membership.tree_hash;
}

/* Resolved V5 opener params (NULL when disabled or the set is unsupported). */
static const voleith_rs_opener_argus_params_t *
opener_params_of(const voleith_rs_bit_config_t *cfg)
{
    const voleith_rs_opener_argus_params_t *p;
    if (!cfg->enable_opener)
        return NULL;
    p = voleith_rs_opener_argus_params(cfg->opener_set);
    if (p == NULL || p->p == 0u) /* reserved / unfilled set row */
        return NULL;
    return p;
}

/* SHAKE sponge function for the opener DEM at this security level. */
static voleith_keccak_fn_t
opener_fn_of(const voleith_rs_opener_argus_params_t *p)
{
    return p->lambda == 128u ? VOLEITH_KECCAK_SHAKE128
                             : VOLEITH_KECCAK_SHAKE256;
}

static size_t
attr_total_bytes(const voleith_rs_bit_attr_schema_t *s)
{
    size_t t = 0;
    if (s == NULL)
        return 0;
    for (size_t i = 0; i < s->n_fields; i++)
        t += s->fields[i].width_bytes;
    return t;
}

int
voleith_rs_bit_config_validate(const voleith_rs_bit_config_t *cfg)
{
    const voleith_rs_membership_bit_config_t *m;

    if (cfg == NULL)
        return -1;
    m = &cfg->membership;
    if (m->tree_hash == NULL)
        return -1;
    if (m->depth_m == 0 || m->depth_m > VOLEITH_RS_MEMBERSHIP_BIT_MAX_DEPTH)
        return -1;
    if (m->depth_r > VOLEITH_RS_MEMBERSHIP_BIT_MAX_DEPTH)
        return -1;
    /*
     * V6 replaces the static sk with the per-epoch secret sk_t, so
     * membership.sk_bytes must be 0 exactly when the epoch module is on
     * and >= 1 otherwise.
     */
    if (cfg->depth_e > 0) {
        if (m->sk_bytes != 0)
            return -1;
    } else if (m->sk_bytes == 0 ||
               m->sk_bytes > VOLEITH_RS_MEMBERSHIP_BIT_SK_MAX_BYTES) {
        return -1;
    }
    /* The builders multiply each width by eight. */
    if (cfg->scope_bytes > VOLEITH_RS_BIT_FIELD_MAX_BYTES)
        return -1;
    if (m->owf_hash != NULL) {
        if (m->owf_hash->node_bytes != m->tree_hash->node_bytes)
            return -1;
        if (m->owf_hash->cr_bits < m->tree_hash->cr_bits)
            return -1;
    }

    if (cfg->attr_schema != NULL) {
        const voleith_rs_bit_attr_schema_t *s = cfg->attr_schema;
        size_t tot = 0;
        if (s->n_fields == 0 || s->fields == NULL)
            return -1;
        for (size_t i = 0; i < s->n_fields; i++) {
            if (s->fields[i].width_bytes == 0)
                return -1;
            if (s->fields[i].pred > VOLEITH_RS_BIT_ATTR_PRED_RANGE)
                return -1;
            /* Tested before the addition, so that the sum cannot wrap. */
            if (s->fields[i].width_bytes >
                VOLEITH_RS_BIT_ATTR_TOTAL_MAX_BYTES - tot)
                return -1;
            tot += s->fields[i].width_bytes;
        }
    }

    if (cfg->depth_s > 0) {
        if (cfg->scope_bytes == 0) /* spending needs a nullifier */
            return -1;
        if (cfg->depth_s > VOLEITH_RS_MEMBERSHIP_BIT_MAX_DEPTH)
            return -1;
    }

    if (cfg->enable_commitment) {
        if (cfg->commit_id_bytes == 0 || cfg->commit_rand_bytes == 0)
            return -1;
        /* The sum is an allocation size and a copy length, and the
         * builders multiply it by eight. */
        if (cfg->commit_id_bytes > VOLEITH_RS_BIT_FIELD_MAX_BYTES ||
            cfg->commit_rand_bytes > VOLEITH_RS_BIT_FIELD_MAX_BYTES)
            return -1;
    }

    if (cfg->depth_e > 0) {
        const voleith_node_hash_bit_vt *eh = epoch_vt_of(cfg);
        if (cfg->depth_e > VOLEITH_RS_BIT_EPOCH_MAX_DEPTH)
            return -1;
        if (cfg->epoch_sk_bytes != 16u && cfg->epoch_sk_bytes != 32u)
            return -1;
        /* The epoch root heads the ring-leaf preimage, so it must be the
         * membership tree node width. */
        if (eh->node_bytes != m->tree_hash->node_bytes)
            return -1;
        /* Strength: the epoch tree must not be the weakest link, as in the
         * GF(2^8) validator.  This stack has no preimage opt-in. */
        if (eh->cr_bits < m->tree_hash->cr_bits)
            return -1;
        if (cfg->leaf_salt_bytes > VOLEITH_RS_BIT_EPOCH_SALT_MAX_BYTES)
            return -1;
    } else {
        /* Epoch fields must be inert when V6 is off (otherwise a set field
         * would be silently dropped from the fingerprint). */
        if (cfg->epoch_sk_bytes != 0 || cfg->epoch_hash != NULL ||
            cfg->leaf_salt_bytes != 0)
            return -1;
    }

    if (cfg->enable_opener) {
        const voleith_rs_opener_argus_params_t *p = opener_params_of(cfg);
        size_t pk_need;
        if (p == NULL) /* unsupported / reserved opener set */
            return -1;
        if (p->lambda != 128u && p->lambda != 256u)
            return -1;
        pk_need = (size_t)(p->n0 - 1u) * p->block_bytes;
        if (cfg->opener_pk_bytes != pk_need)
            return -1;
        if (pk_need > 0 && cfg->opener_pk == NULL)
            return -1;
        /* The opener id is a leaf field of width key_bytes (fed from the `id`
         * param).  When V4 is also on the same id param serves both, so the
         * widths must agree. */
        if (cfg->enable_commitment && cfg->commit_id_bytes != p->key_bytes)
            return -1;
        /* Opener + epoch co-composition is a follow-on. */
        if (cfg->depth_e > 0)
            return -1;
    } else {
        /* Opener fields inert when V5 is off. */
        if (cfg->opener_pk != NULL || cfg->opener_pk_bytes != 0)
            return -1;
    }

    return 0;
}

/* ================================================================
 * Fingerprint.
 * ================================================================ */

int
voleith_rs_bit_config_fingerprint(
    const voleith_rs_bit_config_t *cfg,
    uint8_t out[VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES])
{
    voleith_hash_ctx_t ctx;
    static const uint8_t domain_tag[] =
        VOLEITH_RS_BIT_CONFIG_FINGERPRINT_DOMAIN_TAG;
    uint8_t bitmap;
    int rc = 0;

    if (cfg == NULL || out == NULL)
        return -1;
    if (cfg->membership.tree_hash == NULL)
        return -1;

    bitmap = voleith_rs_bit_module_bitmap(cfg);

    voleith_shake256_init(&ctx);
    /* domain_tag literal is exactly 16 bytes incl. the explicit NUL. */
    rc |= voleith_shake256_absorb(&ctx, domain_tag,
                                  VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES);
    voleith_rs_membership_bit_absorb_canonical(&ctx, &cfg->membership);
    rc |= voleith_shake256_absorb(&ctx, &bitmap, 1);

    if (cfg->scope_bytes > 0) {
        rc |= voleith_shake256_absorb_u64_le(&ctx, (uint64_t)cfg->scope_bytes);
        rc |= voleith_shake256_absorb_u64_le(&ctx, (uint64_t)cfg->depth_s);
    }
    if (cfg->enable_commitment) {
        rc |= voleith_shake256_absorb_u64_le(&ctx,
                                             (uint64_t)cfg->commit_id_bytes);
        rc |= voleith_shake256_absorb_u64_le(&ctx,
                                             (uint64_t)cfg->commit_rand_bytes);
    }
    if (cfg->attr_schema != NULL) {
        const voleith_rs_bit_attr_schema_t *s = cfg->attr_schema;
        rc |= voleith_shake256_absorb_u64_le(&ctx, (uint64_t)s->n_fields);
        for (size_t i = 0; i < s->n_fields; i++) {
            uint8_t pred = (uint8_t)s->fields[i].pred;
            rc |= voleith_shake256_absorb_u64_le(
                &ctx, (uint64_t)s->fields[i].width_bytes);
            rc |= voleith_shake256_absorb(&ctx, &pred, 1);
        }
    }
    if (cfg->depth_e > 0) {
        const voleith_node_hash_bit_vt *eh = epoch_vt_of(cfg);
        const char *name = eh->name ? eh->name : "";
        size_t name_len = strlen(name);
        rc |= voleith_shake256_absorb_u64_le(&ctx, (uint64_t)cfg->depth_e);
        rc |=
            voleith_shake256_absorb_u64_le(&ctx, (uint64_t)cfg->epoch_sk_bytes);
        rc |= voleith_shake256_absorb_u64_le(&ctx,
                                             (uint64_t)cfg->leaf_salt_bytes);
        rc |= voleith_shake256_absorb_u64_le(&ctx, (uint64_t)name_len);
        rc |= voleith_shake256_absorb(&ctx, (const uint8_t *)name, name_len);
    }
    if (cfg->enable_opener) {
        /* Absorbed last (highest module bit); binds the set + the public M. */
        rc |= voleith_shake256_absorb_u64_le(&ctx, (uint64_t)cfg->opener_set);
        rc |= voleith_shake256_absorb_u64_le(&ctx,
                                             (uint64_t)cfg->opener_pk_bytes);
        if (cfg->opener_pk_bytes > 0)
            rc |= voleith_shake256_absorb(&ctx, cfg->opener_pk,
                                          cfg->opener_pk_bytes);
    }

    if (rc != 0) {
        voleith_hash_ctx_clear(&ctx);
        return -1;
    }
    voleith_shake256_squeeze(&ctx, out,
                             VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES);
    voleith_hash_ctx_clear(&ctx);
    return 0;
}

/* ================================================================
 * Witness / instance packing.
 * ================================================================ */

static void
pack_dir_bits(uint8_t *w, size_t off, size_t group_bytes, size_t nbits,
              size_t index)
{
    memset(w + off, 0, group_bytes);
    for (size_t k = 0; k < nbits; k++)
        w[off + (k >> 3)] |= (uint8_t)(((index >> k) & 1u) << (k & 7u));
}

/* Per-level inode inv_in walk from a leaf node value. */
static int
walk_states(const voleith_node_hash_bit_vt *vt, const uint8_t *leaf_node,
            const uint8_t *siblings, size_t index, size_t depth,
            size_t per_level, uint8_t *out)
{
    uint8_t cur[MAXW], nxt[MAXW], lr[2u * MAXW];
    size_t W = vt->node_bytes;
    int rc = -1;

    memcpy(cur, leaf_node, W);
    for (size_t k = 0; k < depth; k++) {
        const uint8_t *sib = siblings + k * W;

        /* `index` is the signer's position, a secret: no branch on its
         * bits and no address chosen by them (core/ct_mask.h). */
        voleith_ct_order_pair(lr, cur, sib, W,
                              (unsigned int)((index >> k) & 1u));
        if (vt->inode_build_witness(lr, lr + W, out + k * per_level) != 0)
            goto done;
        if (vt->inode_hash(lr, lr + W, nxt) != 0)
            goto done;
        memcpy(cur, nxt, W);
    }
    rc = 0;
done:
    /* The nodes on the signer's path say which leaf is the signer's. */
    voleith_secure_zero(cur, sizeof(cur));
    voleith_secure_zero(nxt, sizeof(nxt));
    voleith_secure_zero(lr, sizeof(lr));
    return rc;
}

/* leaf_build_witness over (domain || data). */
static int
leaf_states_prefixed(const voleith_node_hash_bit_vt *vt, uint8_t domain,
                     const uint8_t *data, size_t data_len, uint8_t *out)
{
    uint8_t *buf;
    int rc;

    if (data_len > SIZE_MAX - 1u) /* 1 + data_len would wrap */
        return -1;
    buf = malloc(1u + data_len);
    if (buf == NULL)
        return -1;
    buf[0] = domain;
    memcpy(buf + 1u, data, data_len);
    rc = vt->leaf_build_witness(buf, 1u + data_len, out);
    voleith_secure_zero(buf, 1u + data_len);
    free(buf);
    return rc;
}

/* leaf_hash over (domain || data). */
static int
leaf_hash_prefixed(const voleith_node_hash_bit_vt *vt, uint8_t domain,
                   const uint8_t *data, size_t data_len, uint8_t *out)
{
    uint8_t *buf;
    int rc;

    if (data_len > SIZE_MAX - 1u) /* 1 + data_len would wrap */
        return -1;
    buf = malloc(1u + data_len);
    if (buf == NULL)
        return -1;
    buf[0] = domain;
    memcpy(buf + 1u, data, data_len);
    rc = vt->leaf_hash(buf, 1u + data_len, out);
    voleith_secure_zero(buf, 1u + data_len);
    free(buf);
    return rc;
}

/*
 * V6 epoch walk (out of circuit): leaf_hash(sk_t) then a public-direction
 * (bits of `epoch`) inode walk over `siblings` up to the epoch root.
 * Emits the leaf committed states to leaf_invin_out and the per-level inode
 * states to path_invin_out, and writes the reconstructed root to root_out.
 */
static int
epoch_walk(const voleith_node_hash_bit_vt *vt, const uint8_t *sk_t,
           size_t sk_bytes, const uint8_t *siblings, uint64_t epoch,
           size_t depth, size_t per_level, uint8_t *leaf_invin_out,
           uint8_t *path_invin_out, uint8_t *root_out)
{
    uint8_t cur[MAXW], nxt[MAXW];
    size_t W = vt->node_bytes;
    int rc = -1;

    if (vt->leaf_build_witness(sk_t, sk_bytes, leaf_invin_out) != 0)
        goto done;
    if (vt->leaf_hash(sk_t, sk_bytes, cur) != 0)
        goto done;
    for (size_t k = 0; k < depth; k++) {
        const uint8_t *sib = siblings + k * W;
        /* The epoch index is public (it is in the instance): a plain
         * select, unlike walk_states. */
        uint8_t dir = (uint8_t)((epoch >> k) & 1u);
        const uint8_t *L = dir ? sib : cur;
        const uint8_t *R = dir ? cur : sib;
        if (vt->inode_build_witness(L, R, path_invin_out + k * per_level) != 0)
            goto done;
        if (vt->inode_hash(L, R, nxt) != 0)
            goto done;
        memcpy(cur, nxt, W);
    }
    memcpy(root_out, cur, W);
    rc = 0;
done:
    /* The epoch tree is the signer's own.  Its nodes hold no key, but they
     * identify the signer (rs_epoch_gf8.h, at public_nodes): wiped. */
    voleith_secure_zero(cur, sizeof(cur));
    voleith_secure_zero(nxt, sizeof(nxt));
    return rc;
}

/* Pack one IMT non-membership branch's committed states. */
static int
pack_imt_branch(const voleith_node_hash_bit_vt *vt, const uint8_t *low_value,
                const uint8_t *low_next, const uint8_t *next_index,
                size_t value_bytes, size_t index_bytes, size_t adj_leaf_index,
                const uint8_t *siblings, size_t depth, size_t per_level,
                uint8_t *leaf_invin_out, uint8_t *path_invin_out)
{
    uint8_t pre[2u * MAXW + VOLEITH_RSV1_BIT_REV_INDEX_BYTES];
    uint8_t rec_leaf[MAXW];
    size_t pre_len = 2u * value_bytes + index_bytes;
    int rc = -1;

    memcpy(pre, low_value, value_bytes);
    memcpy(pre + value_bytes, low_next, value_bytes);
    memcpy(pre + 2u * value_bytes, next_index, index_bytes);

    if (vt->leaf_build_witness(pre, pre_len, leaf_invin_out) == 0 &&
        vt->leaf_hash(pre, pre_len, rec_leaf) == 0)
        rc = walk_states(vt, rec_leaf, siblings, adj_leaf_index, depth,
                         per_level, path_invin_out);
    /* Which record of the set neighbours the signer's value is a secret of
     * the signer. */
    voleith_secure_zero(pre, sizeof(pre));
    voleith_secure_zero(rec_leaf, sizeof(rec_leaf));
    return rc;
}

VOLEITH_SECRET_BODY static int
voleith_rs_bit_pack_witness_body(const voleith_rs_bit_config_t *cfg,
                                 const voleith_rs_bit_layout_t *layout,
                                 const uint8_t *sk, const uint8_t *attrs,
                                 const voleith_rs_bit_path_t *path,
                                 const uint8_t *id, const uint8_t *rand,
                                 uint8_t *witness_out)
{
    voleith_builder_enter();
    const voleith_node_hash_bit_vt *tree_vt, *owf_vt, *ep_vt = NULL;
    const voleith_rs_membership_bit_layout_t *ml;
    const voleith_rs_opener_argus_params_t *op;
    size_t W, attr_total, lead_bytes, salt_bytes = 0, pre_len = 0;
    size_t id_bytes = 0;
    const uint8_t *key_ptr;
    size_t key_len;
    uint8_t leaf_node[MAXW];
    uint8_t epoch_root[MAXW];
    uint8_t *owf_pre = NULL;
    int epoch_on, opener_on, st;
    int rc = -1;

    if (cfg == NULL || layout == NULL || path == NULL ||
        path->membership.siblings == NULL || witness_out == NULL)
        return -1;
    if (voleith_rs_bit_config_validate(cfg) != 0)
        return -1;

    tree_vt = cfg->membership.tree_hash;
    owf_vt = cfg->membership.owf_hash ? cfg->membership.owf_hash : tree_vt;
    W = tree_vt->node_bytes;
    ml = &layout->membership;
    attr_total = attr_total_bytes(cfg->attr_schema);
    epoch_on = cfg->depth_e > 0;
    if (epoch_on) {
        ep_vt = epoch_vt_of(cfg);
        salt_bytes = cfg->leaf_salt_bytes;
        key_ptr = path->epoch_sk;
        key_len = cfg->epoch_sk_bytes;
        lead_bytes = W; /* epoch_root heads the ring-leaf preimage */
        if (path->epoch_sk == NULL || path->epoch_siblings == NULL)
            return -1;
        if (salt_bytes > 0 && path->epoch_salt == NULL)
            return -1;
    } else {
        if (sk == NULL)
            return -1;
        key_ptr = sk;
        key_len = cfg->membership.sk_bytes;
        lead_bytes = cfg->membership.sk_bytes;
    }

    op = opener_params_of(cfg);
    opener_on = op != NULL;
    if (opener_on) {
        id_bytes = op->key_bytes;
        if (id == NULL || path->opener_support == NULL)
            return -1;
    }

    if (attr_total > 0 && attrs == NULL)
        return -1;
    if (cfg->enable_commitment && (id == NULL || rand == NULL))
        return -1;
    if (cfg->scope_bytes > 0 && path->scope == NULL)
        return -1;
    /* The revocation and spent-set records, tested here with the other
     * arguments so that no refusal follows a copy into witness_out. */
    if (cfg->membership.depth_r > 0 &&
        (path->membership.rev_siblings == NULL ||
         path->membership.rev_low_value == NULL ||
         path->membership.rev_low_next == NULL ||
         path->membership.rev_next_index == NULL))
        return -1;
    if (cfg->depth_s > 0 &&
        (path->spent_siblings == NULL || path->spent_low_value == NULL ||
         path->spent_low_next == NULL || path->spent_next_index == NULL))
        return -1;
    /*
     * An index outside its tree is refused, as in the other three packers:
     * its high bits would be dropped and the witness would be the one of
     * another leaf.  The four indexes are tested here, before anything
     * secret is copied into witness_out.
     */
    if (ml->depth_m < sizeof(size_t) * 8 &&
        path->membership.leaf_index >= ((size_t)1u << ml->depth_m))
        return -1;
    if (ml->depth_r > 0 && ml->depth_r < sizeof(size_t) * 8 &&
        path->membership.rev_adj_leaf_index >= ((size_t)1u << ml->depth_r))
        return -1;
    if (cfg->depth_s > 0 && cfg->depth_s < sizeof(size_t) * 8 &&
        path->spent_adj_leaf_index >= ((size_t)1u << cfg->depth_s))
        return -1;
    if (epoch_on && cfg->depth_e < 64u &&
        path->epoch >= ((uint64_t)1u << cfg->depth_e))
        return -1;

    /* 1. sk, attrs, idrand, siblings (byte memcpy). */
    if (ml->sk_bytes > 0)
        memcpy(witness_out + ml->sk_off, sk, ml->sk_bytes);
    if (attr_total > 0)
        memcpy(witness_out + layout->attr_off, attrs, attr_total);
    if (cfg->enable_commitment) {
        memcpy(witness_out + layout->commit_id_off, id, cfg->commit_id_bytes);
        memcpy(witness_out + layout->commit_rand_off, rand,
               cfg->commit_rand_bytes);
    }
    memcpy(witness_out + ml->siblings_off, path->membership.siblings,
           ml->siblings_bytes);
    pack_dir_bits(witness_out, ml->dirs_off, ml->dirs_bytes, ml->dirs_bits,
                  path->membership.leaf_index);

    /* 1b. [V6] epoch external witness + epoch walk -> epoch_root. */
    if (epoch_on) {
        memcpy(witness_out + layout->epoch_sk_off, path->epoch_sk,
               cfg->epoch_sk_bytes);
        memcpy(witness_out + layout->epoch_siblings_off, path->epoch_siblings,
               layout->epoch_siblings_bytes);
        if (salt_bytes > 0)
            memcpy(witness_out + layout->epoch_salt_off, path->epoch_salt,
                   salt_bytes);
        if (epoch_walk(ep_vt, path->epoch_sk, cfg->epoch_sk_bytes,
                       path->epoch_siblings, path->epoch, cfg->depth_e,
                       layout->epoch_path_invin_per_level,
                       witness_out + layout->epoch_leaf_invin_off,
                       witness_out + layout->epoch_path_invin_off,
                       epoch_root) != 0)
            goto done;
    }

    /* 2. owf leaf states + membership path states.  The ring-leaf preimage
     * is head || attrs [|| id (V5)] [|| salt (V6)], head = sk (V1) or
     * epoch_root (V6). */
    pre_len = lead_bytes + attr_total + id_bytes + salt_bytes;
    owf_pre = malloc(pre_len ? pre_len : 1);
    if (owf_pre == NULL)
        goto done;
    if (epoch_on)
        memcpy(owf_pre, epoch_root, W);
    else if (ml->sk_bytes > 0)
        memcpy(owf_pre, sk, ml->sk_bytes);
    if (attr_total > 0)
        memcpy(owf_pre + lead_bytes, attrs, attr_total);
    if (id_bytes > 0)
        memcpy(owf_pre + lead_bytes + attr_total, id, id_bytes);
    if (salt_bytes > 0)
        memcpy(owf_pre + lead_bytes + attr_total + id_bytes, path->epoch_salt,
               salt_bytes);
    if (owf_vt->leaf_build_witness(owf_pre, pre_len,
                                   witness_out + ml->owf_invin_off) != 0)
        goto done;
    if (owf_vt->leaf_hash(owf_pre, pre_len, leaf_node) != 0)
        goto done;
    if (walk_states(tree_vt, leaf_node, path->membership.siblings,
                    path->membership.leaf_index, ml->depth_m,
                    ml->path_invin_per_level,
                    witness_out + ml->path_invin_off) != 0)
        goto done;

    /* 3. [V4] commitment states. */
    if (cfg->enable_commitment) {
        uint8_t *idr = malloc(cfg->commit_id_bytes + cfg->commit_rand_bytes);
        if (idr == NULL)
            goto done;
        memcpy(idr, id, cfg->commit_id_bytes);
        memcpy(idr + cfg->commit_id_bytes, rand, cfg->commit_rand_bytes);
        st = leaf_states_prefixed(tree_vt, VOLEITH_RS_BIT_COMMIT_DOMAIN, idr,
                                  cfg->commit_id_bytes + cfg->commit_rand_bytes,
                                  witness_out + layout->commit_invin_off);
        voleith_secure_zero(idr, cfg->commit_id_bytes + cfg->commit_rand_bytes);
        free(idr);
        if (st != 0)
            goto done;
    }

    /* 4. [V2] nullifier states over (0x02 || key || scope); key = sk or
     * the epoch secret sk_t (V6). */
    if (cfg->scope_bytes > 0) {
        uint8_t *np = malloc(key_len + cfg->scope_bytes);
        if (np == NULL)
            goto done;
        memcpy(np, key_ptr, key_len);
        memcpy(np + key_len, path->scope, cfg->scope_bytes);
        st = leaf_states_prefixed(tree_vt, VOLEITH_RS_BIT_NULLIFIER_DOMAIN, np,
                                  key_len + cfg->scope_bytes,
                                  witness_out + layout->nullifier_invin_off);
        voleith_secure_zero(np, key_len + cfg->scope_bytes);
        free(np);
        if (st != 0)
            goto done;
    }

    /* 5. [revocation] external record + states. */
    if (cfg->membership.depth_r > 0) {
        memcpy(witness_out + ml->rev_low_value_off,
               path->membership.rev_low_value, W);
        memcpy(witness_out + ml->rev_low_next_off,
               path->membership.rev_low_next, W);
        memcpy(witness_out + ml->rev_next_index_off,
               path->membership.rev_next_index, ml->rev_index_bytes);
        memcpy(witness_out + ml->rev_siblings_off,
               path->membership.rev_siblings, ml->rev_siblings_bytes);
        pack_dir_bits(witness_out, ml->rev_dirs_off, ml->rev_dirs_bytes,
                      ml->rev_dirs_bits, path->membership.rev_adj_leaf_index);
        if (pack_imt_branch(
                tree_vt, path->membership.rev_low_value,
                path->membership.rev_low_next, path->membership.rev_next_index,
                W, ml->rev_index_bytes, path->membership.rev_adj_leaf_index,
                path->membership.rev_siblings, ml->depth_r,
                ml->rev_path_invin_per_level,
                witness_out + ml->rev_leaf_invin_off,
                witness_out + ml->rev_path_invin_off) != 0)
            goto done;
    }

    /* 6. [V2 spent-set] external record + states. */
    if (cfg->depth_s > 0) {
        memcpy(witness_out + layout->spent_low_value_off, path->spent_low_value,
               W);
        memcpy(witness_out + layout->spent_low_next_off, path->spent_low_next,
               W);
        memcpy(witness_out + layout->spent_next_index_off,
               path->spent_next_index, VOLEITH_RSV1_BIT_REV_INDEX_BYTES);
        memcpy(witness_out + layout->spent_siblings_off, path->spent_siblings,
               layout->spent_siblings_bytes);
        pack_dir_bits(witness_out, layout->spent_dirs_off,
                      layout->spent_dirs_bytes, layout->spent_dirs_bits,
                      path->spent_adj_leaf_index);
        if (pack_imt_branch(tree_vt, path->spent_low_value,
                            path->spent_low_next, path->spent_next_index, W,
                            VOLEITH_RSV1_BIT_REV_INDEX_BYTES,
                            path->spent_adj_leaf_index, path->spent_siblings,
                            layout->depth_s, layout->spent_path_invin_per_level,
                            witness_out + layout->spent_leaf_invin_off,
                            witness_out + layout->spent_path_invin_off) != 0)
            goto done;
    }

    /* 7. [V5 opener] support bits (MSB-first per index) + id + DEM states.
     * The support is the secret error: each bit is merged in, not branched
     * on. */
    if (opener_on) {
        uint8_t dem_ds_iv[VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES];
        uint8_t *sup = witness_out + layout->opener_support_off;
        for (uint32_t k = 0; k < op->t; k++)
            for (uint32_t b = 0; b < op->idx_bits; b++) {
                size_t pos = (size_t)k * op->idx_bits + b;
                unsigned int bit =
                    (path->opener_support[k] >> (op->idx_bits - 1u - b)) & 1u;
                unsigned int sh = (unsigned int)(pos & 7u);

                sup[pos >> 3] =
                    (uint8_t)((sup[pos >> 3] & ~(1u << sh)) | (bit << sh));
            }
        /* With V4 on this is the commitment's id slot, written above with
         * the same bytes: one id witness for both. */
        memcpy(witness_out + layout->opener_id_off, id, id_bytes);
        voleith_rs_opener_shake_ds_iv(op, dem_ds_iv);
        if (voleith_rs_opener_dem_shake_bit_build_states(
                opener_fn_of(op), dem_ds_iv,
                VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES, path->opener_support,
                op->t, op->idx_bits, op->msg_bytes, op->key_bytes,
                witness_out + layout->opener_dem_invin_off) != 0)
            goto done;
    }

    rc = 0;

done:
    voleith_secure_zero(leaf_node, sizeof(leaf_node));
    voleith_secure_zero(epoch_root, sizeof(epoch_root));
    if (owf_pre != NULL) /* sk or epoch root, attributes, id, salt */
        voleith_secure_zero(owf_pre, pre_len);
    free(owf_pre);
    return rc;
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
int
voleith_rs_bit_pack_witness(const voleith_rs_bit_config_t *cfg,
                            const voleith_rs_bit_layout_t *layout,
                            const uint8_t *sk, const uint8_t *attrs,
                            const voleith_rs_bit_path_t *path,
                            const uint8_t *id, const uint8_t *rand,
                            uint8_t *witness_out)
{
    int rc;

    rc = voleith_rs_bit_pack_witness_body(cfg, layout, sk, attrs, path, id,
                                          rand, witness_out);
    voleith_builder_leave();
    return rc;
}

int
voleith_rs_bit_pack_instance(const voleith_rs_bit_config_t *cfg,
                             const voleith_rs_bit_layout_t *layout,
                             const voleith_rs_bit_public_t *pub,
                             uint8_t *instance_out)
{
    const voleith_rs_membership_bit_layout_t *ml;
    size_t W;

    if (cfg == NULL || layout == NULL || pub == NULL || instance_out == NULL)
        return -1;
    ml = &layout->membership;
    W = ml->node_bytes;

    if (pub->membership_root == NULL)
        return -1;
    memcpy(instance_out + ml->inst_root_off, pub->membership_root, W);

    if (cfg->enable_commitment) {
        if (pub->commitment == NULL)
            return -1;
        memcpy(instance_out + layout->inst_commit_off, pub->commitment, W);
    }
    if (cfg->scope_bytes > 0) {
        if (pub->scope == NULL || pub->nullifier == NULL)
            return -1;
        memcpy(instance_out + layout->inst_scope_off, pub->scope,
               cfg->scope_bytes);
        memcpy(instance_out + layout->inst_t_off, pub->nullifier, W);
    }
    if (layout->inst_bounds_bytes > 0) {
        if (pub->bounds == NULL)
            return -1;
        memcpy(instance_out + layout->inst_bounds_off, pub->bounds,
               layout->inst_bounds_bytes);
    }
    if (cfg->membership.depth_r > 0) {
        if (pub->revocation_root == NULL)
            return -1;
        memcpy(instance_out + ml->inst_rev_root_off, pub->revocation_root, W);
    }
    if (cfg->depth_s > 0) {
        if (pub->spent_root == NULL)
            return -1;
        memcpy(instance_out + layout->inst_spent_root_off, pub->spent_root, W);
    }
    if (cfg->depth_e > 0) {
        if (pub->epoch >= ((uint64_t)1u << cfg->depth_e))
            return -1;
        pack_dir_bits(instance_out, layout->inst_epoch_dirs_off,
                      layout->inst_epoch_dirs_bytes,
                      layout->inst_epoch_dirs_bits, (size_t)pub->epoch);
    }
    if (layout->opener_enabled) {
        /* Syndrome bits: the low p bits of opener_s (block_bytes), byte-padded.
         * Ciphertext: key_bytes of opener_tag_ct. */
        size_t j;
        if (pub->opener_s == NULL || pub->opener_tag_ct == NULL)
            return -1;
        /* opener_s is ceil(p / 8) bytes and its bits above p are padding.
         * They are not circuit inputs, but the whole of opener_s goes into
         * the Fiat-Shamir seed, so a set pad bit would give a second
         * encoding of one syndrome that signs and verifies.  The canonical
         * packing has them zero (the opener's own verify refuses anything
         * else, as does the GF(2^8) verifier): refuse it here, for sign and
         * for verify. */
        for (j = layout->inst_opener_s_bits;
             j < ((layout->inst_opener_s_bits + 7u) / 8u) * 8u; j++)
            if ((pub->opener_s[j >> 3] >> (j & 7u)) & 1u)
                return -1;
        for (j = 0; j < layout->inst_opener_s_bits; j++) {
            unsigned int bit = (pub->opener_s[j >> 3] >> (j & 7u)) & 1u;
            size_t pos = layout->inst_opener_s_off * 8u + j;
            if (bit)
                instance_out[pos >> 3] |= (uint8_t)(1u << (pos & 7u));
            else
                instance_out[pos >> 3] &= (uint8_t) ~(1u << (pos & 7u));
        }
        memcpy(instance_out + layout->inst_opener_ct_off, pub->opener_tag_ct,
               layout->inst_opener_ct_bytes);
    }
    return 0;
}

/* ================================================================
 * Ring build + nullifier / commitment helpers.
 * ================================================================ */

int
voleith_rs_bit_ring_build(const voleith_rs_bit_config_t *cfg,
                          const uint8_t *sks, const uint8_t *attrs_or_null,
                          size_t n_members, uint8_t *root_out,
                          voleith_rs_bit_path_t *paths_out,
                          uint8_t *siblings_storage)
{
    const voleith_node_hash_bit_vt *tree_vt, *owf_vt;
    size_t W, depth_m, capacity, attr_total, pre_len;
    uint8_t *leaf_nodes = NULL;
    uint8_t *pre = NULL;
    int rc = -1;

    if (cfg == NULL || sks == NULL || root_out == NULL || paths_out == NULL ||
        siblings_storage == NULL)
        return -1;
    if (voleith_rs_bit_config_validate(cfg) != 0)
        return -1;
    if (n_members == 0)
        return -1;

    tree_vt = cfg->membership.tree_hash;
    owf_vt = cfg->membership.owf_hash ? cfg->membership.owf_hash : tree_vt;
    W = tree_vt->node_bytes;
    depth_m = cfg->membership.depth_m;
    attr_total = attr_total_bytes(cfg->attr_schema);
    if (attr_total > 0 && attrs_or_null == NULL)
        return -1;

    if (depth_m >= sizeof(size_t) * 8u) {
        capacity = (size_t)-1;
    } else {
        capacity = (size_t)1u << depth_m;
        if (n_members > capacity)
            return -1;
    }

    pre_len = cfg->membership.sk_bytes + attr_total;
    leaf_nodes = calloc(capacity, W);
    pre = malloc(pre_len);
    if (leaf_nodes == NULL || pre == NULL)
        goto out;

    for (size_t i = 0; i < n_members; i++) {
        memcpy(pre, sks + i * cfg->membership.sk_bytes,
               cfg->membership.sk_bytes);
        if (attr_total > 0)
            memcpy(pre + cfg->membership.sk_bytes,
                   attrs_or_null + i * attr_total, attr_total);
        if (owf_vt->leaf_hash(pre, pre_len, leaf_nodes + i * W) != 0)
            goto out;
    }

    if (voleith_merkle_bit_vt_build(tree_vt, leaf_nodes, capacity, root_out) !=
        0)
        goto out;

    for (size_t i = 0; i < n_members; i++) {
        uint8_t *sib = siblings_storage + i * depth_m * W;
        if (voleith_merkle_bit_vt_compute_path(tree_vt, leaf_nodes, capacity, i,
                                               sib) != 0)
            goto out;
        memset(&paths_out[i], 0, sizeof(paths_out[i]));
        paths_out[i].membership.leaf_index = i;
        paths_out[i].membership.siblings = sib;
    }
    rc = 0;

out:
    if (leaf_nodes != NULL)
        voleith_secure_zero(leaf_nodes, capacity * W);
    free(leaf_nodes);
    if (pre != NULL)
        voleith_secure_zero(pre, pre_len);
    free(pre);
    return rc;
}

int
voleith_rs_bit_ring_build_opener(const voleith_rs_bit_config_t *cfg,
                                 const uint8_t *sks,
                                 const uint8_t *attrs_or_null,
                                 const uint8_t *ids, size_t n_members,
                                 uint8_t *root_out,
                                 voleith_rs_bit_path_t *paths_out,
                                 uint8_t *siblings_storage)
{
    const voleith_node_hash_bit_vt *tree_vt, *owf_vt;
    const voleith_rs_opener_argus_params_t *op;
    size_t W, depth_m, capacity, attr_total, id_bytes, sk_bytes, pre_len;
    uint8_t *leaf_nodes = NULL;
    uint8_t *pre = NULL;
    int rc = -1;

    if (cfg == NULL || sks == NULL || ids == NULL || root_out == NULL ||
        paths_out == NULL || siblings_storage == NULL)
        return -1;
    if (voleith_rs_bit_config_validate(cfg) != 0)
        return -1;
    op = opener_params_of(cfg);
    if (op == NULL || cfg->depth_e > 0) /* opener-on, non-epoch only */
        return -1;
    if (n_members == 0)
        return -1;

    tree_vt = cfg->membership.tree_hash;
    owf_vt = cfg->membership.owf_hash ? cfg->membership.owf_hash : tree_vt;
    W = tree_vt->node_bytes;
    depth_m = cfg->membership.depth_m;
    sk_bytes = cfg->membership.sk_bytes;
    attr_total = attr_total_bytes(cfg->attr_schema);
    id_bytes = op->key_bytes;
    if (attr_total > 0 && attrs_or_null == NULL)
        return -1;

    if (depth_m >= sizeof(size_t) * 8u) {
        capacity = (size_t)-1;
    } else {
        capacity = (size_t)1u << depth_m;
        if (n_members > capacity)
            return -1;
    }

    pre_len = sk_bytes + attr_total + id_bytes;
    leaf_nodes = calloc(capacity, W);
    pre = malloc(pre_len);
    if (leaf_nodes == NULL || pre == NULL)
        goto out;

    for (size_t i = 0; i < n_members; i++) {
        memcpy(pre, sks + i * sk_bytes, sk_bytes);
        if (attr_total > 0)
            memcpy(pre + sk_bytes, attrs_or_null + i * attr_total, attr_total);
        memcpy(pre + sk_bytes + attr_total, ids + i * id_bytes, id_bytes);
        if (owf_vt->leaf_hash(pre, pre_len, leaf_nodes + i * W) != 0)
            goto out;
    }

    if (voleith_merkle_bit_vt_build(tree_vt, leaf_nodes, capacity, root_out) !=
        0)
        goto out;

    for (size_t i = 0; i < n_members; i++) {
        uint8_t *sib = siblings_storage + i * depth_m * W;
        if (voleith_merkle_bit_vt_compute_path(tree_vt, leaf_nodes, capacity, i,
                                               sib) != 0)
            goto out;
        memset(&paths_out[i], 0, sizeof(paths_out[i]));
        paths_out[i].membership.leaf_index = i;
        paths_out[i].membership.siblings = sib;
    }
    rc = 0;

out:
    if (leaf_nodes != NULL)
        voleith_secure_zero(leaf_nodes, capacity * W);
    free(leaf_nodes);
    if (pre != NULL)
        voleith_secure_zero(pre, pre_len);
    free(pre);
    return rc;
}

int
voleith_rs_bit_ring_build_epoch(const voleith_rs_bit_config_t *cfg,
                                const uint8_t *epoch_roots,
                                const uint8_t *attrs_or_null,
                                const uint8_t *salts_or_null, size_t n_members,
                                uint8_t *root_out,
                                voleith_rs_bit_path_t *paths_out,
                                uint8_t *siblings_storage)
{
    const voleith_node_hash_bit_vt *tree_vt, *owf_vt;
    size_t W, depth_m, capacity, attr_total, salt_bytes, pre_len;
    uint8_t *leaf_nodes = NULL;
    uint8_t *pre = NULL;
    int rc = -1;

    if (cfg == NULL || epoch_roots == NULL || root_out == NULL ||
        paths_out == NULL || siblings_storage == NULL)
        return -1;
    if (voleith_rs_bit_config_validate(cfg) != 0)
        return -1;
    if (cfg->depth_e == 0 || n_members == 0)
        return -1;

    tree_vt = cfg->membership.tree_hash;
    owf_vt = cfg->membership.owf_hash ? cfg->membership.owf_hash : tree_vt;
    W = tree_vt->node_bytes;
    depth_m = cfg->membership.depth_m;
    attr_total = attr_total_bytes(cfg->attr_schema);
    salt_bytes = cfg->leaf_salt_bytes;
    if (attr_total > 0 && attrs_or_null == NULL)
        return -1;
    if (salt_bytes > 0 && salts_or_null == NULL)
        return -1;

    if (depth_m >= sizeof(size_t) * 8u) {
        capacity = (size_t)-1;
    } else {
        capacity = (size_t)1u << depth_m;
        if (n_members > capacity)
            return -1;
    }

    pre_len = W + attr_total + salt_bytes;
    leaf_nodes = calloc(capacity, W);
    pre = malloc(pre_len);
    if (leaf_nodes == NULL || pre == NULL)
        goto out;

    for (size_t i = 0; i < n_members; i++) {
        memcpy(pre, epoch_roots + i * W, W);
        if (attr_total > 0)
            memcpy(pre + W, attrs_or_null + i * attr_total, attr_total);
        if (salt_bytes > 0)
            memcpy(pre + W + attr_total, salts_or_null + i * salt_bytes,
                   salt_bytes);
        if (owf_vt->leaf_hash(pre, pre_len, leaf_nodes + i * W) != 0)
            goto out;
    }

    if (voleith_merkle_bit_vt_build(tree_vt, leaf_nodes, capacity, root_out) !=
        0)
        goto out;

    for (size_t i = 0; i < n_members; i++) {
        uint8_t *sib = siblings_storage + i * depth_m * W;
        if (voleith_merkle_bit_vt_compute_path(tree_vt, leaf_nodes, capacity, i,
                                               sib) != 0)
            goto out;
        memset(&paths_out[i], 0, sizeof(paths_out[i]));
        paths_out[i].membership.leaf_index = i;
        paths_out[i].membership.siblings = sib;
    }
    rc = 0;

out:
    if (leaf_nodes != NULL)
        voleith_secure_zero(leaf_nodes, capacity * W);
    free(leaf_nodes);
    if (pre != NULL)
        voleith_secure_zero(pre, pre_len);
    free(pre);
    return rc;
}

VOLEITH_SECRET_BODY static int
voleith_rs_bit_nullifier_body(const voleith_rs_bit_config_t *cfg,
                              const uint8_t *sk, const uint8_t *scope,
                              uint8_t *t_out)
{
    voleith_builder_enter();
    uint8_t *buf;
    int rc;
    size_t kb;
    if (cfg == NULL || sk == NULL || scope == NULL || t_out == NULL)
        return -1;
    /* A valid configuration bounds the two widths summed below; without
     * the nullifier module (scope_bytes 0) there is no nullifier. */
    if (voleith_rs_bit_config_validate(cfg) != 0 || cfg->scope_bytes == 0)
        return -1;
    kb = key_bytes(cfg); /* sk_bytes, or epoch_sk_bytes under V6 */
    buf = malloc(kb + cfg->scope_bytes);
    if (buf == NULL)
        return -1;
    memcpy(buf, sk, kb);
    memcpy(buf + kb, scope, cfg->scope_bytes);
    rc = leaf_hash_prefixed(cfg->membership.tree_hash,
                            VOLEITH_RS_BIT_NULLIFIER_DOMAIN, buf,
                            kb + cfg->scope_bytes, t_out);
    voleith_secure_zero(buf, kb + cfg->scope_bytes);
    free(buf);
    return rc;
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
int
voleith_rs_bit_nullifier(const voleith_rs_bit_config_t *cfg, const uint8_t *sk,
                         const uint8_t *scope, uint8_t *t_out)
{
    int rc;

    rc = voleith_rs_bit_nullifier_body(cfg, sk, scope, t_out);
    voleith_builder_leave();
    return rc;
}

VOLEITH_SECRET_BODY static int
voleith_rs_bit_commitment_body(const voleith_rs_bit_config_t *cfg,
                               const uint8_t *id, const uint8_t *rand,
                               uint8_t *c_out)
{
    voleith_builder_enter();
    uint8_t *buf;
    int rc;
    size_t n;
    if (cfg == NULL || id == NULL || rand == NULL || c_out == NULL)
        return -1;
    /* A valid configuration bounds the two widths summed below; without
     * the commitment module there is no commitment. */
    if (voleith_rs_bit_config_validate(cfg) != 0 || !cfg->enable_commitment)
        return -1;
    n = cfg->commit_id_bytes + cfg->commit_rand_bytes;
    buf = malloc(n);
    if (buf == NULL)
        return -1;
    memcpy(buf, id, cfg->commit_id_bytes);
    memcpy(buf + cfg->commit_id_bytes, rand, cfg->commit_rand_bytes);
    rc = leaf_hash_prefixed(cfg->membership.tree_hash,
                            VOLEITH_RS_BIT_COMMIT_DOMAIN, buf, n, c_out);
    voleith_secure_zero(buf, n);
    free(buf);
    return rc;
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
int
voleith_rs_bit_commitment(const voleith_rs_bit_config_t *cfg, const uint8_t *id,
                          const uint8_t *rand, uint8_t *c_out)
{
    int rc;

    rc = voleith_rs_bit_commitment_body(cfg, id, rand, c_out);
    voleith_builder_leave();
    return rc;
}

/* ================================================================
 * fs_seed, sign, verify.
 * ================================================================ */

const uint8_t voleith_rs_bit_domain_tag[VOLEITH_RS_BIT_DOMAIN_TAG_BYTES] =
    "VOLEitH-RScB1"; /* 13 visible + 3 zero pad */

int
voleith_rs_bit_compute_fs_seed(const voleith_rs_bit_config_t *cfg,
                               const voleith_rs_bit_public_t *pub,
                               const uint8_t *m, size_t m_len,
                               uint8_t out[VOLEITH_RS_BIT_FS_SEED_BYTES])
{
    voleith_hash_ctx_t ctx;
    uint8_t fp[VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES];
    uint8_t m_len_be[8];
    uint8_t version = VOLEITH_RS_BIT_FS_SEED_FMT_VERSION;
    size_t W;
    int rc = 0;

    if (cfg == NULL || pub == NULL || out == NULL ||
        pub->membership_root == NULL)
        return -1;
    if (m == NULL && m_len != 0)
        return -1;
    if (voleith_rs_bit_config_validate(cfg) != 0)
        return -1;
    W = cfg->membership.tree_hash->node_bytes;
    if (voleith_rs_bit_config_fingerprint(cfg, fp) != 0)
        return -1;

    for (size_t i = 0; i < 8; i++)
        m_len_be[i] = (uint8_t)(((uint64_t)m_len >> (56 - 8 * i)) & 0xffu);

    voleith_shake256_init(&ctx);
    rc |= voleith_shake256_absorb(&ctx, &version, 1);
    rc |= voleith_shake256_absorb(&ctx, voleith_rs_bit_domain_tag,
                                  VOLEITH_RS_BIT_DOMAIN_TAG_BYTES);
    rc |= voleith_shake256_absorb(&ctx, fp, sizeof(fp));
    rc |= voleith_shake256_absorb(&ctx, pub->membership_root, W);
    if (cfg->membership.depth_r > 0) {
        if (pub->revocation_root == NULL)
            goto fail;
        rc |= voleith_shake256_absorb(&ctx, pub->revocation_root, W);
    }
    if (cfg->enable_commitment) {
        if (pub->commitment == NULL)
            goto fail;
        rc |= voleith_shake256_absorb(&ctx, pub->commitment, W);
    }
    if (cfg->scope_bytes > 0) {
        if (pub->scope == NULL || pub->nullifier == NULL)
            goto fail;
        rc |= voleith_shake256_absorb_u64_le(&ctx, (uint64_t)cfg->scope_bytes);
        rc |= voleith_shake256_absorb(&ctx, pub->scope, cfg->scope_bytes);
        rc |= voleith_shake256_absorb(&ctx, pub->nullifier, W);
    }
    if (pub->bounds != NULL) {
        /* bounds length is fixed by the schema; absorb raw (the schema is
         * already bound via the cfg fingerprint). */
        size_t bt = 0;
        if (cfg->attr_schema != NULL)
            for (size_t i = 0; i < cfg->attr_schema->n_fields; i++) {
                if (cfg->attr_schema->fields[i].pred ==
                    VOLEITH_RS_BIT_ATTR_PRED_EQ)
                    bt += cfg->attr_schema->fields[i].width_bytes;
                else if (cfg->attr_schema->fields[i].pred ==
                         VOLEITH_RS_BIT_ATTR_PRED_RANGE)
                    bt += 2u * cfg->attr_schema->fields[i].width_bytes;
            }
        rc |= voleith_shake256_absorb(&ctx, pub->bounds, bt);
    }
    if (cfg->depth_s > 0) {
        if (pub->spent_root == NULL)
            goto fail;
        rc |= voleith_shake256_absorb(&ctx, pub->spent_root, W);
    }
    if (cfg->depth_e > 0) {
        rc |= voleith_shake256_absorb_u64_le(&ctx, (uint64_t)cfg->depth_e);
        rc |= voleith_shake256_absorb_u64_le(&ctx, pub->epoch);
    }
    if (cfg->enable_opener) {
        const voleith_rs_opener_argus_params_t *op = opener_params_of(cfg);
        if (op == NULL || pub->opener_s == NULL || pub->opener_tag_ct == NULL)
            goto fail;
        rc |= voleith_shake256_absorb(&ctx, pub->opener_s, op->block_bytes);
        rc |= voleith_shake256_absorb(&ctx, pub->opener_tag_ct, op->key_bytes);
    }
    rc |= voleith_shake256_absorb(&ctx, m_len_be, sizeof(m_len_be));
    if (m_len != 0)
        rc |= voleith_shake256_absorb(&ctx, m, m_len);

    if (rc != 0)
        goto fail;

    voleith_shake256_squeeze(&ctx, out, VOLEITH_RS_BIT_FS_SEED_BYTES);
    voleith_hash_ctx_clear(&ctx);
    voleith_secure_zero(fp, sizeof(fp));
    return 0;

fail:
    voleith_hash_ctx_clear(&ctx);
    voleith_secure_zero(fp, sizeof(fp));
    return -1;
}

void
voleith_rs_bit_sig_free(voleith_rs_bit_sig_t *sig)
{
    if (sig == NULL)
        return;
    if (sig->data != NULL) {
        voleith_secure_zero(sig->data, sig->len);
        free(sig->data);
    }
    sig->data = NULL;
    sig->len = 0;
}

int
voleith_rs_bit_sign(voleith_rs_bit_sig_t *sig_out,
                    const voleith_rs_bit_config_t *cfg,
                    const voleith_params_t *params, const uint8_t *sk,
                    const uint8_t *attrs, const voleith_rs_bit_path_t *path,
                    const uint8_t *id, const uint8_t *rand,
                    const voleith_rs_bit_public_t *pub, const uint8_t *m,
                    size_t m_len, const voleith_threading_opts_t *opts,
                    const uint8_t *seed)
{
    voleith_circuit_t *circuit = NULL;
    voleith_rs_bit_layout_t layout;
    uint8_t *witness = NULL, *instance = NULL;
    uint8_t fs_seed[VOLEITH_RS_BIT_FS_SEED_BYTES];
    voleith_proof_t proof = {NULL, 0};
    int rc = -1;

    if (sig_out == NULL || cfg == NULL || params == NULL || path == NULL ||
        pub == NULL)
        return -1;
    /* V6 carries the secret in path->epoch_sk, so sk may be NULL then. */
    if (cfg->depth_e == 0 && sk == NULL)
        return -1;
    if (m == NULL && m_len != 0)
        return -1;
    sig_out->data = NULL;
    sig_out->len = 0;
    if (voleith_rs_bit_config_validate(cfg) != 0)
        return -1;

    circuit = voleith_circuit_new();
    if (circuit == NULL)
        return -1;
    if (voleith_rs_bit_build_circuit(circuit, cfg, &layout) != 0)
        goto out;

    witness = calloc(layout.witness_bytes ? layout.witness_bytes : 1, 1);
    instance = calloc(layout.instance_bytes ? layout.instance_bytes : 1, 1);
    if (witness == NULL || instance == NULL)
        goto out;

    if (voleith_rs_bit_pack_witness(cfg, &layout, sk, attrs, path, id, rand,
                                    witness) != 0)
        goto out;
    if (voleith_rs_bit_pack_instance(cfg, &layout, pub, instance) != 0)
        goto out;
    if (voleith_rs_bit_compute_fs_seed(cfg, pub, m, m_len, fs_seed) != 0)
        goto out;

    if (voleith_prove(&proof, params, circuit, witness, layout.witness_bytes,
                      instance, layout.instance_bytes, fs_seed, sizeof(fs_seed),
                      opts, seed) != 0)
        goto out;

    sig_out->data = proof.data;
    sig_out->len = proof.len;
    proof.data = NULL;
    proof.len = 0;
    rc = 0;

out:
    if (witness != NULL) {
        voleith_secure_zero(witness, layout.witness_bytes);
        free(witness);
    }
    free(instance);
    voleith_secure_zero(fs_seed, sizeof(fs_seed));
    voleith_proof_free(&proof);
    voleith_circuit_free(circuit);
    return rc;
}

int
voleith_rs_bit_verify(const voleith_rs_bit_sig_t *sig,
                      const voleith_rs_bit_config_t *cfg,
                      const voleith_params_t *params,
                      const voleith_rs_bit_public_t *pub, const uint8_t *m,
                      size_t m_len, const voleith_threading_opts_t *opts)
{
    voleith_circuit_t *circuit = NULL;
    voleith_rs_bit_layout_t layout;
    uint8_t *instance = NULL;
    uint8_t fs_seed[VOLEITH_RS_BIT_FS_SEED_BYTES];
    voleith_proof_t proof_view;
    int rc = -1;

    if (sig == NULL || sig->data == NULL || cfg == NULL || params == NULL ||
        pub == NULL)
        return -1;
    if (m == NULL && m_len != 0)
        return -1;
    if (voleith_rs_bit_config_validate(cfg) != 0)
        return -1;

    circuit = voleith_circuit_new();
    if (circuit == NULL)
        return -1;
    if (voleith_rs_bit_build_circuit(circuit, cfg, &layout) != 0)
        goto out;

    instance = calloc(layout.instance_bytes ? layout.instance_bytes : 1, 1);
    if (instance == NULL)
        goto out;
    if (voleith_rs_bit_pack_instance(cfg, &layout, pub, instance) != 0)
        goto out;
    if (voleith_rs_bit_compute_fs_seed(cfg, pub, m, m_len, fs_seed) != 0)
        goto out;

    proof_view.data = sig->data;
    proof_view.len = sig->len;
    if (voleith_verify(&proof_view, params, circuit, instance,
                       layout.instance_bytes, fs_seed, sizeof(fs_seed),
                       opts) != 0)
        goto out;
    rc = 0;

out:
    free(instance);
    voleith_secure_zero(fs_seed, sizeof(fs_seed));
    voleith_circuit_free(circuit);
    return rc;
}
