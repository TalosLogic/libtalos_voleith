/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_membership_bit.c - base-GF(2) ring-signature membership core
 * (data layer) implementation (ticket N3).  See rs_membership_bit.h.
 */

#include "rs_membership_bit.h"

#include "../core/ct_mask.h"
#include "../core/hash.h"
#include "../core/stack_scrub.h"
#include "../core/util.h"

#include <assert.h>
#include <stdint.h>
#include <string.h>

int
voleith_rs_membership_bit_validate(
    const voleith_rs_membership_bit_config_t *cfg)
{
    if (cfg == NULL)
        return -1;
    if (cfg->tree_hash == NULL)
        return -1;

    if (cfg->depth_m == 0 || cfg->depth_m > VOLEITH_RS_MEMBERSHIP_BIT_MAX_DEPTH)
        return -1;
    if (cfg->depth_r > VOLEITH_RS_MEMBERSHIP_BIT_MAX_DEPTH)
        return -1;

    if (cfg->sk_bytes == 0 ||
        cfg->sk_bytes > VOLEITH_RS_MEMBERSHIP_BIT_SK_MAX_BYTES)
        return -1;

    if (cfg->owf_hash != NULL) {
        if (cfg->owf_hash->node_bytes != cfg->tree_hash->node_bytes)
            return -1;
        if (cfg->owf_hash->cr_bits < cfg->tree_hash->cr_bits)
            return -1;
    }

    return 0;
}

void
voleith_rs_membership_bit_absorb_canonical(
    voleith_hash_ctx_t *ctx, const voleith_rs_membership_bit_config_t *cfg)
{
    const voleith_node_hash_bit_vt *owf_vt;
    const char *owf_name;
    const char *tree_name;
    size_t owf_name_len;
    size_t tree_name_len;
    int rc = 0;

    owf_vt = cfg->owf_hash ? cfg->owf_hash : cfg->tree_hash;
    owf_name = owf_vt->name;
    tree_name = cfg->tree_hash->name;

    owf_name_len = strlen(owf_name);
    rc |= voleith_shake256_absorb_u32_le(ctx, (uint32_t)owf_name_len);
    rc |= voleith_shake256_absorb(ctx, (const uint8_t *)owf_name, owf_name_len);

    tree_name_len = strlen(tree_name);
    rc |= voleith_shake256_absorb_u32_le(ctx, (uint32_t)tree_name_len);
    rc |=
        voleith_shake256_absorb(ctx, (const uint8_t *)tree_name, tree_name_len);

    rc |= voleith_shake256_absorb_u64_le(ctx, (uint64_t)cfg->sk_bytes);
    rc |= voleith_shake256_absorb_u64_le(ctx, (uint64_t)cfg->depth_m);
    rc |= voleith_shake256_absorb_u64_le(ctx, (uint64_t)cfg->depth_r);

    /*
     * A nonzero rc means the caller passed a ctx that had already been
     * squeezed (absorb-after-finalize).  This function is public and
     * void, so the error is asserted rather than returned (mirrors the
     * gf8 core).
     */
    assert(rc == 0 &&
           "voleith_rs_membership_bit_absorb_canonical into squeezed ctx");
    (void)rc;
}

/* Write `nbits` direction bits of `index` (LSB first) into a byte-aligned
 * group at byte offset `off`, zeroing the whole group first. */
static void
pack_dir_bits(uint8_t *witness_out, size_t off, size_t group_bytes,
              size_t nbits, size_t index)
{
    memset(witness_out + off, 0, group_bytes);
    for (size_t k = 0; k < nbits; k++) {
        uint8_t bit = (uint8_t)((index >> k) & 1u);
        witness_out[off + (k >> 3)] |= (uint8_t)(bit << (k & 7u));
    }
}

/*
 * One level of a path walk: the witness of the node hash over `current` and
 * its sibling, and `current` replaced by that hash.  `dir` is a bit of a
 * leaf index, which is the signer's secret (its own position, or that of
 * its neighbour in the revocation set): the pair is ordered under a mask,
 * with no branch on the bit and no address chosen by it (core/ct_mask.h).
 */
static int
walk_level(const voleith_node_hash_bit_vt *vt, uint8_t *current,
           const uint8_t *sib, unsigned int dir, uint8_t *invin)
{
    uint8_t lr[2u * VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES];
    uint8_t next[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES];
    size_t W = vt->node_bytes;
    int rc = -1;

    voleith_ct_order_pair(lr, current, sib, W, dir);
    if (vt->inode_build_witness(lr, lr + W, invin) == 0 &&
        vt->inode_hash(lr, lr + W, next) == 0) {
        memcpy(current, next, W);
        rc = 0;
    }
    voleith_secure_zero(lr, sizeof(lr));
    voleith_secure_zero(next, sizeof(next));
    return rc;
}

VOLEITH_SECRET_BODY static int
voleith_rs_membership_bit_pack_witness_body(
    const voleith_rs_membership_bit_config_t *cfg,
    const voleith_rs_membership_bit_layout_t *layout, const uint8_t *sk,
    const voleith_rs_membership_bit_path_t *membership,
    const voleith_rs_membership_bit_path_t *revocation, uint8_t *witness_out)
{
    voleith_builder_enter();
    const voleith_node_hash_bit_vt *owf_vt;
    const voleith_node_hash_bit_vt *tree_vt;
    size_t W;
    uint8_t current[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES];

    if (cfg == NULL || layout == NULL || sk == NULL || membership == NULL ||
        membership->siblings == NULL || witness_out == NULL)
        return -1;
    if (voleith_rs_membership_bit_validate(cfg) != 0)
        return -1;

    if (layout->depth_m >= sizeof(size_t) * 8u) {
        /* full size_t range -> any leaf_index is in range */
    } else if (membership->leaf_index >= ((size_t)1u << layout->depth_m)) {
        return -1;
    }

    if (cfg->depth_r > 0) {
        if (revocation == NULL || revocation->rev_siblings == NULL ||
            revocation->rev_low_value == NULL ||
            revocation->rev_low_next == NULL ||
            revocation->rev_next_index == NULL)
            return -1;
        if (layout->depth_r >= sizeof(size_t) * 8u) {
            /* full size_t range -> any adj index is in range */
        } else if (revocation->rev_adj_leaf_index >=
                   ((size_t)1u << layout->depth_r)) {
            return -1;
        }
    }

    tree_vt = cfg->tree_hash;
    owf_vt = cfg->owf_hash ? cfg->owf_hash : cfg->tree_hash;
    W = tree_vt->node_bytes;
    if (W > VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES)
        return -1;

    /* 1. sk */
    memcpy(witness_out + layout->sk_off, sk, layout->sk_bytes);

    /* 2. siblings (hidden for ring anonymity) */
    memcpy(witness_out + layout->siblings_off, membership->siblings,
           layout->siblings_bytes);

    /* 3. dirs: bit k of leaf_index, LSB first */
    pack_dir_bits(witness_out, layout->dirs_off, layout->dirs_bytes,
                  layout->dirs_bits, membership->leaf_index);

    /* 4. owf inv_in */
    if (owf_vt->leaf_build_witness(sk, layout->sk_bytes,
                                   witness_out + layout->owf_invin_off) != 0)
        return -1;

    /* 5. per-level inode inv_in (walk the membership path). */
    if (owf_vt->leaf_hash(sk, layout->sk_bytes, current) != 0)
        return -1;

    for (size_t k = 0; k < layout->depth_m; k++) {
        const uint8_t *sib = membership->siblings + k * W;
        unsigned int dir = (unsigned int)((membership->leaf_index >> k) & 1u);
        uint8_t *invin = witness_out + layout->path_invin_off +
                         k * layout->path_invin_per_level;

        if (walk_level(tree_vt, current, sib, dir, invin) != 0) {
            voleith_secure_zero(current, sizeof(current));
            return -1;
        }
    }

    /* 6-10. Revocation slots. */
    if (cfg->depth_r > 0) {
        const size_t IDX = layout->rev_index_bytes;
        uint8_t leaf_data[2u * VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES +
                          VOLEITH_RSV1_BIT_REV_INDEX_BYTES];
        size_t leaf_data_bytes = 2u * W + IDX;

        /* 6. adjacent-record fields. */
        memcpy(witness_out + layout->rev_low_value_off,
               revocation->rev_low_value, W);
        memcpy(witness_out + layout->rev_low_next_off, revocation->rev_low_next,
               W);
        memcpy(witness_out + layout->rev_next_index_off,
               revocation->rev_next_index, IDX);

        /* 7. rev siblings. */
        memcpy(witness_out + layout->rev_siblings_off, revocation->rev_siblings,
               layout->rev_siblings_bytes);

        /* 8. rev dirs: bit k of rev_adj_leaf_index, LSB first. */
        pack_dir_bits(witness_out, layout->rev_dirs_off, layout->rev_dirs_bytes,
                      layout->rev_dirs_bits, revocation->rev_adj_leaf_index);

        /* 9. revocation leaf inv_in (low_value || low_next || next_index). */
        memcpy(leaf_data, revocation->rev_low_value, W);
        memcpy(leaf_data + W, revocation->rev_low_next, W);
        memcpy(leaf_data + 2u * W, revocation->rev_next_index, IDX);
        if (tree_vt->leaf_build_witness(leaf_data, leaf_data_bytes,
                                        witness_out +
                                            layout->rev_leaf_invin_off) != 0) {
            voleith_secure_zero(leaf_data, sizeof(leaf_data));
            voleith_secure_zero(current, sizeof(current));
            return -1;
        }

        /* 10. per-level revocation inode inv_in: walk the IMT path. */
        if (tree_vt->leaf_hash(leaf_data, leaf_data_bytes, current) != 0) {
            voleith_secure_zero(leaf_data, sizeof(leaf_data));
            voleith_secure_zero(current, sizeof(current));
            return -1;
        }

        for (size_t k = 0; k < layout->depth_r; k++) {
            const uint8_t *sib = revocation->rev_siblings + k * W;
            unsigned int dir =
                (unsigned int)((revocation->rev_adj_leaf_index >> k) & 1u);
            uint8_t *invin = witness_out + layout->rev_path_invin_off +
                             k * layout->rev_path_invin_per_level;

            if (walk_level(tree_vt, current, sib, dir, invin) != 0) {
                voleith_secure_zero(leaf_data, sizeof(leaf_data));
                voleith_secure_zero(current, sizeof(current));
                return -1;
            }
        }

        voleith_secure_zero(leaf_data, sizeof(leaf_data));
    }

    voleith_secure_zero(current, sizeof(current));
    return 0;
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
int
voleith_rs_membership_bit_pack_witness(
    const voleith_rs_membership_bit_config_t *cfg,
    const voleith_rs_membership_bit_layout_t *layout, const uint8_t *sk,
    const voleith_rs_membership_bit_path_t *membership,
    const voleith_rs_membership_bit_path_t *revocation, uint8_t *witness_out)
{
    int rc;

    rc = voleith_rs_membership_bit_pack_witness_body(
        cfg, layout, sk, membership, revocation, witness_out);
    voleith_builder_leave();
    return rc;
}
