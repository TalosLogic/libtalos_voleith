/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_membership_gf8.c - ring-signature membership core (data layer)
 * implementation.
 *
 * The voleith_rs_membership_* validator, canonical-encoding absorber,
 * and witness packer shared by V1/V2/V4/V5/V7.  No fs_seed or
 * serialization machinery lives here; those V1 wrappers stay in
 * proof/ring_sig_v1_gf8.c.
 *
 * See rs_membership_gf8.h for the API contract and docs/RSV1_DESIGN.md
 * §3 for the protocol rationale.
 */

#include "rs_membership_gf8.h"

#include "../circuits/merkle_vt_gf8_helpers.h"
#include "../core/ct_mask.h"
#include "../core/hash.h"
#include "../core/stack_scrub.h"
#include "../core/util.h"

#include <assert.h>
#include <stdint.h>
#include <string.h>

/*
 * 1 when the leaf function of `vt` takes a preimage of `bytes` bytes: at
 * most its block when it has one, exactly its fixed width when it has only
 * that, any length for a variable-leaf vt.
 */
static int
leaf_width_ok(const voleith_node_hash_vt *vt, size_t bytes)
{
    if (vt->leaf_block_bytes != 0)
        return bytes <= vt->leaf_block_bytes;
    if (vt->fixed_leaf_bytes != 0)
        return bytes == vt->fixed_leaf_bytes;
    return 1;
}

int
voleith_rs_membership_validate_structural(
    const voleith_rs_membership_config_t *cfg)
{
    if (cfg == NULL)
        return -1;
    if (cfg->tree_hash == NULL)
        return -1;

    if (cfg->depth_m == 0 || cfg->depth_m > VOLEITH_RS_MEMBERSHIP_MAX_DEPTH)
        return -1;
    if (cfg->depth_r > VOLEITH_RS_MEMBERSHIP_MAX_DEPTH)
        return -1;

    /*
     * The revocation leaf is tree_hash over the record
     * value || next_value || next_index, 2 * node_bytes + index bytes.  A
     * fixed-width leaf hash with a smaller block cannot hash it (leaf_hash
     * returns -1 and the leaf circuit marks the circuit failed), so the
     * configuration is rejected here.
     */
    if (cfg->depth_r > 0 &&
        !leaf_width_ok(cfg->tree_hash, 2u * cfg->tree_hash->node_bytes +
                                           VOLEITH_RSV1_REV_INDEX_BYTES))
        return -1;

    if (cfg->sk_bytes == 0)
        return -1;

    if (cfg->owf_hash != NULL) {
        if (cfg->owf_hash->node_bytes != cfg->tree_hash->node_bytes)
            return -1;
        if (cfg->owf_hash->cr_bits < cfg->tree_hash->cr_bits)
            return -1;
    }

    return 0;
}

int
voleith_rs_membership_validate(const voleith_rs_membership_config_t *cfg)
{
    const voleith_node_hash_vt *owf_vt;

    if (voleith_rs_membership_validate_structural(cfg) != 0)
        return -1;

    /*
     * V1 leaf is OWF(sk), so a fixed-leaf vt requires sk to be exactly
     * its fixed input width.  The composable validator
     * (voleith_rs_config_validate) checks the full OWF preimage
     * sk + attributes against the wider single-compression capacity
     * (leaf_block_bytes) instead, which is why that path uses
     * voleith_rs_membership_validate_structural and does not chain this
     * exact-width check.
     */
    owf_vt = cfg->owf_hash ? cfg->owf_hash : cfg->tree_hash;
    if (owf_vt->fixed_leaf_bytes != 0 &&
        cfg->sk_bytes != owf_vt->fixed_leaf_bytes)
        return -1;

    return 0;
}

void
voleith_rs_membership_absorb_canonical(
    voleith_hash_ctx_t *ctx, const voleith_rs_membership_config_t *cfg)
{
    const voleith_node_hash_vt *owf_vt;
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
     * squeezed (absorb-after-finalize), a caller sequencing bug.  This
     * function is public (reachable through include/voleith_gf8.h) and void,
     * so the error cannot be propagated without a signature change; it is
     * asserted here to catch the misuse in debug builds.
     *
     * TODO(v1.11.0 / next minor bump): change this to return int (an additive,
     * source-compatible change, hence a minor bump) and have callers check it.
     */
    assert(rc == 0 &&
           "voleith_rs_membership_absorb_canonical into squeezed ctx");
    (void)rc;
}

/*
 * One level of a path walk: the witness of the node hash over `current` and
 * its sibling, and `current` replaced by that hash.  `dir` is a bit of a
 * leaf index, which is the signer's secret (its own position, or that of
 * its neighbour in the revocation set): the pair is ordered under a mask,
 * with no branch on the bit and no address chosen by it (core/ct_mask.h).
 */
static int
walk_level(const voleith_node_hash_vt *vt, uint8_t *current, const uint8_t *sib,
           unsigned int dir, uint8_t *invin)
{
    uint8_t lr[2u * VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    uint8_t next[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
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
voleith_rs_membership_pack_witness_body(
    const voleith_rs_membership_config_t *cfg,
    const voleith_rs_membership_layout_t *layout, const uint8_t *sk,
    const voleith_rs_membership_path_t *membership,
    const voleith_rs_membership_path_t *revocation, uint8_t *witness_out)
{
    voleith_builder_enter();
    const voleith_node_hash_vt *owf_vt;
    const voleith_node_hash_vt *tree_vt;
    size_t W;
    uint8_t current[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];

    if (cfg == NULL || layout == NULL || sk == NULL || membership == NULL ||
        membership->siblings == NULL || witness_out == NULL)
        return -1;
    if (voleith_rs_membership_validate(cfg) != 0)
        return -1;

    /*
     * Reject leaf indices outside the ring's capacity.  The ring holds
     * 2^depth_m members; an index >= that cannot map to a valid
     * leaf-direction pattern.  Guard against depth_m >= the size_t bit
     * width before forming the mask (validate already bounds depth_m
     * <= VOLEITH_RS_MEMBERSHIP_MAX_DEPTH = 64; the runtime guard
     * belt-and-braces any caller that wires layout up by hand).
     */
    if (layout->depth_m >= sizeof(size_t) * 8) {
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
        if (layout->depth_r >= sizeof(size_t) * 8) {
            /* full size_t range -> any adj_leaf_index is in range */
        } else if (revocation->rev_adj_leaf_index >=
                   ((size_t)1u << layout->depth_r)) {
            return -1;
        }
    }

    tree_vt = cfg->tree_hash;
    owf_vt = cfg->owf_hash ? cfg->owf_hash : cfg->tree_hash;
    W = tree_vt->node_bytes;
    if (W > VOLEITH_MERKLE_VT_MAX_NODE_BYTES)
        return -1;

    /* 1. sk */
    memcpy(witness_out + layout->sk_off, sk, layout->sk_bytes);

    /* 2. dirs: bit k of leaf_index, LSB first */
    for (size_t k = 0; k < layout->depth_m; k++)
        witness_out[layout->dirs_off + k] =
            (uint8_t)((membership->leaf_index >> k) & 1u);

    /* 3. siblings (hidden for ring anonymity) */
    memcpy(witness_out + layout->siblings_off, membership->siblings,
           layout->siblings_bytes);

    /* 4. owf inv_in */
    if (owf_vt->leaf_build_witness(sk, layout->sk_bytes,
                                   witness_out + layout->owf_invin_off) != 0)
        return -1;

    /* 5. per-level inode inv_in (walk the path, recomputing the
     * accumulated chain value at each level - matches the in-circuit
     * inode walk in walk_inodes_secret_dir). */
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
        uint8_t leaf_data[2 * VOLEITH_MERKLE_VT_MAX_NODE_BYTES +
                          VOLEITH_RSV1_REV_INDEX_BYTES];
        size_t leaf_data_bytes = 2 * W + IDX;

        /* 6. adjacent-record fields. */
        memcpy(witness_out + layout->rev_low_value_off,
               revocation->rev_low_value, W);
        memcpy(witness_out + layout->rev_low_next_off, revocation->rev_low_next,
               W);
        memcpy(witness_out + layout->rev_next_index_off,
               revocation->rev_next_index, IDX);

        /* 7. rev dirs: bit k of rev_adj_leaf_index, LSB first. */
        for (size_t k = 0; k < layout->depth_r; k++)
            witness_out[layout->rev_dirs_off + k] =
                (uint8_t)((revocation->rev_adj_leaf_index >> k) & 1u);

        /* 8. rev siblings. */
        memcpy(witness_out + layout->rev_siblings_off, revocation->rev_siblings,
               layout->rev_siblings_bytes);

        /* 9. revocation leaf inv_in (over low_value || low_next || next_index). */
        memcpy(leaf_data, revocation->rev_low_value, W);
        memcpy(leaf_data + W, revocation->rev_low_next, W);
        memcpy(leaf_data + 2 * W, revocation->rev_next_index, IDX);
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
voleith_rs_membership_pack_witness(
    const voleith_rs_membership_config_t *cfg,
    const voleith_rs_membership_layout_t *layout, const uint8_t *sk,
    const voleith_rs_membership_path_t *membership,
    const voleith_rs_membership_path_t *revocation, uint8_t *witness_out)
{
    int rc;

    rc = voleith_rs_membership_pack_witness_body(cfg, layout, sk, membership,
                                                 revocation, witness_out);
    voleith_builder_leave();
    return rc;
}
