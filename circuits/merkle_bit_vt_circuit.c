/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * merkle_bit_vt_circuit.c - generic vt-driven base-GF(2) Merkle path.
 *
 * See merkle_bit_vt_circuit.h for the surface and the direction
 * convention.  The inode chain and the direction mux are width-generic,
 * parameterised by h->node_bytes.
 */

#include "merkle_bit_vt_circuit.h"

#include <stddef.h>

/*
 * walk_inodes_public_dir - inode chain with build-time direction.  The
 * left/right swap is a pointer choice, so the walk adds only the
 * h->inode_circuit gates (zero mux cost).
 *
 * On entry `current` holds the node_bits leaf-level wire IDs; on exit it
 * holds the root-level wire IDs.
 */
static void
walk_inodes_public_dir(voleith_circuit_t *c, const voleith_node_hash_bit_vt *h,
                       voleith_wire_id *current,
                       const voleith_wire_id *path_nodes,
                       const uint8_t *path_dirs, size_t depth)
{
    size_t nbits = h->node_bytes * 8u;
    size_t level, i;

    for (level = 0; level < depth; level++) {
        const voleith_wire_id *sibling = path_nodes + level * nbits;
        const voleith_wire_id *left = path_dirs[level] ? sibling : current;
        const voleith_wire_id *right = path_dirs[level] ? current : sibling;
        voleith_wire_id next[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS];

        h->inode_circuit(c, left, right, next);
        for (i = 0; i < nbits; i++)
            current[i] = next[i];
    }
}

/*
 * walk_inodes_secret_dir - inode chain with a secret direction wire per
 * level.  Each level muxes the (left, right) pair from (current, sibling)
 * under dir, at nbits AND gates:
 *   diff     = current XOR sibling
 *   sel_diff = dir AND diff
 *   left     = current XOR sel_diff   (= dir ? sibling : current)
 *   right    = sibling XOR sel_diff   (= dir ? current : sibling)
 * In GF(2) a wire is inherently a bit, so no booleanity constraint on dir
 * is needed (contrast the gf8 vt, which asserts dir in {0, 1}).
 */
static void
walk_inodes_secret_dir(voleith_circuit_t *c, const voleith_node_hash_bit_vt *h,
                       voleith_wire_id *current,
                       const voleith_wire_id *path_nodes,
                       const voleith_wire_id *path_dirs, size_t depth)
{
    size_t nbits = h->node_bytes * 8u;
    size_t level, i;

    for (level = 0; level < depth; level++) {
        const voleith_wire_id *sibling = path_nodes + level * nbits;
        voleith_wire_id dir = path_dirs[level];
        voleith_wire_id left[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS];
        voleith_wire_id right[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS];
        voleith_wire_id next[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS];

        for (i = 0; i < nbits; i++) {
            voleith_wire_id diff =
                voleith_circuit_add_xor(c, current[i], sibling[i]);
            voleith_wire_id sel_diff = voleith_circuit_add_and(c, dir, diff);
            left[i] = voleith_circuit_add_xor(c, current[i], sel_diff);
            right[i] = voleith_circuit_add_xor(c, sibling[i], sel_diff);
        }

        h->inode_circuit(c, left, right, next);
        for (i = 0; i < nbits; i++)
            current[i] = next[i];
    }
}

/*
 * Resolve and validate the leaf / inode hash pair.  leaf_h == NULL means
 * "same vt as inode_h".  Returns the effective leaf hash, or NULL if the
 * pair is unusable: inode node width over the max, a leaf/inode node_bytes
 * mismatch (the leaf output must fit the inode input), or a leaf weaker
 * than the inode (cr_bits).  Mirrors the gf8 tree_hash / owf_hash rule.
 */
static const voleith_node_hash_bit_vt *
resolve_leaf(const voleith_node_hash_bit_vt *inode_h,
             const voleith_node_hash_bit_vt *leaf_h)
{
    if (inode_h == NULL ||
        inode_h->node_bytes > VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES)
        return NULL;
    if (leaf_h == NULL)
        return inode_h;
    if (leaf_h->node_bytes != inode_h->node_bytes ||
        leaf_h->cr_bits < inode_h->cr_bits)
        return NULL;
    return leaf_h;
}

int
voleith_merkle_bit_vt_path_from_leaf_node(
    voleith_circuit_t *c, const voleith_node_hash_bit_vt *inode_h,
    const voleith_wire_id *leaf_node, const voleith_wire_id *path_nodes,
    const uint8_t *path_dirs, size_t depth, voleith_wire_id *root)
{
    size_t nbits, i;
    voleith_wire_id current[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS];

    if (inode_h == NULL ||
        inode_h->node_bytes > VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES)
        return -1;
    nbits = inode_h->node_bytes * 8u;

    for (i = 0; i < nbits; i++)
        current[i] = leaf_node[i];

    walk_inodes_public_dir(c, inode_h, current, path_nodes, path_dirs, depth);

    for (i = 0; i < nbits; i++)
        root[i] = current[i];
    return 0;
}

int
voleith_merkle_bit_vt_path_from_leaf_node_secret_dir(
    voleith_circuit_t *c, const voleith_node_hash_bit_vt *inode_h,
    const voleith_wire_id *leaf_node, const voleith_wire_id *path_nodes,
    const voleith_wire_id *path_dirs, size_t depth, voleith_wire_id *root)
{
    size_t nbits, i;
    voleith_wire_id current[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS];

    if (inode_h == NULL ||
        inode_h->node_bytes > VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES)
        return -1;
    nbits = inode_h->node_bytes * 8u;

    for (i = 0; i < nbits; i++)
        current[i] = leaf_node[i];

    walk_inodes_secret_dir(c, inode_h, current, path_nodes, path_dirs, depth);

    for (i = 0; i < nbits; i++)
        root[i] = current[i];
    return 0;
}

int
voleith_merkle_bit_vt_path_circuit(
    voleith_circuit_t *c, const voleith_node_hash_bit_vt *inode_h,
    const voleith_node_hash_bit_vt *leaf_h, const voleith_wire_id *leaf_data,
    size_t leaf_data_bits, const voleith_wire_id *path_nodes,
    const uint8_t *path_dirs, size_t depth, voleith_wire_id *root)
{
    const voleith_node_hash_bit_vt *lh = resolve_leaf(inode_h, leaf_h);
    size_t nbits, i;
    voleith_wire_id current[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS];

    if (lh == NULL)
        return -1;
    nbits = inode_h->node_bytes * 8u;

    lh->leaf_circuit(c, leaf_data, leaf_data_bits, current);

    walk_inodes_public_dir(c, inode_h, current, path_nodes, path_dirs, depth);

    for (i = 0; i < nbits; i++)
        root[i] = current[i];
    return 0;
}

int
voleith_merkle_bit_vt_path_circuit_secret_dir(
    voleith_circuit_t *c, const voleith_node_hash_bit_vt *inode_h,
    const voleith_node_hash_bit_vt *leaf_h, const voleith_wire_id *leaf_data,
    size_t leaf_data_bits, const voleith_wire_id *path_nodes,
    const voleith_wire_id *path_dirs, size_t depth, voleith_wire_id *root)
{
    const voleith_node_hash_bit_vt *lh = resolve_leaf(inode_h, leaf_h);
    size_t nbits, i;
    voleith_wire_id current[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS];

    if (lh == NULL)
        return -1;
    nbits = inode_h->node_bytes * 8u;

    lh->leaf_circuit(c, leaf_data, leaf_data_bits, current);

    walk_inodes_secret_dir(c, inode_h, current, path_nodes, path_dirs, depth);

    for (i = 0; i < nbits; i++)
        root[i] = current[i];
    return 0;
}
