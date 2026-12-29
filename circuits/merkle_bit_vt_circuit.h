/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * merkle_bit_vt_circuit.h - generic vt-driven base-GF(2) Merkle path.
 *
 * The base-GF(2) analogue of merkle_vt_gf8_circuit.h: a hash-agnostic
 * Merkle authentication-path verifier parameterised by a
 * voleith_node_hash_bit_vt (node_hash_bit_vt.h), so one body serves every
 * SHAKE / SHA-3 node hash.  Typed on voleith_circuit_t / voleith_wire_id (one bit
 * per wire); nodes are h->node_bytes * 8 bits wide.
 *
 * This is the only bit-level Merkle walk.  The fixed 128-bit AES tree
 * circuits of 1.x (merkle_circuit, indexed_merkle_circuit) were removed in
 * 2.0.0.
 *
 * Direction convention (matches every Merkle path circuit in this
 * library):
 *   path_dirs[0]        = leaf level (bottom of tree)
 *   path_dirs[depth-1]  = level immediately below the root
 *   path_dirs[k] = 0  -> accumulated hash is the LEFT  child:
 *                        inode(current, sibling)
 *   path_dirs[k] = 1  -> accumulated hash is the RIGHT child:
 *                        inode(sibling, current)
 *   For leaf index j: path_dirs[k] = bit k of j (LSB first).
 *
 * Depth 0 is the tree of one leaf, whose root is the leaf node.  Every
 * entry point takes it and returns 0: no inode is added, path_nodes and
 * path_dirs are not read and may be NULL.  The two path_circuit entries add
 * the leaf hash and give its wires as the root; the two path_from_leaf_node
 * entries add nothing and give the leaf_node wires back as the root, so the
 * caller's own constraint on `root` is then the whole relation.  A caller
 * for whom a tree of one leaf is not a valid statement refuses depth 0
 * itself, as the ring-signature validators do (depth_m >= 1).
 *
 * Public vs secret direction:
 *   public-dir (uint8_t path_dirs) resolves the left/right swap at
 *     circuit-build time: zero AND-gate cost.
 *   secret-dir (voleith_wire_id path_dirs) muxes per bit under the direction
 *     wire: node_bits AND gates per level.  In GF(2) a wire is inherently
 *     a bit, so no booleanity constraint is needed (unlike the gf8 vt,
 *     where a byte wire must be asserted to {0, 1}).
 *
 * node_bytes is capped at VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES; a wider vt
 * makes every entry point return -1 (nothing appended).
 *
 * Leaf / inode hash split (mirrors the gf8 tree_hash / owf_hash split):
 * the inode hash `inode_h` drives the path, and the leaf hash `leaf_h`
 * hashes the raw leaf.  `leaf_h == NULL` means "same vt as inode_h" (the
 * common uniform case).  When distinct, `leaf_h->node_bytes` must equal
 * `inode_h->node_bytes` (the leaf output feeds the inode input) and
 * `leaf_h->cr_bits >= inode_h->cr_bits` (the leaf must not be the weak
 * link); otherwise the entry point returns -1.  This lets a tree run, for
 * example, a FIPS SHA3-512 leaf under a single-permutation SHAKE256-512b
 * inode (both 64-byte nodes).
 */

#ifndef VOLEITH_MERKLE_BIT_VT_CIRCUIT_H
#define VOLEITH_MERKLE_BIT_VT_CIRCUIT_H

#include "node_hash_bit_vt.h"

/*
 * Verify a Merkle path from raw leaf data with a public (instance) leaf
 * index.  Emits the leaf hash via leaf_h->leaf_circuit, then walks `depth`
 * inode levels via inode_h->inode_circuit.
 *
 * c          - circuit to append to
 * inode_h    - node-hash bit vt for the inode path
 * leaf_h     - node-hash bit vt for the leaf (NULL = same as inode_h)
 * leaf_data  - leaf_data_bits wire IDs of raw leaf data (may be NULL when
 *              leaf_data_bits == 0)
 * path_nodes - depth * (node_bytes * 8) sibling wire IDs, leaf level first
 * path_dirs  - depth public 0/1 direction bytes
 * depth      - number of inode levels
 * root       - receives node_bytes * 8 root wire IDs
 * Returns 0 on success, -1 on a node_bytes over the max or a leaf/inode
 * node_bytes or cr_bits mismatch.
 */
int voleith_merkle_bit_vt_path_circuit(
    voleith_circuit_t *c, const voleith_node_hash_bit_vt *inode_h,
    const voleith_node_hash_bit_vt *leaf_h, const voleith_wire_id *leaf_data,
    size_t leaf_data_bits, const voleith_wire_id *path_nodes,
    const uint8_t *path_dirs, size_t depth, voleith_wire_id *root);

/* As above, but path_dirs are secret direction wires (one per level). */
int voleith_merkle_bit_vt_path_circuit_secret_dir(
    voleith_circuit_t *c, const voleith_node_hash_bit_vt *inode_h,
    const voleith_node_hash_bit_vt *leaf_h, const voleith_wire_id *leaf_data,
    size_t leaf_data_bits, const voleith_wire_id *path_nodes,
    const voleith_wire_id *path_dirs, size_t depth, voleith_wire_id *root);

/*
 * As voleith_merkle_bit_vt_path_circuit, but the leaf node is already computed
 * (node_bytes * 8 wires) rather than hashed from raw leaf data, so only
 * the inode hash is needed.  For composition (e.g. an indexed-Merkle
 * non-membership circuit that hashes its own record leaf, then walks).
 */
int voleith_merkle_bit_vt_path_from_leaf_node(
    voleith_circuit_t *c, const voleith_node_hash_bit_vt *inode_h,
    const voleith_wire_id *leaf_node, const voleith_wire_id *path_nodes,
    const uint8_t *path_dirs, size_t depth, voleith_wire_id *root);

/* As above, but path_dirs are secret direction wires (one per level). */
int voleith_merkle_bit_vt_path_from_leaf_node_secret_dir(
    voleith_circuit_t *c, const voleith_node_hash_bit_vt *inode_h,
    const voleith_wire_id *leaf_node, const voleith_wire_id *path_nodes,
    const voleith_wire_id *path_dirs, size_t depth, voleith_wire_id *root);

#endif /* VOLEITH_MERKLE_BIT_VT_CIRCUIT_H */
