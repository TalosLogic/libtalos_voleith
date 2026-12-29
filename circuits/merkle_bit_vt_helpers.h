/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * merkle_bit_vt_helpers.h - software (out-of-circuit) helpers for
 * hash-agnostic base-GF(2) Merkle trees driven by a
 * voleith_node_hash_bit_vt.
 *
 * The base-GF(2) analogue of merkle_vt_gf8_helpers.h.  The gf8 ring
 * signature leans on voleith_merkle_vt_build / voleith_merkle_vt_compute_path
 * to construct a ring and extract an authentication path in the clear;
 * the SHAKE / SHA-3 bit vt had no such helper (only ad-hoc builders in
 * tests), so ticket N3 adds this one.  Both walk the tree with the vt's
 * inode_hash oracle, LSB-first leaf-index direction, exactly as the
 * in-circuit merkle_bit_vt walk does.
 */

#ifndef VOLEITH_MERKLE_BIT_VT_HELPERS_H
#define VOLEITH_MERKLE_BIT_VT_HELPERS_H

#include "node_hash_bit_vt.h"

#include <stddef.h>
#include <stdint.h>

/*
 * Compute the Merkle root of n_leaves leaf nodes (each vt->node_bytes
 * wide, contiguous in leaf_nodes) under the inode hash `vt`.  n_leaves
 * must be a power of two; root_out receives vt->node_bytes bytes.
 *
 * Returns 0 on success, -1 on a NULL arg, a non-power-of-two n_leaves,
 * an out-of-range node width, a missing inode_hash, or an oracle
 * failure.
 */
int voleith_merkle_bit_vt_build(const voleith_node_hash_bit_vt *vt,
                                const uint8_t *leaf_nodes, size_t n_leaves,
                                uint8_t *root_out);

/*
 * Emit the authentication path (sibling nodes, leaf level first) for
 * leaf_index into siblings_out (depth * vt->node_bytes bytes, where
 * depth = log2(n_leaves)).  Same preconditions as build; leaf_index
 * must be < n_leaves.
 *
 * leaf_index is treated as a secret, as in voleith_merkle_vt_compute_path:
 * every node of every level is hashed and read, and each sibling is selected
 * under a mask.
 *
 * Returns 0 on success, -1 on error.
 */
int voleith_merkle_bit_vt_compute_path(const voleith_node_hash_bit_vt *vt,
                                       const uint8_t *leaf_nodes,
                                       size_t n_leaves, size_t leaf_index,
                                       uint8_t *siblings_out);

#endif /* VOLEITH_MERKLE_BIT_VT_HELPERS_H */
