/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * indexed_merkle_bit_vt_circuit.h - base-GF(2) indexed-Merkle
 * non-membership, vt-driven (SHAKE / SHA-3 node hash).
 *
 * The base-GF(2) analogue of indexed_merkle_vt_gf8_circuit.h, and the
 * non-membership companion to merkle_bit_vt_circuit.h.  An indexed Merkle
 * tree stores sorted records (value, next_value, next_index); proving a
 * `target` is NOT in the set reduces to showing an adjacent record
 * (low_value, low_next, next_index) whose interval brackets the target:
 *
 *     low_value < target < low_next
 *
 * and whose record leaf is in the tree (the Merkle path verifies).  The
 * ordering comparators (assert_lt) are a width-generic strict-less-than
 * chain; the record-leaf hash and the path walk reuse
 * merkle_bit_vt_circuit.h (so the leaf / inode hash split applies here
 * too - see that header).
 *
 * Security model (standard indexed-Merkle): soundness assumes the tree
 * builder maintains the sorted-adjacency invariant; this circuit proves
 * the bracket relation and path membership, not that the tree is
 * well-formed.
 *
 * The record leaf absorbed is low_value || low_next || next_index, hashed
 * by the leaf hash; the comparators treat each field as an unsigned
 * integer of the given bit width with wire[k] = bit k (LSB-first), the
 * same convention as compare_bit.h.
 */

#ifndef VOLEITH_INDEXED_MERKLE_BIT_VT_CIRCUIT_H
#define VOLEITH_INDEXED_MERKLE_BIT_VT_CIRCUIT_H

#include "merkle_bit_vt_circuit.h"

/*
 * Non-membership with a public (instance) direction path.
 *
 * c           - circuit to append to
 * inode_h     - inode node-hash bit vt (drives the path)
 * leaf_h      - leaf node-hash bit vt (NULL = same as inode_h)
 * target      - target_bits wire IDs: the value proven absent
 * target_bits - bit width of target / low_value / low_next
 * low_value   - target_bits wire IDs: adjacent record's value
 * low_next    - target_bits wire IDs: adjacent record's next_value
 * next_index  - index_bits wire IDs: adjacent record's next_index
 * index_bits  - bit width of next_index
 * path_nodes  - depth * (node_bytes * 8) sibling wire IDs, leaf first
 * path_dirs   - depth public 0/1 direction bytes
 * depth       - number of inode levels
 * root        - receives node_bytes * 8 root wire IDs
 *
 * Returns 0 on success, -1 on a leaf/inode mismatch or allocation
 * failure.  The ordering asserts are internal; a target outside
 * (low_value, low_next) makes the proof fail to verify.
 */
int voleith_indexed_merkle_bit_vt_nonmember_circuit(
    voleith_circuit_t *c, const voleith_node_hash_bit_vt *inode_h,
    const voleith_node_hash_bit_vt *leaf_h, const voleith_wire_id *target,
    size_t target_bits, const voleith_wire_id *low_value,
    const voleith_wire_id *low_next, const voleith_wire_id *next_index,
    size_t index_bits, const voleith_wire_id *path_nodes,
    const uint8_t *path_dirs, size_t depth, voleith_wire_id *root);

/* As above, but path_dirs are secret direction wires (one per level). */
int voleith_indexed_merkle_bit_vt_nonmember_circuit_secret_dir(
    voleith_circuit_t *c, const voleith_node_hash_bit_vt *inode_h,
    const voleith_node_hash_bit_vt *leaf_h, const voleith_wire_id *target,
    size_t target_bits, const voleith_wire_id *low_value,
    const voleith_wire_id *low_next, const voleith_wire_id *next_index,
    size_t index_bits, const voleith_wire_id *path_nodes,
    const voleith_wire_id *path_dirs, size_t depth, voleith_wire_id *root);

#endif /* VOLEITH_INDEXED_MERKLE_BIT_VT_CIRCUIT_H */
