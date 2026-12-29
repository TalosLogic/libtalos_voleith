/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * indexed_merkle_vt_gf8_circuit.h - generic vt-driven indexed-Merkle
 * non-membership circuit.
 *
 * Branch C of the merkle tree circuits hash-agnostic refactor
 * (docs/MERKLE_TREE_CIRCUITS_DESIGN.md "Implementation plan:
 * hash-agnostic refactor").  Hash-family-agnostic indexed Merkle
 * non-membership parameterised by a voleith_node_hash_vt - one body
 * usable across every wrapped vt.
 *
 * Composed on top of circuits/merkle_vt_gf8_circuit.{h,c} (Branch B):
 * this circuit builds the adjacent-leaf record (low_value || low_next
 * || next_index) as a wire array, calls the generic Merkle path
 * circuit on it, then asserts the two ordering constraints via the
 * voleith_indexed_merkle_gf8_assert_lt comparison declared below.
 *
 * This is the indexed-Merkle circuit from 2.0.0.  The fixed-hash entry
 * points of 1.x (indexed_merkle_gf8_*, indexed_merkle_grostl_gf8_*) were
 * removed in 2.0.0.
 */

#ifndef VOLEITH_INDEXED_MERKLE_VT_GF8_CIRCUIT_H
#define VOLEITH_INDEXED_MERKLE_VT_GF8_CIRCUIT_H

#include "merkle_vt_gf8_circuit.h"

/*
 * voleith_indexed_merkle_gf8_assert_lt - assert a < b for two n_bytes-wide
 * unsigned integers (byte 0 = LSB byte), failing the proof otherwise.
 *
 * The comparison is over the value field and is independent of the
 * Merkle node size.  Processes bits from the MSB of the MSB byte down to
 * the LSB of the LSB byte; costs 3 GF(2^8) mul gates per bit
 * (3 × 8 × n_bytes total) plus one assert_zero, and adds no witness
 * slots.
 *
 * The Shipshape opcode ASSERT_LT_BYTES lowers to this function,
 * and the spec writes its gate sequence out (docs/specs/SHIPSHAPE_SPEC.md
 * 5.8), so the sequence is fixed for format major 2: a change to the order
 * or kind of the gates here changes the circuit of every .ship file that
 * uses the opcode.  tests/test_shipshape_conformance.c pins it.
 */
void voleith_indexed_merkle_gf8_assert_lt(voleith_gf8_circuit_t *c,
                                          const voleith_gf8_wire_id *a,
                                          const voleith_gf8_wire_id *b,
                                          size_t n_bytes);

/*
 * voleith_merkle_vt_gf8_indexed_nonmember_circuit - prove T is not a member
 * of an indexed Merkle tree, with a public (instance) leaf index.
 *
 * Indexed-Merkle non-membership: find an adjacent leaf L such that
 *   L.value < T < L.next_value
 * and prove (a) L is in the tree (Merkle path verification with the
 * leaf record low_value || low_next || next_index), (b) the two
 * ordering constraints hold.  The leaf hash, inode hash, and path
 * traversal come from h; the comparisons come from
 * voleith_indexed_merkle_gf8_assert_lt (the comparison is over the value
 * field and is independent of node size).
 *
 * c            - circuit to append to
 * h            - node-hash vt; selects the leaf / inode / path family
 * target       - target_bytes wire IDs for T (byte 0 = LSB byte)
 * target_bytes - byte width of target, low_value, low_next; > 0
 * low_value    - target_bytes wire IDs for the adjacent leaf value (< T)
 * low_next     - target_bytes wire IDs for the adjacent leaf next_value (> T)
 * next_index   - index_bytes wire IDs for the adjacent leaf next_index
 *                field; included verbatim in the leaf hash
 * index_bytes  - byte width of next_index; > 0
 * path_nodes   - depth * h->node_bytes wire IDs for sibling hashes,
 *                leaf-level first
 * path_dirs    - depth bytes of plain 0/1 values (public leaf index)
 * depth        - number of levels from leaf hash to root; 0 is not refused
 *                and is the tree of one record, whose root is the leaf
 *                hash (merkle_vt_gf8_circuit.h, "Depth 0")
 * root         - output: h->node_bytes wire IDs for the computed root
 *
 * Returns 0 on success; -1 if h is NULL, target_bytes or index_bytes is 0,
 * or (2*target_bytes + index_bytes)
 * exceeds the internal stack-VLA bound (in which case the circuit is left
 * unchanged and root is not written - caller must check the return
 * value before consuming root).
 */
int voleith_merkle_vt_gf8_indexed_nonmember_circuit(
    voleith_gf8_circuit_t *c, const voleith_node_hash_vt *h,
    const voleith_gf8_wire_id *target, size_t target_bytes,
    const voleith_gf8_wire_id *low_value, const voleith_gf8_wire_id *low_next,
    const voleith_gf8_wire_id *next_index, size_t index_bytes,
    const voleith_gf8_wire_id *path_nodes, const uint8_t *path_dirs,
    size_t depth, voleith_gf8_wire_id *root);

/*
 * voleith_merkle_vt_gf8_indexed_nonmember_circuit_secret_dir - non-membership
 * with a private (witness) leaf index.
 *
 * Identical to voleith_merkle_vt_gf8_indexed_nonmember_circuit except path_dirs
 * is an array of voleith_gf8_wire_id witness wires (each 0x00 or 0x01).
 * Direction-wire booleanity is enforced inside
 * voleith_merkle_vt_gf8_path_circuit_secret_dir; not repeated here.
 *
 * Returns 0 on success; -1 on the same stack-VLA bound violation as
 * the public-dir variant.
 */
int voleith_merkle_vt_gf8_indexed_nonmember_circuit_secret_dir(
    voleith_gf8_circuit_t *c, const voleith_node_hash_vt *h,
    const voleith_gf8_wire_id *target, size_t target_bytes,
    const voleith_gf8_wire_id *low_value, const voleith_gf8_wire_id *low_next,
    const voleith_gf8_wire_id *next_index, size_t index_bytes,
    const voleith_gf8_wire_id *path_nodes, const voleith_gf8_wire_id *path_dirs,
    size_t depth, voleith_gf8_wire_id *root);

#endif /* VOLEITH_INDEXED_MERKLE_VT_GF8_CIRCUIT_H */
