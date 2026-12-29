/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * indexed_merkle_bit_vt_circuit.c - base-GF(2) indexed-Merkle
 * non-membership, vt-driven.
 *
 * See indexed_merkle_bit_vt_circuit.h.  The record-leaf hash and path walk
 * reuse merkle_bit_vt_circuit.c; the ordering comparator (assert_lt) is a
 * width-generic strict-less-than chain.
 */

#include "indexed_merkle_bit_vt_circuit.h"

#include <stdint.h>
#include <stdlib.h>

/*
 * Assert a < b for unsigned n_bits-wide integers (wire[k] = bit k,
 * LSB-first).  Processes MSB first so higher bits take priority; 3 AND
 * gates per bit plus one assert_zero.
 */
static void
assert_lt(voleith_circuit_t *c, const voleith_wire_id *a,
          const voleith_wire_id *b, size_t n_bits)
{
    voleith_wire_id lt = voleith_circuit_add_const(c, 0);
    voleith_wire_id eq_mask = voleith_circuit_add_const(c, 1);
    size_t i;

    for (i = n_bits; i-- > 0;) {
        /* hi_i = NOT(a[i]) AND b[i]: a[i]=0, b[i]=1 at this bit. */
        voleith_wire_id not_a_i = voleith_circuit_add_not(c, a[i]);
        voleith_wire_id hi_i = voleith_circuit_add_and(c, not_a_i, b[i]);

        /* Contribute only while all higher bits matched. */
        voleith_wire_id update_lt = voleith_circuit_add_and(c, eq_mask, hi_i);
        lt = voleith_circuit_add_xor(c, lt, update_lt);

        /* Clear the equal-prefix mask once the bits diverge. */
        voleith_wire_id diff_i = voleith_circuit_add_xor(c, a[i], b[i]);
        voleith_wire_id eq_i = voleith_circuit_add_not(c, diff_i);
        eq_mask = voleith_circuit_add_and(c, eq_mask, eq_i);
    }

    /* Fail the proof unless a < b. */
    voleith_circuit_assert_zero(c, voleith_circuit_add_not(c, lt));
}

/*
 * Assemble the record-leaf wires (low_value || low_next || next_index),
 * run the membership walk, and append the two bracket comparators.  dir_*
 * selects the public- or secret-direction walk; exactly one is non-NULL.
 */
static int
nonmember_impl(voleith_circuit_t *c, const voleith_node_hash_bit_vt *inode_h,
               const voleith_node_hash_bit_vt *leaf_h,
               const voleith_wire_id *target, size_t target_bits,
               const voleith_wire_id *low_value,
               const voleith_wire_id *low_next,
               const voleith_wire_id *next_index, size_t index_bits,
               const voleith_wire_id *path_nodes, const uint8_t *dir_pub,
               const voleith_wire_id *dir_sec, size_t depth,
               voleith_wire_id *root)
{
    size_t leaf_bits, off = 0, i;
    voleith_wire_id *leaf_data;
    int rc;

    /* Each width is tested first, so that the sum cannot wrap; a count this
     * large has no allocation anyway. */
    if (target_bits > SIZE_MAX / 4u || index_bits > SIZE_MAX / 4u)
        return -1;
    leaf_bits = 2u * target_bits + index_bits;
    leaf_data = calloc(leaf_bits, sizeof(voleith_wire_id));
    if (leaf_data == NULL)
        return -1;
    for (i = 0; i < target_bits; i++)
        leaf_data[off++] = low_value[i];
    for (i = 0; i < target_bits; i++)
        leaf_data[off++] = low_next[i];
    for (i = 0; i < index_bits; i++)
        leaf_data[off++] = next_index[i];

    if (dir_sec != NULL)
        rc = voleith_merkle_bit_vt_path_circuit_secret_dir(
            c, inode_h, leaf_h, leaf_data, leaf_bits, path_nodes, dir_sec,
            depth, root);
    else
        rc = voleith_merkle_bit_vt_path_circuit(c, inode_h, leaf_h, leaf_data,
                                                leaf_bits, path_nodes, dir_pub,
                                                depth, root);
    free(leaf_data);
    if (rc != 0)
        return -1;

    /* Bracket: low_value < target < low_next. */
    assert_lt(c, low_value, target, target_bits);
    assert_lt(c, target, low_next, target_bits);
    return 0;
}

int
voleith_indexed_merkle_bit_vt_nonmember_circuit(
    voleith_circuit_t *c, const voleith_node_hash_bit_vt *inode_h,
    const voleith_node_hash_bit_vt *leaf_h, const voleith_wire_id *target,
    size_t target_bits, const voleith_wire_id *low_value,
    const voleith_wire_id *low_next, const voleith_wire_id *next_index,
    size_t index_bits, const voleith_wire_id *path_nodes,
    const uint8_t *path_dirs, size_t depth, voleith_wire_id *root)
{
    return nonmember_impl(c, inode_h, leaf_h, target, target_bits, low_value,
                          low_next, next_index, index_bits, path_nodes,
                          path_dirs, NULL, depth, root);
}

int
voleith_indexed_merkle_bit_vt_nonmember_circuit_secret_dir(
    voleith_circuit_t *c, const voleith_node_hash_bit_vt *inode_h,
    const voleith_node_hash_bit_vt *leaf_h, const voleith_wire_id *target,
    size_t target_bits, const voleith_wire_id *low_value,
    const voleith_wire_id *low_next, const voleith_wire_id *next_index,
    size_t index_bits, const voleith_wire_id *path_nodes,
    const voleith_wire_id *path_dirs, size_t depth, voleith_wire_id *root)
{
    return nonmember_impl(c, inode_h, leaf_h, target, target_bits, low_value,
                          low_next, next_index, index_bits, path_nodes, NULL,
                          path_dirs, depth, root);
}
