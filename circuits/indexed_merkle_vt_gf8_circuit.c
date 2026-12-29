/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * indexed_merkle_vt_gf8_circuit.c - generic vt-driven indexed-Merkle
 * non-membership circuit (Branch C).
 *
 * Build leaf_data = low_value || low_next || next_index (as a wire
 * array), run voleith_merkle_vt_gf8_path_circuit{,_secret_dir} on it, then
 * assert low_value < target  and  target < low_next via
 * voleith_indexed_merkle_gf8_assert_lt, defined below.  The leaf_data
 * wire array is bounded by VOLEITH_STACK_BUF_MAX /
 * sizeof(voleith_gf8_wire_id).
 */

#include "indexed_merkle_vt_gf8_circuit.h"
#include "../proof/circuit.h" /* VOLEITH_STACK_BUF_MAX */
#include <stddef.h>
#include <stdint.h>

/* Stack-VLA bound for the leaf_data wire array. */
#define MERKLE_VT_LEAF_DATA_MAX_BYTES                                          \
    (VOLEITH_STACK_BUF_MAX / sizeof(voleith_gf8_wire_id))

/* ================================================================
 * Comparison circuit - assert a < b (unsigned, n_bytes-wide integers)
 *
 * Byte 0 is the LSB byte; byte n_bytes-1 is the MSB byte.
 * Processes bytes MSB-first, then bits within each byte MSB-first.
 * Uses 3 GF(2⁸) mul gates per bit, which acts as AND on {0x00, 0x01} values.
 * Adds one assert_zero constraint.
 * ================================================================ */

void
voleith_indexed_merkle_gf8_assert_lt(voleith_gf8_circuit_t *c,
                                     const voleith_gf8_wire_id *a,
                                     const voleith_gf8_wire_id *b,
                                     size_t n_bytes)
{
    /* lt      - running "a < b" result; starts false (0x00) */
    /* eq_mask - all bits seen so far are equal; starts true (0x01) */
    voleith_gf8_wire_id lt = voleith_gf8_add_const(c, 0x00);
    voleith_gf8_wire_id eq_mask = voleith_gf8_add_const(c, 0x01);

    /* Process bytes from MSB (n_bytes-1) down to LSB (0). */
    for (size_t byte_idx = n_bytes; byte_idx-- > 0;) {
        /* Process bits within this byte from MSB (bit 7) down to LSB (bit 0). */
        for (int bit = 7; bit >= 0; bit--) {
            /*
             * Extract bit `bit` from byte wire a[byte_idx] and b[byte_idx].
             * Linear map: row 0 of M has only bit `bit` set → output bit 0
             * gets input bit `bit`; all other output bits are 0.
             * Result is 0x00 or 0x01.
             */
            uint8_t M[8] = {0};
            M[0] = (uint8_t)(1u << bit);
            voleith_gf8_wire_id a_bit =
                voleith_gf8_add_linear_map(c, a[byte_idx], M);
            voleith_gf8_wire_id b_bit =
                voleith_gf8_add_linear_map(c, b[byte_idx], M);

            /* hi_i = NOT(a_bit) MUL b_bit: true iff a_bit=0, b_bit=1 */
            voleith_gf8_wire_id not_a =
                voleith_gf8_add_xor_const(c, a_bit, 0x01);
            voleith_gf8_wire_id hi_i = voleith_gf8_add_mul(c, not_a, b_bit);

            /* update_lt = eq_mask MUL hi_i: only contributes when higher bits matched */
            voleith_gf8_wire_id update_lt =
                voleith_gf8_add_mul(c, eq_mask, hi_i);

            /* lt ^= update_lt: once set, stays set */
            lt = voleith_gf8_add_xor(c, lt, update_lt);

            /* eq_mask = eq_mask MUL NOT(a_bit XOR b_bit): clear when bits diverge */
            voleith_gf8_wire_id diff = voleith_gf8_add_xor(c, a_bit, b_bit);
            voleith_gf8_wire_id eq_bit =
                voleith_gf8_add_xor_const(c, diff, 0x01);
            eq_mask = voleith_gf8_add_mul(c, eq_mask, eq_bit);
        }
    }

    /* Assert lt == 0x01: assert_zero(lt XOR 0x01) fails the proof if a >= b. */
    voleith_gf8_wire_id not_lt = voleith_gf8_add_xor_const(c, lt, 0x01);
    voleith_gf8_assert_zero(c, not_lt);
}

int
voleith_merkle_vt_gf8_indexed_nonmember_circuit(
    voleith_gf8_circuit_t *c, const voleith_node_hash_vt *h,
    const voleith_gf8_wire_id *target, size_t target_bytes,
    const voleith_gf8_wire_id *low_value, const voleith_gf8_wire_id *low_next,
    const voleith_gf8_wire_id *next_index, size_t index_bytes,
    const voleith_gf8_wire_id *path_nodes, const uint8_t *path_dirs,
    size_t depth, voleith_gf8_wire_id *root)
{
    if (h == NULL || h->node_bytes > VOLEITH_MERKLE_VT_MAX_NODE_BYTES)
        return -1;
    /* A record has a value and an index, each of a width above 0 (the
     * header's rule).  With both 0 the array below would have no element;
     * with a target width of 0 the comparisons would compare nothing. */
    if (target_bytes == 0 || index_bytes == 0)
        return -1;
    /* Each width is tested first, so that the sum cannot wrap. */
    if (target_bytes > MERKLE_VT_LEAF_DATA_MAX_BYTES ||
        index_bytes > MERKLE_VT_LEAF_DATA_MAX_BYTES)
        return -1;
    size_t leaf_data_bytes = 2 * target_bytes + index_bytes;
    if (leaf_data_bytes > MERKLE_VT_LEAF_DATA_MAX_BYTES)
        return -1;

    voleith_gf8_wire_id
        leaf_data[leaf_data_bytes]; /* VLA, size-bounded above */

    size_t off = 0;
    for (size_t i = 0; i < target_bytes; i++)
        leaf_data[off++] = low_value[i];
    for (size_t i = 0; i < target_bytes; i++)
        leaf_data[off++] = low_next[i];
    for (size_t i = 0; i < index_bytes; i++)
        leaf_data[off++] = next_index[i];

    if (voleith_merkle_vt_gf8_path_circuit(c, h, leaf_data, leaf_data_bytes,
                                           path_nodes, path_dirs, depth,
                                           root) != 0)
        return -1;

    voleith_indexed_merkle_gf8_assert_lt(c, low_value, target, target_bytes);
    voleith_indexed_merkle_gf8_assert_lt(c, target, low_next, target_bytes);
    return 0;
}

int
voleith_merkle_vt_gf8_indexed_nonmember_circuit_secret_dir(
    voleith_gf8_circuit_t *c, const voleith_node_hash_vt *h,
    const voleith_gf8_wire_id *target, size_t target_bytes,
    const voleith_gf8_wire_id *low_value, const voleith_gf8_wire_id *low_next,
    const voleith_gf8_wire_id *next_index, size_t index_bytes,
    const voleith_gf8_wire_id *path_nodes, const voleith_gf8_wire_id *path_dirs,
    size_t depth, voleith_gf8_wire_id *root)
{
    if (h == NULL || h->node_bytes > VOLEITH_MERKLE_VT_MAX_NODE_BYTES)
        return -1;
    /* A record has a value and an index, each of a width above 0 (the
     * header's rule).  With both 0 the array below would have no element;
     * with a target width of 0 the comparisons would compare nothing. */
    if (target_bytes == 0 || index_bytes == 0)
        return -1;
    /* Each width is tested first, so that the sum cannot wrap. */
    if (target_bytes > MERKLE_VT_LEAF_DATA_MAX_BYTES ||
        index_bytes > MERKLE_VT_LEAF_DATA_MAX_BYTES)
        return -1;
    size_t leaf_data_bytes = 2 * target_bytes + index_bytes;
    if (leaf_data_bytes > MERKLE_VT_LEAF_DATA_MAX_BYTES)
        return -1;

    voleith_gf8_wire_id leaf_data[leaf_data_bytes];

    size_t off = 0;
    for (size_t i = 0; i < target_bytes; i++)
        leaf_data[off++] = low_value[i];
    for (size_t i = 0; i < target_bytes; i++)
        leaf_data[off++] = low_next[i];
    for (size_t i = 0; i < index_bytes; i++)
        leaf_data[off++] = next_index[i];

    /*
     * Direction-wire booleanity is enforced inside
     * voleith_merkle_vt_gf8_path_circuit_secret_dir; not repeated here.
     */
    if (voleith_merkle_vt_gf8_path_circuit_secret_dir(
            c, h, leaf_data, leaf_data_bytes, path_nodes, path_dirs, depth,
            root) != 0)
        return -1;

    voleith_indexed_merkle_gf8_assert_lt(c, low_value, target, target_bytes);
    voleith_indexed_merkle_gf8_assert_lt(c, target, low_next, target_bytes);
    return 0;
}
