/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * node_hash_hirose_d7_gf8.c - Hirose double-block node-hash vts with
 * the FAEST v3 degree-7 meet-in-the-middle S-box.  See
 * node_hash_hirose_d7_gf8.h.
 *
 * The Hirose construction bodies are shared with the norm vts through
 * node_hash_hirose_gf8_internal.h; this file is the d7 instantiation,
 * driving the shared skeletons with the data-path selector = 2.  Same
 * node output as the norm vts, smaller witness (per-iteration 276 vs
 * norm 388).  The AES-256 key schedule is the same in both; round count
 * (14) and the c constants are
 * untouched, so the dense-c / full-round quantum-collision posture is
 * preserved.  The software helpers (leaf_hash / inode_hash) are reused
 * unchanged: the node output is identical, so they carry no data-path
 * flag.
 */

#include "node_hash_hirose_d7_gf8.h"
#include "node_hash_hirose_gf8_internal.h"

/* ================================================================
 * Iteration primitive (d7; selector = 2 wrappers; public, for direct
 * testing)
 * ================================================================ */

size_t
voleith_hirose_d7_gf8_iteration_witness_bytes(void)
{
    return HIROSE_D7_GF8_ITERATION_WITNESS_BYTES;
}

void
voleith_hirose_d7_gf8_iteration_circuit(voleith_gf8_circuit_t *c,
                                        const voleith_gf8_wire_id G[16],
                                        const voleith_gf8_wire_id H[16],
                                        const voleith_gf8_wire_id M[16],
                                        const uint8_t c_const[16],
                                        voleith_gf8_wire_id G_out[16],
                                        voleith_gf8_wire_id H_out[16])
{
    nh_hirose_iteration_circuit(c, G, H, M, c_const, G_out, H_out, 2);
}

void
voleith_hirose_d7_gf8_iteration_build_witness(
    const uint8_t G[16], const uint8_t H[16], const uint8_t M[16],
    const uint8_t c_const[16],
    uint8_t inv_out[HIROSE_D7_GF8_ITERATION_WITNESS_BYTES], uint8_t G_out[16],
    uint8_t H_out[16])
{
    nh_hirose_iteration_build_witness(G, H, M, c_const, inv_out, G_out, H_out,
                                      2);
}

/* ================================================================
 * inv_in byte-size accessors (d7; selector = 2)
 * ================================================================ */

static size_t
hirose_d7_fixed32_leaf_invin_bytes(size_t leaf_data_bytes)
{
    return nh_hirose_fixed32_leaf_invin_bytes(leaf_data_bytes, 2);
}

static size_t
hirose_d7_fixed96_leaf_invin_bytes(size_t leaf_data_bytes)
{
    return nh_hirose_fixed96_leaf_invin_bytes(leaf_data_bytes, 2);
}

static size_t
hirose_d7_variable_leaf_invin_bytes(size_t leaf_data_bytes)
{
    return nh_hirose_variable_leaf_invin_bytes(leaf_data_bytes, 2);
}

static size_t
hirose_d7_inode_invin_bytes(void)
{
    return nh_hirose_inode_invin_bytes(2);
}

/* ================================================================
 * Witness builders (d7; selector = 2)
 * ================================================================ */

static int
hirose_d7_fixed32_leaf_build_witness(const uint8_t *leaf_data,
                                     size_t leaf_data_bytes, uint8_t *inv_out)
{
    return nh_hirose_fixed32_leaf_build_witness(leaf_data, leaf_data_bytes,
                                                inv_out, 2);
}

static int
hirose_d7_fixed96_leaf_build_witness(const uint8_t *leaf_data,
                                     size_t leaf_data_bytes, uint8_t *inv_out)
{
    return nh_hirose_fixed96_leaf_build_witness(leaf_data, leaf_data_bytes,
                                                inv_out, 2);
}

static int
hirose_d7_variable_leaf_build_witness(const uint8_t *leaf_data,
                                      size_t leaf_data_bytes, uint8_t *inv_out)
{
    return nh_hirose_variable_leaf_build_witness(leaf_data, leaf_data_bytes,
                                                 inv_out, 2);
}

static int
hirose_d7_inode_build_witness(const uint8_t *left, const uint8_t *right,
                              uint8_t *inv_out)
{
    return nh_hirose_inode_build_witness(left, right, inv_out, 2);
}

/* ================================================================
 * In-circuit emission (d7; selector = 2)
 * ================================================================ */

static void
hirose_d7_fixed32_leaf_circuit(voleith_gf8_circuit_t *c,
                               const voleith_gf8_wire_id *leaf_data,
                               size_t leaf_data_bytes,
                               voleith_gf8_wire_id *out_node)
{
    nh_hirose_fixed32_leaf_circuit(c, leaf_data, leaf_data_bytes, out_node, 2);
}

static void
hirose_d7_fixed96_leaf_circuit(voleith_gf8_circuit_t *c,
                               const voleith_gf8_wire_id *leaf_data,
                               size_t leaf_data_bytes,
                               voleith_gf8_wire_id *out_node)
{
    nh_hirose_fixed96_leaf_circuit(c, leaf_data, leaf_data_bytes, out_node, 2);
}

static void
hirose_d7_variable_leaf_circuit(voleith_gf8_circuit_t *c,
                                const voleith_gf8_wire_id *leaf_data,
                                size_t leaf_data_bytes,
                                voleith_gf8_wire_id *out_node)
{
    nh_hirose_variable_leaf_circuit(c, leaf_data, leaf_data_bytes, out_node, 2);
}

static void
hirose_d7_inode_circuit(voleith_gf8_circuit_t *c,
                        const voleith_gf8_wire_id *left,
                        const voleith_gf8_wire_id *right,
                        voleith_gf8_wire_id *out_node)
{
    nh_hirose_inode_circuit(c, left, right, out_node, 2);
}

/* ================================================================
 * vt instances
 *
 * node_bytes / cr_bits / fixed_leaf_bytes / leaf_block_bytes match the
 * norm vts exactly (identical node output).  The software hash slots
 * reuse the shared helpers directly (no d7-specific path).
 * ================================================================ */

_Static_assert(32 <= VOLEITH_MERKLE_VT_MAX_NODE_BYTES,
               "hirose node_bytes exceeds VOLEITH_MERKLE_VT_MAX_NODE_BYTES");

const voleith_node_hash_vt voleith_node_hash_hirose_fixed32_d7 = {
    .name = "hirose-aes-256-fixed32-d7",
    .node_bytes = 32,
    .cr_bits = 128,
    .fixed_leaf_bytes = 32,
    .leaf_block_bytes = 32,
    .leaf_invin_bytes = hirose_d7_fixed32_leaf_invin_bytes,
    .inode_invin_bytes = hirose_d7_inode_invin_bytes,
    .leaf_circuit = hirose_d7_fixed32_leaf_circuit,
    .inode_circuit = hirose_d7_inode_circuit,
    .leaf_build_witness = hirose_d7_fixed32_leaf_build_witness,
    .inode_build_witness = hirose_d7_inode_build_witness,
    .leaf_hash = nh_hirose_fixed32_leaf_hash,
    .inode_hash = nh_hirose_inode_hash,
};

const voleith_node_hash_vt voleith_node_hash_hirose_fixed96_d7 = {
    .name = "hirose-aes-256-fixed96-d7",
    .node_bytes = 32,
    .cr_bits = 128,
    .fixed_leaf_bytes = 32,
    .leaf_block_bytes = 96,
    .leaf_invin_bytes = hirose_d7_fixed96_leaf_invin_bytes,
    .inode_invin_bytes = hirose_d7_inode_invin_bytes,
    .leaf_circuit = hirose_d7_fixed96_leaf_circuit,
    .inode_circuit = hirose_d7_inode_circuit,
    .leaf_build_witness = hirose_d7_fixed96_leaf_build_witness,
    .inode_build_witness = hirose_d7_inode_build_witness,
    .leaf_hash = nh_hirose_fixed96_leaf_hash,
    .inode_hash = nh_hirose_inode_hash,
};

const voleith_node_hash_vt voleith_node_hash_hirose_d7 = {
    .name = "hirose-aes-256-d7",
    .node_bytes = 32,
    .cr_bits = 128,
    .leaf_invin_bytes = hirose_d7_variable_leaf_invin_bytes,
    .inode_invin_bytes = hirose_d7_inode_invin_bytes,
    .leaf_circuit = hirose_d7_variable_leaf_circuit,
    .inode_circuit = hirose_d7_inode_circuit,
    .leaf_build_witness = hirose_d7_variable_leaf_build_witness,
    .inode_build_witness = hirose_d7_inode_build_witness,
    .leaf_hash = nh_hirose_variable_leaf_hash,
    .inode_hash = nh_hirose_inode_hash,
};
