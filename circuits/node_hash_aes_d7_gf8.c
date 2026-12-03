/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * node_hash_aes_d7_gf8.c - AES-DM and AES-128-CMAC node-hash vts with
 * the FAEST v3 degree-7 meet-in-the-middle S-box.  See
 * node_hash_aes_d7_gf8.h.
 *
 * The AES-DM (Matyas-Meyer-Oseas) and AES-128-CMAC construction bodies
 * are shared with the frozen / norm vts through
 * node_hash_aes_gf8_internal.h; this file is the d7 instantiation,
 * driving the shared skeletons with the data-path selector = 2.  Same
 * node output as the frozen / norm vts, smaller witness (per-call
 * inv_in 120 vs norm 160 vs frozen 200).  The software helpers
 * (leaf_hash / inode_hash) are reused unchanged: the node output is
 * identical, so they carry no data-path flag.
 */

#include "node_hash_aes_d7_gf8.h"
#include "node_hash_aes_gf8_internal.h"

/* ================================================================
 * AES-DM (d7; selector = 2 wrappers)
 * ================================================================ */

static size_t
node_hash_aes_dm_d7_leaf_invin_bytes(size_t leaf_data_bytes)
{
    return nh_aes_dm_leaf_invin_bytes(leaf_data_bytes, 2);
}

static size_t
node_hash_aes_dm_d7_inode_invin_bytes(void)
{
    return nh_aes_dm_inode_invin_bytes(2);
}

static void
node_hash_aes_dm_d7_leaf_circuit(voleith_gf8_circuit_t *c,
                                 const gf8_wire_id *leaf_data,
                                 size_t leaf_data_bytes, gf8_wire_id *out_node)
{
    nh_aes_dm_leaf_circuit(c, leaf_data, leaf_data_bytes, out_node, 2);
}

static void
node_hash_aes_dm_d7_inode_circuit(voleith_gf8_circuit_t *c,
                                  const gf8_wire_id *left,
                                  const gf8_wire_id *right,
                                  gf8_wire_id *out_node)
{
    nh_aes_dm_inode_circuit(c, left, right, out_node, 2);
}

static int
node_hash_aes_dm_d7_leaf_build_witness(const uint8_t *leaf_data,
                                       size_t leaf_data_bytes, uint8_t *inv_out)
{
    return nh_aes_dm_leaf_build_witness(leaf_data, leaf_data_bytes, inv_out, 2);
}

static int
node_hash_aes_dm_d7_inode_build_witness(const uint8_t *left,
                                        const uint8_t *right, uint8_t *inv_out)
{
    return nh_aes_dm_inode_build_witness(left, right, inv_out, 2);
}

/* ================================================================
 * AES-128-CMAC (d7; selector = 2 wrappers)
 * ================================================================ */

static size_t
node_hash_aes_cmac128_d7_leaf_invin_bytes(size_t leaf_data_bytes)
{
    return nh_aes_cmac128_leaf_invin_bytes(leaf_data_bytes, 2);
}

static size_t
node_hash_aes_cmac128_d7_inode_invin_bytes(void)
{
    return nh_aes_cmac128_inode_invin_bytes(2);
}

static void
node_hash_aes_cmac128_d7_leaf_circuit(voleith_gf8_circuit_t *c,
                                      const gf8_wire_id *leaf_data,
                                      size_t leaf_data_bytes,
                                      gf8_wire_id *out_node)
{
    nh_aes_cmac128_leaf_circuit(c, leaf_data, leaf_data_bytes, out_node, 2);
}

static void
node_hash_aes_cmac128_d7_inode_circuit(voleith_gf8_circuit_t *c,
                                       const gf8_wire_id *left,
                                       const gf8_wire_id *right,
                                       gf8_wire_id *out_node)
{
    nh_aes_cmac128_inode_circuit(c, left, right, out_node, 2);
}

static int
node_hash_aes_cmac128_d7_leaf_build_witness(const uint8_t *leaf_data,
                                            size_t leaf_data_bytes,
                                            uint8_t *inv_out)
{
    return nh_aes_cmac128_leaf_build_witness(leaf_data, leaf_data_bytes,
                                             inv_out, 2);
}

static int
node_hash_aes_cmac128_d7_inode_build_witness(const uint8_t *left,
                                             const uint8_t *right,
                                             uint8_t *inv_out)
{
    return nh_aes_cmac128_inode_build_witness(left, right, inv_out, 2);
}

/* ================================================================
 * vt instances
 *
 * The leaf_hash / inode_hash slots reuse the shared software helpers
 * directly: the node output is identical to the frozen / norm vts, so
 * there is no d7-specific software path.
 * ================================================================ */

_Static_assert(16 <= MERKLE_VT_MAX_NODE_BYTES,
               "aes-family node_bytes exceeds MERKLE_VT_MAX_NODE_BYTES");

const voleith_node_hash_vt voleith_node_hash_aes_dm_d7 = {
    .name = "aes-dm-d7",
    .node_bytes = 16,
    .cr_bits = 64,
    .leaf_invin_bytes = node_hash_aes_dm_d7_leaf_invin_bytes,
    .inode_invin_bytes = node_hash_aes_dm_d7_inode_invin_bytes,
    .leaf_circuit = node_hash_aes_dm_d7_leaf_circuit,
    .inode_circuit = node_hash_aes_dm_d7_inode_circuit,
    .leaf_build_witness = node_hash_aes_dm_d7_leaf_build_witness,
    .inode_build_witness = node_hash_aes_dm_d7_inode_build_witness,
    .leaf_hash = nh_aes_dm_leaf_hash,
    .inode_hash = nh_aes_dm_inode_hash,
};

const voleith_node_hash_vt voleith_node_hash_aes_cmac128_d7 = {
    .name = "aes-128-cmac-d7",
    .node_bytes = 16,
    .cr_bits = 64,
    .leaf_invin_bytes = node_hash_aes_cmac128_d7_leaf_invin_bytes,
    .inode_invin_bytes = node_hash_aes_cmac128_d7_inode_invin_bytes,
    .leaf_circuit = node_hash_aes_cmac128_d7_leaf_circuit,
    .inode_circuit = node_hash_aes_cmac128_d7_inode_circuit,
    .leaf_build_witness = node_hash_aes_cmac128_d7_leaf_build_witness,
    .inode_build_witness = node_hash_aes_cmac128_d7_inode_build_witness,
    .leaf_hash = nh_aes_cmac128_leaf_hash,
    .inode_hash = nh_aes_cmac128_inode_hash,
};
