/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_membership_bit_circuit.c - base-GF(2) ring-signature membership
 * circuit builder (ticket N3).  See rs_membership_bit_circuit.h.
 */

#include "rs_membership_bit_circuit.h"

#include "indexed_merkle_bit_vt_circuit.h"
#include "merkle_bit_vt_circuit.h"
#include "node_hash_bit_vt.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Node width ceiling in bits, for the fixed-size root / leaf scratch. */
#define NODE_BITS_MAX VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS

/*
 * Declare `n` witness wires, storing their ids into out (which must hold
 * n entries), or discarding them when out is NULL.
 */
static void
add_witness_run(voleith_circuit_t *c, size_t n, voleith_wire_id *out)
{
    for (size_t i = 0; i < n; i++) {
        voleith_wire_id w = voleith_circuit_add_witness(c);
        if (out != NULL)
            out[i] = w;
    }
}

int
voleith_rs_membership_bit_build_circuit(
    voleith_circuit_t *c, const voleith_rs_membership_bit_config_t *cfg,
    voleith_rs_membership_bit_layout_t *layout_out)
{
    const voleith_node_hash_bit_vt *tree_vt;
    const voleith_node_hash_bit_vt *owf_vt;
    voleith_rs_membership_bit_layout_t layout;
    size_t W, Wb; /* node bytes, node bits */
    size_t sk_first_bit, inst_first_bit;
    size_t dirs_pad;
    voleith_wire_id *sk_wires = NULL;
    voleith_wire_id *sibling_wires = NULL;
    voleith_wire_id *dir_wires = NULL;
    voleith_wire_id *root_inst_wires = NULL;
    voleith_wire_id *rev_low_value_wires = NULL;
    voleith_wire_id *rev_low_next_wires = NULL;
    voleith_wire_id *rev_next_index_wires = NULL;
    voleith_wire_id *rev_sibling_wires = NULL;
    voleith_wire_id *rev_dir_wires = NULL;
    voleith_wire_id *rev_root_inst_wires = NULL;
    voleith_wire_id leaf_node_wires[NODE_BITS_MAX];
    voleith_wire_id computed_root_wires[NODE_BITS_MAX];
    voleith_wire_id rev_computed_root_wires[NODE_BITS_MAX];
    int rc = -1;
    size_t i;

    if (c == NULL || cfg == NULL || layout_out == NULL)
        return -1;
    if (voleith_rs_membership_bit_validate(cfg) != 0)
        return -1;

    tree_vt = cfg->tree_hash;
    owf_vt = cfg->owf_hash ? cfg->owf_hash : cfg->tree_hash;
    W = tree_vt->node_bytes;
    if (W == 0 || W > VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES)
        return -1;
    Wb = W * 8u;

    memset(&layout, 0, sizeof(layout));

    dirs_pad = (8u - (cfg->depth_m % 8u)) % 8u;

    sk_first_bit = voleith_circuit_witness_count(c);
    inst_first_bit = voleith_circuit_instance_count(c);

    /* ---- external witness wires: sk | siblings | dirs(+pad) -------- */
    sk_wires = calloc(cfg->sk_bytes * 8u, sizeof(*sk_wires));
    sibling_wires = calloc(cfg->depth_m * Wb, sizeof(*sibling_wires));
    dir_wires = calloc(cfg->depth_m, sizeof(*dir_wires));
    if (sk_wires == NULL || sibling_wires == NULL || dir_wires == NULL)
        goto out;

    layout.sk_off = 0;
    layout.sk_bytes = cfg->sk_bytes;
    add_witness_run(c, cfg->sk_bytes * 8u, sk_wires);

    layout.siblings_off =
        (voleith_circuit_witness_count(c) - sk_first_bit) / 8u;
    layout.siblings_bytes = cfg->depth_m * W;
    add_witness_run(c, cfg->depth_m * Wb, sibling_wires);

    layout.dirs_off = (voleith_circuit_witness_count(c) - sk_first_bit) / 8u;
    layout.dirs_bits = cfg->depth_m;
    layout.dirs_bytes = (cfg->depth_m + 7u) / 8u;
    add_witness_run(c, cfg->depth_m, dir_wires);
    add_witness_run(c, dirs_pad, NULL);

    /* ---- revocation external witness wires ------------------------ */
    if (cfg->depth_r > 0) {
        const size_t IDX = VOLEITH_RSV1_BIT_REV_INDEX_BYTES;
        size_t rev_dirs_pad = (8u - (cfg->depth_r % 8u)) % 8u;

        rev_low_value_wires = calloc(Wb, sizeof(*rev_low_value_wires));
        rev_low_next_wires = calloc(Wb, sizeof(*rev_low_next_wires));
        rev_next_index_wires = calloc(IDX * 8u, sizeof(*rev_next_index_wires));
        rev_sibling_wires =
            calloc(cfg->depth_r * Wb, sizeof(*rev_sibling_wires));
        rev_dir_wires = calloc(cfg->depth_r, sizeof(*rev_dir_wires));
        if (rev_low_value_wires == NULL || rev_low_next_wires == NULL ||
            rev_next_index_wires == NULL || rev_sibling_wires == NULL ||
            rev_dir_wires == NULL)
            goto out;

        layout.rev_low_value_off =
            (voleith_circuit_witness_count(c) - sk_first_bit) / 8u;
        layout.rev_low_value_bytes = W;
        add_witness_run(c, Wb, rev_low_value_wires);

        layout.rev_low_next_off =
            (voleith_circuit_witness_count(c) - sk_first_bit) / 8u;
        layout.rev_low_next_bytes = W;
        add_witness_run(c, Wb, rev_low_next_wires);

        layout.rev_next_index_off =
            (voleith_circuit_witness_count(c) - sk_first_bit) / 8u;
        layout.rev_next_index_bytes = IDX;
        add_witness_run(c, IDX * 8u, rev_next_index_wires);

        layout.rev_siblings_off =
            (voleith_circuit_witness_count(c) - sk_first_bit) / 8u;
        layout.rev_siblings_bytes = cfg->depth_r * W;
        add_witness_run(c, cfg->depth_r * Wb, rev_sibling_wires);

        layout.rev_dirs_off =
            (voleith_circuit_witness_count(c) - sk_first_bit) / 8u;
        layout.rev_dirs_bits = cfg->depth_r;
        layout.rev_dirs_bytes = (cfg->depth_r + 7u) / 8u;
        add_witness_run(c, cfg->depth_r, rev_dir_wires);
        add_witness_run(c, rev_dirs_pad, NULL);
    }

    /* ---- instance wires: membership_root [| revocation_root] ------- */
    root_inst_wires = calloc(Wb, sizeof(*root_inst_wires));
    if (root_inst_wires == NULL)
        goto out;
    layout.inst_root_off = 0;
    layout.inst_root_bytes = W;
    for (i = 0; i < Wb; i++)
        root_inst_wires[i] = voleith_circuit_add_instance(c);

    if (cfg->depth_r > 0) {
        rev_root_inst_wires = calloc(Wb, sizeof(*rev_root_inst_wires));
        if (rev_root_inst_wires == NULL)
            goto out;
        layout.inst_rev_root_off = W;
        layout.inst_rev_root_bytes = W;
        for (i = 0; i < Wb; i++)
            rev_root_inst_wires[i] = voleith_circuit_add_instance(c);
    }

    /* ---- owf leaf circuit: sk -> leaf_node (appends owf inv_in) ---- */
    layout.owf_invin_off =
        (voleith_circuit_witness_count(c) - sk_first_bit) / 8u;
    layout.owf_invin_bytes = owf_vt->leaf_invin_bytes(cfg->sk_bytes);
    owf_vt->leaf_circuit(c, sk_wires, cfg->sk_bytes * 8u, leaf_node_wires);

    /* ---- membership path: leaf_node -> computed_root -------------- */
    layout.path_invin_off =
        (voleith_circuit_witness_count(c) - sk_first_bit) / 8u;
    layout.path_invin_per_level = tree_vt->inode_invin_bytes();
    layout.path_invin_bytes = cfg->depth_m * layout.path_invin_per_level;
    if (voleith_merkle_bit_vt_path_from_leaf_node_secret_dir(
            c, tree_vt, leaf_node_wires, sibling_wires, dir_wires, cfg->depth_m,
            computed_root_wires) != 0)
        goto out;

    for (i = 0; i < Wb; i++)
        voleith_circuit_assert_equal(c, computed_root_wires[i],
                                     root_inst_wires[i]);

    /* ---- revocation: non-membership of leaf_node in V ------------- */
    if (cfg->depth_r > 0) {
        const size_t IDX = VOLEITH_RSV1_BIT_REV_INDEX_BYTES;

        layout.rev_leaf_invin_off =
            (voleith_circuit_witness_count(c) - sk_first_bit) / 8u;
        layout.rev_leaf_invin_bytes = tree_vt->leaf_invin_bytes(2u * W + IDX);
        layout.rev_path_invin_off =
            layout.rev_leaf_invin_off + layout.rev_leaf_invin_bytes;
        layout.rev_path_invin_per_level = tree_vt->inode_invin_bytes();
        layout.rev_path_invin_bytes =
            cfg->depth_r * layout.rev_path_invin_per_level;

        if (voleith_indexed_merkle_bit_vt_nonmember_circuit_secret_dir(
                c, tree_vt, NULL, leaf_node_wires, Wb, rev_low_value_wires,
                rev_low_next_wires, rev_next_index_wires, IDX * 8u,
                rev_sibling_wires, rev_dir_wires, cfg->depth_r,
                rev_computed_root_wires) != 0)
            goto out;

        for (i = 0; i < Wb; i++)
            voleith_circuit_assert_equal(c, rev_computed_root_wires[i],
                                         rev_root_inst_wires[i]);

        layout.depth_r = cfg->depth_r;
        layout.rev_index_bytes = IDX;
    }

    if (!voleith_circuit_ok(c))
        goto out;

    /* ---- totals --------------------------------------------------- */
    layout.witness_bytes =
        (voleith_circuit_witness_count(c) - sk_first_bit + 7u) / 8u;
    layout.instance_bytes =
        (voleith_circuit_instance_count(c) - inst_first_bit + 7u) / 8u;
    layout.depth_m = cfg->depth_m;
    layout.node_bytes = W;

    *layout_out = layout;
    rc = 0;

out:
    free(sk_wires);
    free(sibling_wires);
    free(dir_wires);
    free(root_inst_wires);
    free(rev_low_value_wires);
    free(rev_low_next_wires);
    free(rev_next_index_wires);
    free(rev_sibling_wires);
    free(rev_dir_wires);
    free(rev_root_inst_wires);
    return rc;
}
