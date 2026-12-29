/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_gf8_circuit.c - composable ring-signature circuit builder.
 *
 * voleith_rs_build_circuit: the superset builder.  Mirrors
 * voleith_rs_membership_build_circuit (the V1 baseline) and inserts each
 * enabled module's branch in the canonical §1.3 order.  This file
 * currently implements the V2 nullifier branch; later tickets add the
 * V2 spent-set, V3 attribute, and V4 commitment branches.
 *
 * See rs_gf8_circuit.h for the contract.
 */

#include "rs_gf8_circuit.h"

#include "aes_cmac_d7_gf8_circuit.h"
#include "aes_cmac_norm_gf8_circuit.h"
#include "indexed_merkle_vt_gf8_circuit.h"
#include "kdf_ctr_cmac_d7_gf8_circuit.h"
#include "kdf_ctr_cmac_norm_gf8_circuit.h"
#include "merkle_vt_gf8_circuit.h"
#include "range_gf8_circuit.h"
#include "rs_leaf_gf8_circuit.h"
#include "rs_opener_gf8_circuit.h"

#include <stdlib.h>
#include <string.h>

int
voleith_rs_build_circuit(voleith_gf8_circuit_t *c,
                         const voleith_rs_config_t *cfg,
                         const voleith_params_t *params,
                         voleith_rs_layout_t *layout_out)
{
    const voleith_rs_membership_config_t *mcfg;
    const voleith_node_hash_vt *owf_vt;
    const voleith_node_hash_vt *tree_vt;
    size_t W;
    size_t leaf_invin_bytes;
    size_t inode_invin_bytes;
    int nullifier_enabled;
    int commit_enabled;
    size_t commit_total;
    size_t commit_id_first = 0;
    size_t commit_inst_first = 0;
    const voleith_rs_attr_schema_t *schema;
    size_t attr_total;
    size_t bounds_total;
    size_t attr_first_wit = 0;
    size_t bounds_inst_first = 0;
    size_t base_wit;
    size_t base_inst;
    size_t dirs_first_wit;
    size_t siblings_first_wit;
    size_t leaf_invin_first_wit;
    size_t path_invin_first_wit;
    size_t root_inst_first;
    size_t scope_inst_first = 0;
    size_t t_inst_first = 0;
    voleith_rs_layout_t layout;
    voleith_gf8_wire_id *sk_wires = NULL;
    voleith_gf8_wire_id *attr_wires = NULL;
    voleith_gf8_wire_id *bounds_wires = NULL;
    voleith_gf8_wire_id *idrand_wires = NULL;
    voleith_gf8_wire_id *c_inst_wires = NULL;
    voleith_gf8_wire_id *dir_wires = NULL;
    voleith_gf8_wire_id *sibling_wires = NULL;
    voleith_gf8_wire_id *root_inst_wires = NULL;
    voleith_gf8_wire_id *scope_inst_wires = NULL;
    voleith_gf8_wire_id *t_inst_wires = NULL;
    voleith_gf8_wire_id *rev_low_value_wires = NULL;
    voleith_gf8_wire_id *rev_low_next_wires = NULL;
    voleith_gf8_wire_id *rev_next_index_wires = NULL;
    voleith_gf8_wire_id *rev_dir_wires = NULL;
    voleith_gf8_wire_id *rev_sibling_wires = NULL;
    voleith_gf8_wire_id *rev_root_inst_wires = NULL;
    voleith_gf8_wire_id *spent_low_value_wires = NULL;
    voleith_gf8_wire_id *spent_low_next_wires = NULL;
    voleith_gf8_wire_id *spent_next_index_wires = NULL;
    voleith_gf8_wire_id *spent_dir_wires = NULL;
    voleith_gf8_wire_id *spent_sibling_wires = NULL;
    voleith_gf8_wire_id *spent_root_inst_wires = NULL;
    voleith_gf8_wire_id leaf_node_wires[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_wire_id computed_root_wires[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_wire_id
        rev_computed_root_wires[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_wire_id
        spent_computed_root_wires[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_wire_id c_computed_wires[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_wire_id t_computed_wires[VOLEITH_RS_NULLIFIER_MAX_BYTES];
    size_t t_bytes;
    int rc = -1;
    size_t i;

    /* ---- V6 epoch locals ------------------------------------------- */
    int epoch_enabled;
    const voleith_node_hash_vt *epoch_vt = NULL;
    size_t epoch_sk_bytes = 0;
    size_t salt_bytes = 0;
    size_t epoch_leaf_invin_bytes = 0;
    size_t epoch_inode_invin_bytes = 0;
    size_t epoch_sk_first = 0;
    size_t salt_first = 0;
    size_t epoch_sib_first = 0;
    size_t epoch_dirs_inst_first = 0;
    size_t epoch_leaf_invin_first = 0;
    size_t epoch_path_invin_first = 0;
    voleith_gf8_wire_id *sk_t_wires = NULL;
    voleith_gf8_wire_id *salt_wires = NULL;
    voleith_gf8_wire_id *epoch_sibling_wires = NULL;
    voleith_gf8_wire_id *epoch_dir_inst_wires = NULL;
    voleith_gf8_wire_id *owf_tail_wires = NULL;
    voleith_gf8_wire_id ht_wires[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_wire_id epoch_root_wires[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    const voleith_gf8_wire_id *prf_key_wires;
    size_t prf_key_bytes;
    int owf_used;
    size_t owf_preimage;

    /* ---- V5 opener locals ------------------------------------------ */
    int opener_enabled;
    const voleith_rs_opener_argus_params_t *op_params = NULL;
    size_t id_bytes = 0;        /* = key_bytes = lambda/8 (0 when off) */
    size_t opener_id_first = 0; /* witness index of the dedicated id */
    const voleith_gf8_wire_id *id_wires =
        NULL; /* the id leaf-preimage handle */
    voleith_gf8_wire_id *opener_id_wires = NULL;
    voleith_gf8_wire_id *opener_support_wires =
        NULL;                                   /* msg_bytes packed support */
    voleith_gf8_wire_id *opener_s_wires = NULL; /* p syndrome bit instance */
    voleith_gf8_wire_id *opener_tag_ct_wires =
        NULL; /* key_bytes tag_ct instance */
    size_t opener_support_first = 0;
    size_t opener_s_inst_first = 0;
    size_t opener_tag_ct_first = 0;

    if (c == NULL || cfg == NULL || params == NULL || layout_out == NULL)
        return -1;
    if (params->vole_kind != VOLEITH_VOLE_V2 &&
        params->vole_kind != VOLEITH_VOLE_V3_CRT)
        return -1;
    if (voleith_rs_config_validate(cfg) != 0)
        return -1;
    /*
     * The opener relation is degree idx_bits + 1 and its key derivation uses
     * the degree-7 S-box form; a v2 set proves neither.
     */
    if (cfg->enable_opener && params->vole_kind != VOLEITH_VOLE_V3_CRT)
        return -1;

    mcfg = &cfg->membership;
    t_bytes = voleith_rs_nullifier_bytes(cfg);
    nullifier_enabled = cfg->scope_bytes > 0;
    commit_enabled = cfg->enable_commitment != 0;
    commit_total =
        commit_enabled ? cfg->commit_id_bytes + cfg->commit_rand_bytes : 0;

    /* V5 opener: the id (= key_bytes = lambda/8) joins the leaf preimage (Q2)
     * and, when V4 is also on, is the same witness as the commitment id (Q8,
     * enforced by config_validate: commit_id_bytes == key_bytes). */
    opener_enabled = cfg->enable_opener != 0;
    if (opener_enabled) {
        op_params = voleith_rs_opener_argus_params(cfg->opener_set);
        if (op_params == NULL) /* validate already rejects this; guard anyway */
            return -1;
        id_bytes = op_params->key_bytes;
    }

    /* V6: the leaf secret is sk_t via the epoch subtree; membership.sk_bytes
     * is 0 (EP.CFG), so the nullifier PRF keys off sk_t (Q5). */
    epoch_enabled = cfg->depth_e > 0;
    epoch_sk_bytes = epoch_enabled ? cfg->epoch_sk_bytes : 0;
    salt_bytes = epoch_enabled ? cfg->leaf_salt_bytes : 0;
    prf_key_bytes = epoch_enabled ? epoch_sk_bytes : mcfg->sk_bytes;

    /* V2 PRF key is the AES-CMAC key, so it must be a valid AES key width.
     * (config_validate floors membership.sk_bytes >= 1 for non-V6 and pins
     * epoch_sk_bytes in {16,32} for V6, but the AES-width requirement only
     * applies when the nullifier module is on.) */
    if (nullifier_enabled && prf_key_bytes != 16 && prf_key_bytes != 32)
        return -1;

    tree_vt = mcfg->tree_hash;
    owf_vt = mcfg->owf_hash ? mcfg->owf_hash : mcfg->tree_hash;
    W = tree_vt->node_bytes;
    if (W > VOLEITH_MERKLE_VT_MAX_NODE_BYTES)
        return -1;

    /* V3 attribute totals: attr_total = sum of field widths (the leaf
     * preimage extension); bounds_total = public bound bytes (EQ -> one
     * width-byte target, RANGE -> width-byte low + high). */
    schema = cfg->attr_schema;
    attr_total = 0;
    bounds_total = 0;
    if (schema != NULL) {
        for (i = 0; i < schema->n_fields; i++) {
            attr_total += schema->fields[i].width_bytes;
            if (schema->fields[i].pred == VOLEITH_RS_ATTR_PRED_EQ)
                bounds_total += schema->fields[i].width_bytes;
            else if (schema->fields[i].pred == VOLEITH_RS_ATTR_PRED_RANGE)
                bounds_total += 2 * schema->fields[i].width_bytes;
        }
    }

    if (epoch_enabled) {
        epoch_vt = cfg->epoch_hash ? cfg->epoch_hash : tree_vt;
        epoch_leaf_invin_bytes = epoch_vt->leaf_invin_bytes(epoch_sk_bytes);
        epoch_inode_invin_bytes = epoch_vt->inode_invin_bytes();
    }

    /*
     * OWF leaf preimage.  Non-V6: sk || attrs.  V6 + V3: epoch_root ||
     * attrs || salt (the epoch root heads the preimage in sk's slot).  V6
     * without V3: the leaf IS epoch_root and no OWF runs.  The V5 opener
     * appends the lambda/8 id (Q2), which forces an OWF even in the
     * V6-no-V3 case.
     */
    if (epoch_enabled) {
        if (schema != NULL || opener_enabled) {
            owf_used = 1;
            owf_preimage = W + attr_total + salt_bytes + id_bytes;
        } else {
            owf_used = 0;
            owf_preimage = 0;
        }
    } else {
        owf_used = 1;
        owf_preimage = mcfg->sk_bytes + attr_total + id_bytes;
    }
    leaf_invin_bytes = owf_used ? owf_vt->leaf_invin_bytes(owf_preimage) : 0;
    inode_invin_bytes = tree_vt->inode_invin_bytes();

    base_wit = voleith_gf8_circuit_witness_count(c);
    base_inst = voleith_gf8_circuit_instance_count(c);

    memset(&layout, 0, sizeof(layout));
    layout.vole_kind = params->vole_kind;

    /* ---- 1. sk witness wires ---------------------------------------- */
    sk_wires = calloc(mcfg->sk_bytes, sizeof(*sk_wires));
    if (sk_wires == NULL)
        goto out;
    for (i = 0; i < mcfg->sk_bytes; i++)
        sk_wires[i] = voleith_gf8_add_witness(c);

    /* ---- [V6] 1b. sk_t + leaf salt witness (sk's slot) ------------- */
    if (epoch_enabled) {
        epoch_sk_first = voleith_gf8_circuit_witness_count(c);
        sk_t_wires = calloc(epoch_sk_bytes, sizeof(*sk_t_wires));
        if (sk_t_wires == NULL)
            goto out;
        for (i = 0; i < epoch_sk_bytes; i++)
            sk_t_wires[i] = voleith_gf8_add_witness(c);

        if (salt_bytes > 0) {
            salt_first = voleith_gf8_circuit_witness_count(c);
            salt_wires = calloc(salt_bytes, sizeof(*salt_wires));
            if (salt_wires == NULL)
                goto out;
            for (i = 0; i < salt_bytes; i++)
                salt_wires[i] = voleith_gf8_add_witness(c);
        }
    }
    prf_key_wires = epoch_enabled ? sk_t_wires : sk_wires;

    /* ---- [V3] 2. attribute witness wires (leaf preimage tail) ------- */
    if (attr_total > 0) {
        attr_first_wit = voleith_gf8_circuit_witness_count(c);
        attr_wires = calloc(attr_total, sizeof(*attr_wires));
        if (attr_wires == NULL)
            goto out;
        for (i = 0; i < attr_total; i++)
            attr_wires[i] = voleith_gf8_add_witness(c);
    }

    /* ---- [V6] epoch sibling witness wires -------------------------- */
    if (epoch_enabled) {
        epoch_sib_first = voleith_gf8_circuit_witness_count(c);
        epoch_sibling_wires =
            calloc(cfg->depth_e * W, sizeof(*epoch_sibling_wires));
        if (epoch_sibling_wires == NULL)
            goto out;
        for (i = 0; i < cfg->depth_e * W; i++)
            epoch_sibling_wires[i] = voleith_gf8_add_witness(c);
    }

    /* ---- 3. membership dir witness wires ---------------------------- */
    dirs_first_wit = voleith_gf8_circuit_witness_count(c);
    dir_wires = calloc(mcfg->depth_m, sizeof(*dir_wires));
    if (dir_wires == NULL)
        goto out;
    for (i = 0; i < mcfg->depth_m; i++)
        dir_wires[i] = voleith_gf8_add_witness(c);

    /* ---- 3. membership sibling witness wires ------------------------ */
    siblings_first_wit = voleith_gf8_circuit_witness_count(c);
    sibling_wires = calloc(mcfg->depth_m * W, sizeof(*sibling_wires));
    if (sibling_wires == NULL)
        goto out;
    for (i = 0; i < mcfg->depth_m * W; i++)
        sibling_wires[i] = voleith_gf8_add_witness(c);

    /* ---- [V6] epoch direction instance wires (first instance) ------ */
    if (epoch_enabled) {
        epoch_dirs_inst_first = voleith_gf8_circuit_instance_count(c);
        epoch_dir_inst_wires =
            calloc(cfg->depth_e, sizeof(*epoch_dir_inst_wires));
        if (epoch_dir_inst_wires == NULL)
            goto out;
        for (i = 0; i < cfg->depth_e; i++)
            epoch_dir_inst_wires[i] = voleith_gf8_add_instance(c);
    }

    /* ---- 4. membership_root instance wires -------------------------- */
    root_inst_first = voleith_gf8_circuit_instance_count(c);
    root_inst_wires = calloc(W, sizeof(*root_inst_wires));
    if (root_inst_wires == NULL)
        goto out;
    for (i = 0; i < W; i++)
        root_inst_wires[i] = voleith_gf8_add_instance(c);

    /* ---- [V4] commit id + rand witness, C instance (§1.3 steps 6-8) - */
    if (commit_enabled) {
        commit_id_first = voleith_gf8_circuit_witness_count(c);
        idrand_wires = calloc(commit_total, sizeof(*idrand_wires));
        if (idrand_wires == NULL)
            goto out;
        for (i = 0; i < commit_total; i++)
            idrand_wires[i] = voleith_gf8_add_witness(c);

        commit_inst_first = voleith_gf8_circuit_instance_count(c);
        c_inst_wires = calloc(W, sizeof(*c_inst_wires));
        if (c_inst_wires == NULL)
            goto out;
        for (i = 0; i < W; i++)
            c_inst_wires[i] = voleith_gf8_add_instance(c);
    }

    /* ---- [V5] id leaf-preimage handle (Q2/Q8) ---------------------- *
     * When V4 is on, the id IS the first id_bytes of the commitment id/rand
     * witness (one shared witness, never re-witnessed).  When V4 is off, a
     * dedicated id witness is declared here, in the commitment id's slot. */
    if (opener_enabled) {
        if (commit_enabled) {
            opener_id_first = commit_id_first;
            id_wires = idrand_wires; /* first id_bytes = the id */
        } else {
            opener_id_first = voleith_gf8_circuit_witness_count(c);
            opener_id_wires = calloc(id_bytes, sizeof(*opener_id_wires));
            if (opener_id_wires == NULL)
                goto out;
            for (i = 0; i < id_bytes; i++)
                opener_id_wires[i] = voleith_gf8_add_witness(c);
            id_wires = opener_id_wires;
        }
    }

    /* ---- [V2] scope + T instance wires (declared before revocation) - */
    if (nullifier_enabled) {
        scope_inst_first = voleith_gf8_circuit_instance_count(c);
        scope_inst_wires = calloc(cfg->scope_bytes, sizeof(*scope_inst_wires));
        if (scope_inst_wires == NULL)
            goto out;
        for (i = 0; i < cfg->scope_bytes; i++)
            scope_inst_wires[i] = voleith_gf8_add_instance(c);

        t_inst_first = voleith_gf8_circuit_instance_count(c);
        t_inst_wires = calloc(t_bytes, sizeof(*t_inst_wires));
        if (t_inst_wires == NULL)
            goto out;
        for (i = 0; i < t_bytes; i++)
            t_inst_wires[i] = voleith_gf8_add_instance(c);
    }

    /* ---- [V3] predicate bound instance wires (after T, §1.3 step 11) - */
    if (bounds_total > 0) {
        bounds_inst_first = voleith_gf8_circuit_instance_count(c);
        bounds_wires = calloc(bounds_total, sizeof(*bounds_wires));
        if (bounds_wires == NULL)
            goto out;
        for (i = 0; i < bounds_total; i++)
            bounds_wires[i] = voleith_gf8_add_instance(c);
    }

    /* ---- [V6] A0. epoch subtree: h_t = leaf(sk_t); epoch_root walk --- */
    if (epoch_enabled) {
        epoch_leaf_invin_first = voleith_gf8_circuit_witness_count(c);
        epoch_vt->leaf_circuit(c, sk_t_wires, epoch_sk_bytes, ht_wires);

        epoch_path_invin_first = voleith_gf8_circuit_witness_count(c);
        if (voleith_merkle_vt_gf8_path_from_leaf_node_public_dir(
                c, epoch_vt, ht_wires, epoch_sibling_wires,
                epoch_dir_inst_wires, cfg->depth_e, epoch_root_wires) != 0)
            goto out;
    }

    /* ---- A. leaf circuit --------------------------------------------
     * leaf_node = OWF(head || attributes || [salt] || [id]), with head = sk
     * (non-V6) or epoch_root (V6).  salt is V6-only; id is opener-only (Q2).
     * The one no-OWF case is V6 without V3 and without the opener: the leaf
     * IS epoch_root.
     */
    leaf_invin_first_wit = voleith_gf8_circuit_witness_count(c);
    if (epoch_enabled && schema == NULL && !opener_enabled) {
        for (i = 0; i < W; i++)
            leaf_node_wires[i] = epoch_root_wires[i];
    } else {
        const voleith_gf8_wire_id *head =
            epoch_enabled ? epoch_root_wires : sk_wires;
        size_t head_bytes = epoch_enabled ? W : mcfg->sk_bytes;
        size_t tail = attr_total + salt_bytes + id_bytes;
        size_t off = 0;
        owf_tail_wires = calloc(tail > 0 ? tail : 1, sizeof(*owf_tail_wires));
        if (owf_tail_wires == NULL)
            goto out;
        for (i = 0; i < attr_total; i++)
            owf_tail_wires[off++] = attr_wires[i];
        for (i = 0; i < salt_bytes; i++) /* salt_bytes == 0 unless V6+V3 */
            owf_tail_wires[off++] = salt_wires[i];
        for (i = 0; i < id_bytes; i++) /* id_bytes == 0 unless opener on */
            owf_tail_wires[off++] = id_wires[i];
        if (voleith_rs_leaf_gf8_build_circuit(c, owf_vt, head, head_bytes,
                                              owf_tail_wires, tail,
                                              leaf_node_wires) != 0)
            goto out;
    }

    /* ---- B. merkle path from leaf_node to computed root ------------- */
    path_invin_first_wit = voleith_gf8_circuit_witness_count(c);
    if (voleith_merkle_vt_gf8_path_from_leaf_node_secret_dir(
            c, tree_vt, leaf_node_wires, sibling_wires, dir_wires,
            mcfg->depth_m, computed_root_wires) != 0)
        goto out;

    /* ---- C. bind computed root to membership_root instance ---------- */
    for (i = 0; i < W; i++)
        voleith_gf8_assert_equal(c, computed_root_wires[i], root_inst_wires[i]);

    /* ---- 8. membership layout (offsets = wire-index - base) --------- */
    layout.membership.sk_off = 0;
    layout.membership.sk_bytes = mcfg->sk_bytes;
    layout.membership.dirs_off = dirs_first_wit - base_wit;
    layout.membership.dirs_bytes = mcfg->depth_m;
    layout.membership.siblings_off = siblings_first_wit - base_wit;
    layout.membership.siblings_bytes = mcfg->depth_m * W;
    layout.membership.owf_invin_off = leaf_invin_first_wit - base_wit;
    layout.membership.owf_invin_bytes = leaf_invin_bytes;
    layout.membership.path_invin_off = path_invin_first_wit - base_wit;
    layout.membership.path_invin_per_level = inode_invin_bytes;
    layout.membership.path_invin_bytes = mcfg->depth_m * inode_invin_bytes;
    layout.membership.inst_root_off = root_inst_first - base_inst;
    layout.membership.inst_root_bytes = W;
    layout.membership.depth_m = mcfg->depth_m;
    layout.membership.node_bytes = W;

    /* ---- [V6] epoch layout ----------------------------------------- */
    if (epoch_enabled) {
        layout.epoch_sk_off = epoch_sk_first - base_wit;
        layout.epoch_sk_bytes = epoch_sk_bytes;
        if (salt_bytes > 0) {
            layout.salt_off = salt_first - base_wit;
            layout.salt_bytes = salt_bytes;
        }
        layout.epoch_siblings_off = epoch_sib_first - base_wit;
        layout.epoch_siblings_bytes = cfg->depth_e * W;
        layout.epoch_leaf_invin_off = epoch_leaf_invin_first - base_wit;
        layout.epoch_leaf_invin_bytes = epoch_leaf_invin_bytes;
        layout.epoch_path_invin_off = epoch_path_invin_first - base_wit;
        layout.epoch_path_invin_per_level = epoch_inode_invin_bytes;
        layout.epoch_path_invin_bytes = cfg->depth_e * epoch_inode_invin_bytes;
        layout.inst_epoch_dirs_off = epoch_dirs_inst_first - base_inst;
        layout.inst_epoch_dirs_bytes = cfg->depth_e;
        layout.depth_e = cfg->depth_e;
    }

    /* ---- D. [V4] commitment: C_computed = H(id || rand) ------------- */
    if (commit_enabled) {
        size_t commit_invin_first = voleith_gf8_circuit_witness_count(c);

        tree_vt->leaf_circuit(c, idrand_wires, commit_total, c_computed_wires);
        for (i = 0; i < W; i++)
            voleith_gf8_assert_equal(c, c_computed_wires[i], c_inst_wires[i]);

        layout.commit_id_off = commit_id_first - base_wit;
        layout.commit_id_bytes = cfg->commit_id_bytes;
        layout.commit_rand_off =
            (commit_id_first - base_wit) + cfg->commit_id_bytes;
        layout.commit_rand_bytes = cfg->commit_rand_bytes;
        layout.commit_invin_off = commit_invin_first - base_wit;
        layout.commit_invin_bytes = tree_vt->leaf_invin_bytes(commit_total);
        layout.inst_commit_off = commit_inst_first - base_inst;
        layout.inst_commit_bytes = W;
    }

    /* ---- E. [V2] nullifier ------------------------------------------ */
    /*
     * The PRF's S-box form follows the prover: the norm twin on a v2 set,
     * the degree-7 twin on a v3 set.  A v2 set does not prove degree 7 and a
     * v3 set does not prove norm.  All twins compute the same T.
     */
    if (nullifier_enabled) {
        size_t nullifier_invin_first = voleith_gf8_circuit_witness_count(c);
        int d7 = (params->vole_kind == VOLEITH_VOLE_V3_CRT);

        if (t_bytes == VOLEITH_RS_NULLIFIER_BYTES) {
            /* <= 128-bit-CR tree: raw 16-byte tag T = AES-CMAC(sk, scope). */
            if (d7) {
                voleith_aes_cmac_d7_gf8_circuit(
                    c, prf_key_wires, prf_key_bytes, scope_inst_wires,
                    cfg->scope_bytes, t_computed_wires);
                layout.nullifier_invin_bytes =
                    voleith_aes_cmac_d7_gf8_witness_bytes(prf_key_bytes,
                                                          cfg->scope_bytes) -
                    prf_key_bytes;
            } else {
                voleith_aes_cmac_norm_gf8_circuit(
                    c, prf_key_wires, prf_key_bytes, scope_inst_wires,
                    cfg->scope_bytes, t_computed_wires);
                layout.nullifier_invin_bytes =
                    voleith_aes_cmac_norm_gf8_witness_bytes(prf_key_bytes,
                                                            cfg->scope_bytes) -
                    prf_key_bytes;
            }
        } else {
            /*
             * >= 256-bit-CR tree: T = SP 800-108 KDF-CTR-CMAC(sk, ...) at
             * L = t_bytes*8 bits.  FixedInputData = Label || 0x00 || scope
             * || [L]_2; Label and [L]_2 are constant wires, scope reuses the
             * public instance wires.
             */
            const char *label = VOLEITH_RS_NULLIFIER_KDF_LABEL;
            voleith_gf8_wire_id *fi = NULL;
            size_t fi_bytes;
            size_t l_bits;
            size_t p = 0;
            size_t j;
            int kdf_rc;

            fi_bytes =
                VOLEITH_RS_NULLIFIER_KDF_LABEL_BYTES + 1 + cfg->scope_bytes + 4;
            l_bits = t_bytes * 8u;
            fi = calloc(fi_bytes, sizeof(*fi));
            if (fi == NULL)
                goto out;
            for (j = 0; j < VOLEITH_RS_NULLIFIER_KDF_LABEL_BYTES; j++)
                fi[p++] = voleith_gf8_add_const(c, (uint8_t)label[j]);
            fi[p++] = voleith_gf8_add_const(c, 0x00);
            for (j = 0; j < cfg->scope_bytes; j++)
                fi[p++] = scope_inst_wires[j];
            fi[p++] =
                voleith_gf8_add_const(c, (uint8_t)((l_bits >> 24) & 0xFF));
            fi[p++] =
                voleith_gf8_add_const(c, (uint8_t)((l_bits >> 16) & 0xFF));
            fi[p++] = voleith_gf8_add_const(c, (uint8_t)((l_bits >> 8) & 0xFF));
            fi[p++] = voleith_gf8_add_const(c, (uint8_t)(l_bits & 0xFF));

            if (d7)
                kdf_rc = voleith_kdf_ctr_cmac_d7_gf8_circuit(
                    c, prf_key_wires, prf_key_bytes, fi, fi_bytes,
                    t_computed_wires, t_bytes);
            else
                kdf_rc = voleith_kdf_ctr_cmac_norm_gf8_circuit(
                    c, prf_key_wires, prf_key_bytes, fi, fi_bytes,
                    t_computed_wires, t_bytes);
            free(fi);
            if (kdf_rc != 0)
                goto out;
            layout.nullifier_invin_bytes =
                (d7 ? voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(
                          prf_key_bytes, t_bytes, fi_bytes)
                    : voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(
                          prf_key_bytes, t_bytes, fi_bytes)) -
                prf_key_bytes;
        }

        for (i = 0; i < t_bytes; i++)
            voleith_gf8_assert_equal(c, t_computed_wires[i], t_inst_wires[i]);

        layout.nullifier_invin_off = nullifier_invin_first - base_wit;
        layout.inst_scope_off = scope_inst_first - base_inst;
        layout.inst_scope_bytes = cfg->scope_bytes;
        layout.inst_t_off = t_inst_first - base_inst;
        layout.inst_t_bytes = t_bytes;
    }

    /* ---- [V3] attribute layout + F. predicate gates ---------------- */
    if (schema != NULL) {
        size_t attr_cursor = 0;  /* byte offset within attr_wires */
        size_t bound_cursor = 0; /* byte offset within bounds_wires */

        layout.attr_off = attr_first_wit - base_wit;
        layout.attr_bytes = attr_total;
        if (bounds_total > 0) {
            layout.inst_bounds_off = bounds_inst_first - base_inst;
            layout.inst_bounds_bytes = bounds_total;
        }

        for (i = 0; i < schema->n_fields; i++) {
            size_t w = schema->fields[i].width_bytes;
            const voleith_gf8_wire_id *field = attr_wires + attr_cursor;

            switch (schema->fields[i].pred) {
            case VOLEITH_RS_ATTR_PRED_EQ:
                for (size_t j = 0; j < w; j++)
                    voleith_gf8_assert_equal(c, field[j],
                                             bounds_wires[bound_cursor + j]);
                bound_cursor += w;
                break;
            case VOLEITH_RS_ATTR_PRED_RANGE:
                voleith_assert_in_range_gf8(c, field,
                                            bounds_wires + bound_cursor,
                                            bounds_wires + bound_cursor + w, w);
                bound_cursor += 2 * w;
                break;
            case VOLEITH_RS_ATTR_PRED_NONE:
            default:
                break;
            }
            attr_cursor += w;
        }

        /* Q5: optional escape-hatch callback over the attribute wires,
         * after the built-in schema pass.  Receives wire IDs only.  Its
         * gates are bound by the proof's circuit fingerprint
         * (voleith_gf8_circuit_fingerprint, checked at verify time by
         * voleith_proof_header_check_identity_gf8), NOT by fs_seed: the
         * config fingerprint absorbed into fs_seed deliberately excludes
         * the custom_predicate function pointer. */
        if (cfg->custom_predicate != NULL)
            cfg->custom_predicate(c, attr_wires, attr_total,
                                  cfg->custom_predicate_ctx);
    }

    /* ---- G. revocation branch (cfg->membership.depth_r > 0) --------- */
    if (mcfg->depth_r > 0) {
        const size_t IDX = VOLEITH_RSV1_REV_INDEX_BYTES;
        size_t leaf_data_bytes = 2 * W + IDX;
        size_t rev_leaf_invin_bytes =
            tree_vt->leaf_invin_bytes(leaf_data_bytes);
        size_t rev_low_value_first_wit;
        size_t rev_low_next_first_wit;
        size_t rev_next_index_first_wit;
        size_t rev_dirs_first_wit;
        size_t rev_siblings_first_wit;
        size_t rev_root_inst_first;
        size_t rev_leaf_invin_first_wit;
        size_t rev_path_invin_first_wit;

        rev_low_value_first_wit = voleith_gf8_circuit_witness_count(c);
        rev_low_value_wires = calloc(W, sizeof(*rev_low_value_wires));
        if (rev_low_value_wires == NULL)
            goto out;
        for (i = 0; i < W; i++)
            rev_low_value_wires[i] = voleith_gf8_add_witness(c);

        rev_low_next_first_wit = voleith_gf8_circuit_witness_count(c);
        rev_low_next_wires = calloc(W, sizeof(*rev_low_next_wires));
        if (rev_low_next_wires == NULL)
            goto out;
        for (i = 0; i < W; i++)
            rev_low_next_wires[i] = voleith_gf8_add_witness(c);

        rev_next_index_first_wit = voleith_gf8_circuit_witness_count(c);
        rev_next_index_wires = calloc(IDX, sizeof(*rev_next_index_wires));
        if (rev_next_index_wires == NULL)
            goto out;
        for (i = 0; i < IDX; i++)
            rev_next_index_wires[i] = voleith_gf8_add_witness(c);

        rev_dirs_first_wit = voleith_gf8_circuit_witness_count(c);
        rev_dir_wires = calloc(mcfg->depth_r, sizeof(*rev_dir_wires));
        if (rev_dir_wires == NULL)
            goto out;
        for (i = 0; i < mcfg->depth_r; i++)
            rev_dir_wires[i] = voleith_gf8_add_witness(c);

        rev_siblings_first_wit = voleith_gf8_circuit_witness_count(c);
        rev_sibling_wires =
            calloc(mcfg->depth_r * W, sizeof(*rev_sibling_wires));
        if (rev_sibling_wires == NULL)
            goto out;
        for (i = 0; i < mcfg->depth_r * W; i++)
            rev_sibling_wires[i] = voleith_gf8_add_witness(c);

        rev_root_inst_first = voleith_gf8_circuit_instance_count(c);
        rev_root_inst_wires = calloc(W, sizeof(*rev_root_inst_wires));
        if (rev_root_inst_wires == NULL)
            goto out;
        for (i = 0; i < W; i++)
            rev_root_inst_wires[i] = voleith_gf8_add_instance(c);

        rev_leaf_invin_first_wit = voleith_gf8_circuit_witness_count(c);
        if (voleith_merkle_vt_gf8_indexed_nonmember_circuit_secret_dir(
                c, tree_vt, leaf_node_wires, W, rev_low_value_wires,
                rev_low_next_wires, rev_next_index_wires, IDX,
                rev_sibling_wires, rev_dir_wires, mcfg->depth_r,
                rev_computed_root_wires) != 0)
            goto out;
        rev_path_invin_first_wit =
            rev_leaf_invin_first_wit + rev_leaf_invin_bytes;

        for (i = 0; i < W; i++)
            voleith_gf8_assert_equal(c, rev_computed_root_wires[i],
                                     rev_root_inst_wires[i]);

        layout.membership.rev_low_value_off =
            rev_low_value_first_wit - base_wit;
        layout.membership.rev_low_value_bytes = W;
        layout.membership.rev_low_next_off = rev_low_next_first_wit - base_wit;
        layout.membership.rev_low_next_bytes = W;
        layout.membership.rev_next_index_off =
            rev_next_index_first_wit - base_wit;
        layout.membership.rev_next_index_bytes = IDX;
        layout.membership.rev_dirs_off = rev_dirs_first_wit - base_wit;
        layout.membership.rev_dirs_bytes = mcfg->depth_r;
        layout.membership.rev_siblings_off = rev_siblings_first_wit - base_wit;
        layout.membership.rev_siblings_bytes = mcfg->depth_r * W;
        layout.membership.rev_leaf_invin_off =
            rev_leaf_invin_first_wit - base_wit;
        layout.membership.rev_leaf_invin_bytes = rev_leaf_invin_bytes;
        layout.membership.rev_path_invin_off =
            rev_path_invin_first_wit - base_wit;
        layout.membership.rev_path_invin_per_level = inode_invin_bytes;
        layout.membership.rev_path_invin_bytes =
            mcfg->depth_r * inode_invin_bytes;
        layout.membership.inst_rev_root_off = rev_root_inst_first - base_inst;
        layout.membership.inst_rev_root_bytes = W;
        layout.membership.depth_r = mcfg->depth_r;
        layout.membership.rev_index_bytes = IDX;
    }

    /* ---- H. [V2] spent-set non-membership on T (cfg->depth_s > 0) -- */
    if (cfg->depth_s > 0) {
        const size_t TV = t_bytes; /* nullifier value width (16 or 32) */
        const size_t IDX = VOLEITH_RSV1_REV_INDEX_BYTES; /* 8 */
        size_t spent_leaf_data_bytes = 2 * TV + IDX;
        size_t spent_leaf_invin_bytes =
            tree_vt->leaf_invin_bytes(spent_leaf_data_bytes);
        size_t spent_low_value_first;
        size_t spent_low_next_first;
        size_t spent_next_index_first;
        size_t spent_dirs_first;
        size_t spent_siblings_first;
        size_t spent_root_inst_first;
        size_t spent_leaf_invin_first;
        size_t spent_path_invin_first;

        spent_low_value_first = voleith_gf8_circuit_witness_count(c);
        spent_low_value_wires = calloc(TV, sizeof(*spent_low_value_wires));
        if (spent_low_value_wires == NULL)
            goto out;
        for (i = 0; i < TV; i++)
            spent_low_value_wires[i] = voleith_gf8_add_witness(c);

        spent_low_next_first = voleith_gf8_circuit_witness_count(c);
        spent_low_next_wires = calloc(TV, sizeof(*spent_low_next_wires));
        if (spent_low_next_wires == NULL)
            goto out;
        for (i = 0; i < TV; i++)
            spent_low_next_wires[i] = voleith_gf8_add_witness(c);

        spent_next_index_first = voleith_gf8_circuit_witness_count(c);
        spent_next_index_wires = calloc(IDX, sizeof(*spent_next_index_wires));
        if (spent_next_index_wires == NULL)
            goto out;
        for (i = 0; i < IDX; i++)
            spent_next_index_wires[i] = voleith_gf8_add_witness(c);

        spent_dirs_first = voleith_gf8_circuit_witness_count(c);
        spent_dir_wires = calloc(cfg->depth_s, sizeof(*spent_dir_wires));
        if (spent_dir_wires == NULL)
            goto out;
        for (i = 0; i < cfg->depth_s; i++)
            spent_dir_wires[i] = voleith_gf8_add_witness(c);

        spent_siblings_first = voleith_gf8_circuit_witness_count(c);
        spent_sibling_wires =
            calloc(cfg->depth_s * W, sizeof(*spent_sibling_wires));
        if (spent_sibling_wires == NULL)
            goto out;
        for (i = 0; i < cfg->depth_s * W; i++)
            spent_sibling_wires[i] = voleith_gf8_add_witness(c);

        spent_root_inst_first = voleith_gf8_circuit_instance_count(c);
        spent_root_inst_wires = calloc(W, sizeof(*spent_root_inst_wires));
        if (spent_root_inst_wires == NULL)
            goto out;
        for (i = 0; i < W; i++)
            spent_root_inst_wires[i] = voleith_gf8_add_instance(c);

        /* Target is the published nullifier T (bound to CMAC(sk, scope)
         * by the nullifier branch's assert_equal). */
        spent_leaf_invin_first = voleith_gf8_circuit_witness_count(c);
        if (voleith_merkle_vt_gf8_indexed_nonmember_circuit_secret_dir(
                c, tree_vt, t_inst_wires, TV, spent_low_value_wires,
                spent_low_next_wires, spent_next_index_wires, IDX,
                spent_sibling_wires, spent_dir_wires, cfg->depth_s,
                spent_computed_root_wires) != 0)
            goto out;
        spent_path_invin_first =
            spent_leaf_invin_first + spent_leaf_invin_bytes;

        for (i = 0; i < W; i++)
            voleith_gf8_assert_equal(c, spent_computed_root_wires[i],
                                     spent_root_inst_wires[i]);

        layout.spent_low_value_off = spent_low_value_first - base_wit;
        layout.spent_low_value_bytes = TV;
        layout.spent_low_next_off = spent_low_next_first - base_wit;
        layout.spent_low_next_bytes = TV;
        layout.spent_next_index_off = spent_next_index_first - base_wit;
        layout.spent_next_index_bytes = IDX;
        layout.spent_dirs_off = spent_dirs_first - base_wit;
        layout.spent_dirs_bytes = cfg->depth_s;
        layout.spent_siblings_off = spent_siblings_first - base_wit;
        layout.spent_siblings_bytes = cfg->depth_s * W;
        layout.spent_leaf_invin_off = spent_leaf_invin_first - base_wit;
        layout.spent_leaf_invin_bytes = spent_leaf_invin_bytes;
        layout.spent_path_invin_off = spent_path_invin_first - base_wit;
        layout.spent_path_invin_per_level = inode_invin_bytes;
        layout.spent_path_invin_bytes = cfg->depth_s * inode_invin_bytes;
        layout.inst_spent_root_off = spent_root_inst_first - base_inst;
        layout.inst_spent_root_bytes = W;
        layout.depth_s = cfg->depth_s;
    }

    /* ---- [V5] opener id layout ------------------------------------- */
    if (opener_enabled) {
        layout.opener_id_off = opener_id_first - base_wit;
        layout.opener_id_bytes = id_bytes;
    }

    /* ---- [V5] opener support witness + s instance + syndrome (OP.CIRC.2) *
     * The support of e is committed bit-packed (msg_bytes witness bytes, the
     * same bytes the KDF gadget consumes in OP.CIRC.3); s is p public bit
     * wires.  rs_opener_syndrome_gf8 extracts the index bits and emits the
     * s = M*e^T + well-formedness constraints. */
    if (opener_enabled) {
        uint32_t t = op_params->t;
        uint32_t idx_bits = op_params->idx_bits;
        uint32_t p = op_params->p;
        uint32_t on0 = op_params->n0;
        size_t msg_bytes = op_params->msg_bytes;

        opener_support_first = voleith_gf8_circuit_witness_count(c);
        opener_support_wires = calloc(msg_bytes, sizeof(*opener_support_wires));
        if (opener_support_wires == NULL)
            goto out;
        for (i = 0; i < msg_bytes; i++)
            opener_support_wires[i] = voleith_gf8_add_witness(c);

        opener_s_inst_first = voleith_gf8_circuit_instance_count(c);
        opener_s_wires = calloc(p, sizeof(*opener_s_wires));
        if (opener_s_wires == NULL)
            goto out;
        for (i = 0; i < p; i++)
            opener_s_wires[i] = voleith_gf8_add_instance(c);

        if (voleith_rs_opener_syndrome_gf8(c, opener_support_wires,
                                           opener_s_wires, t, idx_bits, p, on0,
                                           cfg->opener_pk) != 0)
            goto out;

        layout.opener_support_off = opener_support_first - base_wit;
        layout.opener_support_bytes = msg_bytes;
        layout.inst_opener_s_off = opener_s_inst_first - base_inst;
        layout.inst_opener_s_bytes = p;
    }

    /* ---- [V5] opener KDF + DEM (OP.CIRC.3) -------------------------- *
     * tag_ct is a public key_bytes instance; the DEM asserts tag_ct == K XOR id
     * with K = argus_kdf(support) emitted as the one cfg-selected hash gadget.
     * lambda=128 (AES-DM / prim_default 0x01) lands in 3a; Grostl-256 (0x02) in
     * 3b.  hash_id is not an in-circuit wire: it rides the cfg-fingerprint
     * (OP.CFG) and the serialized tag (OP.SER), not the relation. */
    if (opener_enabled) {
        size_t key_bytes = op_params->key_bytes;
        size_t kdf_invin_first;

        opener_tag_ct_first = voleith_gf8_circuit_instance_count(c);
        opener_tag_ct_wires = calloc(key_bytes, sizeof(*opener_tag_ct_wires));
        if (opener_tag_ct_wires == NULL)
            goto out;
        for (i = 0; i < key_bytes; i++)
            opener_tag_ct_wires[i] = voleith_gf8_add_instance(c);

        /* The KDF gadget adds the only witnesses of this section (the S-box
         * inv_in); capture the range so the packer can fill it. */
        kdf_invin_first = voleith_gf8_circuit_witness_count(c);
        if (op_params->prim_default == VOLEITH_RS_OPENER_ARGUS_PRIM_AESDM) {
            int r = voleith_rs_opener_dem_aesdm_d7_gf8(
                c, opener_support_wires, op_params->msg_bytes, op_params->ds_iv,
                id_wires, opener_tag_ct_wires, key_bytes);
            if (r != 0)
                goto out;
        } else if (op_params->prim_default ==
                   VOLEITH_RS_OPENER_ARGUS_PRIM_GROSTL256) {
            int r = voleith_rs_opener_dem_grostl256_d7_gf8(
                c, opener_support_wires, op_params->msg_bytes, op_params->ds_iv,
                id_wires, opener_tag_ct_wires, key_bytes);
            if (r != 0)
                goto out;
        } else {
            /* No gadget for this primitive: fail instead of returning a
             * circuit without the KDF + DEM relation. */
            goto out;
        }

        layout.inst_opener_tag_ct_off = opener_tag_ct_first - base_inst;
        layout.inst_opener_tag_ct_bytes = key_bytes;
        layout.opener_kdf_invin_off = kdf_invin_first - base_wit;
        layout.opener_kdf_invin_bytes =
            voleith_gf8_circuit_witness_count(c) - kdf_invin_first;
    }

    /* A gadget whose allocation failed leaves the circuit short and not ok.
     * The totals below are read from the wire counts, so a layout built from
     * such a circuit is smaller than what the witness packer writes.  Refuse
     * it here, as the GF(2) builders do. */
    if (!voleith_gf8_circuit_ok(c))
        goto out;

    /* ---- finalize totals ------------------------------------------- */
    layout.witness_bytes = voleith_gf8_circuit_witness_count(c) - base_wit;
    layout.instance_bytes = voleith_gf8_circuit_instance_count(c) - base_inst;
    layout.membership.witness_bytes = layout.witness_bytes;
    layout.membership.instance_bytes = layout.instance_bytes;

    *layout_out = layout;
    rc = 0;

out:
    free(sk_wires);
    free(sk_t_wires);
    free(salt_wires);
    free(epoch_sibling_wires);
    free(epoch_dir_inst_wires);
    free(owf_tail_wires);
    free(attr_wires);
    free(bounds_wires);
    free(idrand_wires);
    free(opener_id_wires);
    free(opener_support_wires);
    free(opener_s_wires);
    free(opener_tag_ct_wires);
    free(c_inst_wires);
    free(dir_wires);
    free(sibling_wires);
    free(root_inst_wires);
    free(scope_inst_wires);
    free(t_inst_wires);
    free(rev_low_value_wires);
    free(rev_low_next_wires);
    free(rev_next_index_wires);
    free(rev_dir_wires);
    free(rev_sibling_wires);
    free(rev_root_inst_wires);
    free(spent_low_value_wires);
    free(spent_low_next_wires);
    free(spent_next_index_wires);
    free(spent_dir_wires);
    free(spent_sibling_wires);
    free(spent_root_inst_wires);
    return rc;
}
