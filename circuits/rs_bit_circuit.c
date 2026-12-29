/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_bit_circuit.c - composable base-GF(2) ring-signature circuit
 * builder (ticket N3 follow-on; V1/V2/V3/V4).  See rs_bit_circuit.h.
 */

#include "rs_bit_circuit.h"

#include "compare_bit.h"
#include "indexed_merkle_bit_vt_circuit.h"
#include "merkle_bit_vt_circuit.h"
#include "node_hash_bit_vt.h"
#include "rs_opener_dem_shake_bit.h"

#include "../proof/circuit_highdeg.h"
#include "../proof/circuit_syndrome.h"
#include "../proof/rs_opener_shake.h"

#include <stdlib.h>
#include <string.h>

#define NODE_BITS_MAX VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS

static void
add_witness_run(voleith_circuit_t *c, size_t n, voleith_wire_id *out)
{
    for (size_t i = 0; i < n; i++) {
        voleith_wire_id w = voleith_circuit_add_witness(c);
        if (out != NULL)
            out[i] = w;
    }
}

/* byte offset of the current witness cursor relative to base_wit */
#define WOFF(c, base) ((voleith_circuit_witness_count(c) - (base)) / 8u)
#define IOFF(c, base) ((voleith_circuit_instance_count(c) - (base)) / 8u)

/*
 * leaf_hash of (domain-byte || data), where data is `n_data` wires.
 * Prepends 8 const wires for `domain`, runs vt->leaf_circuit, returns 0
 * on success.  out_node gets vt->node_bytes*8 wires.
 */
static int
leaf_prefixed(voleith_circuit_t *c, const voleith_node_hash_bit_vt *vt,
              uint8_t domain, const voleith_wire_id *data, size_t n_data,
              voleith_wire_id *out_node)
{
    voleith_wire_id *buf = malloc((8u + n_data) * sizeof(voleith_wire_id));
    size_t i;

    if (buf == NULL)
        return -1;
    for (i = 0; i < 8u; i++)
        buf[i] = voleith_circuit_add_const(c, (uint8_t)((domain >> i) & 1u));
    for (i = 0; i < n_data; i++)
        buf[8u + i] = data[i];
    vt->leaf_circuit(c, buf, 8u + n_data, out_node);
    free(buf);
    return 0;
}

int
voleith_rs_bit_build_circuit(voleith_circuit_t *c,
                             const voleith_rs_bit_config_t *cfg,
                             voleith_rs_bit_layout_t *layout_out)
{
    const voleith_rs_membership_bit_config_t *mcfg;
    const voleith_node_hash_bit_vt *tree_vt;
    const voleith_node_hash_bit_vt *owf_vt;
    const voleith_rs_bit_attr_schema_t *schema;
    voleith_rs_bit_layout_t layout;
    size_t W, Wb;
    size_t base_wit, base_inst;
    size_t attr_total = 0, bounds_total = 0;
    size_t commit_total = 0;
    int rev_enabled, null_enabled, commit_enabled, spent_enabled;
    int epoch_enabled;
    const voleith_node_hash_bit_vt *epoch_vt = NULL;
    size_t epoch_sk_bytes = 0, salt_bytes = 0;
    size_t key_bytes;
    const size_t IDX = VOLEITH_RSV1_BIT_REV_INDEX_BYTES;
    voleith_wire_id *sk_wires = NULL, *attr_wires = NULL, *idrand_wires = NULL;
    voleith_wire_id *sibling_wires = NULL, *dir_wires = NULL;
    voleith_wire_id *epoch_sk_wires = NULL, *epoch_sib_wires = NULL,
                    *salt_wires = NULL, *epoch_dir_inst = NULL;
    voleith_wire_id *key_wires = NULL;
    voleith_wire_id epoch_root[NODE_BITS_MAX];
    voleith_wire_id *root_inst = NULL, *c_inst = NULL;
    voleith_wire_id *scope_inst = NULL, *t_inst = NULL, *bounds_inst = NULL;
    voleith_wire_id *rev_lv = NULL, *rev_ln = NULL, *rev_ni = NULL,
                    *rev_sib = NULL, *rev_dir = NULL, *rev_root_inst = NULL;
    voleith_wire_id *spent_lv = NULL, *spent_ln = NULL, *spent_ni = NULL,
                    *spent_sib = NULL, *spent_dir = NULL,
                    *spent_root_inst = NULL;
    /* The opener id: opener_id_wires, or the head of idrand_wires (V4 on). */
    const voleith_wire_id *id_wires = NULL;
    voleith_wire_id *support_wires = NULL, *opener_id_wires = NULL,
                    *opener_s_inst = NULL, *opener_ct_inst = NULL;
    const voleith_rs_opener_argus_params_t *op = NULL;
    int opener_enabled = 0;
    size_t op_support_bits = 0, op_id_bytes = 0;
    voleith_wire_id *head = NULL;
    voleith_wire_id leaf_node[NODE_BITS_MAX];
    voleith_wire_id computed_root[NODE_BITS_MAX];
    voleith_wire_id c_computed[NODE_BITS_MAX];
    voleith_wire_id t_computed[NODE_BITS_MAX];
    voleith_wire_id rev_root_c[NODE_BITS_MAX];
    voleith_wire_id spent_root_c[NODE_BITS_MAX];
    int rc = -1;
    size_t i;

    if (c == NULL || cfg == NULL || layout_out == NULL)
        return -1;
    if (voleith_rs_bit_config_validate(cfg) != 0)
        return -1;

    mcfg = &cfg->membership;
    tree_vt = mcfg->tree_hash;
    owf_vt = mcfg->owf_hash ? mcfg->owf_hash : mcfg->tree_hash;
    W = tree_vt->node_bytes;
    if (W == 0 || W > VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES)
        return -1;
    Wb = W * 8u;

    schema = cfg->attr_schema;
    if (schema != NULL) {
        for (i = 0; i < schema->n_fields; i++) {
            attr_total += schema->fields[i].width_bytes;
            if (schema->fields[i].pred == VOLEITH_RS_BIT_ATTR_PRED_EQ)
                bounds_total += schema->fields[i].width_bytes;
            else if (schema->fields[i].pred == VOLEITH_RS_BIT_ATTR_PRED_RANGE)
                bounds_total += 2u * schema->fields[i].width_bytes;
        }
    }

    rev_enabled = mcfg->depth_r > 0;
    null_enabled = cfg->scope_bytes > 0;
    commit_enabled = cfg->enable_commitment != 0;
    spent_enabled = cfg->depth_s > 0;
    epoch_enabled = cfg->depth_e > 0;
    commit_total =
        commit_enabled ? cfg->commit_id_bytes + cfg->commit_rand_bytes : 0;

    if (epoch_enabled) {
        epoch_vt = cfg->epoch_hash ? cfg->epoch_hash : tree_vt;
        epoch_sk_bytes = cfg->epoch_sk_bytes;
        salt_bytes = cfg->leaf_salt_bytes;
        if (epoch_vt->node_bytes != W)
            return -1;
    }
    /* The nullifier / membership secret key: static sk, or the epoch
     * secret sk_t under V6. */
    key_bytes = epoch_enabled ? epoch_sk_bytes : mcfg->sk_bytes;

    if (cfg->enable_opener) {
        op = voleith_rs_opener_argus_params(cfg->opener_set);
        if (op == NULL || op->p == 0u)
            return -1; /* validate() already rejects this */
        opener_enabled = 1;
        op_support_bits = (size_t)op->t * op->idx_bits;
        op_id_bytes = op->key_bytes;
    }

    memset(&layout, 0, sizeof(layout));
    base_wit = voleith_circuit_witness_count(c);
    base_inst = voleith_circuit_instance_count(c);

    /* ---- external witness: sk | attrs | idrand | siblings | dirs ---- *
     * sk_bytes is 0 under V6; floor the alloc so calloc(0, ...) can't trip
     * the NULL check. */
    sk_wires = calloc(mcfg->sk_bytes ? mcfg->sk_bytes * 8u : 1u,
                      sizeof(voleith_wire_id));
    sibling_wires = calloc(mcfg->depth_m * Wb, sizeof(voleith_wire_id));
    dir_wires = calloc(mcfg->depth_m, sizeof(voleith_wire_id));
    if (sk_wires == NULL || sibling_wires == NULL || dir_wires == NULL)
        goto out;
    if (attr_total > 0) {
        attr_wires = calloc(attr_total * 8u, sizeof(voleith_wire_id));
        if (attr_wires == NULL)
            goto out;
    }
    if (commit_total > 0) {
        idrand_wires = calloc(commit_total * 8u, sizeof(voleith_wire_id));
        if (idrand_wires == NULL)
            goto out;
    }

    layout.membership.sk_off = 0;
    layout.membership.sk_bytes = mcfg->sk_bytes;
    add_witness_run(c, mcfg->sk_bytes * 8u, sk_wires);

    if (attr_total > 0) {
        layout.attr_off = WOFF(c, base_wit);
        layout.attr_bytes = attr_total;
        add_witness_run(c, attr_total * 8u, attr_wires);
    }

    if (commit_total > 0) {
        layout.commit_id_off = WOFF(c, base_wit);
        layout.commit_id_bytes = cfg->commit_id_bytes;
        layout.commit_rand_off = layout.commit_id_off + cfg->commit_id_bytes;
        layout.commit_rand_bytes = cfg->commit_rand_bytes;
        add_witness_run(c, commit_total * 8u, idrand_wires);
    }

    /* ---- V5 opener external witness: support bits (byte-padded) | id ---- *
     * With the commitment (V4) on, the id is the first key_bytes of the
     * commitment's id | rand witness: one witness, not a second copy that
     * nothing would tie to the first (validate() requires commit_id_bytes ==
     * key_bytes).  The identity the opener recovers and the leaf holds is
     * then the identity the commitment is to.  With V4 off, the id is a
     * witness run of its own after the support. */
    if (opener_enabled) {
        support_wires = calloc(op_support_bits, sizeof(voleith_wire_id));
        if (support_wires == NULL)
            goto out;
        layout.opener_support_off = WOFF(c, base_wit);
        layout.opener_support_bits = op_support_bits;
        layout.opener_support_bytes = (op_support_bits + 7u) / 8u;
        add_witness_run(c, op_support_bits, support_wires);
        add_witness_run(c, (8u - (op_support_bits % 8u)) % 8u, NULL);
        if (commit_enabled) {
            if (cfg->commit_id_bytes != op_id_bytes)
                goto out;
            layout.opener_id_off = layout.commit_id_off;
            id_wires = idrand_wires;
        } else {
            opener_id_wires = calloc(op_id_bytes * 8u, sizeof(voleith_wire_id));
            if (opener_id_wires == NULL)
                goto out;
            layout.opener_id_off = WOFF(c, base_wit);
            add_witness_run(c, op_id_bytes * 8u, opener_id_wires);
            id_wires = opener_id_wires;
        }
        layout.opener_id_bytes = op_id_bytes;
        layout.opener_enabled = 1;
    }

    layout.membership.siblings_off = WOFF(c, base_wit);
    layout.membership.siblings_bytes = mcfg->depth_m * W;
    add_witness_run(c, mcfg->depth_m * Wb, sibling_wires);

    layout.membership.dirs_off = WOFF(c, base_wit);
    layout.membership.dirs_bits = mcfg->depth_m;
    layout.membership.dirs_bytes = (mcfg->depth_m + 7u) / 8u;
    add_witness_run(c, mcfg->depth_m, dir_wires);
    add_witness_run(c, (8u - (mcfg->depth_m % 8u)) % 8u, NULL);

    /* ---- V6 epoch external witness: sk_t | epoch siblings | salt ---- */
    if (epoch_enabled) {
        epoch_sk_wires = calloc(epoch_sk_bytes * 8u, sizeof(voleith_wire_id));
        epoch_sib_wires = calloc(cfg->depth_e * Wb, sizeof(voleith_wire_id));
        if (epoch_sk_wires == NULL || epoch_sib_wires == NULL)
            goto out;
        if (salt_bytes > 0) {
            salt_wires = calloc(salt_bytes * 8u, sizeof(voleith_wire_id));
            if (salt_wires == NULL)
                goto out;
        }
        layout.epoch_sk_off = WOFF(c, base_wit);
        layout.epoch_sk_bytes = epoch_sk_bytes;
        add_witness_run(c, epoch_sk_bytes * 8u, epoch_sk_wires);
        layout.epoch_siblings_off = WOFF(c, base_wit);
        layout.epoch_siblings_bytes = cfg->depth_e * W;
        add_witness_run(c, cfg->depth_e * Wb, epoch_sib_wires);
        if (salt_bytes > 0) {
            layout.epoch_salt_off = WOFF(c, base_wit);
            layout.epoch_salt_bytes = salt_bytes;
            add_witness_run(c, salt_bytes * 8u, salt_wires);
        }
        layout.depth_e = cfg->depth_e;
    }
    key_wires = epoch_enabled ? epoch_sk_wires : sk_wires;

    /* ---- revocation external witness -------------------------------- */
    if (rev_enabled) {
        rev_lv = calloc(Wb, sizeof(voleith_wire_id));
        rev_ln = calloc(Wb, sizeof(voleith_wire_id));
        rev_ni = calloc(IDX * 8u, sizeof(voleith_wire_id));
        rev_sib = calloc(mcfg->depth_r * Wb, sizeof(voleith_wire_id));
        rev_dir = calloc(mcfg->depth_r, sizeof(voleith_wire_id));
        if (rev_lv == NULL || rev_ln == NULL || rev_ni == NULL ||
            rev_sib == NULL || rev_dir == NULL)
            goto out;

        layout.membership.rev_low_value_off = WOFF(c, base_wit);
        layout.membership.rev_low_value_bytes = W;
        add_witness_run(c, Wb, rev_lv);
        layout.membership.rev_low_next_off = WOFF(c, base_wit);
        layout.membership.rev_low_next_bytes = W;
        add_witness_run(c, Wb, rev_ln);
        layout.membership.rev_next_index_off = WOFF(c, base_wit);
        layout.membership.rev_next_index_bytes = IDX;
        add_witness_run(c, IDX * 8u, rev_ni);
        layout.membership.rev_siblings_off = WOFF(c, base_wit);
        layout.membership.rev_siblings_bytes = mcfg->depth_r * W;
        add_witness_run(c, mcfg->depth_r * Wb, rev_sib);
        layout.membership.rev_dirs_off = WOFF(c, base_wit);
        layout.membership.rev_dirs_bits = mcfg->depth_r;
        layout.membership.rev_dirs_bytes = (mcfg->depth_r + 7u) / 8u;
        add_witness_run(c, mcfg->depth_r, rev_dir);
        add_witness_run(c, (8u - (mcfg->depth_r % 8u)) % 8u, NULL);
    }

    /* ---- spent-set external witness --------------------------------- */
    if (spent_enabled) {
        spent_lv = calloc(Wb, sizeof(voleith_wire_id));
        spent_ln = calloc(Wb, sizeof(voleith_wire_id));
        spent_ni = calloc(IDX * 8u, sizeof(voleith_wire_id));
        spent_sib = calloc(cfg->depth_s * Wb, sizeof(voleith_wire_id));
        spent_dir = calloc(cfg->depth_s, sizeof(voleith_wire_id));
        if (spent_lv == NULL || spent_ln == NULL || spent_ni == NULL ||
            spent_sib == NULL || spent_dir == NULL)
            goto out;

        layout.spent_low_value_off = WOFF(c, base_wit);
        layout.spent_low_value_bytes = W;
        add_witness_run(c, Wb, spent_lv);
        layout.spent_low_next_off = WOFF(c, base_wit);
        layout.spent_low_next_bytes = W;
        add_witness_run(c, Wb, spent_ln);
        layout.spent_next_index_off = WOFF(c, base_wit);
        layout.spent_next_index_bytes = IDX;
        add_witness_run(c, IDX * 8u, spent_ni);
        layout.spent_siblings_off = WOFF(c, base_wit);
        layout.spent_siblings_bytes = cfg->depth_s * W;
        add_witness_run(c, cfg->depth_s * Wb, spent_sib);
        layout.spent_dirs_off = WOFF(c, base_wit);
        layout.spent_dirs_bits = cfg->depth_s;
        layout.spent_dirs_bytes = (cfg->depth_s + 7u) / 8u;
        add_witness_run(c, cfg->depth_s, spent_dir);
        add_witness_run(c, (8u - (cfg->depth_s % 8u)) % 8u, NULL);
    }

    /* ---- instance wires --------------------------------------------- */
    root_inst = calloc(Wb, sizeof(voleith_wire_id));
    if (root_inst == NULL)
        goto out;
    layout.membership.inst_root_off = 0;
    layout.membership.inst_root_bytes = W;
    for (i = 0; i < Wb; i++)
        root_inst[i] = voleith_circuit_add_instance(c);

    if (commit_enabled) {
        c_inst = calloc(Wb, sizeof(voleith_wire_id));
        if (c_inst == NULL)
            goto out;
        layout.inst_commit_off = IOFF(c, base_inst);
        layout.inst_commit_bytes = W;
        for (i = 0; i < Wb; i++)
            c_inst[i] = voleith_circuit_add_instance(c);
    }

    if (null_enabled) {
        scope_inst = calloc(cfg->scope_bytes * 8u, sizeof(voleith_wire_id));
        t_inst = calloc(Wb, sizeof(voleith_wire_id));
        if (scope_inst == NULL || t_inst == NULL)
            goto out;
        layout.inst_scope_off = IOFF(c, base_inst);
        layout.inst_scope_bytes = cfg->scope_bytes;
        for (i = 0; i < cfg->scope_bytes * 8u; i++)
            scope_inst[i] = voleith_circuit_add_instance(c);
        layout.inst_t_off = IOFF(c, base_inst);
        layout.inst_t_bytes = W;
        for (i = 0; i < Wb; i++)
            t_inst[i] = voleith_circuit_add_instance(c);
    }

    if (bounds_total > 0) {
        bounds_inst = calloc(bounds_total * 8u, sizeof(voleith_wire_id));
        if (bounds_inst == NULL)
            goto out;
        layout.inst_bounds_off = IOFF(c, base_inst);
        layout.inst_bounds_bytes = bounds_total;
        for (i = 0; i < bounds_total * 8u; i++)
            bounds_inst[i] = voleith_circuit_add_instance(c);
    }

    if (rev_enabled) {
        rev_root_inst = calloc(Wb, sizeof(voleith_wire_id));
        if (rev_root_inst == NULL)
            goto out;
        layout.membership.inst_rev_root_off = IOFF(c, base_inst);
        layout.membership.inst_rev_root_bytes = W;
        for (i = 0; i < Wb; i++)
            rev_root_inst[i] = voleith_circuit_add_instance(c);
    }

    if (spent_enabled) {
        spent_root_inst = calloc(Wb, sizeof(voleith_wire_id));
        if (spent_root_inst == NULL)
            goto out;
        layout.inst_spent_root_off = IOFF(c, base_inst);
        layout.inst_spent_root_bytes = W;
        for (i = 0; i < Wb; i++)
            spent_root_inst[i] = voleith_circuit_add_instance(c);
    }

    /* ---- V6 epoch directions: depth_e public instance bits (= bits of
     *      the public epoch index t), byte-padded. ---------------------- */
    if (epoch_enabled) {
        epoch_dir_inst = calloc(cfg->depth_e, sizeof(voleith_wire_id));
        if (epoch_dir_inst == NULL)
            goto out;
        layout.inst_epoch_dirs_off = IOFF(c, base_inst);
        layout.inst_epoch_dirs_bits = cfg->depth_e;
        layout.inst_epoch_dirs_bytes = (cfg->depth_e + 7u) / 8u;
        for (i = 0; i < cfg->depth_e; i++)
            epoch_dir_inst[i] = voleith_circuit_add_instance(c);
        for (i = 0; i < (8u - (cfg->depth_e % 8u)) % 8u; i++)
            (void)voleith_circuit_add_instance(c);
    }

    /* ---- V5 opener instance: syndrome s bits (byte-padded) | ct -------- */
    if (opener_enabled) {
        opener_s_inst = calloc(op->p, sizeof(voleith_wire_id));
        opener_ct_inst = calloc(op_id_bytes * 8u, sizeof(voleith_wire_id));
        if (opener_s_inst == NULL || opener_ct_inst == NULL)
            goto out;
        layout.inst_opener_s_off = IOFF(c, base_inst);
        layout.inst_opener_s_bits = op->p;
        layout.inst_opener_s_bytes = (op->p + 7u) / 8u;
        for (i = 0; i < op->p; i++)
            opener_s_inst[i] = voleith_circuit_add_instance(c);
        for (i = 0; i < (8u - (op->p % 8u)) % 8u; i++)
            (void)voleith_circuit_add_instance(c);
        layout.inst_opener_ct_off = IOFF(c, base_inst);
        layout.inst_opener_ct_bytes = op_id_bytes;
        for (i = 0; i < op_id_bytes * 8u; i++)
            opener_ct_inst[i] = voleith_circuit_add_instance(c);
    }

    /* ---- A0. [V6] epoch walk: leaf_hash(sk_t) up to epoch_root ------- */
    if (epoch_enabled) {
        layout.epoch_leaf_invin_off = WOFF(c, base_wit);
        layout.epoch_leaf_invin_bytes =
            epoch_vt->leaf_invin_bytes(epoch_sk_bytes);
        layout.epoch_path_invin_off =
            layout.epoch_leaf_invin_off + layout.epoch_leaf_invin_bytes;
        layout.epoch_path_invin_per_level = epoch_vt->inode_invin_bytes();
        layout.epoch_path_invin_bytes =
            cfg->depth_e * layout.epoch_path_invin_per_level;
        if (voleith_merkle_bit_vt_path_circuit_secret_dir(
                c, epoch_vt, NULL, epoch_sk_wires, epoch_sk_bytes * 8u,
                epoch_sib_wires, epoch_dir_inst, cfg->depth_e, epoch_root) != 0)
            goto out;
    }

    /* ---- A. owf leaf = owf(head || attrs [|| salt]) ----------------- *
     *      head = sk (V1) or epoch_root || salt (V6).                    */
    {
        size_t lead_bytes = epoch_enabled ? W : mcfg->sk_bytes;
        size_t leaf_total = lead_bytes + attr_total + op_id_bytes + salt_bytes;
        size_t pre_bits = leaf_total * 8u;
        size_t pos = 0;

        layout.membership.owf_invin_off = WOFF(c, base_wit);
        layout.membership.owf_invin_bytes =
            owf_vt->leaf_invin_bytes(leaf_total);
        head = calloc(pre_bits, sizeof(voleith_wire_id));
        if (head == NULL)
            goto out;
        /* leading field: epoch_root (V6) or sk (V1). */
        for (i = 0; i < lead_bytes * 8u; i++)
            head[pos++] = epoch_enabled ? epoch_root[i] : sk_wires[i];
        for (i = 0; i < attr_total * 8u; i++)
            head[pos++] = attr_wires[i];
        /* V5: the opener id joins the leaf preimage so the ciphertext binds
         * to the ring member. */
        for (i = 0; opener_enabled && i < op_id_bytes * 8u; i++)
            head[pos++] = id_wires[i];
        for (i = 0; i < salt_bytes * 8u; i++)
            head[pos++] = salt_wires[i];
        owf_vt->leaf_circuit(c, head, pre_bits, leaf_node);
    }

    /* ---- B. membership walk + bind root ----------------------------- */
    layout.membership.path_invin_off = WOFF(c, base_wit);
    layout.membership.path_invin_per_level = tree_vt->inode_invin_bytes();
    layout.membership.path_invin_bytes =
        mcfg->depth_m * layout.membership.path_invin_per_level;
    if (voleith_merkle_bit_vt_path_from_leaf_node_secret_dir(
            c, tree_vt, leaf_node, sibling_wires, dir_wires, mcfg->depth_m,
            computed_root) != 0)
        goto out;
    for (i = 0; i < Wb; i++)
        voleith_circuit_assert_equal(c, computed_root[i], root_inst[i]);

    layout.membership.depth_m = mcfg->depth_m;
    layout.membership.node_bytes = W;
    if (rev_enabled) {
        layout.membership.depth_r = mcfg->depth_r;
        layout.membership.rev_index_bytes = IDX;
    }

    /* ---- C. [V4] commitment C = leaf_hash(0x01 || id || rand) ------- */
    if (commit_enabled) {
        layout.commit_invin_off = WOFF(c, base_wit);
        layout.commit_invin_bytes =
            tree_vt->leaf_invin_bytes(1u + commit_total);
        if (leaf_prefixed(c, tree_vt, VOLEITH_RS_BIT_COMMIT_DOMAIN,
                          idrand_wires, commit_total * 8u, c_computed) != 0)
            goto out;
        for (i = 0; i < Wb; i++)
            voleith_circuit_assert_equal(c, c_computed[i], c_inst[i]);
    }

    /* ---- D. [V2] nullifier T = leaf_hash(0x02 || sk || scope) ------- */
    if (null_enabled) {
        voleith_wire_id *np = malloc((key_bytes + cfg->scope_bytes) * 8u *
                                     sizeof(voleith_wire_id));
        if (np == NULL)
            goto out;
        for (i = 0; i < key_bytes * 8u; i++)
            np[i] = key_wires[i];
        for (i = 0; i < cfg->scope_bytes * 8u; i++)
            np[key_bytes * 8u + i] = scope_inst[i];

        layout.nullifier_invin_off = WOFF(c, base_wit);
        layout.nullifier_invin_bytes =
            tree_vt->leaf_invin_bytes(1u + key_bytes + cfg->scope_bytes);
        if (leaf_prefixed(c, tree_vt, VOLEITH_RS_BIT_NULLIFIER_DOMAIN, np,
                          (key_bytes + cfg->scope_bytes) * 8u,
                          t_computed) != 0) {
            free(np);
            goto out;
        }
        free(np);
        for (i = 0; i < Wb; i++)
            voleith_circuit_assert_equal(c, t_computed[i], t_inst[i]);
    }

    /* ---- E. [V3] predicate gates ------------------------------------ */
    if (schema != NULL) {
        size_t attr_cursor = 0;  /* bit offset into attr_wires */
        size_t bound_cursor = 0; /* bit offset into bounds_inst */

        for (i = 0; i < schema->n_fields; i++) {
            size_t wbits = schema->fields[i].width_bytes * 8u;
            const voleith_wire_id *field = attr_wires + attr_cursor;

            switch (schema->fields[i].pred) {
            case VOLEITH_RS_BIT_ATTR_PRED_EQ:
                for (size_t j = 0; j < wbits; j++)
                    voleith_circuit_assert_equal(c, field[j],
                                                 bounds_inst[bound_cursor + j]);
                bound_cursor += wbits;
                break;
            case VOLEITH_RS_BIT_ATTR_PRED_RANGE:
                voleith_assert_in_range_bit(
                    c, field, bounds_inst + bound_cursor,
                    bounds_inst + bound_cursor + wbits, wbits);
                bound_cursor += 2u * wbits;
                break;
            case VOLEITH_RS_BIT_ATTR_PRED_NONE:
            default:
                break;
            }
            attr_cursor += wbits;
        }
    }

    /* ---- F. revocation: non-membership of leaf_node in V ------------ */
    if (rev_enabled) {
        layout.membership.rev_leaf_invin_off = WOFF(c, base_wit);
        layout.membership.rev_leaf_invin_bytes =
            tree_vt->leaf_invin_bytes(2u * W + IDX);
        layout.membership.rev_path_invin_off =
            layout.membership.rev_leaf_invin_off +
            layout.membership.rev_leaf_invin_bytes;
        layout.membership.rev_path_invin_per_level =
            tree_vt->inode_invin_bytes();
        layout.membership.rev_path_invin_bytes =
            mcfg->depth_r * layout.membership.rev_path_invin_per_level;
        if (voleith_indexed_merkle_bit_vt_nonmember_circuit_secret_dir(
                c, tree_vt, NULL, leaf_node, Wb, rev_lv, rev_ln, rev_ni,
                IDX * 8u, rev_sib, rev_dir, mcfg->depth_r, rev_root_c) != 0)
            goto out;
        for (i = 0; i < Wb; i++)
            voleith_circuit_assert_equal(c, rev_root_c[i], rev_root_inst[i]);
    }

    /* ---- G. [V2 spent-set] non-membership of T in the spent set ----- */
    if (spent_enabled) {
        layout.spent_leaf_invin_off = WOFF(c, base_wit);
        layout.spent_leaf_invin_bytes = tree_vt->leaf_invin_bytes(2u * W + IDX);
        layout.spent_path_invin_off =
            layout.spent_leaf_invin_off + layout.spent_leaf_invin_bytes;
        layout.spent_path_invin_per_level = tree_vt->inode_invin_bytes();
        layout.spent_path_invin_bytes =
            cfg->depth_s * layout.spent_path_invin_per_level;
        if (voleith_indexed_merkle_bit_vt_nonmember_circuit_secret_dir(
                c, tree_vt, NULL, t_inst, Wb, spent_lv, spent_ln, spent_ni,
                IDX * 8u, spent_sib, spent_dir, cfg->depth_s,
                spent_root_c) != 0)
            goto out;
        for (i = 0; i < Wb; i++)
            voleith_circuit_assert_equal(c, spent_root_c[i],
                                         spent_root_inst[i]);
        layout.depth_s = cfg->depth_s;
    }

    /* ---- H. [V5 opener] syndrome s = M*e^T + SHAKE-XOF DEM of id ----- */
    if (opener_enabled) {
        voleith_keccak_fn_t fn = op->lambda == 128u ? VOLEITH_KECCAK_SHAKE128
                                                    : VOLEITH_KECCAK_SHAKE256;
        uint8_t dem_ds_iv[VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES];

        voleith_rs_opener_shake_ds_iv(op, dem_ds_iv);
        /* Syndrome over the shared support bits and the public s bits. */
        voleith_assert_syndrome_bit(c, support_wires, opener_s_inst, op->t,
                                    op->idx_bits, op->p, op->n0,
                                    cfg->opener_pk);
        /*
         * Uniform weight-t well-formedness, as in the GF(2^8) circuit
         * (voleith_rs_opener_syndrome_gf8): the committed indices are
         * strictly ascending, so distinct and in one order, and the last one
         * is below n = n0 * p, so all are in range.  The syndrome does not
         * depend on the order of the indices and ignores an index >= n, but
         * the DEM keystream below hashes the packed support as committed.
         * Without these constraints a signer could commit the support in
         * another order, or with fewer than t columns, and publish a
         * ciphertext the opener, who packs the decoded support ascending,
         * decrypts to another identity.  Zero-slot constraints of degree
         * idx_bits + 1 (voleith_assert_lt_highdeg_bit).
         */
        if (op->idx_bits >= 32u || (op->n >> op->idx_bits) != 0u)
            goto out; /* n must fit the index width */
        for (uint32_t k = 0; k + 1u < op->t; k++)
            voleith_assert_lt_highdeg_bit(
                c, support_wires + (size_t)k * op->idx_bits,
                support_wires + (size_t)(k + 1u) * op->idx_bits, op->idx_bits);
        {
            voleith_wire_id n_wires[32]; /* n, most significant bit first */

            for (uint32_t b = 0; b < op->idx_bits; b++)
                n_wires[b] = voleith_circuit_add_const(
                    c, (uint8_t)((op->n >> (op->idx_bits - 1u - b)) & 1u));
            voleith_assert_lt_highdeg_bit(
                c, support_wires + (size_t)(op->t - 1u) * op->idx_bits, n_wires,
                op->idx_bits);
        }
        /* DEM: ct == id XOR SHAKE(ds_iv || pack(support)); the support wires
         * are SHARED with the syndrome (the binding). */
        layout.opener_dem_invin_off = WOFF(c, base_wit);
        voleith_rs_opener_dem_shake_bit(
            c, fn, dem_ds_iv, VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES,
            support_wires, op->t, op->idx_bits, op->msg_bytes, id_wires,
            opener_ct_inst, op_id_bytes);
        layout.opener_dem_invin_bytes =
            WOFF(c, base_wit) - layout.opener_dem_invin_off;
    }

    if (!voleith_circuit_ok(c))
        goto out;

    layout.witness_bytes =
        (voleith_circuit_witness_count(c) - base_wit + 7u) / 8u;
    layout.instance_bytes =
        (voleith_circuit_instance_count(c) - base_inst + 7u) / 8u;
    layout.membership.witness_bytes = layout.witness_bytes;
    layout.membership.instance_bytes = layout.instance_bytes;

    *layout_out = layout;
    rc = 0;

out:
    free(sk_wires);
    free(attr_wires);
    free(idrand_wires);
    free(sibling_wires);
    free(dir_wires);
    free(epoch_sk_wires);
    free(epoch_sib_wires);
    free(salt_wires);
    free(epoch_dir_inst);
    free(root_inst);
    free(c_inst);
    free(scope_inst);
    free(t_inst);
    free(bounds_inst);
    free(rev_lv);
    free(rev_ln);
    free(rev_ni);
    free(rev_sib);
    free(rev_dir);
    free(rev_root_inst);
    free(spent_lv);
    free(spent_ln);
    free(spent_ni);
    free(spent_sib);
    free(spent_dir);
    free(spent_root_inst);
    free(support_wires);
    free(opener_id_wires);
    free(opener_s_inst);
    free(opener_ct_inst);
    free(head);
    return rc;
}
