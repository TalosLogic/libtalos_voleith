/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * ring_sig_v1_bit.c - base-GF(2) (FIPS 202) RSv1 signature layer
 * implementation (ticket N3).  See ring_sig_v1_bit.h.
 */

#include "ring_sig_v1_bit.h"

#include "../circuits/merkle_bit_vt_helpers.h"
#include "../circuits/node_hash_bit_vt.h"
#include "../circuits/rs_membership_bit_circuit.h"
#include "../core/hash.h"
#include "../core/util.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int
voleith_rsv1_bit_config_fingerprint(
    const voleith_rs_membership_bit_config_t *cfg,
    uint8_t out[VOLEITH_RSV1_BIT_CONFIG_FINGERPRINT_BYTES])
{
    voleith_hash_ctx_t ctx;
    static const uint8_t domain_tag[] =
        VOLEITH_RSV1_BIT_CONFIG_FINGERPRINT_DOMAIN_TAG "\x00";
    const voleith_node_hash_bit_vt *owf_vt;
    int rc = 0;

    if (cfg == NULL || out == NULL)
        return -1;
    if (cfg->tree_hash == NULL)
        return -1;

    owf_vt = cfg->owf_hash ? cfg->owf_hash : cfg->tree_hash;
    if (cfg->tree_hash->name == NULL || owf_vt->name == NULL)
        return -1;

    voleith_shake256_init(&ctx);

    /* Drop the compiler's implicit '\0'; only the explicit 0x00 belongs. */
    rc |= voleith_shake256_absorb(&ctx, domain_tag, sizeof(domain_tag) - 1);

    voleith_rs_membership_bit_absorb_canonical(&ctx, cfg);

    if (rc != 0) {
        voleith_hash_ctx_clear(&ctx);
        return -1;
    }

    voleith_shake256_squeeze(&ctx, out,
                             VOLEITH_RSV1_BIT_CONFIG_FINGERPRINT_BYTES);
    voleith_hash_ctx_clear(&ctx);
    return 0;
}

int
voleith_rsv1_bit_ring_build(const voleith_rs_membership_bit_config_t *cfg,
                            const uint8_t *sks, size_t n_members,
                            uint8_t *root_out,
                            voleith_rs_membership_bit_path_t *paths_out,
                            uint8_t *siblings_storage)
{
    const voleith_node_hash_bit_vt *tree_vt;
    const voleith_node_hash_bit_vt *owf_vt;
    size_t W;
    size_t depth_m;
    size_t capacity;
    uint8_t *leaf_nodes;

    if (cfg == NULL || sks == NULL || root_out == NULL || paths_out == NULL)
        return -1;
    if (voleith_rs_membership_bit_validate(cfg) != 0)
        return -1;
    if (n_members == 0)
        return -1;

    depth_m = cfg->depth_m;
    if (depth_m >= sizeof(size_t) * 8u) {
        capacity = (size_t)-1;
    } else {
        capacity = (size_t)1u << depth_m;
        if (n_members > capacity)
            return -1;
    }

    tree_vt = cfg->tree_hash;
    owf_vt = cfg->owf_hash ? cfg->owf_hash : cfg->tree_hash;
    W = tree_vt->node_bytes;

    if (siblings_storage == NULL)
        return -1;

    /* calloc zero-fills -> unfilled leaves are the zero sentinel node. */
    leaf_nodes = calloc(capacity, W);
    if (leaf_nodes == NULL)
        return -1;

    for (size_t i = 0; i < n_members; i++) {
        if (owf_vt->leaf_hash(sks + i * cfg->sk_bytes, cfg->sk_bytes,
                              leaf_nodes + i * W) != 0)
            goto fail;
    }

    if (voleith_merkle_bit_vt_build(tree_vt, leaf_nodes, capacity, root_out) !=
        0)
        goto fail;

    for (size_t i = 0; i < n_members; i++) {
        uint8_t *sib_buf = siblings_storage + i * depth_m * W;
        if (voleith_merkle_bit_vt_compute_path(tree_vt, leaf_nodes, capacity, i,
                                               sib_buf) != 0)
            goto fail;
        paths_out[i].leaf_index = i;
        paths_out[i].siblings = sib_buf;
    }

    voleith_secure_zero(leaf_nodes, capacity * W);
    free(leaf_nodes);
    return 0;

fail:
    voleith_secure_zero(leaf_nodes, capacity * W);
    free(leaf_nodes);
    return -1;
}

const uint8_t voleith_rsv1_bit_domain_tag[VOLEITH_RSV1_BIT_DOMAIN_TAG_BYTES] =
    "VOLEitH-RSvB1"; /* 13 visible bytes + 3 zero pad (zero-init by C). */

int
voleith_rsv1_bit_compute_fs_seed(const voleith_rs_membership_bit_config_t *cfg,
                                 const uint8_t *membership_root,
                                 const uint8_t *revocation_root_or_null,
                                 const uint8_t *m, size_t m_len,
                                 uint8_t out[VOLEITH_RSV1_BIT_FS_SEED_BYTES])
{
    voleith_hash_ctx_t ctx;
    uint8_t fp[VOLEITH_RSV1_BIT_CONFIG_FINGERPRINT_BYTES];
    uint8_t zero_node[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES];
    uint8_t m_len_be[8];
    uint8_t version = VOLEITH_RSV1_BIT_FS_SEED_FMT_VERSION;
    size_t W;
    int rc = 0;

    if (cfg == NULL || membership_root == NULL || out == NULL)
        return -1;
    if (m == NULL && m_len != 0)
        return -1;
    if (voleith_rs_membership_bit_validate(cfg) != 0)
        return -1;
    W = cfg->tree_hash->node_bytes;
    if (W > VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES)
        return -1;

    if (voleith_rsv1_bit_config_fingerprint(cfg, fp) != 0)
        return -1;

    for (size_t i = 0; i < 8; i++)
        m_len_be[i] = (uint8_t)(((uint64_t)m_len >> (56 - 8 * i)) & 0xffu);

    voleith_shake256_init(&ctx);
    rc |= voleith_shake256_absorb(&ctx, &version, 1);
    rc |= voleith_shake256_absorb(&ctx, voleith_rsv1_bit_domain_tag,
                                  VOLEITH_RSV1_BIT_DOMAIN_TAG_BYTES);
    rc |= voleith_shake256_absorb(&ctx, fp, sizeof(fp));
    rc |= voleith_shake256_absorb(&ctx, membership_root, W);
    if (revocation_root_or_null != NULL) {
        rc |= voleith_shake256_absorb(&ctx, revocation_root_or_null, W);
    } else {
        memset(zero_node, 0, W);
        rc |= voleith_shake256_absorb(&ctx, zero_node, W);
    }
    rc |= voleith_shake256_absorb(&ctx, m_len_be, sizeof(m_len_be));
    if (m_len != 0)
        rc |= voleith_shake256_absorb(&ctx, m, m_len);

    if (rc != 0) {
        voleith_hash_ctx_clear(&ctx);
        voleith_secure_zero(fp, sizeof(fp));
        voleith_secure_zero(zero_node, sizeof(zero_node));
        return -1;
    }

    voleith_shake256_squeeze(&ctx, out, VOLEITH_RSV1_BIT_FS_SEED_BYTES);
    voleith_hash_ctx_clear(&ctx);
    voleith_secure_zero(fp, sizeof(fp));
    voleith_secure_zero(zero_node, sizeof(zero_node));
    return 0;
}

void
voleith_ring_sig_bit_free(voleith_ring_sig_bit_t *sig)
{
    if (sig == NULL)
        return;
    if (sig->data != NULL) {
        voleith_secure_zero(sig->data, sig->len);
        free(sig->data);
    }
    sig->data = NULL;
    sig->len = 0;
}

int
voleith_rsv1_bit_sign(voleith_ring_sig_bit_t *sig_out,
                      const voleith_rs_membership_bit_config_t *cfg,
                      const voleith_params_t *params, const uint8_t *sk,
                      const uint8_t *membership_root,
                      const voleith_rs_membership_bit_path_t *membership,
                      const uint8_t *revocation_root,
                      const voleith_rs_membership_bit_path_t *revocation,
                      const uint8_t *m, size_t m_len,
                      const voleith_threading_opts_t *opts, const uint8_t *seed)
{
    voleith_circuit_t *circuit = NULL;
    voleith_rs_membership_bit_layout_t layout;
    uint8_t *witness = NULL;
    uint8_t *instance = NULL;
    uint8_t fs_seed[VOLEITH_RSV1_BIT_FS_SEED_BYTES];
    voleith_proof_t proof = {NULL, 0};
    int rc = -1;

    if (sig_out == NULL || cfg == NULL || params == NULL || sk == NULL ||
        membership_root == NULL || membership == NULL ||
        membership->siblings == NULL)
        return -1;
    if (m == NULL && m_len != 0)
        return -1;
    sig_out->data = NULL;
    sig_out->len = 0;

    if (voleith_rs_membership_bit_validate(cfg) != 0)
        return -1;
    if (cfg->depth_r == 0) {
        if (revocation_root != NULL || revocation != NULL)
            return -1;
    } else {
        if (revocation_root == NULL || revocation == NULL ||
            revocation->rev_siblings == NULL ||
            revocation->rev_low_value == NULL ||
            revocation->rev_low_next == NULL ||
            revocation->rev_next_index == NULL)
            return -1;
    }

    circuit = voleith_circuit_new();
    if (circuit == NULL)
        return -1;
    if (voleith_rs_membership_bit_build_circuit(circuit, cfg, &layout) != 0)
        goto out;

    witness = calloc(layout.witness_bytes ? layout.witness_bytes : 1, 1);
    instance = calloc(layout.instance_bytes ? layout.instance_bytes : 1, 1);
    if (witness == NULL || instance == NULL)
        goto out;

    if (voleith_rs_membership_bit_pack_witness(cfg, &layout, sk, membership,
                                               revocation, witness) != 0)
        goto out;
    memcpy(instance + layout.inst_root_off, membership_root,
           layout.inst_root_bytes);
    if (cfg->depth_r > 0)
        memcpy(instance + layout.inst_rev_root_off, revocation_root,
               layout.inst_rev_root_bytes);

    if (voleith_rsv1_bit_compute_fs_seed(cfg, membership_root, revocation_root,
                                         m, m_len, fs_seed) != 0)
        goto out;

    /*
     * voleith_prove runs circuit_eval on (witness, instance) first; a
     * witness that does not walk to membership_root fails the root
     * binding, eval returns 0, and prove returns -1 (the catches-wrong-sk
     * guarantee at the sign boundary).
     */
    if (voleith_prove(&proof, params, circuit, witness, layout.witness_bytes,
                      instance, layout.instance_bytes, fs_seed, sizeof(fs_seed),
                      opts, seed) != 0)
        goto out;

    sig_out->data = proof.data;
    sig_out->len = proof.len;
    proof.data = NULL;
    proof.len = 0;
    rc = 0;

out:
    if (witness != NULL) {
        voleith_secure_zero(witness, layout.witness_bytes);
        free(witness);
    }
    free(instance);
    voleith_secure_zero(fs_seed, sizeof(fs_seed));
    voleith_proof_free(&proof);
    voleith_circuit_free(circuit);
    return rc;
}

int
voleith_rsv1_bit_verify(const voleith_ring_sig_bit_t *sig,
                        const voleith_rs_membership_bit_config_t *cfg,
                        const voleith_params_t *params,
                        const uint8_t *membership_root,
                        const uint8_t *revocation_root_or_null,
                        const uint8_t *m, size_t m_len,
                        const voleith_threading_opts_t *opts)
{
    voleith_circuit_t *circuit = NULL;
    voleith_rs_membership_bit_layout_t layout;
    uint8_t *instance = NULL;
    uint8_t fs_seed[VOLEITH_RSV1_BIT_FS_SEED_BYTES];
    voleith_proof_t proof_view;
    int rc = -1;

    if (sig == NULL || sig->data == NULL || cfg == NULL || params == NULL ||
        membership_root == NULL)
        return -1;
    if (m == NULL && m_len != 0)
        return -1;
    if (voleith_rs_membership_bit_validate(cfg) != 0)
        return -1;
    if (cfg->depth_r == 0) {
        if (revocation_root_or_null != NULL)
            return -1;
    } else {
        if (revocation_root_or_null == NULL)
            return -1;
    }

    circuit = voleith_circuit_new();
    if (circuit == NULL)
        return -1;
    if (voleith_rs_membership_bit_build_circuit(circuit, cfg, &layout) != 0)
        goto out;

    instance = calloc(layout.instance_bytes ? layout.instance_bytes : 1, 1);
    if (instance == NULL)
        goto out;
    memcpy(instance + layout.inst_root_off, membership_root,
           layout.inst_root_bytes);
    if (cfg->depth_r > 0)
        memcpy(instance + layout.inst_rev_root_off, revocation_root_or_null,
               layout.inst_rev_root_bytes);

    if (voleith_rsv1_bit_compute_fs_seed(cfg, membership_root,
                                         revocation_root_or_null, m, m_len,
                                         fs_seed) != 0)
        goto out;

    proof_view.data = sig->data;
    proof_view.len = sig->len;
    if (voleith_verify(&proof_view, params, circuit, instance,
                       layout.instance_bytes, fs_seed, sizeof(fs_seed),
                       opts) != 0)
        goto out;

    rc = 0;

out:
    free(instance);
    voleith_secure_zero(fs_seed, sizeof(fs_seed));
    voleith_circuit_free(circuit);
    return rc;
}

/* ================================================================
 * Serialization envelope ("VRB1").
 * ================================================================ */

static void
ring_sig_bit_write_u32_be(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)((v >> 24) & 0xffu);
    out[1] = (uint8_t)((v >> 16) & 0xffu);
    out[2] = (uint8_t)((v >> 8) & 0xffu);
    out[3] = (uint8_t)(v & 0xffu);
}

static uint32_t
ring_sig_bit_read_u32_be(const uint8_t in[4])
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

size_t
voleith_ring_sig_bit_packed_len(const voleith_ring_sig_bit_t *sig)
{
    if (sig == NULL)
        return 0;
    return VOLEITH_RING_SIG_BIT_HEADER_BYTES + sig->len;
}

int
voleith_ring_sig_bit_pack(uint8_t *out_buf, size_t out_len, size_t *written_out,
                          const voleith_ring_sig_bit_t *sig,
                          const voleith_rs_membership_bit_config_t *cfg,
                          const voleith_params_t *params)
{
    uint8_t cfg_fp[VOLEITH_RSV1_BIT_CONFIG_FINGERPRINT_BYTES];
    uint8_t params_fp[VOLEITH_PARAMS_FINGERPRINT_BYTES];
    size_t off;

    if (out_buf == NULL || sig == NULL || cfg == NULL || params == NULL)
        return -1;
    if ((sig->data == NULL) != (sig->len == 0))
        return -1;
    if (sig->len > UINT32_MAX)
        return -1;
    if (out_len != VOLEITH_RING_SIG_BIT_HEADER_BYTES + sig->len)
        return -1;

    if (voleith_rsv1_bit_config_fingerprint(cfg, cfg_fp) != 0)
        return -1;
    if (voleith_params_fingerprint(params, params_fp) != 0)
        return -1;

    off = 0;
    out_buf[off++] = VOLEITH_RING_SIG_BIT_MAGIC_0;
    out_buf[off++] = VOLEITH_RING_SIG_BIT_MAGIC_1;
    out_buf[off++] = VOLEITH_RING_SIG_BIT_MAGIC_2;
    out_buf[off++] = VOLEITH_RING_SIG_BIT_MAGIC_3;
    out_buf[off++] = (uint8_t)VOLEITH_RING_SIG_BIT_FORMAT_VERSION;
    memcpy(out_buf + off, cfg_fp, sizeof(cfg_fp));
    off += sizeof(cfg_fp);
    memcpy(out_buf + off, params_fp, sizeof(params_fp));
    off += sizeof(params_fp);
    ring_sig_bit_write_u32_be(out_buf + off, (uint32_t)sig->len);
    off += 4;
    if (sig->len != 0)
        memcpy(out_buf + off, sig->data, sig->len);
    off += sig->len;

    if (written_out != NULL)
        *written_out = off;
    return 0;
}

int
voleith_ring_sig_bit_unpack(voleith_ring_sig_bit_t *sig_out, const uint8_t *buf,
                            size_t buf_len,
                            const voleith_rs_membership_bit_config_t *cfg,
                            const voleith_params_t *params)
{
    uint8_t expected_cfg_fp[VOLEITH_RSV1_BIT_CONFIG_FINGERPRINT_BYTES];
    uint8_t expected_params_fp[VOLEITH_PARAMS_FINGERPRINT_BYTES];
    uint32_t proof_len;
    size_t off;

    if (sig_out == NULL || buf == NULL || cfg == NULL || params == NULL)
        return -1;
    sig_out->data = NULL;
    sig_out->len = 0;

    if (buf_len < VOLEITH_RING_SIG_BIT_HEADER_BYTES)
        return -1;

    if (buf[0] != VOLEITH_RING_SIG_BIT_MAGIC_0 ||
        buf[1] != VOLEITH_RING_SIG_BIT_MAGIC_1 ||
        buf[2] != VOLEITH_RING_SIG_BIT_MAGIC_2 ||
        buf[3] != VOLEITH_RING_SIG_BIT_MAGIC_3)
        return -1;
    if (buf[4] != (uint8_t)VOLEITH_RING_SIG_BIT_FORMAT_VERSION)
        return -1;

    if (voleith_rsv1_bit_config_fingerprint(cfg, expected_cfg_fp) != 0)
        return -1;
    if (voleith_params_fingerprint(params, expected_params_fp) != 0)
        return -1;

    off = 5;
    if (voleith_const_memcmp(buf + off, expected_cfg_fp,
                             sizeof(expected_cfg_fp)) != 0)
        return -1;
    off += sizeof(expected_cfg_fp);
    if (voleith_const_memcmp(buf + off, expected_params_fp,
                             sizeof(expected_params_fp)) != 0)
        return -1;
    off += sizeof(expected_params_fp);

    proof_len = ring_sig_bit_read_u32_be(buf + off);
    off += 4;

    if (buf_len != (size_t)VOLEITH_RING_SIG_BIT_HEADER_BYTES + proof_len)
        return -1;

    if (proof_len == 0) {
        sig_out->data = NULL;
        sig_out->len = 0;
        return 0;
    }

    sig_out->data = malloc(proof_len);
    if (sig_out->data == NULL)
        return -1;
    memcpy(sig_out->data, buf + off, proof_len);
    sig_out->len = proof_len;
    return 0;
}
