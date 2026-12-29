/* Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * workloads_rs.c - ct_trace workloads for the ring signatures, the epoch
 * key schedule and the designated opener.
 *
 * Every workload here is a whole call except rs_gf8_sign, which is recorded
 * up to chall_3.  prep(cls) copies the secrets of the class into the "cur"
 * buffers; run() reads only those, so the harness itself has no branch on
 * the class.
 *
 * Leaf indexes are 0 against 7 in depth-3 trees (every direction bit
 * differs), 0 against 1 in the depth-1 tree of the sign workload.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <ichor/sample.h>
#include <ichor/util.h>

#include "aes_cmac_norm_gf8_circuit.h"
#include "circuit.h"
#include "ct_trace.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "merkle_vt_gf8_helpers.h"
#include "node_hash_bit_vt.h"
#include "node_hash_vt.h"
#include "proof.h"
#include "ring_sig_v1_bit.h"
#include "ring_sig_v1_gf8.h"
#include "rs_bit.h"
#include "rs_bit_circuit.h"
#include "rs_epoch_bit.h"
#include "rs_epoch_gf8.h"
#include "rs_gf8.h"
#include "rs_gf8_circuit.h"
#include "rs_leaf_gf8_circuit.h"
#include "rs_membership_bit.h"
#include "rs_membership_bit_circuit.h"
#include "rs_membership_gf8.h"
#include "rs_membership_gf8_circuit.h"
#include "rs_opener_argus_gf8.h"
#include "rs_opener_gf8.h"
#include "rs_opener_shake.h"

#define GE_D 3u /* depth of every packer tree */

static volatile uint8_t ge_sink;

static void
ge_die(const char *what)
{
    fprintf(stderr, "ct_trace rs workload setup failed: %s\n", what);
    abort();
}

static void
ge_fill(uint8_t *dst, size_t n, uint64_t x)
{
    for (size_t i = 0; i < n; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        dst[i] = (uint8_t)(x >> 32);
    }
}

/* ----- the secrets of the two classes ----------------------------------- */

static uint8_t s_sk[2][32], s_attrs[2][16], s_id[2][32], s_rand[2][32];
static uint8_t s_rlow[2][64], s_rnext[2][64], s_ridx[2][8];
static uint8_t s_slow[2][64], s_snext[2][64], s_sidx[2][8];
static uint8_t s_esk[2][32], s_esalt[2][64], s_master[2][32];
static uint32_t s_sup128[2][ICHOR_SAMPLE_MAXW], s_sup256[2][ICHOR_SAMPLE_MAXW];

/* Public and equal in both classes. */
static uint8_t p_sib[GE_D * 64u], p_rsib[GE_D * 64u], p_ssib[GE_D * 64u];
static uint8_t p_esib[GE_D * 64u], p_scope[8];
static const voleith_rs_opener_argus_params_t *op128, *op256;
static uint8_t *p_m128, *p_m256;
static size_t p_m128_len, p_m256_len;

/* What run() reads. */
static uint8_t c_sk[32], c_attrs[16], c_id[32], c_rand[32];
static uint8_t c_rlow[64], c_rnext[64], c_ridx[8];
static uint8_t c_slow[64], c_snext[64], c_sidx[8];
static uint8_t c_esk[32], c_esalt[64], c_master[32];
static uint32_t c_sup128[ICHOR_SAMPLE_MAXW], c_sup256[ICHOR_SAMPLE_MAXW];
static size_t c_idx;
static int c_cls;

static uint8_t *
ge_public_key(const voleith_rs_opener_argus_params_t *op, size_t *len_out)
{
    size_t len = (size_t)(op->n0 - 1u) * op->block_bytes;
    uint8_t *m = malloc(len);

    if (m == NULL)
        ge_die("malloc");
    ge_fill(m, len, 0x243f6a8885a308d3ULL);
    if (op->p % 8u)
        for (uint32_t b = 0; b + 1u < op->n0; b++)
            m[(size_t)(b + 1u) * op->block_bytes - 1u] &=
                (uint8_t)((1u << (op->p % 8u)) - 1u);
    *len_out = len;
    return m;
}

static void
ge_draw(const voleith_rs_opener_argus_params_t *op, uint32_t *out, uint64_t x)
{
    static uint8_t tape[ICHOR_SAMPLE_MAXW * 40u];
    size_t n = ichor_sample_fixed_weight_tape_bytes((int)op->lambda, op->t);

    if (n == 0 || n > sizeof(tape))
        ge_die("tape");
    ge_fill(tape, n, x);
    if (ichor_sample_fixed_weight(out, op->t, op->n, (int)op->lambda, tape,
                                  n) != 0 ||
        ichor_sample_sort_ascending(out, op->t) != 0)
        ge_die("sample");
}

static int secrets_done;

static void
secrets_fill(void)
{
    if (secrets_done)
        return;
    secrets_done = 1;
    for (int c = 0; c < 2; c++) {
        uint64_t k = 0x9e3779b97f4a7c15ULL * (uint64_t)(c + 1);

        ge_fill(s_sk[c], 32, k ^ 0x01);
        ge_fill(s_attrs[c], 16, k ^ 0x02);
        ge_fill(s_id[c], 32, k ^ 0x03);
        ge_fill(s_rand[c], 32, k ^ 0x04);
        ge_fill(s_rlow[c], 64, k ^ 0x05);
        ge_fill(s_rnext[c], 64, k ^ 0x06);
        ge_fill(s_ridx[c], 8, k ^ 0x07);
        ge_fill(s_slow[c], 64, k ^ 0x08);
        ge_fill(s_snext[c], 64, k ^ 0x09);
        ge_fill(s_sidx[c], 8, k ^ 0x0a);
        ge_fill(s_esk[c], 32, k ^ 0x0b);
        ge_fill(s_esalt[c], 64, k ^ 0x0c);
        ge_fill(s_master[c], 32, k ^ 0x0d);
    }
    ge_fill(p_sib, sizeof(p_sib), 0x1111);
    ge_fill(p_rsib, sizeof(p_rsib), 0x2222);
    ge_fill(p_ssib, sizeof(p_ssib), 0x3333);
    ge_fill(p_esib, sizeof(p_esib), 0x4444);
    ge_fill(p_scope, sizeof(p_scope), 0x5555);
    op128 = voleith_rs_opener_argus_params(VOLEITH_RS_OPENER_ARGUS_SET_128_5);
    op256 = voleith_rs_opener_argus_params(VOLEITH_RS_OPENER_ARGUS_SET_256_5);
    if (op128 == NULL || op256 == NULL)
        ge_die("opener params");
    p_m128 = ge_public_key(op128, &p_m128_len);
    p_m256 = ge_public_key(op256, &p_m256_len);
    for (int c = 0; c < 2; c++) {
        ge_draw(op128, s_sup128[c], 0xaaaa0000u + (uint64_t)c);
        ge_draw(op256, s_sup256[c], 0xbbbb0000u + (uint64_t)c);
    }
}

static void
secrets_prep(int cls)
{
    c_cls = cls;
    memcpy(c_sk, s_sk[cls], 32);
    memcpy(c_attrs, s_attrs[cls], 16);
    memcpy(c_id, s_id[cls], 32);
    memcpy(c_rand, s_rand[cls], 32);
    memcpy(c_rlow, s_rlow[cls], 64);
    memcpy(c_rnext, s_rnext[cls], 64);
    memcpy(c_ridx, s_ridx[cls], 8);
    memcpy(c_slow, s_slow[cls], 64);
    memcpy(c_snext, s_snext[cls], 64);
    memcpy(c_sidx, s_sidx[cls], 8);
    memcpy(c_esk, s_esk[cls], 32);
    memcpy(c_esalt, s_esalt[cls], 64);
    memcpy(c_master, s_master[cls], 32);
    memcpy(c_sup128, s_sup128[cls], sizeof(c_sup128));
    memcpy(c_sup256, s_sup256[cls], sizeof(c_sup256));
    c_idx = cls ? 7u : 0u;
}

/* ----- composable GF(2^8) packer: voleith_rs_pack_witness ---------------- */

static const voleith_rs_attr_field_t g8_fields[3] = {
    {4, VOLEITH_RS_ATTR_PRED_EQ},
    {2, VOLEITH_RS_ATTR_PRED_RANGE},
    {3, VOLEITH_RS_ATTR_PRED_NONE},
};
static const voleith_rs_attr_schema_t g8_schema = {g8_fields, 3};

typedef struct {
    voleith_rs_config_t cfg;
    voleith_rs_layout_t layout;
    uint8_t *w;
    const uint32_t *support;
    unsigned shift; /* leaf indexes are (0 or 7) >> shift */
} g8_t;

static void
g8_build(g8_t *g, const voleith_params_t *params, const char *what)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();

    secrets_fill();
    if (c == NULL ||
        voleith_rs_build_circuit(c, &g->cfg, params, &g->layout) != 0)
        ge_die(what);
    g->w = calloc(g->layout.witness_bytes, 1);
    if (g->w == NULL)
        ge_die("calloc");
}

static int
g8_run(g8_t *g)
{
    voleith_rs_path_t path;
    int rc;

    memset(&path, 0, sizeof(path));
    path.membership.leaf_index = c_idx >> g->shift;
    path.membership.siblings = p_sib;
    path.membership.rev_adj_leaf_index = c_idx;
    path.membership.rev_siblings = p_rsib;
    path.membership.rev_low_value = c_rlow;
    path.membership.rev_low_next = c_rnext;
    path.membership.rev_next_index = c_ridx;
    path.scope = p_scope;
    path.commit_id = c_id;
    path.commit_rand = c_rand;
    path.spent_adj_leaf_index = c_idx;
    path.spent_siblings = p_ssib;
    path.spent_low_value = c_slow;
    path.spent_low_next = c_snext;
    path.spent_next_index = c_sidx;
    path.epoch_sk = c_esk;
    path.epoch_salt = c_esalt;
    path.epoch_siblings = p_esib;
    path.epoch = 5;
    path.opener_support = g->support;
    rc = voleith_rs_pack_witness(&g->cfg, &g->layout, c_sk, c_attrs, &path,
                                 c_id, c_rand, g->w);
    ge_sink ^= g->w[0];
    return rc;
}

/* v2 set, AES-DM: revocation, nullifier (AES-CMAC, norm), spent set,
 * commitment, attributes with EQ and RANGE predicates. */
static g8_t g8_all;

static void
g8_all_setup(void)
{
    memset(&g8_all, 0, sizeof(g8_all));
    g8_all.cfg.membership.tree_hash = &voleith_node_hash_aes_dm_norm;
    g8_all.cfg.membership.sk_bytes = 16;
    g8_all.cfg.membership.depth_m = GE_D;
    g8_all.cfg.membership.depth_r = GE_D;
    g8_all.cfg.attr_schema = &g8_schema;
    g8_all.cfg.scope_bytes = sizeof(p_scope);
    g8_all.cfg.depth_s = GE_D;
    g8_all.cfg.enable_commitment = 1;
    g8_all.cfg.commit_id_bytes = 16;
    g8_all.cfg.commit_rand_bytes = 16;
    g8_build(&g8_all, &voleith_params_em_128f, "g8_all");
}

static int
g8_all_run(void)
{
    return g8_run(&g8_all);
}

/* v2 set, AES-DM, epoch tree (depth 3, salt), attributes, nullifier keyed
 * with sk_t, commitment, revocation. */
static g8_t g8_epoch;

static void
g8_epoch_setup(void)
{
    memset(&g8_epoch, 0, sizeof(g8_epoch));
    g8_epoch.cfg.membership.tree_hash = &voleith_node_hash_aes_dm_norm;
    g8_epoch.cfg.membership.sk_bytes = 0;
    g8_epoch.cfg.membership.depth_m = GE_D;
    g8_epoch.cfg.membership.depth_r = GE_D;
    g8_epoch.cfg.attr_schema = &g8_schema;
    g8_epoch.cfg.scope_bytes = sizeof(p_scope);
    g8_epoch.cfg.enable_commitment = 1;
    g8_epoch.cfg.commit_id_bytes = 16;
    g8_epoch.cfg.commit_rand_bytes = 16;
    g8_epoch.cfg.depth_e = GE_D;
    g8_epoch.cfg.epoch_sk_bytes = 16;
    g8_epoch.cfg.leaf_salt_bytes = 8;
    g8_build(&g8_epoch, &voleith_params_em_128f, "g8_epoch");
}

static int
g8_epoch_run(void)
{
    return g8_run(&g8_epoch);
}

/* v3 set, 128 bit, AES-DM (d7): epoch tree, opener set 128_5 (AES-DM KDF
 * witness), nullifier by AES-CMAC (d7) keyed with sk_t. */
static g8_t g8_v3_128;

static void
g8_v3_128_setup(void)
{
    secrets_fill();
    memset(&g8_v3_128, 0, sizeof(g8_v3_128));
    g8_v3_128.cfg.membership.tree_hash = &voleith_node_hash_aes_dm_d7;
    g8_v3_128.cfg.membership.depth_m = GE_D;
    g8_v3_128.cfg.scope_bytes = sizeof(p_scope);
    g8_v3_128.cfg.depth_e = GE_D;
    g8_v3_128.cfg.epoch_sk_bytes = 16;
    g8_v3_128.cfg.enable_opener = 1;
    g8_v3_128.cfg.opener_set = VOLEITH_RS_OPENER_ARGUS_SET_128_5;
    g8_v3_128.cfg.opener_pk = p_m128;
    g8_v3_128.cfg.opener_pk_bytes = p_m128_len;
    g8_v3_128.support = c_sup128;
    g8_build(&g8_v3_128, &voleith_params_em_128f_v3, "g8_v3_128");
}

static int
g8_v3_128_run(void)
{
    return g8_run(&g8_v3_128);
}

/* ----- composable GF(2) packer: voleith_rs_bit_pack_witness -------------- */

static const voleith_rs_bit_attr_field_t b1_fields[3] = {
    {4, VOLEITH_RS_BIT_ATTR_PRED_EQ},
    {2, VOLEITH_RS_BIT_ATTR_PRED_RANGE},
    {3, VOLEITH_RS_BIT_ATTR_PRED_NONE},
};
static const voleith_rs_bit_attr_schema_t b1_schema = {3, b1_fields};

typedef struct {
    voleith_rs_bit_config_t cfg;
    voleith_rs_bit_layout_t layout;
    uint8_t *w;
    const uint32_t *support;
} b1_t;

static void
b1_build(b1_t *b, const char *what)
{
    voleith_circuit_t *c = voleith_circuit_new();

    secrets_fill();
    if (c == NULL || voleith_rs_bit_build_circuit(c, &b->cfg, &b->layout) != 0)
        ge_die(what);
    b->w = calloc(b->layout.witness_bytes, 1);
    if (b->w == NULL)
        ge_die("calloc");
}

static int
b1_run(b1_t *b)
{
    voleith_rs_bit_path_t path;
    int rc;

    memset(&path, 0, sizeof(path));
    path.membership.leaf_index = c_idx;
    path.membership.siblings = p_sib;
    path.membership.rev_adj_leaf_index = c_idx;
    path.membership.rev_siblings = p_rsib;
    path.membership.rev_low_value = c_rlow;
    path.membership.rev_low_next = c_rnext;
    path.membership.rev_next_index = c_ridx;
    path.scope = p_scope;
    path.spent_adj_leaf_index = c_idx;
    path.spent_siblings = p_ssib;
    path.spent_low_value = c_slow;
    path.spent_low_next = c_snext;
    path.spent_next_index = c_sidx;
    path.epoch = 5;
    path.epoch_sk = c_esk;
    path.epoch_siblings = p_esib;
    path.epoch_salt = c_esalt;
    path.opener_support = b->support;
    rc = voleith_rs_bit_pack_witness(&b->cfg, &b->layout, c_sk, c_attrs, &path,
                                     c_id, c_rand, b->w);
    ge_sink ^= b->w[0];
    return rc;
}

/* SHAKE128: revocation, nullifier, spent set, commitment, attributes,
 * opener set 128_5. */
static b1_t b1_all;

static void
b1_all_setup(void)
{
    secrets_fill();
    memset(&b1_all, 0, sizeof(b1_all));
    b1_all.cfg.membership.tree_hash = &voleith_node_hash_bit_shake128_256;
    b1_all.cfg.membership.sk_bytes = 16;
    b1_all.cfg.membership.depth_m = GE_D;
    b1_all.cfg.membership.depth_r = GE_D;
    b1_all.cfg.attr_schema = &b1_schema;
    b1_all.cfg.scope_bytes = sizeof(p_scope);
    b1_all.cfg.depth_s = GE_D;
    b1_all.cfg.enable_commitment = 1;
    b1_all.cfg.commit_id_bytes = 16;
    b1_all.cfg.commit_rand_bytes = 16;
    b1_all.cfg.enable_opener = 1;
    b1_all.cfg.opener_set = VOLEITH_RS_OPENER_ARGUS_SET_128_5;
    b1_all.cfg.opener_pk = p_m128;
    b1_all.cfg.opener_pk_bytes = p_m128_len;
    b1_all.support = c_sup128;
    b1_build(&b1_all, "b1_all");
}

static int
b1_all_run(void)
{
    return b1_run(&b1_all);
}

/* SHAKE128: epoch tree (depth 3, salt), attributes, nullifier keyed with
 * sk_t, commitment. */
static b1_t b1_epoch;

static void
b1_epoch_setup(void)
{
    memset(&b1_epoch, 0, sizeof(b1_epoch));
    b1_epoch.cfg.membership.tree_hash = &voleith_node_hash_bit_shake128_256;
    b1_epoch.cfg.membership.depth_m = GE_D;
    b1_epoch.cfg.attr_schema = &b1_schema;
    b1_epoch.cfg.scope_bytes = sizeof(p_scope);
    b1_epoch.cfg.enable_commitment = 1;
    b1_epoch.cfg.commit_id_bytes = 16;
    b1_epoch.cfg.commit_rand_bytes = 16;
    b1_epoch.cfg.depth_e = GE_D;
    b1_epoch.cfg.epoch_sk_bytes = 16;
    b1_epoch.cfg.leaf_salt_bytes = 8;
    b1_build(&b1_epoch, "b1_epoch");
}

static int
b1_epoch_run(void)
{
    return b1_run(&b1_epoch);
}

/* ----- ring builders (every member's key in the clear) -------------------- */

static uint8_t rb_sks[2][4][32], rb_attrs[2][4][16], rb_ids[2][4][32];
static uint8_t rb_roots[2][4][64];
static uint8_t c_rb_sks[4][32], c_rb_attrs[4][16], c_rb_ids[4][32];
static uint8_t c_rb_roots[4][64];
static uint8_t rb_root[8][64], rb_sibs[4u * 2u * 64u];
static voleith_rs_membership_config_t rb_v1_cfg;
static voleith_rs_config_t rb_cfg, rb_op_cfg;
static voleith_rs_membership_bit_config_t rb_v1b_cfg;
static voleith_rs_bit_config_t rb_b_cfg, rb_bop_cfg, rb_bep_cfg;

static void
rb_setup(void)
{
    secrets_fill();
    for (int c = 0; c < 2; c++) {
        ge_fill(&rb_sks[c][0][0], sizeof(rb_sks[c]), 0x6100u + (uint64_t)c);
        ge_fill(&rb_attrs[c][0][0], sizeof(rb_attrs[c]), 0x6200u + (uint64_t)c);
        ge_fill(&rb_ids[c][0][0], sizeof(rb_ids[c]), 0x6300u + (uint64_t)c);
        ge_fill(&rb_roots[c][0][0], sizeof(rb_roots[c]), 0x6400u + (uint64_t)c);
    }
    memset(&rb_v1_cfg, 0, sizeof(rb_v1_cfg));
    rb_v1_cfg.tree_hash = &voleith_node_hash_aes_dm_norm;
    rb_v1_cfg.sk_bytes = 32;
    rb_v1_cfg.depth_m = 2;
    memset(&rb_cfg, 0, sizeof(rb_cfg));
    rb_cfg.membership = rb_v1_cfg;
    rb_cfg.attr_schema = &g8_schema; /* 9 attribute bytes a member */
    memset(&rb_op_cfg, 0, sizeof(rb_op_cfg));
    rb_op_cfg.membership.tree_hash = &voleith_node_hash_aes_dm_d7;
    rb_op_cfg.membership.sk_bytes = 32;
    rb_op_cfg.membership.depth_m = 2;
    rb_op_cfg.enable_opener = 1;
    rb_op_cfg.opener_set = VOLEITH_RS_OPENER_ARGUS_SET_128_5;
    rb_op_cfg.opener_pk = p_m128;
    rb_op_cfg.opener_pk_bytes = p_m128_len;
    memset(&rb_v1b_cfg, 0, sizeof(rb_v1b_cfg));
    rb_v1b_cfg.tree_hash = &voleith_node_hash_bit_shake128_256;
    rb_v1b_cfg.sk_bytes = 32;
    rb_v1b_cfg.depth_m = 2;
    memset(&rb_b_cfg, 0, sizeof(rb_b_cfg));
    rb_b_cfg.membership = rb_v1b_cfg;
    rb_b_cfg.attr_schema = &b1_schema;
    rb_bop_cfg = rb_b_cfg;
    rb_bop_cfg.enable_opener = 1;
    rb_bop_cfg.opener_set = VOLEITH_RS_OPENER_ARGUS_SET_128_5;
    rb_bop_cfg.opener_pk = p_m128;
    rb_bop_cfg.opener_pk_bytes = p_m128_len;
    memset(&rb_bep_cfg, 0, sizeof(rb_bep_cfg));
    rb_bep_cfg.membership.tree_hash = &voleith_node_hash_bit_shake128_256;
    rb_bep_cfg.membership.depth_m = 2;
    rb_bep_cfg.attr_schema = &b1_schema;
    rb_bep_cfg.depth_e = 2;
    rb_bep_cfg.epoch_sk_bytes = 16;
    rb_bep_cfg.leaf_salt_bytes = 16;
    if (voleith_rs_config_validate(&rb_cfg) != 0 ||
        voleith_rs_config_validate(&rb_op_cfg) != 0 ||
        voleith_rs_bit_config_validate(&rb_b_cfg) != 0 ||
        voleith_rs_bit_config_validate(&rb_bop_cfg) != 0 ||
        voleith_rs_bit_config_validate(&rb_bep_cfg) != 0)
        ge_die("rb cfg");
}

static void
rb_prep(int cls)
{
    secrets_prep(cls);
    memcpy(c_rb_sks, rb_sks[cls], sizeof(c_rb_sks));
    memcpy(c_rb_attrs, rb_attrs[cls], sizeof(c_rb_attrs));
    memcpy(c_rb_ids, rb_ids[cls], sizeof(c_rb_ids));
    memcpy(c_rb_roots, rb_roots[cls], sizeof(c_rb_roots));
}

/* Packed per-member arrays: sk 32 bytes, attributes 9, id 16. */
static uint8_t rb_flat_attrs[4u * 9u], rb_flat_ids[4u * 16u];
static uint8_t rb_flat_salts[4u * 16u], rb_flat_roots[4u * 32u];

static int
rb_gf8_run(void)
{
    voleith_rs_membership_path_t p1[4];
    voleith_rs_path_t p2[4];
    voleith_rs_ring_builder_t *b = NULL;
    int rc;

    for (int i = 0; i < 4; i++)
        memcpy(rb_flat_attrs + 9 * i, c_rb_attrs[i], 9);
    memset(p1, 0, sizeof(p1));
    memset(p2, 0, sizeof(p2));
    rc = voleith_rsv1_ring_build(&rb_v1_cfg, &c_rb_sks[0][0], 4, rb_root[0], p1,
                                 rb_sibs);
    rc |= voleith_rs_ring_build(&rb_cfg, &c_rb_sks[0][0], rb_flat_attrs, 4,
                                rb_root[1], p2, rb_sibs);
    /* The streaming builder, with the opener id as a leaf field. */
    rc |=
        voleith_rs_ring_build_init(&b, &rb_op_cfg, 4, rb_root[2], p2, rb_sibs);
    for (int i = 0; i < 4; i++) {
        rc |= voleith_rs_ring_member_begin(b);
        rc |= voleith_rs_ring_member_set(b, VOLEITH_RS_LEAF_FIELD_ID,
                                         c_rb_ids[i], 16);
        rc |= voleith_rs_ring_member_set(b, VOLEITH_RS_LEAF_FIELD_SK,
                                         c_rb_sks[i], 32);
        rc |= voleith_rs_ring_member_end(b);
    }
    rc |= voleith_rs_ring_build_final(b);
    ge_sink ^= rb_root[0][0];
    return rc;
}

static int
rb_bit_run(void)
{
    voleith_rs_membership_bit_path_t p1[4];
    voleith_rs_bit_path_t p2[4];
    int rc;

    for (int i = 0; i < 4; i++) {
        memcpy(rb_flat_attrs + 9 * i, c_rb_attrs[i], 9);
        memcpy(rb_flat_ids + 16 * i, c_rb_ids[i], 16);
        memcpy(rb_flat_salts + 16 * i, c_rb_ids[i] + 16, 16);
        memcpy(rb_flat_roots + 32 * i, c_rb_roots[i], 32);
    }
    memset(p1, 0, sizeof(p1));
    rc = voleith_rsv1_bit_ring_build(&rb_v1b_cfg, &c_rb_sks[0][0], 4,
                                     rb_root[4], p1, rb_sibs);
    rc |= voleith_rs_bit_ring_build(&rb_b_cfg, &c_rb_sks[0][0], rb_flat_attrs,
                                    4, rb_root[5], p2, rb_sibs);
    rc |= voleith_rs_bit_ring_build_opener(&rb_bop_cfg, &c_rb_sks[0][0],
                                           rb_flat_attrs, rb_flat_ids, 4,
                                           rb_root[6], p2, rb_sibs);
    rc |= voleith_rs_bit_ring_build_epoch(&rb_bep_cfg, rb_flat_roots,
                                          rb_flat_attrs, rb_flat_salts, 4,
                                          rb_root[7], p2, rb_sibs);
    ge_sink ^= rb_root[4][0];
    return rc;
}

/* ----- nullifier, commitment, claim, leaf hash --------------------------- */

static uint8_t h_out[512];

static int
bit_nullifier_run(void)
{
    int rc = voleith_rs_bit_nullifier(&b1_all.cfg, c_sk, p_scope, h_out);

    rc |= voleith_rs_bit_commitment(&b1_all.cfg, c_id, c_rand, h_out + 64);
    ge_sink ^= h_out[0];
    return rc;
}

static voleith_rs_claim_t cl_claim;

static int
claim_produce_run(void)
{
    int rc = voleith_rs_claim_produce(&g8_all.cfg, c_id, c_rand, &cl_claim);

    ge_sink ^= cl_claim.commitment[0];
    return rc;
}

static void
leaf_setup(void)
{
    secrets_fill();
}

static int
leaf_run(void)
{
    int rc;

    rc = voleith_rs_leaf_gf8_build_witness(&voleith_node_hash_aes_dm_norm, c_sk,
                                           16, c_attrs, 9, h_out);
    rc |= voleith_rs_leaf_gf8_hash(&voleith_node_hash_aes_dm_norm, c_sk, 16,
                                   c_attrs, 9, h_out + 400);
    rc |= voleith_rs_leaf_gf8_hash(&voleith_node_hash_grostl512_fixed256_d7,
                                   c_sk, 32, c_attrs, 16, h_out + 440);
    rc |= voleith_rs_leaf_gf8_hash(&voleith_node_hash_hirose_d7, c_sk, 32,
                                   c_attrs, 16, h_out + 300);
    ge_sink ^= h_out[400];
    return rc;
}

/* ----- epoch key schedule ------------------------------------------------ */

#define EP_BUF 65536u

static voleith_rs_epoch_state_t ep_st, ep_st2, ep_st3;
static uint8_t ep_root[64], ep_sk[4][32], ep_sibs[GE_D * 64u];
static uint8_t ep_buf[EP_BUF];
static size_t ep_len;

/* depth 3, 16-byte seeds, AES-DM, salt 8. */
static int
ep_keygen_run(void)
{
    int rc = voleith_rs_epoch_keygen(&g8_epoch.cfg, c_master, c_esalt, &ep_st,
                                     ep_root);

    ge_sink ^= ep_root[0];
    memcpy(ep_buf, ep_root, 16);
    voleith_rs_epoch_state_clear(&ep_st);
    return rc;
}

/* prep: key generation and an advance to epoch 3, untraced. */
static void
ep_ops_prep(int cls)
{
    secrets_prep(cls);
    if (voleith_rs_epoch_keygen(&g8_epoch.cfg, c_master, c_esalt, &ep_st,
                                ep_root) != 0 ||
        voleith_rs_epoch_state_advance(&ep_st, 3) != 0)
        ge_die("ep_ops_prep");
    ep_len = voleith_rs_epoch_state_serialized_len(&ep_st);
    if (ep_len == 0 || ep_len > EP_BUF)
        ge_die("ep_len");
}

/* derive, path, advance, derive, serialise, load, derive, clear, init. */
static int
ep_ops_run(void)
{
    size_t written = 0, len;
    int rc;

    rc = voleith_rs_epoch_derive_sk(&ep_st, 5, ep_sk[0]);
    rc |= voleith_rs_epoch_path(&ep_st, 5, ep_sibs);
    rc |= voleith_rs_epoch_state_advance(&ep_st, 6);
    rc |= voleith_rs_epoch_derive_sk(&ep_st, 6, ep_sk[1]);
    len = voleith_rs_epoch_state_serialized_len(&ep_st);
    rc |= voleith_rs_epoch_state_serialize(&ep_st, ep_buf, len, &written);
    rc |= voleith_rs_epoch_state_load(&ep_st2, &g8_epoch.cfg, ep_buf, len);
    rc |= voleith_rs_epoch_derive_sk(&ep_st2, 7, ep_sk[2]);
    voleith_rs_epoch_state_clear(&ep_st2);
    rc |= voleith_rs_epoch_state_init(&ep_st3, GE_D, 16, c_master);
    rc |= voleith_rs_epoch_derive_sk(&ep_st3, 2, ep_sk[3]);
    ge_sink ^= ep_sk[0][0];
    return rc;
}

static voleith_rs_epoch_bit_state_t eb_st, eb_st2, eb_st3;

static void
eb_ops_prep(int cls)
{
    secrets_prep(cls);
    if (voleith_rs_epoch_bit_keygen(&b1_epoch.cfg, c_master, c_esalt, &eb_st,
                                    ep_root) != 0 ||
        voleith_rs_epoch_bit_state_advance(&eb_st, 3) != 0)
        ge_die("eb_ops_prep");
    ep_len = voleith_rs_epoch_bit_state_serialized_len(&eb_st);
    if (ep_len == 0 || ep_len > EP_BUF)
        ge_die("eb_len");
}

static int
eb_ops_run(void)
{
    size_t written = 0, len;
    int rc;

    rc = voleith_rs_epoch_bit_derive_sk(&eb_st, 5, ep_sk[0]);
    rc |= voleith_rs_epoch_bit_path(&eb_st, 5, ep_sibs);
    rc |= voleith_rs_epoch_bit_state_advance(&eb_st, 6);
    rc |= voleith_rs_epoch_bit_derive_sk(&eb_st, 6, ep_sk[1]);
    len = voleith_rs_epoch_bit_state_serialized_len(&eb_st);
    rc |= voleith_rs_epoch_bit_state_serialize(&eb_st, ep_buf, len, &written);
    rc |= voleith_rs_epoch_bit_state_load(&eb_st2, &b1_epoch.cfg, ep_buf, len);
    rc |= voleith_rs_epoch_bit_derive_sk(&eb_st2, 7, ep_sk[2]);
    voleith_rs_epoch_bit_state_clear(&eb_st2);
    rc |= voleith_rs_epoch_bit_state_init(&eb_st3, GE_D, 16, c_master);
    rc |= voleith_rs_epoch_bit_derive_sk(&eb_st3, 2, ep_sk[3]);
    ge_sink ^= ep_sk[0][0];
    return rc;
}

/* ----- opener: syndrome, KDF, DEM pad, SHAKE keystream --------------------- */

#define OP_S_MAX 8192u

static uint8_t o_s[OP_S_MAX], o_k[32], o_pad[96];

/* syndrome, KDF, DEM pad short (copy of K) and long (AES-CTR keyed by K). */
static int
op_parts_128_run(void)
{
    int rc;

    rc = voleith_rs_opener_argus_syndrome(op128, o_s, p_m128, c_sup128);
    rc |=
        voleith_rs_opener_argus_kdf(op128, o_k, op128->prim_default, c_sup128);
    rc |= voleith_rs_opener_argus_dem_pad(op128, o_pad, 16, o_k);
    rc |= voleith_rs_opener_argus_dem_pad(op128, o_pad + 16, 48, o_k);
    ge_sink ^= o_s[0];
    return rc;
}

static int
op_keystream_run(void)
{
    int rc;

    rc = voleith_rs_opener_shake_keystream(op128, o_pad, 16, c_sup128);
    rc |= voleith_rs_opener_shake_keystream(op128, o_pad + 16, 48, c_sup128);
    rc |= voleith_rs_opener_shake_keystream(op256, o_s, 96, c_sup256);
    memcpy(o_pad + 64, o_s, 32);
    ge_sink ^= o_pad[0];
    return rc;
}

static void
op_setup(void)
{
    secrets_fill();
    if (op128->block_bytes > OP_S_MAX || op256->block_bytes > OP_S_MAX)
        ge_die("OP_S_MAX");
}

/* ----- sign, up to the derivation of chall_3 ------------------------------ */

static const uint8_t sg_msg[] = "ct_trace sign workload";
static const uint8_t sg_seed[32] = "ct_trace prover seed, public...";
static voleith_threading_opts_t sg_opts;

static void
sg_one_thread(void)
{
    /* One thread and no pool: the library starts no thread and the
     * commitment runs on the traced thread (ct_trace.c, "Threads"). */
    sg_opts.nthreads = 1;
    sg_opts.pool = NULL;
}

/* Composable GF(2^8), membership only: depth 1, members 0 and 1 with their
 * own keys.  (With a nullifier, a commitment and an attribute at depth 2 the
 * call does not reach chall_3 in 285 s of tracing.) */
static voleith_rs_config_t s2_cfg;
static uint8_t s2_sks[2][16], s2_root[64], s2_sibs[2u * 1u * 16u];
static uint8_t s2_sk[16];
static voleith_rs_path_t s2_paths[2], s2_path;
static voleith_rs_public_t s2_pub;
static voleith_rs_sig_t s2_sig;

static void
s2_setup(void)
{
    secrets_fill();
    memset(&s2_cfg, 0, sizeof(s2_cfg));
    s2_cfg.membership.tree_hash = &voleith_node_hash_aes_dm_norm;
    s2_cfg.membership.sk_bytes = 16;
    s2_cfg.membership.depth_m = 1;
    ge_fill(&s2_sks[0][0], sizeof(s2_sks), 0x5252);
    memset(s2_paths, 0, sizeof(s2_paths));
    if (voleith_rs_ring_build(&s2_cfg, &s2_sks[0][0], NULL, 2, s2_root,
                              s2_paths, s2_sibs) != 0)
        ge_die("s2 ring");
    memset(&s2_pub, 0, sizeof(s2_pub));
    s2_pub.membership_root = s2_root;
    for (int m = 0; m < 2; m++) {
        voleith_rs_sig_t sig = {NULL, 0};

        if (voleith_rs_sign(&sig, &s2_cfg, &voleith_params_em_128f, s2_sks[m],
                            NULL, &s2_paths[m], &s2_pub, sg_msg, sizeof(sg_msg),
                            NULL, sg_seed) != 0 ||
            voleith_rs_verify(&sig, &s2_cfg, &voleith_params_em_128f, &s2_pub,
                              sg_msg, sizeof(sg_msg), NULL) != 0)
            ge_die("s2 sign/verify");
        voleith_rs_sig_free(&sig);
    }
}

static void
s2_prep(int cls)
{
    sg_one_thread();
    memcpy(s2_sk, s2_sks[cls], 16);
    s2_path = s2_paths[cls];
}

static int
s2_run(void)
{
    return voleith_rs_sign(&s2_sig, &s2_cfg, &voleith_params_em_128f, s2_sk,
                           NULL, &s2_path, &s2_pub, sg_msg, sizeof(sg_msg),
                           &sg_opts, sg_seed);
}

/* ----- table --------------------------------------------------------------- */

#define WL_PROVE(sym, name, what, setup, prep, run)                            \
    static const ct_workload_t sym = {name, what, setup, prep, run, 0}
#define WL_CALL(sym, name, what, setup, prep, run)                             \
    static const ct_workload_t sym = {name, what, setup, prep, run, 1}

WL_CALL(w_g8_all, "rs_gf8_pack_witness_all",
        "voleith_rs_pack_witness, AES-DM v2: revocation, nullifier (CMAC "
        "norm), spent set, commitment, attributes; index 0/7 in three trees, "
        "key, attributes, id, rand and records differ",
        g8_all_setup, secrets_prep, g8_all_run);
WL_CALL(w_g8_epoch, "rs_gf8_pack_witness_epoch",
        "voleith_rs_pack_witness, AES-DM v2: epoch tree with salt, "
        "attributes, nullifier keyed by sk_t, commitment, revocation",
        g8_epoch_setup, secrets_prep, g8_epoch_run);
WL_CALL(w_g8_v3_128, "rs_gf8_pack_witness_v3",
        "voleith_rs_pack_witness, AES-DM d7, em_128f_v3: epoch tree, opener "
        "128_5, nullifier (CMAC d7) keyed by sk_t",
        g8_v3_128_setup, secrets_prep, g8_v3_128_run);
WL_CALL(w_b1_all, "rs_bit_pack_witness_all",
        "voleith_rs_bit_pack_witness, SHAKE128: revocation, nullifier, spent "
        "set, commitment, attributes, opener 128_5",
        b1_all_setup, secrets_prep, b1_all_run);
WL_CALL(w_b1_epoch, "rs_bit_pack_witness_epoch",
        "voleith_rs_bit_pack_witness, SHAKE128: epoch tree with salt, "
        "attributes, nullifier keyed by sk_t, commitment",
        b1_epoch_setup, secrets_prep, b1_epoch_run);
WL_CALL(w_rb_gf8, "rs_gf8_ring_build",
        "voleith_rsv1_ring_build, voleith_rs_ring_build (attributes) and the "
        "streaming builder with an opener id: four members, two sets of keys",
        rb_setup, rb_prep, rb_gf8_run);
WL_CALL(w_rb_bit, "rs_bit_ring_build",
        "voleith_rsv1_bit_ring_build, voleith_rs_bit_ring_build, _opener and "
        "_epoch: four members, two sets of keys, ids, salts, epoch roots",
        rb_setup, rb_prep, rb_bit_run);
WL_CALL(w_bit_nullifier, "rs_bit_nullifier_commitment",
        "voleith_rs_bit_nullifier and voleith_rs_bit_commitment, two keys, "
        "two (id, rand)",
        b1_all_setup, secrets_prep, bit_nullifier_run);
WL_CALL(w_claim_produce, "rs_claim_produce",
        "voleith_rs_claim_produce, two (id, rand)", g8_all_setup, secrets_prep,
        claim_produce_run);
WL_CALL(w_leaf, "rs_leaf_gf8",
        "voleith_rs_leaf_gf8_build_witness / _hash, two (key, attributes), "
        "AES-DM, Groestl-512, Hirose",
        leaf_setup, secrets_prep, leaf_run);
WL_CALL(w_ep_keygen, "rs_epoch_keygen",
        "voleith_rs_epoch_keygen, depth 3, 16-byte seeds, two master seeds "
        "and salts",
        g8_epoch_setup, secrets_prep, ep_keygen_run);
WL_CALL(w_ep_ops, "rs_epoch_state_ops",
        "epoch state: derive_sk, path, advance, serialize, load, clear, init; "
        "two master seeds",
        g8_epoch_setup, ep_ops_prep, ep_ops_run);
WL_CALL(w_eb_ops, "rs_epoch_bit_state_ops",
        "bit epoch state: derive_sk, path, advance, serialize, load, clear, "
        "init; two master seeds",
        b1_epoch_setup, eb_ops_prep, eb_ops_run);
WL_CALL(w_op_parts_128, "rs_opener_parts",
        "argus syndrome, kdf (AES-DM), dem_pad 16 and 48 (AES-CTR), two "
        "supports, set 128_5",
        op_setup, secrets_prep, op_parts_128_run);
WL_CALL(w_op_keystream, "rs_opener_shake_keystream",
        "voleith_rs_opener_shake_keystream, sets 128_5 (16 and 48 bytes) and "
        "256_5 (96 bytes), two supports",
        op_setup, secrets_prep, op_keystream_run);
WL_PROVE(w_s2, "rs_gf8_sign",
         "voleith_rs_sign, AES-DM, em_128f, membership only, depth 1: member "
         "0 against member 1, own keys",
         s2_setup, s2_prep, s2_run);

const ct_workload_t *const ct_workloads_rs[] = {
    &w_g8_all,
    &w_g8_epoch,
    &w_g8_v3_128,
    &w_b1_all,
    &w_b1_epoch,
    &w_rb_gf8,
    &w_rb_bit,
    &w_bit_nullifier,
    &w_claim_produce,
    &w_leaf,
    &w_ep_keygen,
    &w_ep_ops,
    &w_eb_ops,
    &w_op_parts_128,
    &w_op_keystream,
    &w_s2,
    NULL,
};
