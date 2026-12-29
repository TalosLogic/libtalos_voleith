/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_rs_opener_packing_gf8.c - the designated-opener circuit accepts only
 * the canonical packing of the support.
 *
 * The GF(2^8) opener circuit commits the support of the error e bit-packed:
 * ceil(t * idx_bits / 8) bytes, of which the syndrome and well-formedness
 * constraints read the first t * idx_bits bits.  The KDF absorbs the bytes
 * whole.  When t * idx_bits is not a multiple of 8 the last byte has padding
 * bits, and the circuit must force them to zero: the opener recomputes the
 * key from the decoded support packed with zero padding, so a signature made
 * with a padding bit set would verify and open to another identity.
 *
 * For each of the four parameter sets the test builds an honest tuple (id,
 * support, s, tag_ct) and then, for each padding bit:
 *
 *   1. sets the bit in the witness and nothing else: rejected (the KDF
 *      witness no longer matches);
 *   2. sets the bit, rebuilds the KDF witness over the changed bytes and puts
 *      tag_ct = K' XOR id on the instance, K' being the key of the changed
 *      bytes: this is the consistent witness a cheating signer would use, and
 *      it must be rejected too.
 *
 * Step 2 with no bit changed must be accepted; that check shows the rebuild
 * itself is consistent with the circuit, so that a rejection in step 2 is
 * due to the padding constraint and not to a wrong key in the test.
 *
 * Evaluator only (no proof), so the parameter set only selects the v3 form.
 */

#include "rs_gf8.h"
#include "rs_gf8_circuit.h"
#include "rs_leaf_gf8_circuit.h"
#include "rs_opener_gf8_circuit.h"
#include "merkle_vt_gf8_helpers.h"
#include "node_hash_vt.h"
#include "gf8_circuit.h"
#include "../proof/rs_opener_argus_gf8.h"

#include <ichor/aesdm.h>
#include <ichor/grostl.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int pass_count = 0;
static int test_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: %s\n", name);
}

#define N_LEAVES 4u
#define DEPTH_M 2u
#define KB_MAX 32u
#define W_MAX 64u

/* K = KDF(packed support bytes), by the plain hash the circuit mirrors. */
static void
kdf_plain(const voleith_rs_opener_argus_params_t *op, const uint8_t *msg,
          uint8_t *k_out)
{
    if (op->prim_default == VOLEITH_RS_OPENER_ARGUS_PRIM_AESDM) {
        ichor_aesdm_ctx_t ctx;

        ichor_aesdm_init_iv(&ctx, op->ds_iv);
        ichor_aesdm_absorb(&ctx, msg, op->msg_bytes);
        ichor_aesdm_finalize_fixed(&ctx, k_out);
    } else {
        ichor_grostl_ctx_t ctx;
        uint8_t iv64[64];

        memset(iv64, 0, sizeof(iv64));
        memcpy(iv64, op->ds_iv, sizeof(op->ds_iv));
        ichor_grostl256_init_iv(&ctx, iv64);
        ichor_grostl_absorb(&ctx, msg, op->msg_bytes);
        ichor_grostl_finalize_fixed(&ctx, k_out);
    }
}

/*
 * Rebuild the KDF witness and tag_ct for the support bytes now in `wit`, and
 * evaluate.  Returns the evaluator's verdict (1 accepted, 0 rejected).
 */
static int
eval_consistent(const voleith_gf8_circuit_t *c,
                const voleith_rs_opener_argus_params_t *op,
                const voleith_rs_layout_t *L, uint8_t *wit, uint8_t *inst,
                const uint8_t *id, uint8_t *vals)
{
    const uint8_t *msg = wit + L->opener_support_off;
    uint8_t k[KB_MAX];
    size_t i;

    if (op->prim_default == VOLEITH_RS_OPENER_ARGUS_PRIM_AESDM)
        voleith_rs_opener_kdf_aesdm_d7_build_witness(
            op->ds_iv, msg, op->msg_bytes, wit + L->opener_kdf_invin_off);
    else
        voleith_rs_opener_kdf_grostl256_d7_build_witness(
            op->ds_iv, msg, op->msg_bytes, wit + L->opener_kdf_invin_off);
    kdf_plain(op, msg, k);
    for (i = 0; i < op->key_bytes; i++)
        inst[L->inst_opener_tag_ct_off + i] = (uint8_t)(k[i] ^ id[i]);
    return voleith_gf8_circuit_eval(c, wit, inst, vals);
}

static void
run_set(const char *name, voleith_rs_opener_argus_set_t set,
        const voleith_node_hash_vt *vt, const voleith_params_t *params,
        size_t want_spare)
{
    const voleith_rs_opener_argus_params_t *op =
        voleith_rs_opener_argus_params(set);
    voleith_gf8_circuit_t *c = NULL;
    voleith_rs_config_t cfg;
    voleith_rs_layout_t L;
    voleith_rs_path_t path;
    voleith_rs_public_t pub;
    uint8_t sk[KB_MAX], id[KB_MAX], k[KB_MAX], tag_ct[KB_MAX];
    uint8_t leaves[N_LEAVES * W_MAX], root[W_MAX], sib[DEPTH_M * W_MAX];
    uint8_t *M = NULL, *s = NULL, *wit = NULL, *inst = NULL, *vals = NULL;
    uint8_t *w2 = NULL, *i2 = NULL;
    uint32_t *support = NULL;
    size_t kb, W, Mlen, used, total, q, i;
    uint32_t b, stride;
    char label[160];

    printf("-- set %s --\n", name);
    if (op == NULL || vt == NULL || vt->node_bytes > W_MAX ||
        op->key_bytes > KB_MAX) {
        check("parameter set and node hash available", 0);
        return;
    }
    kb = op->key_bytes;
    W = vt->node_bytes;
    Mlen = (size_t)(op->n0 - 1u) * op->block_bytes;
    used = (size_t)op->t * op->idx_bits;
    total = op->msg_bytes * 8u;

    snprintf(label, sizeof(label), "%s: %zu padding bits in the packed support",
             name, want_spare);
    check(label, total - used == want_spare);

    M = malloc(Mlen ? Mlen : 1u);
    s = malloc(op->block_bytes);
    support = malloc((size_t)op->t * sizeof(uint32_t));
    if (M == NULL || s == NULL || support == NULL) {
        check("alloc", 0);
        goto done;
    }
    for (i = 0; i < Mlen; i++)
        M[i] = (uint8_t)(0x9eu * (unsigned int)i + 0x37u);
    /* Canonical zero pad above bit p - 1 of each circulant block. */
    if (op->p % 8u != 0u)
        for (b = 0; b + 1u < op->n0; b++)
            M[(size_t)(b + 1u) * op->block_bytes - 1u] &=
                (uint8_t)((1u << (op->p % 8u)) - 1u);
    for (i = 0; i < kb; i++) {
        sk[i] = (uint8_t)(0x40u + i);
        id[i] = (uint8_t)(0xa0u + 3u * i);
    }
    stride = op->n / op->t;
    for (i = 0; i < op->t; i++)
        support[i] = (uint32_t)(i * stride + (i % 7u));

    if (voleith_rs_opener_argus_syndrome(op, s, M, support) != 0 ||
        voleith_rs_opener_argus_kdf(op, k, op->prim_default, support) != 0) {
        check("syndrome and key of the honest support", 0);
        goto done;
    }
    for (i = 0; i < kb; i++)
        tag_ct[i] = (uint8_t)(k[i] ^ id[i]);

    /* Ring of four; leaf 0 = OWF(sk || id). */
    memset(leaves, 0, sizeof(leaves));
    if (voleith_rs_leaf_gf8_hash(vt, sk, kb, id, kb, leaves) != 0) {
        check("leaf hash", 0);
        goto done;
    }
    for (i = 1; i < N_LEAVES; i++)
        leaves[i * W] = (uint8_t)(0x11u * i);
    if (voleith_merkle_vt_build(vt, leaves, N_LEAVES, root) != 0 ||
        voleith_merkle_vt_compute_path(vt, leaves, N_LEAVES, 0, sib) != 0) {
        check("ring", 0);
        goto done;
    }

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = vt;
    cfg.membership.sk_bytes = kb;
    cfg.membership.depth_m = DEPTH_M;
    cfg.enable_opener = 1;
    cfg.opener_set = set;
    cfg.opener_pk = M;
    cfg.opener_pk_bytes = Mlen;

    c = voleith_gf8_circuit_new();
    if (c == NULL || voleith_rs_build_circuit(c, &cfg, params, &L) != 0 ||
        !voleith_gf8_circuit_ok(c)) {
        check("circuit", 0);
        goto done;
    }
    wit = calloc(L.witness_bytes, 1);
    inst = calloc(L.instance_bytes, 1);
    w2 = malloc(L.witness_bytes);
    i2 = malloc(L.instance_bytes);
    vals = malloc(voleith_gf8_circuit_wire_count(c));
    if (wit == NULL || inst == NULL || w2 == NULL || i2 == NULL ||
        vals == NULL) {
        check("alloc", 0);
        goto done;
    }

    memset(&path, 0, sizeof(path));
    path.membership.leaf_index = 0;
    path.membership.siblings = sib;
    path.opener_support = support;
    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.opener_s = s;
    pub.opener_tag_ct = tag_ct;
    if (voleith_rs_pack_witness(&cfg, &L, sk, NULL, &path, id, NULL, wit) !=
            0 ||
        voleith_rs_pack_instance(&cfg, &L, &pub, inst) != 0) {
        check("witness and instance", 0);
        goto done;
    }

    snprintf(label, sizeof(label), "%s: honest tuple accepted", name);
    check(label, voleith_gf8_circuit_eval(c, wit, inst, vals) == 1);

    /* The rebuild of step 2, with no bit changed, reproduces an accepted
     * witness and the same tag_ct. */
    memcpy(w2, wit, L.witness_bytes);
    memcpy(i2, inst, L.instance_bytes);
    snprintf(label, sizeof(label),
             "%s: KDF witness and tag_ct rebuilt, no bit changed: accepted",
             name);
    check(label, eval_consistent(c, op, &L, w2, i2, id, vals) == 1 &&
                     memcmp(w2, wit, L.witness_bytes) == 0 &&
                     memcmp(i2, inst, L.instance_bytes) == 0);

    for (q = used; q < total; q++) {
        uint8_t bit = (uint8_t)(1u << (q % 8u));

        memcpy(w2, wit, L.witness_bytes);
        memcpy(i2, inst, L.instance_bytes);
        w2[L.opener_support_off + q / 8u] ^= bit;
        snprintf(label, sizeof(label),
                 "%s: padding bit %zu set, nothing else changed: rejected",
                 name, q);
        check(label, voleith_gf8_circuit_eval(c, w2, i2, vals) == 0);

        snprintf(label, sizeof(label),
                 "%s: padding bit %zu set, KDF witness and tag_ct rebuilt: "
                 "rejected",
                 name, q);
        check(label, eval_consistent(c, op, &L, w2, i2, id, vals) == 0);
    }

done:
    free(M);
    free(s);
    free(support);
    free(wit);
    free(inst);
    free(w2);
    free(i2);
    free(vals);
    if (c != NULL)
        voleith_gf8_circuit_free(c);
}

int
main(void)
{
    printf("=== opener circuit: canonical packing of the support ===\n");
    run_set("128_2", VOLEITH_RS_OPENER_ARGUS_SET_128_2,
            &voleith_node_hash_aes_dm_d7, &voleith_params_em_128f_v3, 2u);
    run_set("128_5", VOLEITH_RS_OPENER_ARGUS_SET_128_5,
            &voleith_node_hash_aes_dm_d7, &voleith_params_em_128f_v3, 0u);
    run_set("256_2", VOLEITH_RS_OPENER_ARGUS_SET_256_2,
            &voleith_node_hash_grostl512_fixed_d7, &voleith_params_em_256f_v3,
            3u);
    run_set("256_5", VOLEITH_RS_OPENER_ARGUS_SET_256_5,
            &voleith_node_hash_grostl512_fixed_d7, &voleith_params_em_256f_v3,
            7u);
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
