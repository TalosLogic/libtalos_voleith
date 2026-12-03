/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_rs_opener_oracle_bit.c - OP.ORACLE for the base-GF(2) SHAKE-XOF opener.
 *
 * The base-stack twin of test_rs_opener_oracle_gf8: it links the REAL
 * libtalos_syndrome as the decap oracle and closes the loop over the shared
 * (M, s) wire, but across the SHAKE-XOF DEM instead of the AES-DM / Grostl
 * KDF + AES-CTR DEM.
 *
 *   1. syndrome_kem_keypair -> (pk = the opener matrix M, sk = the opener key).
 *   2. voleith seals member 0's id under M on the base stack: s = M*e^T
 *      (voleith_rs_opener_argus_syndrome, shared with gf8) and
 *      tag_ct = id XOR SHAKE_lambda(ds_iv || pack(support(e)))
 *      (voleith_rs_opener_shake_keystream).
 *   3. voleith_rs_bit_sign / _verify: the in-circuit syndrome + SHAKE DEM leaf
 *      verifies for an honest signer.
 *   4. The opener tag is assembled as prim_id || s || tag_ct, where prim_id is
 *      the SHAKE selector (voleith_rs_opener_shake_prim_id), and handed VERBATIM
 *      to syndrome_argus_open under the mandatory SIGNATURE_VERIFIED gate (D1).
 *      The recovered identity equals the enrolled id.
 *   5. voleith_rs_opener_shake_verify accepts the signer-side (support, id)
 *      witness for the same tag: the software opener and the real decoder agree.
 *
 * Also checks the D1 gate fails closed. Cheapest circuit at each level (n0=5);
 * marked slow. When libtalos_syndrome is not found at configure time the test
 * builds as a loud SKIP (the syndrome SHAKE prim support is additive: the test
 * needs a syndrome build that registers ARGUS_DS_PRIM_SHAKE).
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef VOLEITH_HAVE_SYNDROME

int
main(void)
{
    printf(
        "test_rs_opener_oracle_bit: SKIP (libtalos_syndrome not found at "
        "configure time; set -DVOLEITH_SYNDROME_ROOT to enable the base-stack "
        "SHAKE OP.ORACLE e2e).\n");
    return 0;
}

#else /* VOLEITH_HAVE_SYNDROME */

#include "rs_bit.h"
#include "node_hash_bit_vt.h"
#include "proof.h"
#include "rs_opener_argus_gf8.h"
#include "rs_opener_shake.h"

#include <talos_syndrome.h>

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: %s\n", name);
}

#define N_MEMBERS 4
#define DEPTH_M 2

/*
 * One end-to-end run at a given (voleith opener set, syndrome set) pair.
 * tree_hash is the lambda-wide base node hash for the ring; params is the
 * matching v3 base proof set; kb = key_bytes = lambda/8 = the sk / id / DEM-key
 * width.
 */
static void
run_level(const char *label, voleith_rs_opener_argus_set_t vset,
          syndrome_set_id sset, const voleith_node_hash_bit_vt *tree_hash,
          const voleith_params_t *params, size_t kb)
{
    const voleith_rs_opener_argus_params_t *op =
        voleith_rs_opener_argus_params(vset);
    const size_t W = tree_hash ? tree_hash->node_bytes : 0u;
    const uint8_t msg[] = "base SHAKE OP.ORACLE end-to-end";
    const size_t msg_len = sizeof(msg) - 1u;
    voleith_rs_bit_config_t cfg;
    voleith_rs_bit_path_t paths[N_MEMBERS];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    uint8_t *pk = NULL, *sk = NULL;
    uint8_t *sks = NULL, *ids = NULL, *root = NULL, *sib = NULL;
    uint8_t *s = NULL, *ks = NULL, *tag_ct = NULL, *tag = NULL, *id_out = NULL;
    uint32_t *support = NULL;
    size_t pk_bytes, sk_bytes, Mlen, tag_len, i;
    int rc;

    printf("[%s] voleith set %d <-> syndrome set %d\n", label, (int)vset,
           (int)sset);

    if (op == NULL || tree_hash == NULL) {
        check("params/hash resolve", 0);
        return;
    }
    if (!syndrome_set_enabled(sset)) {
        printf("  SKIP: syndrome build lacks this set\n");
        return;
    }

    pk_bytes = syndrome_pk_bytes(sset);
    sk_bytes = syndrome_sk_bytes(sset);
    Mlen = (size_t)(op->n0 - 1u) * op->block_bytes;
    check("voleith M size == syndrome pk size", pk_bytes == Mlen);
    check("op->key_bytes == lambda/8", op->key_bytes == kb);

    pk = malloc(pk_bytes ? pk_bytes : 1);
    sk = malloc(sk_bytes ? sk_bytes : 1);
    sks = calloc(N_MEMBERS * kb, 1);
    ids = calloc(N_MEMBERS * kb, 1);
    root = calloc(W, 1);
    sib = calloc((size_t)N_MEMBERS * DEPTH_M * W, 1);
    support = malloc((size_t)op->t * sizeof(uint32_t));
    s = calloc(op->block_bytes, 1);
    ks = calloc(kb, 1);
    tag_ct = calloc(kb, 1);
    tag = malloc(1u + op->block_bytes + kb);
    id_out = malloc(op->id_max);
    if (!pk || !sk || !sks || !ids || !root || !sib || !support || !s || !ks ||
        !tag_ct || !tag || !id_out) {
        check("alloc", 0);
        goto done;
    }

    /* Real opener keypair: pk is the shared M wire, sk opens. */
    if (syndrome_kem_keypair(sset, pk, sk) != 0) {
        check("syndrome_kem_keypair", 0);
        goto done;
    }

    /* Deterministic member material; leaf 0 carries the traced id. */
    for (i = 0; i < N_MEMBERS * kb; i++) {
        sks[i] = (uint8_t)(0x40u + i);
        ids[i] = (uint8_t)(0xA0u + i);
    }
    /*
     * A weight-t error spread across [0, n) with a fixed stride: t distinct
     * ascending indices below n, so a valid fixed-weight error the real decoder
     * recovers uniquely (its decode-failure set is a function of the secret key,
     * independent of this public pattern, so DFR applies as for a random e).
     */
    {
        uint32_t stride = (uint32_t)(op->n0 * op->p) / op->t;

        for (uint32_t k = 0; k < op->t; k++)
            support[k] = k * stride;
    }

    /* Seal member 0's id under the REAL M: s and the SHAKE one-time pad. */
    if (voleith_rs_opener_argus_syndrome(op, s, pk, support) !=
        VOLEITH_RS_OPENER_OK) {
        check("opener syndrome", 0);
        goto done;
    }
    if (voleith_rs_opener_shake_keystream(op, ks, kb, support) !=
        VOLEITH_RS_OPENER_OK) {
        check("opener keystream", 0);
        goto done;
    }
    for (i = 0; i < kb; i++)
        tag_ct[i] = (uint8_t)(ids[i] ^ ks[i]);

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = tree_hash;
    cfg.membership.sk_bytes = kb;
    cfg.membership.depth_m = DEPTH_M;
    cfg.enable_opener = 1;
    cfg.opener_set = vset;
    cfg.opener_pk = pk;
    cfg.opener_pk_bytes = pk_bytes;
    check("config validates", voleith_rs_bit_config_validate(&cfg) == 0);

    if (voleith_rs_bit_ring_build_opener(&cfg, sks, NULL, ids, N_MEMBERS, root,
                                         paths, sib) != 0) {
        check("ring_build_opener", 0);
        goto done;
    }
    paths[0].opener_support = support;

    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.opener_s = s;
    pub.opener_tag_ct = tag_ct;

    /* Pooled sign (cap 8 workers): threads the VOLE commit + QuickSilver prove
     * so the heavy lambda256 proof, and the slower scalar _sw profile, do not
     * dominate the wall time.  The proof bytes are independent of the worker
     * count; CTest PROCESSORS 8 keeps `ctest -j` from oversubscribing. */
    {
        voleith_threading_opts_t sign_opts = {8u, NULL};

        check("honest sign ok",
              voleith_rs_bit_sign_ex(&sig, &cfg, params, sks, NULL, &paths[0],
                                     ids, NULL, &pub, msg, msg_len,
                                     &sign_opts) == 0);
    }
    {
        voleith_threading_opts_t verify_opts = {8u, NULL};

        check("honest verify accepts",
              voleith_rs_bit_verify_ex(&sig, &cfg, params, &pub, msg, msg_len,
                                       &verify_opts) == 0);
    }

    /* Assemble the syndrome tag: prim_id || s || tag_ct (SHAKE selector). */
    tag_len = 1u + op->block_bytes + kb;
    tag[0] = voleith_rs_opener_shake_prim_id(op);
    memcpy(tag + 1, s, op->block_bytes);
    memcpy(tag + 1 + op->block_bytes, tag_ct, kb);

    /* D1 gate fails closed: an unverified gate is rejected before the tag. */
    rc = syndrome_argus_open(sset, id_out, kb, tag, tag_len, sk,
                             SYNDROME_ARGUS_TAG_UNVERIFIED);
    check("open rejects UNVERIFIED gate (EARGS)", rc == SYNDROME_ARGUS_EARGS);

    /* The real decap oracle recovers exactly the enrolled identity. */
    memset(id_out, 0, op->id_max);
    rc = syndrome_argus_open(sset, id_out, kb, tag, tag_len, sk,
                             SYNDROME_ARGUS_TAG_SIGNATURE_VERIFIED);
    check("open OK under SIGNATURE_VERIFIED gate", rc == SYNDROME_ARGUS_OK);
    check("no decode failure (DFR-zero)", rc != SYNDROME_ARGUS_EUNOPENABLE);
    check("recovered id == enrolled id",
          rc == SYNDROME_ARGUS_OK && memcmp(id_out, ids, kb) == 0);

    /* Cross-check: voleith's software SHAKE opener accepts the same tuple. */
    check("voleith_rs_opener_shake_verify accepts the tuple",
          voleith_rs_opener_shake_verify(op, pk, s, tag_ct, support, ids, kb) ==
              VOLEITH_RS_OPENER_OK);

done:
    voleith_rs_bit_sig_free(&sig);
    free(pk);
    free(sk);
    free(sks);
    free(ids);
    free(root);
    free(sib);
    free(support);
    free(s);
    free(ks);
    free(tag_ct);
    free(tag);
    free(id_out);
}

int
main(void)
{
    printf("test_rs_opener_oracle_bit (base SHAKE OP.ORACLE syndrome-backed "
           "e2e)\n");
    run_level("lambda128", VOLEITH_RS_OPENER_ARGUS_SET_128_5,
              SYNDROME_SET_128_5, &voleith_node_hash_bit_shake128_256,
              &voleith_params_em_128f_v3, 16);
    run_level("lambda256", VOLEITH_RS_OPENER_ARGUS_SET_256_5,
              SYNDROME_SET_256_5, &voleith_node_hash_bit_shake256_512,
              &voleith_params_em_256f_v3, 32);
    printf("\n%d/%d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}

#endif /* VOLEITH_HAVE_SYNDROME */
