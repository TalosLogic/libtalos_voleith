/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * example_rs_bit_opener_fips202.c - a base-GF(2) FIPS-202 ring signature with
 * the V5 SHAKE-XOF designated opener enabled, under the v3 base prover.
 *
 * The signer proves ring membership AND that a public ciphertext ct is a
 * SHAKE one-time-pad encryption of its own member id under the opener's
 * QC-MDPC public key M: the syndrome s = M*e^T binds the sparse error e
 * whose support keys the XOF keystream, ct = id ^ SHAKE_lambda(ds || e).
 * Only the designated opener, holding the QC-MDPC trapdoor, can decode s to
 * recover e, regenerate the keystream and decrypt ct to the signer id.
 *
 * This example uses the 128_5 opener set (SHAKE128, 16-byte id) with a zero
 * public matrix M so it is self-contained (no trapdoor keygen needed to show
 * the circuit side); a real deployment supplies M from the opener's key.
 */

#include "rs_bit.h"
#include "node_hash_bit_vt.h"
#include "proof.h"
#include "rs_opener_argus_gf8.h"
#include "rs_opener_shake.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int
main(void)
{
    const voleith_node_hash_bit_vt *h = &voleith_node_hash_bit_shake128_256;
    const voleith_params_t *params = &voleith_params_em_128f_v3;
    const voleith_rs_opener_argus_params_t *op =
        voleith_rs_opener_argus_params(VOLEITH_RS_OPENER_ARGUS_SET_128_5);
    const size_t n = 4u, signer = 2u;
    voleith_rs_bit_config_t cfg;
    voleith_rs_bit_path_t paths[4];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    const uint8_t msg[] = "designated-opener FIPS-202 ring signature";
    uint8_t sks[4u * 16u], ids[4u * 16u];
    uint8_t *root = NULL, *sib = NULL, *M = NULL;
    uint8_t *s = NULL, *ks = NULL, *ct = NULL;
    uint32_t *support = NULL;
    size_t pk_bytes, i;
    int rc = 1;

    if (op == NULL) {
        fprintf(stderr, "128_5 opener params unavailable\n");
        return 1;
    }
    pk_bytes = (size_t)(op->n0 - 1u) * op->block_bytes;

    root = malloc(h->node_bytes);
    sib = malloc(n * 2u * h->node_bytes);
    M = calloc(pk_bytes, 1); /* zero public matrix (self-contained demo) */
    s = calloc(op->block_bytes, 1);
    ks = calloc(op->key_bytes, 1);
    ct = calloc(op->key_bytes, 1);
    support = calloc(op->t, sizeof(uint32_t));
    if (root == NULL || sib == NULL || M == NULL || s == NULL || ks == NULL ||
        ct == NULL || support == NULL) {
        fprintf(stderr, "alloc failed\n");
        goto out;
    }

    for (i = 0; i < sizeof(sks); i++)
        sks[i] = (uint8_t)(0x10u + i);
    for (i = 0; i < sizeof(ids); i++)
        ids[i] = (uint8_t)(0xC0u + i);
    /* The signer's secret error e: t distinct ascending support indices < n. */
    for (uint32_t k = 0; k < op->t; k++)
        support[k] = k * 11u + 1u;

    printf(
        "Designated-opener FIPS-202 ring signature (SHAKE128, em_128f_v3)\n");
    printf("  opener set 128_5: t=%u, idx_bits=%u, id=%zu bytes\n", op->t,
           op->idx_bits, op->key_bytes);

    /* Public opener outputs for the signer (member `signer`): s and ct. */
    if (voleith_rs_opener_argus_syndrome(op, s, M, support) !=
        VOLEITH_RS_OPENER_OK) {
        fprintf(stderr, "syndrome failed\n");
        goto out;
    }
    if (voleith_rs_opener_shake_keystream(op, ks, op->key_bytes, support) !=
        VOLEITH_RS_OPENER_OK) {
        fprintf(stderr, "keystream failed\n");
        goto out;
    }
    for (i = 0; i < op->key_bytes; i++)
        ct[i] = (uint8_t)(ids[signer * op->key_bytes + i] ^ ks[i]);

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = h;
    cfg.membership.sk_bytes = 16u;
    cfg.membership.depth_m = 2u; /* 4 members */
    cfg.enable_opener = 1;
    cfg.opener_set = VOLEITH_RS_OPENER_ARGUS_SET_128_5;
    cfg.opener_pk = M;
    cfg.opener_pk_bytes = pk_bytes;

    if (voleith_rs_bit_config_validate(&cfg) != 0) {
        fprintf(stderr, "config invalid\n");
        goto out;
    }

    if (voleith_rs_bit_ring_build_opener(&cfg, sks, NULL, ids, n, root, paths,
                                         sib) != 0) {
        fprintf(stderr, "ring build failed\n");
        goto out;
    }
    paths[signer].opener_support = support;

    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.opener_s = s;
    pub.opener_tag_ct = ct;

    if (voleith_rs_bit_sign(&sig, &cfg, params, sks + signer * 16u, NULL,
                            &paths[signer], ids + signer * op->key_bytes, NULL,
                            &pub, msg, sizeof(msg) - 1u) != 0) {
        fprintf(stderr, "sign failed\n");
        goto out;
    }
    printf("  signed as member %zu (index hidden); proof %zu bytes\n", signer,
           sig.len);

    if (voleith_rs_bit_verify(&sig, &cfg, params, &pub, msg,
                              sizeof(msg) - 1u) != 0) {
        fprintf(stderr, "verify failed\n");
        goto out;
    }
    printf("  verify: OK (ct opens to the signer id only for the opener)\n");

    rc = 0;

out:
    voleith_rs_bit_sig_free(&sig);
    free(root);
    free(sib);
    free(M);
    free(s);
    free(ks);
    free(ct);
    free(support);
    return rc;
}
