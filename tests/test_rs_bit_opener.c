/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_rs_bit_opener.c - composable base-GF(2) ring signature with the V5
 * SHAKE-XOF designated opener: syndrome s = M*e^T + SHAKE one-time-pad of the
 * member id (a leaf field).  Membership + opener, SHAKE128-256 under the v3
 * base prover.  A valid signer verifies; a tampered ciphertext is rejected.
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

/*
 * This slow opener test threads every proof across an 8-worker pool: redirect
 * the serial voleith_rs_bit_sign / voleith_rs_bit_verify at their call sites to
 * the pooled _ex twins (proof bytes and verdict are independent of the worker
 * count).  The header is already included above, so the real declarations are
 * intact; these macros only rewrite the direct calls below.
 */
static const voleith_threading_opts_t rs_pool = {8u, NULL};
#define voleith_rs_bit_sign(a, b, c, d, e, f, g, h, i, j, k)                   \
    voleith_rs_bit_sign_ex((a), (b), (c), (d), (e), (f), (g), (h), (i), (j),   \
                           (k), &rs_pool)
#define voleith_rs_bit_verify(a, b, c, d, e, f)                                \
    voleith_rs_bit_verify_ex((a), (b), (c), (d), (e), (f), &rs_pool)

static int failures;

static void
check(const char *name, int ok)
{
    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        failures++;
}

static const voleith_node_hash_bit_vt *const H =
    &voleith_node_hash_bit_shake128_256;
#define W 32u
static const voleith_params_t *const P = &voleith_params_em_128f_v3;

int
main(void)
{
    const voleith_rs_opener_argus_params_t *op =
        voleith_rs_opener_argus_params(VOLEITH_RS_OPENER_ARGUS_SET_128_5);
    voleith_rs_bit_config_t cfg;
    voleith_rs_bit_path_t paths[2];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    const uint8_t msg[] = "rs_bit opener";
    uint8_t sks[2u * 16u], ids[2u * 16u], root[W], sib[2u * 1u * W];
    uint8_t *M = NULL, *s = NULL, *ks = NULL, *ct = NULL;
    uint32_t *support = NULL;
    size_t i;
    int rc;

    printf("test_rs_bit_opener: base GF(2) ring sig + SHAKE opener\n");
    if (op == NULL) {
        check("128_5 opener params present", 0);
        return 1;
    }

    M = calloc((size_t)(op->n0 - 1u) * op->block_bytes, 1); /* zero matrix */
    s = calloc(op->block_bytes, 1);
    ks = calloc(op->key_bytes, 1);
    ct = calloc(op->key_bytes, 1);
    support = calloc(op->t, sizeof(uint32_t));
    if (!M || !s || !ks || !ct || !support) {
        check("alloc", 0);
        goto out;
    }

    for (i = 0; i < sizeof(sks); i++)
        sks[i] = (uint8_t)(0x10u + i);
    for (i = 0; i < sizeof(ids); i++)
        ids[i] = (uint8_t)(0xC0u + i);
    for (uint32_t k = 0; k < op->t; k++)
        support[k] = k * 11u + 1u; /* distinct ascending < n */

    /* Public opener outputs for the signer (member 0): s and ct. */
    rc = voleith_rs_opener_argus_syndrome(op, s, M, support);
    check("syndrome computed", rc == VOLEITH_RS_OPENER_OK);
    rc = voleith_rs_opener_shake_keystream(op, ks, op->key_bytes, support);
    check("keystream computed", rc == VOLEITH_RS_OPENER_OK);
    for (i = 0; i < op->key_bytes; i++)
        ct[i] = (uint8_t)(ids[i] ^ ks[i]); /* ids[0..key_bytes) = member 0 id */

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = H;
    cfg.membership.sk_bytes = 16u;
    cfg.membership.depth_m = 1u; /* 2 members */
    cfg.enable_opener = 1;
    cfg.opener_set = VOLEITH_RS_OPENER_ARGUS_SET_128_5;
    cfg.opener_pk = M;
    cfg.opener_pk_bytes = (size_t)(op->n0 - 1u) * op->block_bytes;

    check("config validates", voleith_rs_bit_config_validate(&cfg) == 0);

    rc = voleith_rs_bit_ring_build_opener(&cfg, sks, NULL, ids, 2, root, paths,
                                          sib);
    check("ring build", rc == 0);
    paths[0].opener_support = support;

    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.opener_s = s;
    pub.opener_tag_ct = ct;

    rc = voleith_rs_bit_sign(&sig, &cfg, P, sks, NULL, &paths[0], ids, NULL,
                             &pub, msg, sizeof(msg) - 1u);
    check("sign", rc == 0);

    rc = voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg, sizeof(msg) - 1u);
    check("verify valid", rc == 0);

    /* Serial-vs-pooled byte check: `sig` above was signed pooled (the macro
     * redirects voleith_rs_bit_sign to _ex with an 8-worker pool, exercising the
     * threaded syndrome accumulate).  A single-threaded sign of the same input
     * must be byte-identical - the pool, including the syndrome t-loop fold, is
     * output-invariant.  Call _ex directly (the macro shadows only the non-_ex
     * name) with a 1-worker pool. */
    {
        voleith_rs_bit_sig_t sig_serial = {NULL, 0};
        voleith_threading_opts_t one = {1u, NULL};

        rc = voleith_rs_bit_sign_ex(&sig_serial, &cfg, P, sks, NULL, &paths[0],
                                    ids, NULL, &pub, msg, sizeof(msg) - 1u,
                                    &one);
        check("serial sign", rc == 0);
        check("pooled opener proof byte-identical to single-threaded",
              sig_serial.data != NULL && sig.data != NULL &&
                  sig_serial.len == sig.len &&
                  memcmp(sig_serial.data, sig.data, sig.len) == 0);
        voleith_rs_bit_sig_free(&sig_serial);
    }

    /* Tampered ciphertext must not verify (ct no longer encrypts the id). */
    ct[0] ^= 0x01u;
    rc = voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg, sizeof(msg) - 1u);
    check("tampered ct rejected", rc != 0);
    ct[0] ^= 0x01u;

    voleith_rs_bit_sig_free(&sig);

out:
    free(M);
    free(s);
    free(ks);
    free(ct);
    free(support);
    printf("%s\n", failures ? "FAILURES" : "all passed");
    return failures ? 1 : 0;
}
