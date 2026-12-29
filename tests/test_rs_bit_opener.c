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
#include "circuit.h"
#include "node_hash_bit_vt.h"
#include "proof.h"
#include "rs_bit_circuit.h"
#include "rs_opener_argus_gf8.h"
#include "rs_opener_shake.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * This slow opener test threads every proof across an 8-worker pool: each
 * sign and verify call below passes &rs_pool as its threading options (proof
 * bytes and verdict are independent of the worker count).
 */
static const voleith_threading_opts_t rs_pool = {8u, NULL};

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

/*
 * Commitment (V4) and opener (V5) together: the id inside the commitment must
 * be the id in the signer's leaf, which is the one the opener recovers.  The
 * circuit holds one id witness for both.  When it held two, a witness with
 * id A in the commitment and id B in the leaf and the opener proved and
 * verified against C = commit(A): the signature carried a commitment to an
 * identity the opener would never name.
 *
 * The spliced witness below is the library's witness for the member (id B)
 * with the commitment's regions taken from the library's witness for id A.
 */
static void
test_commitment_binds_opener_id(const voleith_rs_bit_config_t *base,
                                const uint8_t *sks, const uint8_t *id_b,
                                const voleith_rs_bit_path_t *path,
                                const voleith_rs_bit_public_t *base_pub)
{
    static const uint8_t msg[] = "rs_bit commitment and opener";
    static const uint8_t seed[32] = "rs_bit commitment and opener sd";
    voleith_rs_bit_config_t cfg = *base;
    voleith_rs_bit_public_t pub = *base_pub;
    voleith_rs_bit_layout_t L;
    voleith_rs_bit_sig_t sig = {0};
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_proof_t proof = {NULL, 0};
    uint8_t fs[VOLEITH_RS_BIT_FS_SEED_BYTES];
    uint8_t id_a[16], rnd[16], c_a[W], c_b[W];
    uint8_t *w_b = NULL, *w_a = NULL, *inst = NULL;
    size_t i;
    int rc;

    for (i = 0; i < 16u; i++) {
        id_a[i] = (uint8_t)(0xA0u + i);
        rnd[i] = (uint8_t)(0x55u ^ (3u * i));
    }
    cfg.enable_commitment = 1;
    cfg.commit_id_bytes = 16u;
    cfg.commit_rand_bytes = 16u;
    check("V4 + V5: config validates",
          voleith_rs_bit_config_validate(&cfg) == 0);
    check("V4 + V5: commitments computed",
          voleith_rs_bit_commitment(&cfg, id_a, rnd, c_a) == 0 &&
              voleith_rs_bit_commitment(&cfg, id_b, rnd, c_b) == 0 &&
              memcmp(c_a, c_b, W) != 0);

    /* The member signs with its own id in the commitment. */
    pub.commitment = c_b;
    rc = voleith_rs_bit_sign(&sig, &cfg, P, sks, NULL, path, id_b, rnd, &pub,
                             msg, sizeof(msg) - 1u, &rs_pool, NULL);
    check("V4 + V5: sign with C = commit(own id)", rc == 0);
    rc = voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg, sizeof(msg) - 1u,
                               &rs_pool);
    check("V4 + V5: that signature verifies", rc == 0);
    pub.commitment = c_a;
    rc = voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg, sizeof(msg) - 1u,
                               &rs_pool);
    check("V4 + V5: it does not verify against C = commit(another id)",
          rc != 0);
    voleith_rs_bit_sig_free(&sig);

    if (c == NULL || voleith_rs_bit_build_circuit(c, &cfg, &L) != 0) {
        check("V4 + V5: circuit built", 0);
        goto out;
    }
    check("V4 + V5: the opener id is the commitment id witness",
          L.opener_id_off == L.commit_id_off &&
              L.opener_id_bytes == L.commit_id_bytes);

    w_b = calloc(L.witness_bytes, 1);
    w_a = calloc(L.witness_bytes, 1);
    inst = calloc(L.instance_bytes, 1);
    if (w_b == NULL || w_a == NULL || inst == NULL) {
        check("alloc", 0);
        goto out;
    }
    /* A leaf index outside the tree: the packer used to drop its high bits
     * and pack the witness of another leaf. */
    {
        voleith_rs_bit_path_t far = *path;

        far.membership.leaf_index += (size_t)1u << cfg.membership.depth_m;
        check("pack_witness refuses a leaf index outside the tree",
              voleith_rs_bit_pack_witness(&cfg, &L, sks, NULL, &far, id_b, rnd,
                                          w_a) == -1);
        far.membership.leaf_index = SIZE_MAX;
        check("pack_witness refuses leaf index SIZE_MAX",
              voleith_rs_bit_pack_witness(&cfg, &L, sks, NULL, &far, id_b, rnd,
                                          w_a) == -1);
    }
    check("V4 + V5: witnesses packed",
          voleith_rs_bit_pack_witness(&cfg, &L, sks, NULL, path, id_b, rnd,
                                      w_b) == 0 &&
              voleith_rs_bit_pack_witness(&cfg, &L, sks, NULL, path, id_a, rnd,
                                          w_a) == 0);
    memcpy(w_b + L.commit_id_off, w_a + L.commit_id_off,
           L.commit_id_bytes + L.commit_rand_bytes);
    memcpy(w_b + L.commit_invin_off, w_a + L.commit_invin_off,
           L.commit_invin_bytes);
    pub.commitment = c_a;
    check("V4 + V5: instance and seed for C = commit(another id)",
          voleith_rs_bit_pack_instance(&cfg, &L, &pub, inst) == 0 &&
              voleith_rs_bit_compute_fs_seed(&cfg, &pub, msg, sizeof(msg) - 1u,
                                             fs) == 0);
    /* The prover evaluates the circuit first and normally stops there; a
     * proof it did make must not verify. */
    rc = voleith_prove(&proof, P, c, w_b, L.witness_bytes, inst,
                       L.instance_bytes, fs, sizeof(fs), &rs_pool, seed);
    if (rc == 0) {
        voleith_rs_bit_sig_t forged = {proof.data, proof.len};

        rc = voleith_rs_bit_verify(&forged, &cfg, P, &pub, msg,
                                   sizeof(msg) - 1u, &rs_pool) == 0
                 ? 0
                 : -1;
    }
    check("V4 + V5: another id in the commitment gives no signature that "
          "verifies",
          rc != 0);

out:
    voleith_proof_free(&proof);
    free(w_b);
    free(w_a);
    free(inst);
    voleith_circuit_free(c);
}

/*
 * The public syndrome s is ceil(p / 8) bytes; the bits above p are padding
 * and must be zero.  Sign and verify refuse an s with a pad bit set: it is
 * not the canonical encoding, and the opener refuses it too.
 *
 * Which check tests the rule: "sign refuses".  A signature made for the
 * canonical s does not verify against another s in any case (s is hashed
 * into the Fiat-Shamir seed), so "the valid signature is refused" holds
 * with or without the pad-bit test in verify; it is kept as a statement of
 * the behaviour.
 */
static void
test_noncanonical_syndrome(const voleith_rs_opener_argus_params_t *op,
                           const voleith_rs_bit_config_t *cfg,
                           const uint8_t *sks, const uint8_t *ids,
                           const voleith_rs_bit_path_t *path,
                           const voleith_rs_bit_public_t *base_pub,
                           const voleith_rs_bit_sig_t *good_sig,
                           const uint8_t *msg, size_t msg_len)
{
    voleith_rs_bit_public_t pub = *base_pub;
    voleith_rs_bit_sig_t sig = {0};
    uint8_t *s2;
    int rc;

    if (op->p % 8u == 0u) {
        printf("  (p is a multiple of 8: no pad bits to test)\n");
        return;
    }
    s2 = malloc(op->block_bytes);
    if (s2 == NULL) {
        check("alloc", 0);
        return;
    }
    for (unsigned int b = op->p % 8u; b < 8u; b++) {
        memcpy(s2, base_pub->opener_s, op->block_bytes);
        s2[op->block_bytes - 1u] |= (uint8_t)(1u << b);
        pub.opener_s = s2;
        rc = voleith_rs_bit_verify(good_sig, cfg, P, &pub, msg, msg_len,
                                   &rs_pool);
        check("pad bit set in s: the valid signature is refused", rc != 0);
        rc = voleith_rs_bit_sign(&sig, cfg, P, sks, NULL, path, ids, NULL, &pub,
                                 msg, msg_len, &rs_pool, NULL);
        check("pad bit set in s: sign refuses", rc != 0);
        if (rc == 0) {
            rc = voleith_rs_bit_verify(&sig, cfg, P, &pub, msg, msg_len,
                                       &rs_pool);
            check("pad bit set in s: a signature made with it is refused",
                  rc != 0);
        }
        voleith_rs_bit_sig_free(&sig);
    }
    free(s2);
}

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
                             &pub, msg, sizeof(msg) - 1u, &rs_pool, NULL);
    check("sign", rc == 0);

    rc = voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg, sizeof(msg) - 1u,
                               &rs_pool);
    check("verify valid", rc == 0);

    /* Serial-vs-pooled byte check: `sig` above was signed with the 8-worker
     * pool, exercising the threaded syndrome accumulate.  A single-threaded
     * sign of the same input must be byte-identical - the pool, including the
     * syndrome t-loop fold, is output-invariant.  Sign again with a 1-worker
     * pool. */
    {
        voleith_rs_bit_sig_t sig_serial = {NULL, 0};
        voleith_threading_opts_t one = {1u, NULL};

        rc =
            voleith_rs_bit_sign(&sig_serial, &cfg, P, sks, NULL, &paths[0], ids,
                                NULL, &pub, msg, sizeof(msg) - 1u, &one, NULL);
        check("serial sign", rc == 0);
        check("pooled opener proof byte-identical to single-threaded",
              sig_serial.data != NULL && sig.data != NULL &&
                  sig_serial.len == sig.len &&
                  memcmp(sig_serial.data, sig.data, sig.len) == 0);
        voleith_rs_bit_sig_free(&sig_serial);
    }

    /* Tampered ciphertext must not verify (ct no longer encrypts the id). */
    ct[0] ^= 0x01u;
    rc = voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg, sizeof(msg) - 1u,
                               &rs_pool);
    check("tampered ct rejected", rc != 0);
    ct[0] ^= 0x01u;

    test_noncanonical_syndrome(op, &cfg, sks, ids, &paths[0], &pub, &sig, msg,
                               sizeof(msg) - 1u);
    test_commitment_binds_opener_id(&cfg, sks, ids, &paths[0], &pub);

    voleith_rs_bit_sig_free(&sig);

    /*
     * The committed support must be ascending, distinct and below n (REV-1
     * finding R5).  Each case below keeps everything else consistent with the
     * support as committed: the ciphertext is the id under the keystream of
     * that packing, and the syndrome is unchanged (M is zero and every index
     * is in the first block or selects no column, so s is zero for all of
     * them).  Only the well-formedness constraints stand in the way.  Before
     * they existed these signatures were produced and verified, and the
     * opener, who packs the decoded support ascending, derived another id.
     * Signing fails because the prover evaluates the circuit first.
     */
    {
        uint32_t *bad = calloc(op->t, sizeof(uint32_t));
        uint8_t *ks2 = calloc(op->key_bytes, 1);
        uint8_t *ct2 = calloc(op->key_bytes, 1);
        voleith_rs_bit_public_t pub2 = pub;
        voleith_rs_bit_path_t path2 = paths[0];

        if (!bad || !ks2 || !ct2) {
            check("alloc", 0);
        } else {
            static const char *const what[3] = {
                "support with two indices swapped: not signed",
                "support with a repeated index: not signed",
                "support with an index at or above n: not signed"};

            pub2.opener_tag_ct = ct2;
            path2.opener_support = bad;
            for (unsigned int cs = 0; cs < 3u; cs++) {
                voleith_rs_bit_sig_t sig2 = {NULL, 0};

                memcpy(bad, support, op->t * sizeof(uint32_t));
                if (cs == 0) {
                    bad[0] = support[1];
                    bad[1] = support[0];
                } else if (cs == 1) {
                    bad[1] = bad[0];
                } else {
                    bad[op->t - 1u] = op->n + 5u; /* below 2^idx_bits */
                }
                rc = voleith_rs_opener_shake_keystream(op, ks2, op->key_bytes,
                                                       bad);
                check("keystream of the support as committed",
                      rc == VOLEITH_RS_OPENER_OK);
                for (i = 0; i < op->key_bytes; i++)
                    ct2[i] = (uint8_t)(ids[i] ^ ks2[i]);
                rc = voleith_rs_bit_sign(&sig2, &cfg, P, sks, NULL, &path2, ids,
                                         NULL, &pub2, msg, sizeof(msg) - 1u,
                                         &rs_pool, NULL);
                check(what[cs], rc != 0);
                voleith_rs_bit_sig_free(&sig2);
            }
        }
        free(bad);
        free(ks2);
        free(ct2);
    }

out:
    free(M);
    free(s);
    free(ks);
    free(ct);
    free(support);
    printf("%s\n", failures ? "FAILURES" : "all passed");
    return failures ? 1 : 0;
}
