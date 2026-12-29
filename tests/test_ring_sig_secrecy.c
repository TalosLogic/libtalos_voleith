/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_ring_sig_secrecy.c - a ring signature must not identify its signer
 * or disclose the signer's secret key.
 *
 * Two members of one ring sign the same message under the same public
 * inputs, so everything a verifier sees is identical for both signers
 * except the signature bytes.  For each ring-signature layer this test
 * requires:
 *
 *   1. both signatures verify;
 *   2. the two signatures share no commitment material: past the proof
 *      header they have no common run of 16 nonzero bytes.  A VOLE tape
 *      derived from public data only (releases 1.0.0 - 1.13.0) makes the
 *      commitment and every correction identical for both signers;
 *   3. sig_a XOR sig_b nowhere equals sk_a XOR sk_b.  With a shared tape
 *      the masked-witness field d = witness XOR u cancels to
 *      witness_a XOR witness_b, which identifies the pair of signers;
 *   4. neither signature contains its signer's key in the clear;
 *   5. signing is deterministic (same signer, same inputs, same bytes) and
 *      a different message gives an unrelated signature;
 *   6. a caller seed gives a signature unrelated to the unseeded one, the
 *      same seed gives the same bytes, and two seeds give unrelated
 *      signatures;
 *   7. the worker count changes neither the signature bytes nor the verdict.
 *
 * Checks 2 and 3 fail on a 1.13.0 prover for all three layers.
 */

#include "node_hash_bit_vt.h"
#include "node_hash_vt.h"
#include "proof.h"
#include "proof_header.h"
#include "ring_sig_v1_bit.h"
#include "ring_sig_v1_gf8.h"
#include "rs_gf8.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WINDOW 16u
#define N_MEMBERS 8u
#define DEPTH 3u
#define SIGNER_A 2u
#define SIGNER_B 5u
#define MAX_SK 32u
#define MAX_NODE 64u

static const uint8_t MSG[] = "test_ring_sig_secrecy: one message";
static const uint8_t MSG2[] = "test_ring_sig_secrecy: another message";

/* Two caller seeds; the provers read params->lambda / 8 bytes of each. */
static const uint8_t SEED1[32] = {
    0x51, 0x0e, 0x52, 0x7f, 0xad, 0xe6, 0x82, 0xd1, 0x9b, 0x05, 0x68,
    0x8c, 0x2b, 0x3e, 0x6c, 0x1f, 0x1f, 0x83, 0xd9, 0xab, 0xfb, 0x41,
    0xbd, 0x6b, 0x5b, 0xe0, 0xcd, 0x19, 0x13, 0x7e, 0x21, 0x79};
static const uint8_t SEED2[32] = {
    0x6a, 0x09, 0xe6, 0x67, 0xf3, 0xbc, 0xc9, 0x08, 0xbb, 0x67, 0xae,
    0x85, 0x84, 0xca, 0xa7, 0x3b, 0x3c, 0x6e, 0xf3, 0x72, 0xfe, 0x94,
    0xf8, 0x2b, 0xa5, 0x4f, 0xf5, 0x3a, 0x5f, 0x1d, 0x36, 0xf1};
static const voleith_threading_opts_t TWO_WORKERS = {2, NULL};

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *label, const char *what, int cond)
{
    test_count++;
    if (cond) {
        pass_count++;
    } else {
        printf("  FAIL: %s: %s\n", label, what);
    }
}

/* Member keys with no structure shared between members. */
static void
fill_sks(uint8_t *sks, size_t sk_bytes)
{
    uint32_t x = 0x9e3779b9u;

    for (size_t i = 0; i < N_MEMBERS * sk_bytes; i++) {
        x = x * 1664525u + 1013904223u;
        sks[i] = (uint8_t)(x >> 24);
    }
}

/* 1 if needle (WINDOW bytes) occurs in hay at any byte offset. */
static int
contains(const uint8_t *hay, size_t hay_len, const uint8_t *needle)
{
    if (hay_len < WINDOW)
        return 0;
    for (size_t off = 0; off + WINDOW <= hay_len; off++)
        if (memcmp(hay + off, needle, WINDOW) == 0)
            return 1;
    return 0;
}

/* 1 if (a XOR b) contains (ka XOR kb) at any byte offset. */
static int
xor_reveals(const uint8_t *a, const uint8_t *b, size_t len, const uint8_t *ka,
            const uint8_t *kb)
{
    uint8_t needle[WINDOW];
    uint8_t *x = malloc(len ? len : 1);
    int hit;

    if (x == NULL)
        return 1;
    for (size_t i = 0; i < len; i++)
        x[i] = a[i] ^ b[i];
    for (size_t i = 0; i < WINDOW; i++)
        needle[i] = ka[i] ^ kb[i];
    hit = contains(x, len, needle);
    free(x);
    return hit;
}

/* Longest run of equal nonzero bytes at equal offsets past the header. */
static size_t
longest_shared_run(const uint8_t *a, const uint8_t *b, size_t len)
{
    size_t best = 0, run = 0;

    for (size_t i = VOLEITH_PROOF_HEADER_BYTES; i < len; i++) {
        if (a[i] == b[i] && a[i] != 0) {
            if (++run > best)
                best = run;
        } else {
            run = 0;
        }
    }
    return best;
}

/*
 * The verdicts common to every layer.  sig_a / sig_b: signers A and B, same
 * message.  sig_a2: signer A again, same message.  sig_am: signer A, MSG2.
 */
static void
judge(const char *label, const uint8_t *sk_a, const uint8_t *sk_b,
      const uint8_t *sig_a, size_t len_a, const uint8_t *sig_b, size_t len_b,
      const uint8_t *sig_a2, size_t len_a2, const uint8_t *sig_am,
      size_t len_am)
{
    size_t len = len_a < len_b ? len_a : len_b;

    check(label, "both signers produce the same signature length",
          len_a == len_b);
    check(label, "signatures of two signers share no commitment material",
          longest_shared_run(sig_a, sig_b, len) < WINDOW);
    check(label, "sig_a XOR sig_b does not reveal sk_a XOR sk_b",
          !xor_reveals(sig_a, sig_b, len, sk_a, sk_b));
    check(label, "signature A does not contain sk_a",
          !contains(sig_a, len_a, sk_a));
    check(label, "signature B does not contain sk_b",
          !contains(sig_b, len_b, sk_b));
    check(label, "signing is deterministic",
          len_a == len_a2 && memcmp(sig_a, sig_a2, len_a) == 0);
    check(label, "a different message gives an unrelated signature",
          longest_shared_run(sig_a, sig_am, len_a < len_am ? len_a : len_am) <
              WINDOW);
}

/*
 * The seed and threading verdicts common to every layer.  sig_a: signer A,
 * no seed.  s1 / s1b: signer A with SEED1, twice.  s2: SEED2.  s1t: SEED1
 * signed with two workers.
 */
static void
judge_seed(const char *label, const uint8_t *sig_a, size_t len_a,
           const uint8_t *s1, size_t len_1, const uint8_t *s1b, size_t len_1b,
           const uint8_t *s2, size_t len_2, const uint8_t *s1t, size_t len_1t)
{
    check(label, "a seed does not change the signature length",
          len_1 == len_a && len_2 == len_a);
    check(label, "a seed gives a signature unrelated to the unseeded one",
          longest_shared_run(sig_a, s1, len_a < len_1 ? len_a : len_1) <
              WINDOW);
    check(label, "the same seed gives the same signature",
          len_1 == len_1b && memcmp(s1, s1b, len_1) == 0);
    check(label, "two seeds give unrelated signatures",
          longest_shared_run(s1, s2, len_1 < len_2 ? len_1 : len_2) < WINDOW);
    check(label, "the worker count does not change the signature",
          len_1 == len_1t && memcmp(s1, s1t, len_1) == 0);
}

/* ------------------------------------------------- RSv1, GF(2^8) */

static void
test_rsv1_gf8(const char *label, const voleith_params_t *params)
{
    voleith_rs_membership_config_t cfg = {
        .tree_hash = (params->vole_kind == VOLEITH_VOLE_V3_CRT)
                         ? &voleith_node_hash_hirose_fixed32_d7
                         : &voleith_node_hash_hirose_fixed32_norm,
        .owf_hash = NULL,
        .sk_bytes = 32,
        .depth_m = DEPTH,
        .depth_r = 0,
    };
    const size_t W = cfg.tree_hash->node_bytes;
    uint8_t sks[N_MEMBERS * MAX_SK];
    uint8_t root[MAX_NODE] = {0};
    uint8_t sibs[N_MEMBERS * DEPTH * MAX_NODE];
    voleith_rs_membership_path_t paths[N_MEMBERS];
    voleith_ring_sig_t a = {0}, b = {0}, a2 = {0}, am = {0};
    voleith_ring_sig_t s1 = {0}, s1b = {0}, s2 = {0}, s1t = {0};
    const uint8_t *sk_a = sks + SIGNER_A * cfg.sk_bytes;
    const uint8_t *sk_b = sks + SIGNER_B * cfg.sk_bytes;
    int ok;

    (void)W;
    fill_sks(sks, cfg.sk_bytes);
    ok = voleith_rsv1_ring_build(&cfg, sks, N_MEMBERS, root, paths, sibs) == 0;
    check(label, "ring build", ok);
    if (!ok)
        return;

    ok = voleith_rsv1_sign(&a, &cfg, params, sk_a, root, &paths[SIGNER_A], NULL,
                           NULL, MSG, sizeof(MSG), NULL, NULL) == 0 &&
         voleith_rsv1_sign(&b, &cfg, params, sk_b, root, &paths[SIGNER_B], NULL,
                           NULL, MSG, sizeof(MSG), NULL, NULL) == 0 &&
         voleith_rsv1_sign(&a2, &cfg, params, sk_a, root, &paths[SIGNER_A],
                           NULL, NULL, MSG, sizeof(MSG), NULL, NULL) == 0 &&
         voleith_rsv1_sign(&am, &cfg, params, sk_a, root, &paths[SIGNER_A],
                           NULL, NULL, MSG2, sizeof(MSG2), NULL, NULL) == 0;
    check(label, "sign", ok);
    if (ok) {
        check(label, "both signatures verify",
              voleith_rsv1_verify(&a, &cfg, params, root, NULL, MSG,
                                  sizeof(MSG), NULL) == 0 &&
                  voleith_rsv1_verify(&b, &cfg, params, root, NULL, MSG,
                                      sizeof(MSG), NULL) == 0);
        judge(label, sk_a, sk_b, a.data, a.len, b.data, b.len, a2.data, a2.len,
              am.data, am.len);
    }

    ok = ok &&
         voleith_rsv1_sign(&s1, &cfg, params, sk_a, root, &paths[SIGNER_A],
                           NULL, NULL, MSG, sizeof(MSG), NULL, SEED1) == 0 &&
         voleith_rsv1_sign(&s1b, &cfg, params, sk_a, root, &paths[SIGNER_A],
                           NULL, NULL, MSG, sizeof(MSG), NULL, SEED1) == 0 &&
         voleith_rsv1_sign(&s2, &cfg, params, sk_a, root, &paths[SIGNER_A],
                           NULL, NULL, MSG, sizeof(MSG), NULL, SEED2) == 0 &&
         voleith_rsv1_sign(&s1t, &cfg, params, sk_a, root, &paths[SIGNER_A],
                           NULL, NULL, MSG, sizeof(MSG), &TWO_WORKERS,
                           SEED1) == 0;
    check(label, "sign with a seed", ok);
    if (ok) {
        check(label, "a seeded signature verifies, with one worker and two",
              voleith_rsv1_verify(&s1, &cfg, params, root, NULL, MSG,
                                  sizeof(MSG), NULL) == 0 &&
                  voleith_rsv1_verify(&s1, &cfg, params, root, NULL, MSG,
                                      sizeof(MSG), &TWO_WORKERS) == 0);
        judge_seed(label, a.data, a.len, s1.data, s1.len, s1b.data, s1b.len,
                   s2.data, s2.len, s1t.data, s1t.len);
    }
    voleith_ring_sig_free(&a);
    voleith_ring_sig_free(&b);
    voleith_ring_sig_free(&a2);
    voleith_ring_sig_free(&am);
    voleith_ring_sig_free(&s1);
    voleith_ring_sig_free(&s1b);
    voleith_ring_sig_free(&s2);
    voleith_ring_sig_free(&s1t);
}

/* --------------------------------------------- composable RS, GF(2^8) */

static void
test_rs_gf8(const char *label, const voleith_params_t *params)
{
    voleith_rs_config_t cfg;
    uint8_t sks[N_MEMBERS * MAX_SK];
    uint8_t root[MAX_NODE] = {0};
    uint8_t sibs[N_MEMBERS * DEPTH * MAX_NODE];
    voleith_rs_path_t paths[N_MEMBERS];
    voleith_rs_path_t path_a, path_b;
    voleith_rs_public_t pub;
    voleith_rs_sig_t a = {0}, b = {0}, a2 = {0}, am = {0};
    voleith_rs_sig_t s1 = {0}, s1b = {0}, s2 = {0}, s1t = {0};
    const uint8_t *sk_a, *sk_b;
    int ok;

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = (params->vole_kind == VOLEITH_VOLE_V3_CRT)
                                   ? &voleith_node_hash_aes_dm_d7
                                   : &voleith_node_hash_aes_dm_norm;
    cfg.membership.sk_bytes = 16;
    cfg.membership.depth_m = DEPTH;
    sk_a = sks + SIGNER_A * cfg.membership.sk_bytes;
    sk_b = sks + SIGNER_B * cfg.membership.sk_bytes;

    fill_sks(sks, cfg.membership.sk_bytes);
    ok = voleith_rs_ring_build(&cfg, sks, NULL, N_MEMBERS, root, paths, sibs) ==
         0;
    check(label, "ring build", ok);
    if (!ok)
        return;
    memset(&path_a, 0, sizeof(path_a));
    memset(&path_b, 0, sizeof(path_b));
    path_a.membership = paths[SIGNER_A].membership;
    path_b.membership = paths[SIGNER_B].membership;
    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;

    ok = voleith_rs_sign(&a, &cfg, params, sk_a, NULL, &path_a, &pub, MSG,
                         sizeof(MSG), NULL, NULL) == 0 &&
         voleith_rs_sign(&b, &cfg, params, sk_b, NULL, &path_b, &pub, MSG,
                         sizeof(MSG), NULL, NULL) == 0 &&
         voleith_rs_sign(&a2, &cfg, params, sk_a, NULL, &path_a, &pub, MSG,
                         sizeof(MSG), NULL, NULL) == 0 &&
         voleith_rs_sign(&am, &cfg, params, sk_a, NULL, &path_a, &pub, MSG2,
                         sizeof(MSG2), NULL, NULL) == 0;
    check(label, "sign", ok);
    if (ok) {
        check(label, "both signatures verify",
              voleith_rs_verify(&a, &cfg, params, &pub, MSG, sizeof(MSG),
                                NULL) == 0 &&
                  voleith_rs_verify(&b, &cfg, params, &pub, MSG, sizeof(MSG),
                                    NULL) == 0);
        judge(label, sk_a, sk_b, a.data, a.len, b.data, b.len, a2.data, a2.len,
              am.data, am.len);
    }

    ok = ok &&
         voleith_rs_sign(&s1, &cfg, params, sk_a, NULL, &path_a, &pub, MSG,
                         sizeof(MSG), NULL, SEED1) == 0 &&
         voleith_rs_sign(&s1b, &cfg, params, sk_a, NULL, &path_a, &pub, MSG,
                         sizeof(MSG), NULL, SEED1) == 0 &&
         voleith_rs_sign(&s2, &cfg, params, sk_a, NULL, &path_a, &pub, MSG,
                         sizeof(MSG), NULL, SEED2) == 0 &&
         voleith_rs_sign(&s1t, &cfg, params, sk_a, NULL, &path_a, &pub, MSG,
                         sizeof(MSG), &TWO_WORKERS, SEED1) == 0;
    check(label, "sign with a seed", ok);
    if (ok) {
        check(label, "a seeded signature verifies, with one worker and two",
              voleith_rs_verify(&s1, &cfg, params, &pub, MSG, sizeof(MSG),
                                NULL) == 0 &&
                  voleith_rs_verify(&s1, &cfg, params, &pub, MSG, sizeof(MSG),
                                    &TWO_WORKERS) == 0);
        judge_seed(label, a.data, a.len, s1.data, s1.len, s1b.data, s1b.len,
                   s2.data, s2.len, s1t.data, s1t.len);
    }
    voleith_rs_sig_free(&a);
    voleith_rs_sig_free(&b);
    voleith_rs_sig_free(&a2);
    voleith_rs_sig_free(&am);
    voleith_rs_sig_free(&s1);
    voleith_rs_sig_free(&s1b);
    voleith_rs_sig_free(&s2);
    voleith_rs_sig_free(&s1t);
}

/* --------------------------------------------------- RSv1, GF(2) */

static void
test_rsv1_bit(const char *label, const voleith_params_t *params)
{
    voleith_rs_membership_bit_config_t cfg = {
        &voleith_node_hash_bit_shake128_256, NULL, 16u, DEPTH, 0u};
    uint8_t sks[N_MEMBERS * MAX_SK];
    uint8_t root[MAX_NODE] = {0};
    uint8_t sibs[N_MEMBERS * DEPTH * MAX_NODE];
    voleith_rs_membership_bit_path_t paths[N_MEMBERS];
    voleith_ring_sig_bit_t a = {0}, b = {0}, a2 = {0}, am = {0};
    voleith_ring_sig_bit_t s1 = {0}, s1b = {0}, s2 = {0}, s1t = {0};
    const uint8_t *sk_a = sks + SIGNER_A * cfg.sk_bytes;
    const uint8_t *sk_b = sks + SIGNER_B * cfg.sk_bytes;
    int ok;

    fill_sks(sks, cfg.sk_bytes);
    ok = voleith_rsv1_bit_ring_build(&cfg, sks, N_MEMBERS, root, paths, sibs) ==
         0;
    check(label, "ring build", ok);
    if (!ok)
        return;

    ok = voleith_rsv1_bit_sign(&a, &cfg, params, sk_a, root, &paths[SIGNER_A],
                               NULL, NULL, MSG, sizeof(MSG), NULL, NULL) == 0 &&
         voleith_rsv1_bit_sign(&b, &cfg, params, sk_b, root, &paths[SIGNER_B],
                               NULL, NULL, MSG, sizeof(MSG), NULL, NULL) == 0 &&
         voleith_rsv1_bit_sign(&a2, &cfg, params, sk_a, root, &paths[SIGNER_A],
                               NULL, NULL, MSG, sizeof(MSG), NULL, NULL) == 0 &&
         voleith_rsv1_bit_sign(&am, &cfg, params, sk_a, root, &paths[SIGNER_A],
                               NULL, NULL, MSG2, sizeof(MSG2), NULL, NULL) == 0;
    check(label, "sign", ok);
    if (ok) {
        check(label, "both signatures verify",
              voleith_rsv1_bit_verify(&a, &cfg, params, root, NULL, MSG,
                                      sizeof(MSG), NULL) == 0 &&
                  voleith_rsv1_bit_verify(&b, &cfg, params, root, NULL, MSG,
                                          sizeof(MSG), NULL) == 0);
        judge(label, sk_a, sk_b, a.data, a.len, b.data, b.len, a2.data, a2.len,
              am.data, am.len);
    }

    ok =
        ok &&
        voleith_rsv1_bit_sign(&s1, &cfg, params, sk_a, root, &paths[SIGNER_A],
                              NULL, NULL, MSG, sizeof(MSG), NULL, SEED1) == 0 &&
        voleith_rsv1_bit_sign(&s1b, &cfg, params, sk_a, root, &paths[SIGNER_A],
                              NULL, NULL, MSG, sizeof(MSG), NULL, SEED1) == 0 &&
        voleith_rsv1_bit_sign(&s2, &cfg, params, sk_a, root, &paths[SIGNER_A],
                              NULL, NULL, MSG, sizeof(MSG), NULL, SEED2) == 0 &&
        voleith_rsv1_bit_sign(&s1t, &cfg, params, sk_a, root, &paths[SIGNER_A],
                              NULL, NULL, MSG, sizeof(MSG), &TWO_WORKERS,
                              SEED1) == 0;
    check(label, "sign with a seed", ok);
    if (ok) {
        check(label, "a seeded signature verifies, with one worker and two",
              voleith_rsv1_bit_verify(&s1, &cfg, params, root, NULL, MSG,
                                      sizeof(MSG), NULL) == 0 &&
                  voleith_rsv1_bit_verify(&s1, &cfg, params, root, NULL, MSG,
                                          sizeof(MSG), &TWO_WORKERS) == 0);
        judge_seed(label, a.data, a.len, s1.data, s1.len, s1b.data, s1b.len,
                   s2.data, s2.len, s1t.data, s1t.len);
    }
    voleith_ring_sig_bit_free(&a);
    voleith_ring_sig_bit_free(&b);
    voleith_ring_sig_bit_free(&a2);
    voleith_ring_sig_bit_free(&am);
    voleith_ring_sig_bit_free(&s1);
    voleith_ring_sig_bit_free(&s1b);
    voleith_ring_sig_bit_free(&s2);
    voleith_ring_sig_bit_free(&s1t);
}

int
main(void)
{
    printf("=== ring-signature signer secrecy ===\n");
    test_rsv1_gf8("RSv1 GF(2^8), em_128f", &voleith_params_em_128f);
    test_rsv1_gf8("RSv1 GF(2^8), em_128f_v3", &voleith_params_em_128f_v3);
    test_rs_gf8("composable RS GF(2^8), em_128f", &voleith_params_em_128f);
    test_rs_gf8("composable RS GF(2^8), em_128f_v3",
                &voleith_params_em_128f_v3);
    test_rsv1_bit("RSv1 GF(2), em_128f_v3", &voleith_params_em_128f_v3);

    printf("%d/%d checks passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
