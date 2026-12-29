/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_v2_degree_limit.c - a v2 parameter set proves the baseline QuickSilver
 * degree only (VOLEITH_QS_D_V2, qs_degree.h).
 *
 * The three provers (GF(2) proof.c, GF(2^8) gf8_proof.c, GF(2^16) gf16_proof.c)
 * return an error for a circuit above the baseline degree on a v2 set, at
 * prove, at the two-phase commit, at verify and at the two-phase reconstruct.
 * Such a circuit must use a v3 set (em_*_v3).
 *
 * Two kinds of check:
 *
 *   1. Same circuit, degree raised.  A baseline circuit proves and verifies on
 *      a v2 set.  The circuit's tracked degree is then raised to 3
 *      (voleith_*_circuit_set_max_qs_degree), with no other change, and all
 *      four entry points must return an error.
 *
 *   2. Real constraint families.  A circuit that carries a constraint above
 *      the baseline (GF(2): high-degree sink; GF(2^8): d7 S-box, less-than;
 *      GF(2^16): less-than) is refused at prove on every v2 set.
 *
 * Limit of the verify checks: no v2 proof of a circuit above the baseline
 * exists, so the proof handed to verify in (1) is a proof of the baseline
 * circuit.  Verify would also refuse it for its length.  The checks pin the
 * outcome (an error), not which test inside verify produced it.
 *
 * The round trips of these constraint families on v3 sets are in the tests of
 * each family (test_gf8_d7_sbox, test_gf8_proof, test_gf16_quicksilver,
 * test_syndrome_gf16).  The norm S-box on v2 is in test_gf8_norm_v3_reject.
 */

#include "circuit.h"
#include "circuit_highdeg.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "proof.h"
#include "qs_degree.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            printf("  FAIL [%s]: %s (line %d)\n", g_tag, msg, __LINE__);       \
            g_fail++;                                                          \
        }                                                                      \
    } while (0)

#define N_V2 6u
#define PAIRS 8u
#define LT_W 4u

static const char *g_tag = "";

static const uint8_t FS_SEED[16] = "v2-degree-limit";
/* Seed for one-shot proving and rho for the two-phase commit (lambda/8 bytes
 * are read; 32 covers lambda = 256). */
static const uint8_t SEED[32] = "test_v2_degree_limit: seed/rho.";

static const voleith_params_t *
v2_set(unsigned int i)
{
    static const voleith_params_t *const sets[N_V2] = {
        &voleith_params_em_128f, &voleith_params_em_128s,
        &voleith_params_em_192f, &voleith_params_em_192s,
        &voleith_params_em_256f, &voleith_params_em_256s,
    };

    return sets[i];
}

static const char *
v2_name(unsigned int i)
{
    static const char *const names[N_V2] = {
        "em_128f", "em_128s", "em_192f", "em_192s", "em_256f", "em_256s",
    };

    return names[i];
}

/* ================================================================
 * GF(2)
 * ================================================================ */

/* PAIRS AND gates, each asserted zero.  Witness: 2 * PAIRS bits. */
static voleith_circuit_t *
bit_baseline(void)
{
    voleith_circuit_t *c = voleith_circuit_new();
    unsigned int i;

    if (!c)
        return NULL;
    for (i = 0; i < PAIRS; i++) {
        voleith_wire_id a = voleith_circuit_add_witness(c);
        voleith_wire_id b = voleith_circuit_add_witness(c);

        voleith_circuit_assert_zero(c, voleith_circuit_add_and(c, a, b));
    }
    return c;
}

/* The baseline plus one degree-3 constraint: a product of three committed
 * bits equals zero. */
static voleith_circuit_t *
bit_highdeg(void)
{
    voleith_circuit_t *c = bit_baseline();
    voleith_wire_id ws[3];
    unsigned int i;

    if (!c)
        return NULL;
    for (i = 0; i < 3; i++)
        ws[i] = voleith_circuit_add_witness(c);
    voleith_circuit_add_highdeg(c, VOLEITH_HIGHDEG_TEST_MONOMIAL, ws, 3u, 3u,
                                0u);
    return c;
}

static void
test_bit_raised(const voleith_params_t *params)
{
    /* One bit of each pair is zero in either bit order, so every AND is 0. */
    static const uint8_t witness[4] = {0x55, 0x55, 0x00, 0x00};
    voleith_verifier_reconstruct_t *vctx = NULL;
    voleith_prover_commit_t *pctx = NULL;
    voleith_proof_t proof = {0}, p2 = {0};
    voleith_circuit_t *c = bit_baseline();
    uint8_t *blob;
    size_t wlen;

    if (!c) {
        CHECK(0, "GF(2) circuit build");
        return;
    }
    wlen = voleith_circuit_witness_byte_len(c);

    CHECK(voleith_circuit_qs_degree(c) == VOLEITH_QS_D_V2,
          "GF(2) baseline circuit has the baseline degree");
    CHECK(voleith_prove(&proof, params, c, witness, wlen, NULL, 0, FS_SEED,
                        sizeof(FS_SEED), NULL, SEED) == 0,
          "GF(2) baseline proves on v2");
    CHECK(voleith_verify(&proof, params, c, NULL, 0, FS_SEED, sizeof(FS_SEED),
                         NULL) == 0,
          "GF(2) baseline verifies on v2");

    voleith_circuit_set_max_qs_degree(c, VOLEITH_QS_D_V2 + 1u);
    CHECK(voleith_circuit_qs_degree(c) == VOLEITH_QS_D_V2 + 1u,
          "GF(2) degree raised to 3");

    CHECK(voleith_verify(&proof, params, c, NULL, 0, FS_SEED, sizeof(FS_SEED),
                         NULL) != 0,
          "GF(2) verify returns an error above the baseline");
    CHECK(voleith_prove(&p2, params, c, witness, wlen, NULL, 0, FS_SEED,
                        sizeof(FS_SEED), NULL, SEED) != 0,
          "GF(2) prove returns an error above the baseline");
    CHECK(p2.data == NULL, "GF(2) prove wrote no proof");
    voleith_proof_free(&p2);

    blob = calloc(voleith_commit_blob_size(params, c) + 1u, 1);
    if (blob) {
        CHECK(voleith_prove_commit(&pctx, params, c, witness, NULL, FS_SEED,
                                   sizeof(FS_SEED), blob, NULL, SEED) != 0,
              "GF(2) commit returns an error above the baseline");
        CHECK(voleith_verify_reconstruct(&vctx, &proof, params, c, blob, NULL,
                                         NULL, 0, FS_SEED,
                                         sizeof(FS_SEED)) != 0,
              "GF(2) reconstruct returns an error above the baseline");
    } else {
        CHECK(0, "GF(2) blob alloc");
    }
    if (pctx)
        voleith_prover_commit_free(pctx);
    if (vctx)
        voleith_verifier_reconstruct_free(vctx);
    free(blob);
    voleith_proof_free(&proof);
    voleith_circuit_free(c);
}

static void
test_bit_family(const voleith_params_t *params)
{
    static const uint8_t witness[4] = {0x55, 0x55, 0x00, 0x00};
    voleith_proof_t proof = {0};
    voleith_circuit_t *c = bit_highdeg();

    if (!c) {
        CHECK(0, "GF(2) high-degree circuit build");
        return;
    }
    CHECK(voleith_circuit_qs_degree(c) == 3u, "GF(2) high-degree sink: d == 3");
    CHECK(voleith_prove(&proof, params, c, witness,
                        voleith_circuit_witness_byte_len(c), NULL, 0, FS_SEED,
                        sizeof(FS_SEED), NULL, SEED) != 0,
          "GF(2) high-degree sink is refused at prove");
    CHECK(proof.data == NULL, "GF(2) high-degree sink: no proof");
    voleith_proof_free(&proof);
    voleith_circuit_free(c);
}

/* ================================================================
 * GF(2^8)
 * ================================================================ */

/* PAIRS MUL gates, each asserted zero.  Witness: 2 * PAIRS bytes. */
static voleith_gf8_circuit_t *
gf8_baseline(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    unsigned int i;

    if (!c)
        return NULL;
    for (i = 0; i < PAIRS; i++) {
        voleith_gf8_wire_id a = voleith_gf8_add_witness(c);
        voleith_gf8_wire_id b = voleith_gf8_add_witness(c);

        voleith_gf8_assert_zero(c, voleith_gf8_add_mul(c, a, b));
    }
    return c;
}

static void
gf8_baseline_witness(uint8_t w[2 * PAIRS])
{
    unsigned int i;

    for (i = 0; i < PAIRS; i++) {
        w[2 * i] = 0;
        w[2 * i + 1] = (uint8_t)(0x1d * (i + 1u));
    }
}

/* PAIRS d7 S-box evaluations out = Sbox(in).  Sbox(0) = 0x63. */
static voleith_gf8_circuit_t *
gf8_d7(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id in[PAIRS], out[PAIRS];
    unsigned int i;

    if (!c)
        return NULL;
    for (i = 0; i < PAIRS; i++)
        in[i] = voleith_gf8_add_witness(c);
    for (i = 0; i < PAIRS; i++)
        out[i] = voleith_gf8_add_witness(c);
    voleith_gf8_assert_d7_sbox(c, in, out, PAIRS);
    return c;
}

/*
 * One less-than constraint over two LT_W-bit values (degree LT_W + 1).
 * Each operand wire carries w * w = w: the validator refuses a less-than
 * over wires that are not bits by construction, and the refusal tested here
 * is the one for the degree.
 */
static voleith_gf8_circuit_t *
gf8_lt(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id a[LT_W], b[LT_W];
    unsigned int i;

    if (!c)
        return NULL;
    for (i = 0; i < LT_W; i++) {
        a[i] = voleith_gf8_add_witness(c);
        voleith_gf8_assert_product(c, a[i], a[i], a[i]);
    }
    for (i = 0; i < LT_W; i++) {
        b[i] = voleith_gf8_add_witness(c);
        voleith_gf8_assert_product(c, b[i], b[i], b[i]);
    }
    voleith_gf8_assert_lt(c, a, b, LT_W);
    return c;
}

static void
test_gf8_raised(const voleith_params_t *params)
{
    voleith_gf8_verifier_reconstruct_t *vctx = NULL;
    voleith_gf8_prover_commit_t *pctx = NULL;
    voleith_proof_t proof = {0}, p2 = {0};
    voleith_gf8_circuit_t *c = gf8_baseline();
    uint8_t witness[2 * PAIRS];
    uint8_t *blob;
    size_t wlen;

    if (!c) {
        CHECK(0, "GF(2^8) circuit build");
        return;
    }
    gf8_baseline_witness(witness);
    wlen = voleith_gf8_circuit_witness_byte_len(c);

    CHECK(voleith_gf8_circuit_qs_degree(c) == VOLEITH_QS_D_V2,
          "GF(2^8) baseline circuit has the baseline degree");
    CHECK(voleith_gf8_prove(&proof, params, c, witness, wlen, NULL, 0, FS_SEED,
                            sizeof(FS_SEED), NULL, SEED) == 0,
          "GF(2^8) baseline proves on v2");
    CHECK(voleith_gf8_verify(&proof, params, c, NULL, 0, FS_SEED,
                             sizeof(FS_SEED), NULL) == 0,
          "GF(2^8) baseline verifies on v2");
    CHECK(voleith_gf8_proof_byte_size(params, c) == proof.len,
          "GF(2^8) size helper gives the baseline proof length");

    voleith_gf8_circuit_set_max_qs_degree(c, VOLEITH_QS_D_V2 + 1u);
    CHECK(voleith_gf8_circuit_qs_degree(c) == VOLEITH_QS_D_V2 + 1u,
          "GF(2^8) degree raised to 3");
    CHECK(voleith_gf8_proof_byte_size(params, c) == 0,
          "GF(2^8) size helper returns 0 above the baseline");

    CHECK(voleith_gf8_verify(&proof, params, c, NULL, 0, FS_SEED,
                             sizeof(FS_SEED), NULL) != 0,
          "GF(2^8) verify returns an error above the baseline");
    CHECK(voleith_gf8_prove(&p2, params, c, witness, wlen, NULL, 0, FS_SEED,
                            sizeof(FS_SEED), NULL, SEED) != 0,
          "GF(2^8) prove returns an error above the baseline");
    CHECK(p2.data == NULL, "GF(2^8) prove wrote no proof");
    voleith_proof_free(&p2);

    blob = calloc(voleith_gf8_commit_blob_size(params, c) + 1u, 1);
    if (blob) {
        CHECK(voleith_gf8_prove_commit(&pctx, params, c, witness, NULL, FS_SEED,
                                       sizeof(FS_SEED), blob, NULL, SEED) != 0,
              "GF(2^8) commit returns an error above the baseline");
        CHECK(voleith_gf8_verify_reconstruct(&vctx, &proof, params, c, blob,
                                             NULL, NULL, 0, FS_SEED,
                                             sizeof(FS_SEED)) != 0,
              "GF(2^8) reconstruct returns an error above the baseline");
    } else {
        CHECK(0, "GF(2^8) blob alloc");
    }
    if (pctx)
        voleith_gf8_prover_commit_free(pctx);
    if (vctx)
        voleith_gf8_verifier_reconstruct_free(vctx);
    free(blob);
    voleith_proof_free(&proof);
    voleith_gf8_circuit_free(c);
}

static void
test_gf8_family(const voleith_params_t *params)
{
    voleith_proof_t proof = {0};
    voleith_gf8_circuit_t *c;
    uint8_t w[2 * PAIRS];
    unsigned int i;

    /* d7 S-box: in = 0, out = Sbox(0) = 0x63. */
    c = gf8_d7();
    if (c) {
        for (i = 0; i < PAIRS; i++) {
            w[i] = 0x00;
            w[PAIRS + i] = 0x63;
        }
        CHECK(voleith_gf8_circuit_qs_degree(c) == 7u, "GF(2^8) d7: d == 7");
        CHECK(voleith_gf8_prove(&proof, params, c, w,
                                voleith_gf8_circuit_witness_byte_len(c), NULL,
                                0, FS_SEED, sizeof(FS_SEED), NULL, SEED) != 0,
              "GF(2^8) d7 S-box is refused at prove");
        CHECK(proof.data == NULL, "GF(2^8) d7 S-box: no proof");
        voleith_proof_free(&proof);
        voleith_gf8_circuit_free(c);
    } else {
        CHECK(0, "GF(2^8) d7 circuit build");
    }

    /* Less-than: A = 5 < B = 12, most significant bit first. */
    c = gf8_lt();
    if (c) {
        memset(&proof, 0, sizeof(proof));
        for (i = 0; i < LT_W; i++) {
            w[i] = (uint8_t)((5u >> (LT_W - 1u - i)) & 1u);
            w[LT_W + i] = (uint8_t)((12u >> (LT_W - 1u - i)) & 1u);
        }
        CHECK(voleith_gf8_circuit_qs_degree(c) == LT_W + 1u,
              "GF(2^8) less-than: d == width + 1");
        CHECK(voleith_gf8_prove(&proof, params, c, w,
                                voleith_gf8_circuit_witness_byte_len(c), NULL,
                                0, FS_SEED, sizeof(FS_SEED), NULL, SEED) != 0,
              "GF(2^8) less-than is refused at prove");
        CHECK(proof.data == NULL, "GF(2^8) less-than: no proof");
        voleith_proof_free(&proof);
        voleith_gf8_circuit_free(c);
    } else {
        CHECK(0, "GF(2^8) less-than circuit build");
    }
}

/* ================================================================
 * GF(2^16)
 * ================================================================ */

/* PAIRS MUL gates, each asserted zero.  Witness: 2 * PAIRS elements. */
static voleith_gf16_circuit_t *
gf16_baseline(void)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    unsigned int i;

    if (!c)
        return NULL;
    for (i = 0; i < PAIRS; i++) {
        voleith_gf16_wire_id a = voleith_gf16_add_witness(c);
        voleith_gf16_wire_id b = voleith_gf16_add_witness(c);

        voleith_gf16_assert_zero(c, voleith_gf16_add_mul(c, a, b));
    }
    return c;
}

static voleith_gf16_circuit_t *
gf16_lt(void)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id a[LT_W], b[LT_W];
    unsigned int i;

    if (!c)
        return NULL;
    for (i = 0; i < LT_W; i++) {
        a[i] = voleith_gf16_add_witness(c);
        voleith_gf16_assert_product(c, a[i], a[i], a[i]);
    }
    for (i = 0; i < LT_W; i++) {
        b[i] = voleith_gf16_add_witness(c);
        voleith_gf16_assert_product(c, b[i], b[i], b[i]);
    }
    voleith_gf16_assert_lt(c, a, b, LT_W);
    return c;
}

static void
test_gf16_raised(const voleith_params_t *params)
{
    voleith_gf16_verifier_reconstruct_t *vctx = NULL;
    voleith_gf16_prover_commit_t *pctx = NULL;
    voleith_proof_t proof = {0}, p2 = {0};
    voleith_gf16_circuit_t *c = gf16_baseline();
    voleith_gf16_t witness[2 * PAIRS];
    uint8_t *blob;
    unsigned int i;
    size_t wlen;

    if (!c) {
        CHECK(0, "GF(2^16) circuit build");
        return;
    }
    for (i = 0; i < PAIRS; i++) {
        witness[2 * i] = 0;
        witness[2 * i + 1] = (voleith_gf16_t)(0x1d2bu * (i + 1u));
    }
    wlen = voleith_gf16_circuit_witness_len(c);

    CHECK(voleith_gf16_circuit_qs_degree(c) == VOLEITH_QS_D_V2,
          "GF(2^16) baseline circuit has the baseline degree");
    CHECK(voleith_gf16_prove(&proof, params, c, witness, wlen, NULL, 0, FS_SEED,
                             sizeof(FS_SEED), NULL, SEED) == 0,
          "GF(2^16) baseline proves on v2");
    CHECK(voleith_gf16_verify(&proof, params, c, NULL, 0, FS_SEED,
                              sizeof(FS_SEED), NULL) == 0,
          "GF(2^16) baseline verifies on v2");
    CHECK(voleith_gf16_proof_byte_size(params, c) == proof.len,
          "GF(2^16) size helper gives the baseline proof length");

    voleith_gf16_circuit_set_max_qs_degree(c, VOLEITH_QS_D_V2 + 1u);
    CHECK(voleith_gf16_circuit_qs_degree(c) == VOLEITH_QS_D_V2 + 1u,
          "GF(2^16) degree raised to 3");
    CHECK(voleith_gf16_proof_byte_size(params, c) == 0,
          "GF(2^16) size helper returns 0 above the baseline");

    CHECK(voleith_gf16_verify(&proof, params, c, NULL, 0, FS_SEED,
                              sizeof(FS_SEED), NULL) != 0,
          "GF(2^16) verify returns an error above the baseline");
    CHECK(voleith_gf16_prove(&p2, params, c, witness, wlen, NULL, 0, FS_SEED,
                             sizeof(FS_SEED), NULL, SEED) != 0,
          "GF(2^16) prove returns an error above the baseline");
    CHECK(p2.data == NULL, "GF(2^16) prove wrote no proof");
    voleith_proof_free(&p2);

    blob = calloc(voleith_gf16_commit_blob_size(params, c) + 1u, 1);
    if (blob) {
        CHECK(voleith_gf16_prove_commit(&pctx, params, c, witness, NULL,
                                        FS_SEED, sizeof(FS_SEED), blob, NULL,
                                        SEED) != 0,
              "GF(2^16) commit returns an error above the baseline");
        CHECK(voleith_gf16_verify_reconstruct(&vctx, &proof, params, c, blob,
                                              NULL, NULL, 0, FS_SEED,
                                              sizeof(FS_SEED)) != 0,
              "GF(2^16) reconstruct returns an error above the baseline");
    } else {
        CHECK(0, "GF(2^16) blob alloc");
    }
    if (pctx)
        voleith_gf16_prover_commit_free(pctx);
    if (vctx)
        voleith_gf16_verifier_reconstruct_free(vctx);
    free(blob);
    voleith_proof_free(&proof);
    voleith_gf16_circuit_free(c);
}

static void
test_gf16_family(const voleith_params_t *params)
{
    voleith_proof_t proof = {0};
    voleith_gf16_circuit_t *c = gf16_lt();
    voleith_gf16_t w[2 * LT_W];
    unsigned int i;

    if (!c) {
        CHECK(0, "GF(2^16) less-than circuit build");
        return;
    }
    /* A = 5 < B = 12, most significant bit first. */
    for (i = 0; i < LT_W; i++) {
        w[i] = (voleith_gf16_t)((5u >> (LT_W - 1u - i)) & 1u);
        w[LT_W + i] = (voleith_gf16_t)((12u >> (LT_W - 1u - i)) & 1u);
    }
    CHECK(voleith_gf16_circuit_qs_degree(c) == LT_W + 1u,
          "GF(2^16) less-than: d == width + 1");
    CHECK(voleith_gf16_prove(&proof, params, c, w,
                             voleith_gf16_circuit_witness_len(c), NULL, 0,
                             FS_SEED, sizeof(FS_SEED), NULL, SEED) != 0,
          "GF(2^16) less-than is refused at prove");
    CHECK(proof.data == NULL, "GF(2^16) less-than: no proof");
    voleith_proof_free(&proof);
    voleith_gf16_circuit_free(c);
}

int
main(void)
{
    unsigned int i;

    printf("=== test_v2_degree_limit ===\n");

    /* Same circuit, degree raised: one fast set at lambda 128 and at 256. */
    g_tag = "em_128f";
    test_bit_raised(&voleith_params_em_128f);
    test_gf8_raised(&voleith_params_em_128f);
    test_gf16_raised(&voleith_params_em_128f);
    g_tag = "em_256f";
    test_bit_raised(&voleith_params_em_256f);
    test_gf8_raised(&voleith_params_em_256f);
    test_gf16_raised(&voleith_params_em_256f);

    /* Real constraint families: refused at prove on every v2 set. */
    for (i = 0; i < N_V2; i++) {
        g_tag = v2_name(i);
        test_bit_family(v2_set(i));
        test_gf8_family(v2_set(i));
        test_gf16_family(v2_set(i));
    }

    printf("\n=== Results: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail > 0) ? 1 : 0;
}
