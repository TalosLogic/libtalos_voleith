/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_proof_header_verify.c - verification rejects a proof whose 48-byte
 * header is missing or altered.
 *
 * Every proof starts with the header (proof_header.h).  There is no
 * header-less proof format: a proof without a well-formed header is malformed.
 * For each of the three provers (GF(2), GF(2^8), GF(2^16)), on a v2 and on a
 * v3 parameter set:
 *
 *   - Baseline:     the untouched proof verifies.  This shows the rejections
 *                   below come from the change made to the proof.
 *   - Header strip: the proof without its first 48 bytes is rejected by
 *                   one-shot verify and by the two-phase reconstruct.
 *   - CIRCUIT_FP:   bytes 16..31 zeroed; rejected.
 *   - PARAMS_FP:    bytes 32..47 set to 0xFF; rejected.
 *   - Fixed prefix: each of bytes 0..15 (magic, version, kinds, parameter set
 *                   id, flags, vole kind, reserved) inverted in turn; each is
 *                   rejected.
 *
 * The header parser and identity check on their own are in test_proof_header.
 */

#include "circuit.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "proof.h"
#include "proof_header.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
static const char *g_tag = "";

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            printf("  FAIL [%s]: %s (line %d)\n", g_tag, msg, __LINE__);       \
            g_fail++;                                                          \
        }                                                                      \
    } while (0)

#define PAIRS 8u

/* One prover: how to prove, verify and reconstruct its test circuit. */
struct stack {
    const char *name;
    int (*prove)(voleith_proof_t *, const voleith_params_t *);
    int (*verify)(const voleith_proof_t *, const voleith_params_t *);
    int (*reconstruct)(const voleith_proof_t *, const voleith_params_t *);
};

static const uint8_t FS_SEED[16] = "header-verify..";
/* The test witnesses are short, so one-shot proving needs a seed. */
static const uint8_t SEED[32] = "test_proof_header_verify: seed.";

static voleith_circuit_t *g_bit;
static voleith_gf8_circuit_t *g_gf8;
static voleith_gf16_circuit_t *g_gf16;

/* ================================================================
 * GF(2): PAIRS AND gates, each asserted zero.
 * ================================================================ */

static voleith_circuit_t *
bit_circuit(void)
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

static int
bit_prove(voleith_proof_t *proof, const voleith_params_t *params)
{
    /* One bit of each pair is zero in either bit order. */
    static const uint8_t witness[2] = {0x55, 0x55};

    return voleith_prove(proof, params, g_bit, witness,
                         voleith_circuit_witness_byte_len(g_bit), NULL, 0,
                         FS_SEED, sizeof(FS_SEED), NULL, SEED);
}

static int
bit_verify(const voleith_proof_t *proof, const voleith_params_t *params)
{
    return voleith_verify(proof, params, g_bit, NULL, 0, FS_SEED,
                          sizeof(FS_SEED), NULL);
}

static int
bit_reconstruct(const voleith_proof_t *proof, const voleith_params_t *params)
{
    voleith_verifier_reconstruct_t *ctx = NULL;
    uint8_t *blob = calloc(voleith_commit_blob_size(params, g_bit) + 1u, 1);
    int rc;

    if (!blob)
        return 0; /* reported as "not rejected" */
    rc = voleith_verify_reconstruct(&ctx, proof, params, g_bit, blob, NULL,
                                    NULL, 0, FS_SEED, sizeof(FS_SEED));
    if (ctx)
        voleith_verifier_reconstruct_free(ctx);
    free(blob);
    return rc;
}

/* ================================================================
 * GF(2^8): PAIRS MUL gates, each asserted zero.
 * ================================================================ */

static voleith_gf8_circuit_t *
gf8_circuit(void)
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

static int
gf8_prove(voleith_proof_t *proof, const voleith_params_t *params)
{
    uint8_t witness[2 * PAIRS];
    unsigned int i;

    for (i = 0; i < PAIRS; i++) {
        witness[2 * i] = 0;
        witness[2 * i + 1] = (uint8_t)(0x1d * (i + 1u));
    }
    return voleith_gf8_prove(proof, params, g_gf8, witness,
                             voleith_gf8_circuit_witness_byte_len(g_gf8), NULL,
                             0, FS_SEED, sizeof(FS_SEED), NULL, SEED);
}

static int
gf8_verify(const voleith_proof_t *proof, const voleith_params_t *params)
{
    return voleith_gf8_verify(proof, params, g_gf8, NULL, 0, FS_SEED,
                              sizeof(FS_SEED), NULL);
}

static int
gf8_reconstruct(const voleith_proof_t *proof, const voleith_params_t *params)
{
    voleith_gf8_verifier_reconstruct_t *ctx = NULL;
    uint8_t *blob = calloc(voleith_gf8_commit_blob_size(params, g_gf8) + 1u, 1);
    int rc;

    if (!blob)
        return 0;
    rc = voleith_gf8_verify_reconstruct(&ctx, proof, params, g_gf8, blob, NULL,
                                        NULL, 0, FS_SEED, sizeof(FS_SEED));
    if (ctx)
        voleith_gf8_verifier_reconstruct_free(ctx);
    free(blob);
    return rc;
}

/* ================================================================
 * GF(2^16): PAIRS MUL gates, each asserted zero.
 * ================================================================ */

static voleith_gf16_circuit_t *
gf16_circuit(void)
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

static int
gf16_prove(voleith_proof_t *proof, const voleith_params_t *params)
{
    voleith_gf16_t witness[2 * PAIRS];
    unsigned int i;

    for (i = 0; i < PAIRS; i++) {
        witness[2 * i] = 0;
        witness[2 * i + 1] = (voleith_gf16_t)(0x1d2bu * (i + 1u));
    }
    return voleith_gf16_prove(proof, params, g_gf16, witness,
                              voleith_gf16_circuit_witness_len(g_gf16), NULL, 0,
                              FS_SEED, sizeof(FS_SEED), NULL, SEED);
}

static int
gf16_verify(const voleith_proof_t *proof, const voleith_params_t *params)
{
    return voleith_gf16_verify(proof, params, g_gf16, NULL, 0, FS_SEED,
                               sizeof(FS_SEED), NULL);
}

static int
gf16_reconstruct(const voleith_proof_t *proof, const voleith_params_t *params)
{
    voleith_gf16_verifier_reconstruct_t *ctx = NULL;
    uint8_t *blob =
        calloc(voleith_gf16_commit_blob_size(params, g_gf16) + 1u, 1);
    int rc;

    if (!blob)
        return 0;
    rc =
        voleith_gf16_verify_reconstruct(&ctx, proof, params, g_gf16, blob, NULL,
                                        NULL, 0, FS_SEED, sizeof(FS_SEED));
    if (ctx)
        voleith_gf16_verifier_reconstruct_free(ctx);
    free(blob);
    return rc;
}

/* ================================================================
 * The cases, for one prover on one parameter set
 * ================================================================ */

static void
run(const struct stack *st, const voleith_params_t *params, const char *set)
{
    static char tag[64];
    voleith_proof_t proof = {0}, stripped;
    int all_rejected = 1;
    uint8_t saved[VOLEITH_PROOF_FINGERPRINT_BYTES];
    size_t off;

    snprintf(tag, sizeof(tag), "%s %s", st->name, set);
    g_tag = tag;

    if (st->prove(&proof, params) != 0 || proof.data == NULL ||
        proof.len <= VOLEITH_PROOF_HEADER_BYTES) {
        CHECK(0, "prove");
        voleith_proof_free(&proof);
        return;
    }

    CHECK(st->verify(&proof, params) == 0, "untouched proof verifies");
    CHECK(st->reconstruct(&proof, params) == 0, "untouched proof reconstructs");

    /* Header strip: the body alone, as a header-less proof. */
    stripped.data = proof.data + VOLEITH_PROOF_HEADER_BYTES;
    stripped.len = proof.len - VOLEITH_PROOF_HEADER_BYTES;
    CHECK(st->verify(&stripped, params) != 0,
          "header-less proof rejected by verify");
    CHECK(st->reconstruct(&stripped, params) != 0,
          "header-less proof rejected by reconstruct");

    /* CIRCUIT_FP (bytes 16..31) zeroed. */
    memcpy(saved, proof.data + 16, sizeof(saved));
    memset(proof.data + 16, 0, sizeof(saved));
    CHECK(st->verify(&proof, params) != 0, "zeroed CIRCUIT_FP rejected");
    CHECK(st->reconstruct(&proof, params) != 0,
          "zeroed CIRCUIT_FP rejected by reconstruct");
    memcpy(proof.data + 16, saved, sizeof(saved));

    /* PARAMS_FP (bytes 32..47) overwritten. */
    memcpy(saved, proof.data + 32, sizeof(saved));
    memset(proof.data + 32, 0xFF, sizeof(saved));
    CHECK(st->verify(&proof, params) != 0, "altered PARAMS_FP rejected");
    CHECK(st->reconstruct(&proof, params) != 0,
          "altered PARAMS_FP rejected by reconstruct");
    memcpy(proof.data + 32, saved, sizeof(saved));

    /* Each fixed-prefix byte inverted in turn. */
    for (off = 0; off < 16; off++) {
        proof.data[off] ^= 0xFF;
        if (st->verify(&proof, params) == 0 ||
            st->reconstruct(&proof, params) == 0) {
            printf("  FAIL [%s]: byte %zu inverted, not rejected\n", tag, off);
            all_rejected = 0;
        }
        proof.data[off] ^= 0xFF;
    }
    CHECK(all_rejected, "every inverted fixed-prefix byte is rejected");

    /* The proof was restored after each change. */
    CHECK(st->verify(&proof, params) == 0, "restored proof verifies");

    voleith_proof_free(&proof);
}

int
main(void)
{
    static const struct stack stacks[3] = {
        {"GF(2)", bit_prove, bit_verify, bit_reconstruct},
        {"GF(2^8)", gf8_prove, gf8_verify, gf8_reconstruct},
        {"GF(2^16)", gf16_prove, gf16_verify, gf16_reconstruct},
    };
    unsigned int i;

    printf("=== test_proof_header_verify ===\n");

    g_bit = bit_circuit();
    g_gf8 = gf8_circuit();
    g_gf16 = gf16_circuit();
    if (!g_bit || !g_gf8 || !g_gf16) {
        printf("  FAIL: circuit build\n");
        return 1;
    }

    for (i = 0; i < 3; i++) {
        run(&stacks[i], &voleith_params_em_128f, "em_128f");
        run(&stacks[i], &voleith_params_em_128f_v3, "em_128f_v3");
    }

    voleith_circuit_free(g_bit);
    voleith_gf8_circuit_free(g_gf8);
    voleith_gf16_circuit_free(g_gf16);

    printf("\n=== Results: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail > 0) ? 1 : 0;
}
