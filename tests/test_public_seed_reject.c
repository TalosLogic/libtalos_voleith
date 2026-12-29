/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_public_seed_reject.c - verifiers reject proofs made by a pre-2.0.0
 * prover.
 *
 * Releases 1.0.0 - 1.13.0 derived the prover's VOLE root seed from public
 * data, so every proof they made discloses its witness (see fiat_shamir.h
 * and test_root_seed_secrecy.c).  From 2.0.0 no verifier accepts one.
 *
 * public_seed_kat.h holds proofs produced by the real 1.13.0 prover (commit
 * 6e265f9) for the statements below.  For each one this test requires:
 *
 *   1. voleith_proof_seed_is_public() reports it (returns 1);
 *   2. the one-shot verifier rejects it;
 *   3. the two-phase verifier rejects it, under the chall_1 a 1.13.0
 *      verifier would have derived;
 *   4. a proof of the same statement from the current prover is not
 *      reported, and verifies on both paths.
 *
 * The vectors cannot be regenerated with a fixed prover.  The generator is
 * this file compiled with -DPUBLIC_SEED_KAT_GEN against a 1.13.0 library.
 */

#include "circuit.h"
#include "fiat_shamir.h"
#include "field16.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "proof.h"
#include "proof_header.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef PUBLIC_SEED_KAT_GEN
#include "public_seed_kat.h"
#endif

static const uint8_t FS_SEED[] = "test_public_seed_reject: statement v1";
#define FS_SEED_LEN (sizeof(FS_SEED) - 1)

/*
 * S7 (SEC-5): the GF(2) statement below commits only 16 bits, short of
 * lambda, so the one-shot prover needs a seed to prove it.  A seeded proof
 * is still not public-seed, so it is reported (judge) exactly as the
 * unseeded GF(2^8)/GF(2^16) proofs are.  The 1.13.0 KAT vectors are
 * unaffected: they are frozen bytes, not regenerated here.
 */
static const uint8_t SEC5_SEED[32] = "test_public_seed_reject: SEC-5.";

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

static size_t
chall1_len(const voleith_params_t *params)
{
    return voleith_chall1_bytes(params);
}

/* chall_1 = H_2^1(fs_seed || instance || blob), as the one-shot verifier. */
static void
derive_chall1(const voleith_params_t *params, const uint8_t *inst,
              size_t inst_len, const uint8_t *blob, size_t blob_len,
              uint8_t *chall_1)
{
    voleith_transcript_t t;

    voleith_transcript_init(&t, params->lambda, VOLEITH_FS_H2_1);
    voleith_transcript_absorb(&t, FS_SEED, FS_SEED_LEN);
    if (inst_len > 0)
        voleith_transcript_absorb(&t, inst, inst_len);
    voleith_transcript_absorb(&t, blob, blob_len);
    voleith_transcript_squeeze(&t, chall_1, chall1_len(params));
    voleith_transcript_clear(&t);
}

/* The verdicts, common to every stack. */
static void
judge(const char *label, const voleith_params_t *params,
      const voleith_proof_t *kat, int kat_two_phase, int kat_one_shot,
      const voleith_proof_t *fresh, int fresh_two_phase, int fresh_one_shot)
{
    check(label, "1.13.0 proof is reported as public-seed",
          voleith_proof_seed_is_public(kat, params, FS_SEED, FS_SEED_LEN) == 1);
    check(label, "1.13.0 proof is rejected by one-shot verify",
          kat_one_shot == -1);
    check(label, "1.13.0 proof is rejected by two-phase verify",
          kat_two_phase != 0);
    check(label, "current proof is not reported as public-seed",
          voleith_proof_seed_is_public(fresh, params, FS_SEED, FS_SEED_LEN) ==
              0);
    check(label, "current proof verifies (one-shot)", fresh_one_shot == 0);
    check(label, "current proof verifies (two-phase)", fresh_two_phase == 0);
}

/* ---------------------------------------------------------------- GF(2) */

#define BIT_PAIRS 8u

/* Statement: y_i = w_2i AND w_2i+1 for public y. */
static int
run_bit(const char *label, const voleith_params_t *params, const uint8_t *kat,
        size_t kat_len, voleith_proof_t *gen_out)
{
    static const uint8_t wit[2] = {0xb7, 0x5d};
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id w[2 * BIT_PAIRS];
    uint8_t inst[1] = {0};
    int rc = -1;

    for (unsigned i = 0; i < 2 * BIT_PAIRS; i++)
        w[i] = voleith_circuit_add_witness(c);
    for (unsigned i = 0; i < BIT_PAIRS; i++) {
        voleith_wire_id g = voleith_circuit_add_and(c, w[2 * i], w[2 * i + 1]);
        voleith_wire_id y = voleith_circuit_add_instance(c);
        unsigned a = (wit[(2 * i) / 8] >> ((2 * i) % 8)) & 1u;
        unsigned b = (wit[(2 * i + 1) / 8] >> ((2 * i + 1) % 8)) & 1u;

        voleith_circuit_assert_equal(c, g, y);
        inst[0] |= (uint8_t)((a & b) << i);
    }
    size_t wl = voleith_circuit_witness_byte_len(c);
    size_t il = voleith_circuit_instance_byte_len(c);

    if (gen_out != NULL) {
        rc = voleith_prove(gen_out, params, c, wit, wl, inst, il, FS_SEED,
                           FS_SEED_LEN, NULL, NULL);
    } else {
        voleith_proof_t fresh = {0};
        voleith_proof_t kp = {(uint8_t *)(uintptr_t)kat, kat_len};
        voleith_verifier_reconstruct_t *ctx = NULL;
        size_t blob_len = voleith_commit_blob_size(params, c);
        uint8_t *blob = malloc(blob_len);
        uint8_t chall_1[VOLEITH_CHALL1_BYTES_MAX];
        int two_phase[2] = {-1, -1}; /* [0] 1.13.0 proof, [1] current */

        rc = voleith_prove(&fresh, params, c, wit, wl, inst, il, FS_SEED,
                           FS_SEED_LEN, NULL, SEC5_SEED);
        check(label, "current prover proves", rc == 0);
        for (int k = 0; rc == 0 && blob != NULL && k < 2; k++) {
            ctx = NULL;
            if (voleith_verify_reconstruct(&ctx, k ? &fresh : &kp, params, c,
                                           blob, NULL, inst, il, FS_SEED,
                                           FS_SEED_LEN) == 0) {
                derive_chall1(params, inst, il, blob, blob_len, chall_1);
                two_phase[k] = voleith_verify_respond(
                    ctx, c, inst, chall_1, voleith_chall1_bytes(params));
            }
            voleith_verifier_reconstruct_free(ctx);
        }
        free(blob);
        if (rc == 0)
            judge(label, params, &kp, two_phase[0],
                  voleith_verify(&kp, params, c, inst, il, FS_SEED, FS_SEED_LEN,
                                 NULL),
                  &fresh, two_phase[1],
                  voleith_verify(&fresh, params, c, inst, il, FS_SEED,
                                 FS_SEED_LEN, NULL));
        voleith_proof_free(&fresh);
    }
    voleith_circuit_free(c);
    return rc;
}

/* -------------------------------------------------------------- GF(2^8) */

/* 16 pairs = 32 witness bytes: the v3 prover needs at least lambda witness
 * bits (its free-XOR labels reuse the first lambda witness VOLE rows). */
#define GF8_PAIRS 16u

/* GF(2^8) multiply, AES polynomial x^8 + x^4 + x^3 + x + 1. */
static uint8_t
gf8_mul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;

    for (int i = 0; i < 8; i++) {
        r ^= (uint8_t)(a & (uint8_t)(0u - (b & 1u)));
        a = (uint8_t)((a << 1) ^ (0x1bu & (0u - (unsigned)(a >> 7))));
        b >>= 1;
    }
    return r;
}

/* Statement: p_i = a_2i * a_2i+1 for public p. */
static int
run_gf8(const char *label, const voleith_params_t *params, const uint8_t *kat,
        size_t kat_len, voleith_proof_t *gen_out)
{
    uint8_t wit[2 * GF8_PAIRS];
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id a[2 * GF8_PAIRS];
    uint8_t inst[GF8_PAIRS];
    int rc = -1;

    for (unsigned i = 0; i < 2 * GF8_PAIRS; i++) {
        a[i] = voleith_gf8_add_witness(c);
        wit[i] = (uint8_t)(0x57u + 0x3bu * i);
    }
    for (unsigned i = 0; i < GF8_PAIRS; i++) {
        voleith_gf8_wire_id g = voleith_gf8_add_mul(c, a[2 * i], a[2 * i + 1]);
        voleith_gf8_wire_id p = voleith_gf8_add_instance(c);

        voleith_gf8_assert_equal(c, g, p);
        inst[i] = gf8_mul(wit[2 * i], wit[2 * i + 1]);
    }
    size_t wl = voleith_gf8_circuit_witness_byte_len(c);
    size_t il = voleith_gf8_circuit_instance_byte_len(c);

    if (gen_out != NULL) {
        rc = voleith_gf8_prove(gen_out, params, c, wit, wl, inst, il, FS_SEED,
                               FS_SEED_LEN, NULL, NULL);
    } else {
        voleith_proof_t fresh = {0};
        voleith_proof_t kp = {(uint8_t *)(uintptr_t)kat, kat_len};
        voleith_gf8_verifier_reconstruct_t *ctx = NULL;
        size_t blob_len = voleith_gf8_commit_blob_size(params, c);
        uint8_t *blob = malloc(blob_len);
        uint8_t chall_1[VOLEITH_CHALL1_BYTES_MAX];
        int two_phase[2] = {-1, -1}; /* [0] 1.13.0 proof, [1] current */

        rc = voleith_gf8_prove(&fresh, params, c, wit, wl, inst, il, FS_SEED,
                               FS_SEED_LEN, NULL, NULL);
        check(label, "current prover proves", rc == 0);
        for (int k = 0; rc == 0 && blob != NULL && k < 2; k++) {
            ctx = NULL;
            if (voleith_gf8_verify_reconstruct(&ctx, k ? &fresh : &kp, params,
                                               c, blob, NULL, inst, il, FS_SEED,
                                               FS_SEED_LEN) == 0) {
                derive_chall1(params, inst, il, blob, blob_len, chall_1);
                two_phase[k] = voleith_gf8_verify_respond(
                    ctx, c, inst, chall_1, voleith_chall1_bytes(params), NULL);
            }
            voleith_gf8_verifier_reconstruct_free(ctx);
        }
        free(blob);
        if (rc == 0)
            judge(label, params, &kp, two_phase[0],
                  voleith_gf8_verify(&kp, params, c, inst, il, FS_SEED,
                                     FS_SEED_LEN, NULL),
                  &fresh, two_phase[1],
                  voleith_gf8_verify(&fresh, params, c, inst, il, FS_SEED,
                                     FS_SEED_LEN, NULL));
        voleith_proof_free(&fresh);
    }
    voleith_gf8_circuit_free(c);
    return rc;
}

/* ------------------------------------------------------------- GF(2^16) */

#define GF16_PAIRS 4u

/* Statement: p_i = a_2i * a_2i+1 for public p. */
static int
run_gf16(const char *label, const voleith_params_t *params, const uint8_t *kat,
         size_t kat_len, voleith_proof_t *gen_out)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_t wit[2 * GF16_PAIRS], inst[GF16_PAIRS];
    uint8_t inst_le[2 * GF16_PAIRS];
    voleith_gf16_wire_id a[2 * GF16_PAIRS];
    int rc = -1;

    for (unsigned i = 0; i < 2 * GF16_PAIRS; i++) {
        a[i] = voleith_gf16_add_witness(c);
        wit[i] = (voleith_gf16_t)(0x1d2bu * (i + 3u) + 0x0101u);
    }
    for (unsigned i = 0; i < GF16_PAIRS; i++) {
        voleith_gf16_wire_id g =
            voleith_gf16_add_mul(c, a[2 * i], a[2 * i + 1]);
        voleith_gf16_wire_id p = voleith_gf16_add_instance(c);

        voleith_gf16_assert_equal(c, g, p);
        inst[i] = voleith_gf16_mul(wit[2 * i], wit[2 * i + 1]);
        voleith_gf16_to_bytes(inst_le + 2 * i, inst[i]);
    }
    size_t wl = voleith_gf16_circuit_witness_len(c);
    size_t il = voleith_gf16_circuit_instance_len(c);

    if (gen_out != NULL) {
        rc = voleith_gf16_prove(gen_out, params, c, wit, wl, inst, il, FS_SEED,
                                FS_SEED_LEN, NULL, NULL);
    } else {
        voleith_proof_t fresh = {0};
        voleith_proof_t kp = {(uint8_t *)(uintptr_t)kat, kat_len};
        voleith_gf16_verifier_reconstruct_t *ctx = NULL;
        size_t blob_len = voleith_gf16_commit_blob_size(params, c);
        uint8_t *blob = malloc(blob_len);
        uint8_t chall_1[VOLEITH_CHALL1_BYTES_MAX];
        int two_phase[2] = {-1, -1}; /* [0] 1.13.0 proof, [1] current */

        rc = voleith_gf16_prove(&fresh, params, c, wit, wl, inst, il, FS_SEED,
                                FS_SEED_LEN, NULL, NULL);
        check(label, "current prover proves", rc == 0);
        for (int k = 0; rc == 0 && blob != NULL && k < 2; k++) {
            ctx = NULL;
            if (voleith_gf16_verify_reconstruct(&ctx, k ? &fresh : &kp, params,
                                                c, blob, NULL, inst, il,
                                                FS_SEED, FS_SEED_LEN) == 0) {
                derive_chall1(params, inst_le, sizeof(inst_le), blob, blob_len,
                              chall_1);
                two_phase[k] = voleith_gf16_verify_respond(
                    ctx, c, inst, chall_1, voleith_chall1_bytes(params));
            }
            voleith_gf16_verifier_reconstruct_free(ctx);
        }
        free(blob);
        if (rc == 0)
            judge(label, params, &kp, two_phase[0],
                  voleith_gf16_verify(&kp, params, c, inst, il, FS_SEED,
                                      FS_SEED_LEN, NULL),
                  &fresh, two_phase[1],
                  voleith_gf16_verify(&fresh, params, c, inst, il, FS_SEED,
                                      FS_SEED_LEN, NULL));
        voleith_proof_free(&fresh);
    }
    voleith_gf16_circuit_free(c);
    return rc;
}

/* ------------------------------------------------------------- cases */

typedef int (*run_fn)(const char *, const voleith_params_t *, const uint8_t *,
                      size_t, voleith_proof_t *);

typedef struct {
    const char *label;
    const char *ident; /* array name in public_seed_kat.h */
    run_fn run;
    const voleith_params_t *params;
    const uint8_t *kat;
    size_t kat_len;
} case_t;

#ifdef PUBLIC_SEED_KAT_GEN
#define KAT(name) NULL, 0
#else
#define KAT(name) name, sizeof(name)
#endif

int
main(void)
{
    const case_t cases[] = {
        {"GF(2), em_128f (v2)", "public_seed_kat_bit_v2", run_bit,
         &voleith_params_em_128f, KAT(public_seed_kat_bit_v2)},
        {"GF(2^8), em_128f (v2)", "public_seed_kat_gf8_v2", run_gf8,
         &voleith_params_em_128f, KAT(public_seed_kat_gf8_v2)},
        {"GF(2^8), em_128f_v3", "public_seed_kat_gf8_v3", run_gf8,
         &voleith_params_em_128f_v3, KAT(public_seed_kat_gf8_v3)},
        {"GF(2^16), em_128f (v2)", "public_seed_kat_gf16_v2", run_gf16,
         &voleith_params_em_128f, KAT(public_seed_kat_gf16_v2)},
    };
    const size_t n = sizeof(cases) / sizeof(cases[0]);

#ifdef PUBLIC_SEED_KAT_GEN
    printf("/*\n"
           " * public_seed_kat.h - proofs made by the libtalos_voleith 1.13.0\n"
           " * prover (commit 6e265f9), whose VOLE root seed is public.\n"
           " * GENERATED by tests/test_public_seed_reject.c built with\n"
           " * -DPUBLIC_SEED_KAT_GEN against a 1.13.0 library.  It cannot be\n"
           " * regenerated with a 2.0.0+ prover.  Do not edit.\n"
           " */\n\n"
           "#ifndef VOLEITH_PUBLIC_SEED_KAT_H\n"
           "#define VOLEITH_PUBLIC_SEED_KAT_H\n\n"
           "#include <stdint.h>\n");
    for (size_t i = 0; i < n; i++) {
        voleith_proof_t p = {0};

        if (cases[i].run(cases[i].label, cases[i].params, NULL, 0, &p) != 0) {
            fprintf(stderr, "generation failed: %s\n", cases[i].label);
            return 1;
        }
        printf("\n/* %s: %zu bytes */\nstatic const uint8_t %s[%zu] = {",
               cases[i].label, p.len, cases[i].ident, p.len);
        for (size_t j = 0; j < p.len; j++)
            printf("%s0x%02x,", (j % 12 == 0) ? "\n    " : " ", p.data[j]);
        printf("\n};\n");
        voleith_proof_free(&p);
    }
    printf("\n#endif /* VOLEITH_PUBLIC_SEED_KAT_H */\n");
    return 0;
#else
    printf("=== public-seed proof rejection ===\n");
    for (size_t i = 0; i < n; i++)
        (void)cases[i].run(cases[i].label, cases[i].params, cases[i].kat,
                           cases[i].kat_len, NULL);

    /* Argument handling. */
    {
        voleith_proof_t tiny = {(uint8_t *)(uintptr_t)FS_SEED, 8};

        check("args", "NULL proof is an error",
              voleith_proof_seed_is_public(NULL, &voleith_params_em_128f,
                                           FS_SEED, FS_SEED_LEN) == -1);
        check("args", "proof too short for an iv is an error",
              voleith_proof_seed_is_public(&tiny, &voleith_params_em_128f,
                                           FS_SEED, FS_SEED_LEN) == -1);
    }

    printf("%d/%d checks passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
#endif
}
