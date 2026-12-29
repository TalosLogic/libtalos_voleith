/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_crt_prefix.c - the S8 (SEC-6) derived witness prefix on v3 parameter
 * sets, for all three provers.
 *
 * Every v3 proof commits lambda derived secret bits as the first lambda bits
 * of the committed vector (the free-XOR label offset), ahead of and
 * unconstrained by the circuit's own witness (docs/FS_HASH_INPUTS.md D6,
 * finding S8).  Two consequences this test checks, on a circuit that commits
 * fewer than lambda bits (so the prefix is the only thing carrying it to
 * lambda):
 *
 *   1. Before 2.0.0 the v3 provers rejected any such circuit outright
 *      (ell < lambda).  Now they prove and verify it, given a seed.  Without a
 *      seed the one-shot S7 (SEC-5) rule rejects it, identically to v2.
 *   2. The prefix is derived from H_3 (which absorbs rho), so two different
 *      seeds give two distinct proofs that both verify, and one seed repeats
 *      byte-for-byte.
 */

#include "circuit.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "proof.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

/* Two distinct seeds.  The prover reads only the first lambda/8 (16 at
 * lambda=128) bytes, so they must differ within that prefix - here at byte 0. */
static const uint8_t SEED1[32] = "1: crt_prefix S8 derived seed..";
static const uint8_t SEED2[32] = "2: crt_prefix S8 derived seed..";

/* n_wit = 4: ell = 4 witnesses + 2 MUL/AND gates = 6 committed elements, which
 * is below lambda for GF(2) (6 < 128), GF(2^8) (6*8 = 48 < 128) and GF(2^16)
 * (6*16 = 96 < 128) at lambda = 128. */
#define N_WIT 4u

/* ---------------------------------------------------------------- GF(2) */

static void
run_bit(const char *label, const voleith_params_t *v3)
{
    voleith_circuit_t *c = voleith_circuit_new();
    uint8_t witness[1] = {0}; /* all-zero: every AND is 0, assert_zero holds */
    uint8_t fs_seed[16];
    voleith_proof_t p1 = {0}, p1b = {0}, p2 = {0};
    voleith_wire_id w[N_WIT];

    if (!c) {
        check(label, "circuit alloc", 0);
        return;
    }
    for (unsigned i = 0; i < N_WIT; i++)
        w[i] = voleith_circuit_add_witness(c);
    for (unsigned i = 0; i + 1u < N_WIT; i += 2u)
        voleith_circuit_assert_zero(
            c, voleith_circuit_add_and(c, w[i], w[i + 1u]));
    memset(fs_seed, 0x5a, sizeof(fs_seed));

    size_t wl = voleith_circuit_witness_byte_len(c);
    size_t il = voleith_circuit_instance_byte_len(c);

    /* No seed: the sub-lambda circuit is rejected one-shot (S7). */
    check(label, "sub-lambda v3 one-shot without a seed is rejected",
          voleith_prove(&p1, v3, c, witness, wl, NULL, il, fs_seed,
                        sizeof(fs_seed), NULL, NULL) != 0);

    /* With a seed: proves and verifies (the derived prefix carries the first
     * lambda committed bits). */
    check(label, "sub-lambda v3 proves with a seed",
          voleith_prove(&p1, v3, c, witness, wl, NULL, il, fs_seed,
                        sizeof(fs_seed), NULL, SEED1) == 0);
    check(label, "seeded v3 proof verifies",
          voleith_verify(&p1, v3, c, NULL, il, fs_seed, sizeof(fs_seed),
                         NULL) == 0);

    /* Same seed repeats byte-for-byte. */
    check(label, "same seed proves identically",
          voleith_prove(&p1b, v3, c, witness, wl, NULL, il, fs_seed,
                        sizeof(fs_seed), NULL, SEED1) == 0 &&
              p1b.len == p1.len && memcmp(p1b.data, p1.data, p1.len) == 0);

    /* A different seed gives a distinct proof of the same length that verifies. */
    check(label, "a different seed proves and verifies",
          voleith_prove(&p2, v3, c, witness, wl, NULL, il, fs_seed,
                        sizeof(fs_seed), NULL, SEED2) == 0 &&
              voleith_verify(&p2, v3, c, NULL, il, fs_seed, sizeof(fs_seed),
                             NULL) == 0);
    check(label, "different seed gives a distinct proof of equal length",
          p2.len == p1.len && memcmp(p2.data, p1.data, p1.len) != 0);

    voleith_proof_free(&p1);
    voleith_proof_free(&p1b);
    voleith_proof_free(&p2);
    voleith_circuit_free(c);
}

/* -------------------------------------------------------------- GF(2^8) */

static void
run_gf8(const char *label, const voleith_params_t *v3)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    uint8_t witness[N_WIT] = {0}; /* all-zero: every product is 0 */
    uint8_t fs_seed[16];
    voleith_proof_t p1 = {0}, p1b = {0}, p2 = {0};
    voleith_gf8_wire_id w[N_WIT];

    if (!c) {
        check(label, "circuit alloc", 0);
        return;
    }
    for (unsigned i = 0; i < N_WIT; i++)
        w[i] = voleith_gf8_add_witness(c);
    for (unsigned i = 0; i + 1u < N_WIT; i += 2u)
        voleith_gf8_assert_zero(c, voleith_gf8_add_mul(c, w[i], w[i + 1u]));
    memset(fs_seed, 0x5a, sizeof(fs_seed));

    size_t wl = voleith_gf8_circuit_witness_byte_len(c);
    size_t il = voleith_gf8_circuit_instance_byte_len(c);

    check(label, "sub-lambda v3 one-shot without a seed is rejected",
          voleith_gf8_prove(&p1, v3, c, witness, wl, NULL, il, fs_seed,
                            sizeof(fs_seed), NULL, NULL) != 0);
    check(label, "sub-lambda v3 proves with a seed",
          voleith_gf8_prove(&p1, v3, c, witness, wl, NULL, il, fs_seed,
                            sizeof(fs_seed), NULL, SEED1) == 0);
    check(label, "seeded v3 proof verifies",
          voleith_gf8_verify(&p1, v3, c, NULL, il, fs_seed, sizeof(fs_seed),
                             NULL) == 0);
    check(label, "same seed proves identically",
          voleith_gf8_prove(&p1b, v3, c, witness, wl, NULL, il, fs_seed,
                            sizeof(fs_seed), NULL, SEED1) == 0 &&
              p1b.len == p1.len && memcmp(p1b.data, p1.data, p1.len) == 0);
    check(label, "a different seed proves and verifies",
          voleith_gf8_prove(&p2, v3, c, witness, wl, NULL, il, fs_seed,
                            sizeof(fs_seed), NULL, SEED2) == 0 &&
              voleith_gf8_verify(&p2, v3, c, NULL, il, fs_seed, sizeof(fs_seed),
                                 NULL) == 0);
    check(label, "different seed gives a distinct proof of equal length",
          p2.len == p1.len && memcmp(p2.data, p1.data, p1.len) != 0);

    voleith_proof_free(&p1);
    voleith_proof_free(&p1b);
    voleith_proof_free(&p2);
    voleith_gf8_circuit_free(c);
}

/* ------------------------------------------------------------- GF(2^16) */

static void
run_gf16(const char *label, const voleith_params_t *v3)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_t witness[N_WIT] = {0}; /* all-zero: every product is 0 */
    uint8_t fs_seed[16];
    voleith_proof_t p1 = {0}, p1b = {0}, p2 = {0};
    voleith_gf16_wire_id w[N_WIT];

    if (!c) {
        check(label, "circuit alloc", 0);
        return;
    }
    for (unsigned i = 0; i < N_WIT; i++)
        w[i] = voleith_gf16_add_witness(c);
    for (unsigned i = 0; i + 1u < N_WIT; i += 2u)
        voleith_gf16_assert_zero(c, voleith_gf16_add_mul(c, w[i], w[i + 1u]));
    memset(fs_seed, 0x5a, sizeof(fs_seed));

    size_t wl = voleith_gf16_circuit_witness_len(c);
    size_t il = voleith_gf16_circuit_instance_len(c);

    check(label, "sub-lambda v3 one-shot without a seed is rejected",
          voleith_gf16_prove(&p1, v3, c, witness, wl, NULL, il, fs_seed,
                             sizeof(fs_seed), NULL, NULL) != 0);
    check(label, "sub-lambda v3 proves with a seed",
          voleith_gf16_prove(&p1, v3, c, witness, wl, NULL, il, fs_seed,
                             sizeof(fs_seed), NULL, SEED1) == 0);
    check(label, "seeded v3 proof verifies",
          voleith_gf16_verify(&p1, v3, c, NULL, il, fs_seed, sizeof(fs_seed),
                              NULL) == 0);
    check(label, "same seed proves identically",
          voleith_gf16_prove(&p1b, v3, c, witness, wl, NULL, il, fs_seed,
                             sizeof(fs_seed), NULL, SEED1) == 0 &&
              p1b.len == p1.len && memcmp(p1b.data, p1.data, p1.len) == 0);
    check(label, "a different seed proves and verifies",
          voleith_gf16_prove(&p2, v3, c, witness, wl, NULL, il, fs_seed,
                             sizeof(fs_seed), NULL, SEED2) == 0 &&
              voleith_gf16_verify(&p2, v3, c, NULL, il, fs_seed,
                                  sizeof(fs_seed), NULL) == 0);
    check(label, "different seed gives a distinct proof of equal length",
          p2.len == p1.len && memcmp(p2.data, p1.data, p1.len) != 0);

    voleith_proof_free(&p1);
    voleith_proof_free(&p1b);
    voleith_proof_free(&p2);
    voleith_gf16_circuit_free(c);
}

int
main(void)
{
    printf("=== test_crt_prefix (S8 derived v3 witness prefix) ===\n");

    run_bit("GF(2) em_128f_v3", &voleith_params_em_128f_v3);
    run_gf8("GF(2^8) em_128f_v3", &voleith_params_em_128f_v3);
    run_gf16("GF(2^16) em_128f_v3", &voleith_params_em_128f_v3);

    printf("%d/%d checks passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
