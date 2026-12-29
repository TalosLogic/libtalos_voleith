/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_rlnc_gf16_circuit.c - GF(2^16) RLNC membership circuit tests (T5.6).
 *
 * Tests:
 *   1: circuit shape - ell = k*elems witnesses, zero mul gates
 *   2: in-circuit y = c.X matches the plaintext RLNC encoder (P3 oracle)
 *   3: full prove + verify roundtrip over the native gf16 proof system
 *   4: wrong generation (tampered source) rejected at prove time
 *   5: wrong coded symbol (tampered instance y) rejected at prove time
 *   6: sufficiency - full-rank coefficient set accepted, deficient rejected
 *
 * Every test that proves runs twice: on the v2 prover (em_128f) and on the v3
 * prover (em_128f_v3).  The roundtrip also checks that a tampered proof, a
 * wrong public symbol and the other prover's parameter set are rejected at
 * verify time.
 */

#include "rlnc_gf16_circuit.h"
#include "rlnc.h" /* plaintext oracle: voleith_rlnc_encode */
#include "gf16_proof.h"
#include "gf16_circuit.h"
#include "proof.h" /* voleith_params_em_128f, voleith_proof_free */
#include "field16.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int test_count = 0;
static int pass_count = 0;

/*
 * The parameter set the proving tests run under, the set of the other prover
 * at the same level, and a tag for failure messages.  main() runs the proving
 * tests once per prover.
 */
static const voleith_params_t *g_params = &voleith_params_em_128f;
static const voleith_params_t *g_other = &voleith_params_em_128f_v3;
static const char *g_tag = "v2";

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond) {
        pass_count++;
    } else {
        printf("  FAIL [%s]: %s\n", g_tag, name);
    }
}

/* Deterministic GF(2^16) sample stream. */
static uint64_t sm_state = UINT64_C(0x12345678);

static uint16_t
sm_next16(void)
{
    uint64_t z = (sm_state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    z = z ^ (z >> 31);
    return (uint16_t)(z & 0xffff);
}

/* Test parameters: a small generation. */
#define K 4
#define ELEMS 3
#define SYMBOL_BYTES (2 * ELEMS)

/*
 * S7 (SEC-5): the secret coding-vector proof commits only k = 4 GF(2^16)
 * elements (64 bits << lambda), so one-shot proving requires a seed.  A
 * fixed seed keeps it reproducible; the roundtrip and both-secret circuits
 * commit far more than lambda bits and still prove deterministically with a
 * NULL seed.  Real callers must use fresh randomness.
 */
static const uint8_t SEC5_SEED[32] = "test_rlnc_gf16: SEC-5 seed byte";

/*
 * Build sources (k*symbol_bytes bytes), a nonzero coefficient vector (k
 * elements), and the plaintext coded symbol y (elems elements) via the RLNC
 * oracle.  Fills the supplied buffers.
 */
static void
make_generation(uint8_t *sources, voleith_gf16_t *coeffs, voleith_gf16_t *y)
{
    for (size_t i = 0; i < (size_t)K * SYMBOL_BYTES; i++)
        sources[i] = (uint8_t)(sm_next16() & 0xff);

    for (size_t j = 0; j < K; j++) {
        uint16_t v = sm_next16();
        coeffs[j] = (voleith_gf16_t)(v == 0 ? 1 : v);
    }

    uint8_t packet[VOLEITH_RLNC_GEN_ID_BYTES + 2 * K + SYMBOL_BYTES];
    int rc = voleith_rlnc_encode(0xABCD1234u, sources, K, SYMBOL_BYTES, coeffs,
                                 packet);
    if (rc != 0) {
        /* Surface as a failed test rather than crashing later. */
        memset(y, 0, ELEMS * sizeof(voleith_gf16_t));
        return;
    }
    const uint8_t *payload = voleith_rlnc_packet_payload(packet, K);
    for (size_t e = 0; e < ELEMS; e++)
        y[e] = voleith_gf16_from_bytes(payload + 2 * e);
}

/* Build a fresh membership circuit; returns it with src/y wire ids filled. */
static voleith_gf16_circuit_t *
build_circuit(const voleith_gf16_t *coeffs, voleith_gf16_wire_id *src_wires,
              voleith_gf16_wire_id *y_wires)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    if (!c)
        return NULL;
    for (size_t i = 0; i < (size_t)K * ELEMS; i++)
        src_wires[i] = voleith_gf16_add_witness(c);
    for (size_t e = 0; e < ELEMS; e++)
        y_wires[e] = voleith_gf16_add_instance(c);
    voleith_rlnc_gf16_membership_circuit(c, src_wires, coeffs, y_wires, K,
                                         ELEMS);
    return c;
}

/* =====================================================================
 * Test 1: circuit shape
 * ===================================================================== */
static void
test_shape(void)
{
    uint8_t sources[K * SYMBOL_BYTES];
    voleith_gf16_t coeffs[K], y[ELEMS];
    voleith_gf16_wire_id src_wires[K * ELEMS], y_wires[ELEMS];

    make_generation(sources, coeffs, y);
    voleith_gf16_circuit_t *c = build_circuit(coeffs, src_wires, y_wires);

    check("circuit builds ok", c && voleith_gf16_circuit_ok(c));
    check("ell = k*elems witnesses",
          voleith_gf16_qs_ell(c) == (size_t)K * ELEMS);
    check("zero mul gates (free linear combination)",
          voleith_gf16_circuit_mul_count(c) == 0);
    check("witness_count = k*elems",
          voleith_gf16_circuit_witness_count(c) == (size_t)K * ELEMS);
    check("instance_count = elems",
          voleith_gf16_circuit_instance_count(c) == (size_t)ELEMS);

    voleith_gf16_circuit_free(c);
}

/* =====================================================================
 * Test 2: in-circuit y = c.X matches the plaintext oracle
 * ===================================================================== */
static void
test_matches_plaintext(void)
{
    uint8_t sources[K * SYMBOL_BYTES];
    voleith_gf16_t coeffs[K], y[ELEMS];
    voleith_gf16_wire_id src_wires[K * ELEMS], y_wires[ELEMS];

    make_generation(sources, coeffs, y);
    voleith_gf16_circuit_t *c = build_circuit(coeffs, src_wires, y_wires);

    voleith_gf16_t witness[K * ELEMS];
    voleith_rlnc_gf16_build_witness(sources, K, SYMBOL_BYTES, witness);

    size_t n = voleith_gf16_circuit_wire_count(c);
    voleith_gf16_t *vals = calloc(n, sizeof(voleith_gf16_t));
    /* instance y comes from the plaintext encoder; eval == 1 means the
     * in-circuit combination reproduced it. */
    int ev = voleith_gf16_circuit_eval(c, witness, y, vals);
    check("eval passes: in-circuit y == plaintext encode", ev == 1);

    free(vals);
    voleith_gf16_circuit_free(c);
}

/* =====================================================================
 * Test 3: full prove + verify roundtrip
 * ===================================================================== */
static void
test_roundtrip(void)
{
    uint8_t sources[K * SYMBOL_BYTES];
    voleith_gf16_t coeffs[K], y[ELEMS];
    voleith_gf16_wire_id src_wires[K * ELEMS], y_wires[ELEMS];

    make_generation(sources, coeffs, y);
    voleith_gf16_circuit_t *c = build_circuit(coeffs, src_wires, y_wires);

    voleith_gf16_t witness[K * ELEMS];
    voleith_rlnc_gf16_build_witness(sources, K, SYMBOL_BYTES, witness);

    uint8_t fs_seed[16];
    memset(fs_seed, 0x5a, sizeof(fs_seed));

    voleith_proof_t proof;
    int pret = voleith_gf16_prove(&proof, g_params, c, witness,
                                  voleith_gf16_circuit_witness_len(c), y,
                                  voleith_gf16_circuit_instance_len(c), fs_seed,
                                  sizeof(fs_seed), NULL, NULL);
    check("prove succeeds", pret == 0);

    if (pret == 0) {
        int vret = voleith_gf16_verify(&proof, g_params, c, y,
                                       voleith_gf16_circuit_instance_len(c),
                                       fs_seed, sizeof(fs_seed), NULL);
        check("verify accepts valid membership proof", vret == 0);

        /* Rejections at verify time. */
        proof.data[proof.len / 2] ^= 0x01;
        check("verify rejects a tampered proof",
              voleith_gf16_verify(&proof, g_params, c, y,
                                  voleith_gf16_circuit_instance_len(c), fs_seed,
                                  sizeof(fs_seed), NULL) != 0);
        proof.data[proof.len / 2] ^= 0x01;

        voleith_gf16_t y_bad[ELEMS];
        memcpy(y_bad, y, sizeof(y_bad));
        y_bad[ELEMS - 1] ^= 0x0001;
        check("verify rejects a wrong public symbol",
              voleith_gf16_verify(&proof, g_params, c, y_bad,
                                  voleith_gf16_circuit_instance_len(c), fs_seed,
                                  sizeof(fs_seed), NULL) != 0);

        check("verify rejects the other prover's parameter set",
              voleith_gf16_verify(&proof, g_other, c, y,
                                  voleith_gf16_circuit_instance_len(c), fs_seed,
                                  sizeof(fs_seed), NULL) != 0);

        check("the untouched proof still verifies",
              voleith_gf16_verify(&proof, g_params, c, y,
                                  voleith_gf16_circuit_instance_len(c), fs_seed,
                                  sizeof(fs_seed), NULL) == 0);
        voleith_proof_free(&proof);
    }

    voleith_gf16_circuit_free(c);
}

/* =====================================================================
 * Test 3b: threaded proof equals single-threaded proof (byte-identical)
 *
 * The public voleith_gf16_prove (non-_ex default) runs a 1-worker pool;
 * voleith_gf16_prove with nthreads >= 2 runs a multi-worker pool.  Threading
 * only parallelizes the tau-rep VOLE commitment by public index, so the emitted
 * proof must be byte-identical regardless of worker count.  Assert that at the
 * public boundary (default wrapper vs explicit _ex), and that the threaded
 * proof still verifies.
 * ===================================================================== */
static void
test_prove_thread_invariance(void)
{
    uint8_t sources[K * SYMBOL_BYTES];
    voleith_gf16_t coeffs[K], y[ELEMS];
    voleith_gf16_wire_id src_wires[K * ELEMS], y_wires[ELEMS];

    make_generation(sources, coeffs, y);
    voleith_gf16_circuit_t *c = build_circuit(coeffs, src_wires, y_wires);

    voleith_gf16_t witness[K * ELEMS];
    voleith_rlnc_gf16_build_witness(sources, K, SYMBOL_BYTES, witness);

    uint8_t fs_seed[16];
    memset(fs_seed, 0xcd, sizeof(fs_seed));

    voleith_proof_t base;
    int bret = voleith_gf16_prove(&base, g_params, c, witness,
                                  voleith_gf16_circuit_witness_len(c), y,
                                  voleith_gf16_circuit_instance_len(c), fs_seed,
                                  sizeof(fs_seed), NULL, NULL);
    check("thread_invariance: baseline (1-worker) prove succeeds", bret == 0);

    if (bret == 0) {
        unsigned nthreads_cases[] = {2, 4, 0}; /* 0 = physical cores */
        for (size_t t = 0; t < sizeof(nthreads_cases) / sizeof(*nthreads_cases);
             t++) {
            voleith_threading_opts_t opts = {.nthreads = nthreads_cases[t],
                                             .pool = NULL};
            voleith_proof_t mt;
            int mret = voleith_gf16_prove(
                &mt, g_params, c, witness, voleith_gf16_circuit_witness_len(c),
                y, voleith_gf16_circuit_instance_len(c), fs_seed,
                sizeof(fs_seed), &opts, NULL);
            char msg[128];
            snprintf(msg, sizeof(msg),
                     "thread_invariance: threaded(n=%u) prove",
                     nthreads_cases[t]);
            check(msg, mret == 0);
            if (mret == 0) {
                snprintf(msg, sizeof(msg),
                         "thread_invariance: threaded(n=%u) byte-identical",
                         nthreads_cases[t]);
                check(msg, mt.len == base.len &&
                               memcmp(mt.data, base.data, base.len) == 0);
                snprintf(msg, sizeof(msg),
                         "thread_invariance: threaded(n=%u) verifies",
                         nthreads_cases[t]);
                check(msg,
                      voleith_gf16_verify(&mt, g_params, c, y,
                                          voleith_gf16_circuit_instance_len(c),
                                          fs_seed, sizeof(fs_seed), NULL) == 0);
                snprintf(msg, sizeof(msg),
                         "thread_invariance: verify with n=%u workers accepts",
                         nthreads_cases[t]);
                check(msg, voleith_gf16_verify(
                               &mt, g_params, c, y,
                               voleith_gf16_circuit_instance_len(c), fs_seed,
                               sizeof(fs_seed), &opts) == 0);
                mt.data[mt.len / 2] ^= 0x01u;
                snprintf(msg, sizeof(msg),
                         "thread_invariance: verify with n=%u workers rejects "
                         "a tampered proof",
                         nthreads_cases[t]);
                check(msg, voleith_gf16_verify(
                               &mt, g_params, c, y,
                               voleith_gf16_circuit_instance_len(c), fs_seed,
                               sizeof(fs_seed), &opts) != 0);
                voleith_proof_free(&mt);
            }
        }
        voleith_proof_free(&base);
    }

    voleith_gf16_circuit_free(c);
}

/* =====================================================================
 * Test 4: wrong generation (tampered source) rejected at prove time
 * ===================================================================== */
static void
test_wrong_generation(void)
{
    uint8_t sources[K * SYMBOL_BYTES];
    voleith_gf16_t coeffs[K], y[ELEMS];
    voleith_gf16_wire_id src_wires[K * ELEMS], y_wires[ELEMS];

    make_generation(sources, coeffs, y);
    voleith_gf16_circuit_t *c = build_circuit(coeffs, src_wires, y_wires);

    voleith_gf16_t witness[K * ELEMS];
    voleith_rlnc_gf16_build_witness(sources, K, SYMBOL_BYTES, witness);
    witness[0] ^= 0x0001; /* a source the committed y does not match */

    uint8_t fs_seed[16];
    memset(fs_seed, 0x33, sizeof(fs_seed));

    voleith_proof_t proof;
    int pret = voleith_gf16_prove(&proof, g_params, c, witness,
                                  voleith_gf16_circuit_witness_len(c), y,
                                  voleith_gf16_circuit_instance_len(c), fs_seed,
                                  sizeof(fs_seed), NULL, NULL);
    check("prove rejects a witness not matching y", pret != 0);
    if (pret == 0)
        voleith_proof_free(&proof);

    voleith_gf16_circuit_free(c);
}

/* =====================================================================
 * Test 5: wrong coded symbol (tampered instance y) rejected at prove time
 * ===================================================================== */
static void
test_wrong_symbol(void)
{
    uint8_t sources[K * SYMBOL_BYTES];
    voleith_gf16_t coeffs[K], y[ELEMS];
    voleith_gf16_wire_id src_wires[K * ELEMS], y_wires[ELEMS];

    make_generation(sources, coeffs, y);
    voleith_gf16_circuit_t *c = build_circuit(coeffs, src_wires, y_wires);

    voleith_gf16_t witness[K * ELEMS];
    voleith_rlnc_gf16_build_witness(sources, K, SYMBOL_BYTES, witness);

    voleith_gf16_t y_bad[ELEMS];
    memcpy(y_bad, y, sizeof(y_bad));
    y_bad[0] ^= 0x0001; /* not the genuine coded symbol */

    uint8_t fs_seed[16];
    memset(fs_seed, 0x44, sizeof(fs_seed));

    voleith_proof_t proof;
    int pret = voleith_gf16_prove(&proof, g_params, c, witness,
                                  voleith_gf16_circuit_witness_len(c), y_bad,
                                  voleith_gf16_circuit_instance_len(c), fs_seed,
                                  sizeof(fs_seed), NULL, NULL);
    check("prove rejects a coded symbol that is not c.X", pret != 0);
    if (pret == 0)
        voleith_proof_free(&proof);

    voleith_gf16_circuit_free(c);
}

/* =====================================================================
 * Test 6: sufficiency (plaintext rank over public coefficients)
 * ===================================================================== */
static void
test_sufficiency(void)
{
    /* A full-rank set: the k standard basis vectors. */
    voleith_gf16_t full[K * K];
    memset(full, 0, sizeof(full));
    for (size_t r = 0; r < K; r++)
        full[r * K + r] = 1;
    check("sufficiency: full-rank coefficient set accepted",
          voleith_rlnc_gf16_coeffs_full_rank(full, K, K) == 1);

    /* Rank-deficient: duplicate the first row over the last. */
    voleith_gf16_t deficient[K * K];
    memcpy(deficient, full, sizeof(deficient));
    for (size_t j = 0; j < K; j++)
        deficient[(K - 1) * K + j] = deficient[0 * K + j];
    check("sufficiency: rank-deficient set rejected",
          voleith_rlnc_gf16_coeffs_full_rank(deficient, K, K) == 0);

    /* Too few rows to ever reach rank k. */
    check("sufficiency: fewer than k rows rejected",
          voleith_rlnc_gf16_coeffs_full_rank(full, K - 1, K) == 0);

    /* More rows than k, still full rank (extra independent / dependent mix). */
    voleith_gf16_t wide[(K + 1) * K];
    memset(wide, 0, sizeof(wide));
    for (size_t r = 0; r < K; r++)
        wide[r * K + r] = 1;
    for (size_t j = 0; j < K; j++)
        wide[K * K + j] = 7; /* an extra dependent row */
    check("sufficiency: n_rows > k with full rank accepted",
          voleith_rlnc_gf16_coeffs_full_rank(wide, K + 1, K) == 1);
}

/* =====================================================================
 * Test 7: secret-coefficient (coded-vector) orientation
 *
 * Dual relation: public sources, SECRET coding vector.  ell = k (the proof
 * is independent of the symbol length); zero mul gates.  Proves y = c.X
 * without revealing c.
 * ===================================================================== */
static void
test_coded_vector(void)
{
    uint8_t sources[K * SYMBOL_BYTES];
    voleith_gf16_t coeffs[K], y[ELEMS];
    make_generation(sources, coeffs, y);

    /* Public source elements, row-major (build-time constants here). */
    voleith_gf16_t src_elems[K * ELEMS];
    voleith_rlnc_gf16_build_witness(sources, K, SYMBOL_BYTES, src_elems);

    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id coeff_wires[K], y_wires[ELEMS];
    for (size_t j = 0; j < K; j++)
        coeff_wires[j] = voleith_gf16_add_witness(c);
    for (size_t e = 0; e < ELEMS; e++)
        y_wires[e] = voleith_gf16_add_instance(c);
    voleith_rlnc_gf16_coded_vector_circuit(c, coeff_wires, src_elems, y_wires,
                                           K, ELEMS);

    check("coded_vector: ell = k (only the hidden coding vector)",
          voleith_gf16_qs_ell(c) == (size_t)K);
    check("coded_vector: zero mul gates",
          voleith_gf16_circuit_mul_count(c) == 0);
    check("coded_vector: witness_count = k",
          voleith_gf16_circuit_witness_count(c) == (size_t)K);

    /* The witness IS the secret coefficient vector. */
    uint8_t fs_seed[16];
    memset(fs_seed, 0x6b, sizeof(fs_seed));

    voleith_proof_t proof;
    int pret = voleith_gf16_prove(&proof, g_params, c, coeffs,
                                  voleith_gf16_circuit_witness_len(c), y,
                                  voleith_gf16_circuit_instance_len(c), fs_seed,
                                  sizeof(fs_seed), NULL, SEC5_SEED);
    check("coded_vector: prove succeeds", pret == 0);
    if (pret == 0) {
        int vret = voleith_gf16_verify(&proof, g_params, c, y,
                                       voleith_gf16_circuit_instance_len(c),
                                       fs_seed, sizeof(fs_seed), NULL);
        check("coded_vector: verify accepts", vret == 0);
        voleith_proof_free(&proof);
    }

    /* Wrong coding vector (does not produce y) rejected at prove time. */
    voleith_gf16_t coeffs_bad[K];
    memcpy(coeffs_bad, coeffs, sizeof(coeffs_bad));
    coeffs_bad[0] ^= 0x0001;
    voleith_proof_t pbad;
    int pbret = voleith_gf16_prove(&pbad, g_params, c, coeffs_bad,
                                   voleith_gf16_circuit_witness_len(c), y,
                                   voleith_gf16_circuit_instance_len(c),
                                   fs_seed, sizeof(fs_seed), NULL, SEC5_SEED);
    check("coded_vector: wrong coding vector rejected", pbret != 0);
    if (pbret == 0)
        voleith_proof_free(&pbad);

    voleith_gf16_circuit_free(c);
}

/* =====================================================================
 * Test 8: both-secret (data-blind) membership orientation (P8 T8.1)
 *
 * BOTH the source generation X and the coding vector c are secret witnesses;
 * y is the public coded packet.  ell = k*elems + k witnesses + k*elems muls.
 * Proves y = c.X while hiding both the data and the combination.
 * ===================================================================== */
static void
test_membership_secret(void)
{
    uint8_t sources[K * SYMBOL_BYTES];
    voleith_gf16_t coeffs[K], y[ELEMS];
    make_generation(sources, coeffs, y);

    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id src_wires[K * ELEMS], coeff_wires[K], y_wires[ELEMS];
    /* X prefix, then c, then public y (matches the witness-layout contract). */
    for (size_t i = 0; i < (size_t)K * ELEMS; i++)
        src_wires[i] = voleith_gf16_add_witness(c);
    for (size_t j = 0; j < K; j++)
        coeff_wires[j] = voleith_gf16_add_witness(c);
    for (size_t e = 0; e < ELEMS; e++)
        y_wires[e] = voleith_gf16_add_instance(c);
    voleith_rlnc_gf16_membership_secret_circuit(c, src_wires, coeff_wires,
                                                y_wires, K, ELEMS);

    check("membership_secret: builds ok", voleith_gf16_circuit_ok(c));
    check("membership_secret: witness_count = k*elems + k",
          voleith_gf16_circuit_witness_count(c) ==
              voleith_rlnc_gf16_membership_secret_n_witness(K, ELEMS));
    check("membership_secret: mul_count = k*elems",
          voleith_gf16_circuit_mul_count(c) ==
              voleith_rlnc_gf16_membership_secret_n_mul(K, ELEMS));
    check("membership_secret: ell = k*elems + k + k*elems",
          voleith_gf16_qs_ell(c) ==
              voleith_rlnc_gf16_membership_secret_n_witness(K, ELEMS) +
                  voleith_rlnc_gf16_membership_secret_n_mul(K, ELEMS));

    size_t nwit = voleith_rlnc_gf16_membership_secret_n_witness(K, ELEMS);
    voleith_gf16_t *witness = calloc(nwit, sizeof(voleith_gf16_t));
    int bret = voleith_rlnc_gf16_membership_secret_build_witness(
        sources, K, SYMBOL_BYTES, coeffs, witness);
    check("membership_secret: build_witness ok", bret == 0);

    uint8_t fs_seed[16];
    memset(fs_seed, 0x7c, sizeof(fs_seed));

    voleith_proof_t proof;
    int pret = voleith_gf16_prove(&proof, g_params, c, witness,
                                  voleith_gf16_circuit_witness_len(c), y,
                                  voleith_gf16_circuit_instance_len(c), fs_seed,
                                  sizeof(fs_seed), NULL, NULL);
    check("membership_secret: prove succeeds", pret == 0);
    if (pret == 0) {
        int vret = voleith_gf16_verify(&proof, g_params, c, y,
                                       voleith_gf16_circuit_instance_len(c),
                                       fs_seed, sizeof(fs_seed), NULL);
        check("membership_secret: verify accepts", vret == 0);
        voleith_proof_free(&proof);
    }

    /* Tampered source (wrong X) rejected at prove time. */
    witness[0] ^= 0x0001;
    voleith_proof_t pbadx;
    int pxret = voleith_gf16_prove(&pbadx, g_params, c, witness,
                                   voleith_gf16_circuit_witness_len(c), y,
                                   voleith_gf16_circuit_instance_len(c),
                                   fs_seed, sizeof(fs_seed), NULL, NULL);
    check("membership_secret: wrong X rejected", pxret != 0);
    if (pxret == 0)
        voleith_proof_free(&pbadx);
    witness[0] ^= 0x0001;

    /* Tampered coding vector (wrong c) rejected at prove time. */
    witness[(size_t)K * ELEMS] ^= 0x0001;
    voleith_proof_t pbadc;
    int pcret = voleith_gf16_prove(&pbadc, g_params, c, witness,
                                   voleith_gf16_circuit_witness_len(c), y,
                                   voleith_gf16_circuit_instance_len(c),
                                   fs_seed, sizeof(fs_seed), NULL, NULL);
    check("membership_secret: wrong c rejected", pcret != 0);
    if (pcret == 0)
        voleith_proof_free(&pbadc);

    free(witness);
    voleith_gf16_circuit_free(c);
}

/* =====================================================================
 * Test: S7 (SEC-5) one-shot seed rule (GF(2^16)).
 *
 * The secret coding-vector circuit commits k = 4 elements (64 bits <<
 * lambda), so one-shot proving must reject a NULL seed, accept a supplied
 * seed, stay deterministic under a repeated seed, and differ under a
 * different seed.
 * ===================================================================== */
static void
test_sec5_seed_rule(void)
{
    uint8_t sources[K * SYMBOL_BYTES];
    voleith_gf16_t coeffs[K], y[ELEMS];
    make_generation(sources, coeffs, y);

    voleith_gf16_t src_elems[K * ELEMS];
    voleith_rlnc_gf16_build_witness(sources, K, SYMBOL_BYTES, src_elems);

    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id coeff_wires[K], y_wires[ELEMS];
    for (size_t j = 0; j < K; j++)
        coeff_wires[j] = voleith_gf16_add_witness(c);
    for (size_t e = 0; e < ELEMS; e++)
        y_wires[e] = voleith_gf16_add_instance(c);
    voleith_rlnc_gf16_coded_vector_circuit(c, coeff_wires, src_elems, y_wires,
                                           K, ELEMS);

    check("sec5: coding-vector circuit is below the lambda floor",
          voleith_gf16_qs_ell(c) * 16u < 128u);

    uint8_t fs_seed[16];
    memset(fs_seed, 0x5e, sizeof(fs_seed));
    size_t wlen = voleith_gf16_circuit_witness_len(c);
    size_t ilen = voleith_gf16_circuit_instance_len(c);

    voleith_proof_t pnull;
    int rn = voleith_gf16_prove(&pnull, g_params, c, coeffs, wlen, y, ilen,
                                fs_seed, sizeof(fs_seed), NULL, NULL);
    check("sec5: short witness + NULL seed is rejected", rn != 0);
    if (rn == 0)
        voleith_proof_free(&pnull);

    voleith_proof_t p1;
    int r1 = voleith_gf16_prove(&p1, g_params, c, coeffs, wlen, y, ilen,
                                fs_seed, sizeof(fs_seed), NULL, SEC5_SEED);
    check("sec5: short witness + seed proves", r1 == 0);
    if (r1 == 0)
        check("sec5: short-witness seeded proof verifies",
              voleith_gf16_verify(&p1, g_params, c, y, ilen, fs_seed,
                                  sizeof(fs_seed), NULL) == 0);

    voleith_proof_t p2;
    int r2 = voleith_gf16_prove(&p2, g_params, c, coeffs, wlen, y, ilen,
                                fs_seed, sizeof(fs_seed), NULL, SEC5_SEED);
    check("sec5: same seed gives a byte-identical proof",
          r1 == 0 && r2 == 0 && p1.len == p2.len &&
              memcmp(p1.data, p2.data, p1.len) == 0);

    static const uint8_t other_seed[32] = {0xa5};
    voleith_proof_t p3;
    int r3 = voleith_gf16_prove(&p3, g_params, c, coeffs, wlen, y, ilen,
                                fs_seed, sizeof(fs_seed), NULL, other_seed);
    check("sec5: a different seed gives a different proof",
          r1 == 0 && r3 == 0 && p3.len == p1.len &&
              memcmp(p3.data, p1.data, p1.len) != 0);

    if (r1 == 0)
        voleith_proof_free(&p1);
    if (r2 == 0)
        voleith_proof_free(&p2);
    if (r3 == 0)
        voleith_proof_free(&p3);
    voleith_gf16_circuit_free(c);
}

int
main(void)
{
    printf("test_rlnc_gf16_circuit\n");

    test_shape();
    test_matches_plaintext();
    test_sufficiency();

    for (int pass = 0; pass < 2; pass++) {
        if (pass == 0) {
            g_params = &voleith_params_em_128f;
            g_other = &voleith_params_em_128f_v3;
            g_tag = "v2";
        } else {
            g_params = &voleith_params_em_128f_v3;
            g_other = &voleith_params_em_128f;
            g_tag = "v3";
        }
        printf("  proving tests on the %s prover\n", g_tag);
        test_roundtrip();
        test_prove_thread_invariance();
        test_wrong_generation();
        test_wrong_symbol();
        test_coded_vector();
        test_membership_secret();
        test_sec5_seed_rule();
    }

    printf("%d/%d tests passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
