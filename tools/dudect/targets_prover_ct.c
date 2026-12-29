/* Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Timing targets for prover loops that handle secret bits.
 *
 * Until 2.0.0 each loop below took a branch on a secret bit (R32 of the
 * 2.0.0 review):
 *
 *   transposes (three provers)       a bit of the VOLE rows V
 *   multiply by alpha (three)        the top bit of a sum of VOLE columns
 *   syndrome factor setup (GF(2))    a bit of an opener support index
 *   evaluator wire write (GF(2))     the value of every wire
 *   evaluator less-than (three)      the position of the first bit where
 *                                    the two operands differ
 *
 * In every target the two classes differ in the secret input only, and the
 * public inputs (sizes, wire ids, the circuit) are the same.  Class 0 is
 * all-zero secret bits and class 1 is one fixed pseudo-random pattern, which
 * is what a branch predictor handles worst: the old transpose took 0.43 ms
 * on zeros and 1.64 ms on random bits (128 rows of 4,096 columns, x86_64
 * Sandy Bridge, gcc 11.4 -O3).  The less-than targets differ instead in
 * where the operands first differ: a < b holds in both classes, with the
 * first difference at the most significant bit in class 0 and at the least
 * significant bit in class 1.
 *
 * The transposes, the multiplications by alpha and the factor setup are
 * statics.  The tools/dudect core build compiles the provers with
 * -DVOLEITH_PROVER_PROBE, which adds the voleith_probe_* entry points (see
 * proof/prover_ct_probe.h).  The evaluators are reached through their own
 * entry points.
 *
 * A pass here is a regression guard.  It is not the evidence that the loops
 * are branch-free: that is the disassembly of the built objects and a
 * comparison of the executed instruction paths for two secrets.
 */
#include "dudect_target.h"

#include "circuit.h"
#include "circuit_highdeg.h"
#include "gf16_circuit.h"
#include "gf8_circuit.h"
#include "prover_ct_probe.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile uint8_t prover_ct_sink;

/* Class 0: zeros.  Class 1: a fixed xorshift64 stream. */
static void
pct_fill(void *buf, size_t len, int cls)
{
    uint8_t *p = (uint8_t *)buf;
    uint64_t x = 0x9e3779b97f4a7c15ULL;

    memset(p, 0, len);
    if (!cls)
        return;
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        p[i] = (uint8_t)(x >> 32);
    }
}

#define PCT_LAMBDA 128u
#define PCT_NB 16u

/* ----- transposes ----------------------------------------------------- */

#define PCT_TR_COLS 1024u
#define PCT_TR_ROW_BYTES (PCT_TR_COLS / 8u)

typedef struct {
    uint8_t rows[PCT_LAMBDA][PCT_TR_ROW_BYTES];
    const uint8_t *V[PCT_LAMBDA];
} pct_tr_state_t;

/* Output of the GF(2^8) and GF(2^16) transposes (they OR into it). */
static uint8_t pct_tr_out[PCT_TR_COLS * PCT_NB];

static void
pct_tr_setup(int cls, void *state)
{
    pct_tr_state_t *s = (pct_tr_state_t *)state;

    pct_fill(s->rows, sizeof(s->rows), cls);
    for (unsigned int j = 0; j < PCT_LAMBDA; j++)
        s->V[j] = s->rows[j];
}

static void
pct_tr_bit_run(const void *state)
{
    const pct_tr_state_t *s = (const pct_tr_state_t *)state;
    uint8_t *V_T;

    V_T = voleith_probe_transpose_bit((const uint8_t **)s->V, PCT_LAMBDA,
                                      PCT_NB, PCT_TR_COLS);
    if (V_T != NULL)
        prover_ct_sink ^= V_T[0];
    free(V_T);
}

static void
pct_tr_gf8_run(const void *state)
{
    const pct_tr_state_t *s = (const pct_tr_state_t *)state;

    voleith_probe_transpose_gf8((const uint8_t **)s->V, pct_tr_out, PCT_LAMBDA,
                                PCT_NB, PCT_TR_COLS);
    prover_ct_sink ^= pct_tr_out[0];
}

static void
pct_tr_gf16_run(const void *state)
{
    const pct_tr_state_t *s = (const pct_tr_state_t *)state;

    voleith_probe_transpose_gf16((const uint8_t **)s->V, pct_tr_out, PCT_LAMBDA,
                                 PCT_NB, PCT_TR_COLS);
    prover_ct_sink ^= pct_tr_out[0];
}

/* ----- multiply by alpha (sum of lambda VOLE columns) ------------------ */

typedef struct {
    uint8_t V_T[PCT_LAMBDA * PCT_NB];
} pct_sp_state_t;

static void
pct_sp_setup(int cls, void *state)
{
    pct_sp_state_t *s = (pct_sp_state_t *)state;

    pct_fill(s->V_T, sizeof(s->V_T), cls);
}

static void
pct_sp_bit_run(const void *state)
{
    const pct_sp_state_t *s = (const pct_sp_state_t *)state;
    uint8_t out[PCT_NB], tmp[PCT_NB];

    voleith_probe_sum_poly_cols_bit(out, tmp, s->V_T, PCT_LAMBDA, PCT_NB, 0,
                                    PCT_LAMBDA);
    prover_ct_sink ^= out[0];
}

static void
pct_sp_gf8_run(const void *state)
{
    const pct_sp_state_t *s = (const pct_sp_state_t *)state;
    uint8_t out[PCT_NB], tmp[PCT_NB];

    voleith_probe_sum_poly_cols_gf8(out, tmp, s->V_T, PCT_LAMBDA, PCT_NB, 0,
                                    PCT_LAMBDA);
    prover_ct_sink ^= out[0];
}

static void
pct_sp_gf16_run(const void *state)
{
    const pct_sp_state_t *s = (const pct_sp_state_t *)state;
    uint8_t out[PCT_NB], tmp[PCT_NB];

    voleith_probe_sum_poly_cols_gf16(out, tmp, s->V_T, PCT_LAMBDA, PCT_NB, 0,
                                     PCT_LAMBDA);
    prover_ct_sink ^= out[0];
}

/* ----- syndrome factor setup (GF(2)) ----------------------------------- */

#define PCT_FB_W 16u

typedef struct {
    voleith_wire_id idx[PCT_FB_W];
    uint8_t tags[PCT_FB_W * PCT_NB];
    uint8_t bits[(PCT_FB_W + 7u) / 8u];
    uint8_t one[PCT_NB];
} pct_fb_state_t;

static uint8_t pct_fb_out[PCT_FB_W * 2u * 2u * 32u];

static void
pct_fb_setup(int cls, void *state)
{
    pct_fb_state_t *s = (pct_fb_state_t *)state;

    for (unsigned int b = 0; b < PCT_FB_W; b++)
        s->idx[b] = (voleith_wire_id)b;
    for (size_t i = 0; i < sizeof(s->tags); i++)
        s->tags[i] = (uint8_t)(i * 37u + 11u);
    pct_fill(s->bits, sizeof(s->bits), cls);
    memset(s->one, 0, sizeof(s->one));
    s->one[0] = 1;
}

static void
pct_fb_run(const void *state)
{
    const pct_fb_state_t *s = (const pct_fb_state_t *)state;

    voleith_probe_syn_setup_facbuf_bit(pct_fb_out, s->idx, 0, PCT_FB_W, s->tags,
                                       s->bits, s->one, PCT_NB);
    prover_ct_sink ^= pct_fb_out[32];
}

/* ----- evaluator wire write (GF(2)) ------------------------------------ */

#define PCT_EV_WITNESS 256u
#define PCT_EV_GATES 4096u

typedef struct {
    uint8_t witness[PCT_EV_WITNESS / 8u];
} pct_ev_state_t;

static voleith_circuit_t *pct_ev_circuit;
static uint8_t *pct_ev_wires;

/* XOR and AND gates over the witness bits, with no constraint: every witness
 * satisfies the circuit, and the evaluator writes one bit for each wire. */
static void
pct_ev_build(void)
{
    voleith_wire_id w[PCT_EV_WITNESS], g;

    pct_ev_circuit = voleith_circuit_new();
    if (pct_ev_circuit == NULL)
        abort();
    for (unsigned int i = 0; i < PCT_EV_WITNESS; i++)
        w[i] = voleith_circuit_add_witness(pct_ev_circuit);
    g = w[0];
    for (unsigned int i = 0; i < PCT_EV_GATES; i++) {
        if (i % 4u == 3u)
            g = voleith_circuit_add_and(pct_ev_circuit, g,
                                        w[i % PCT_EV_WITNESS]);
        else
            g = voleith_circuit_add_xor(pct_ev_circuit, g,
                                        w[i % PCT_EV_WITNESS]);
    }
    pct_ev_wires =
        calloc((voleith_circuit_wire_count(pct_ev_circuit) + 7u) / 8u, 1);
    if (!voleith_circuit_ok(pct_ev_circuit) || pct_ev_wires == NULL)
        abort();
}

static void
pct_ev_setup(int cls, void *state)
{
    pct_ev_state_t *s = (pct_ev_state_t *)state;

    if (pct_ev_circuit == NULL)
        pct_ev_build();
    pct_fill(s->witness, sizeof(s->witness), cls);
}

static void
pct_ev_run(const void *state)
{
    const pct_ev_state_t *s = (const pct_ev_state_t *)state;
    int ok;

    ok = voleith_circuit_eval(pct_ev_circuit, s->witness, NULL, pct_ev_wires);
    prover_ct_sink ^= (uint8_t)ok ^ pct_ev_wires[0];
}

/* ----- evaluator less-than (three fields) ------------------------------ */

#define PCT_LT_WIDTH 16u
#define PCT_LT_COUNT 32u
#define PCT_LT_WIRES (PCT_LT_COUNT * 2u * PCT_LT_WIDTH)

/*
 * Entry e uses wires [e * 2 * WIDTH, (e + 1) * 2 * WIDTH): a first, then b,
 * each most significant bit first.  a = 0 in both classes; b has its most
 * significant bit set in class 0 and its least significant bit in class 1.
 */
static size_t
pct_lt_b_wire(int cls, unsigned int e)
{
    return (size_t)e * 2u * PCT_LT_WIDTH + PCT_LT_WIDTH +
           (cls ? PCT_LT_WIDTH - 1u : 0u);
}

typedef struct {
    uint8_t witness[PCT_LT_WIRES / 8u];
} pct_lt_bit_state_t;

typedef struct {
    uint8_t witness[PCT_LT_WIRES];
} pct_lt_gf8_state_t;

typedef struct {
    voleith_gf16_t witness[PCT_LT_WIRES];
} pct_lt_gf16_state_t;

static voleith_circuit_t *pct_lt_bit_circuit;
static voleith_gf8_circuit_t *pct_lt_gf8_circuit;
static voleith_gf16_circuit_t *pct_lt_gf16_circuit;
static uint8_t *pct_lt_bit_wires;
static uint8_t *pct_lt_gf8_wires;
static voleith_gf16_t *pct_lt_gf16_wires;

static void
pct_lt_bit_setup(int cls, void *state)
{
    pct_lt_bit_state_t *s = (pct_lt_bit_state_t *)state;

    if (pct_lt_bit_circuit == NULL) {
        voleith_wire_id w[2u * PCT_LT_WIDTH];

        pct_lt_bit_circuit = voleith_circuit_new();
        if (pct_lt_bit_circuit == NULL)
            abort();
        for (unsigned int e = 0; e < PCT_LT_COUNT; e++) {
            for (unsigned int i = 0; i < 2u * PCT_LT_WIDTH; i++)
                w[i] = voleith_circuit_add_witness(pct_lt_bit_circuit);
            voleith_assert_lt_highdeg_bit(pct_lt_bit_circuit, w,
                                          w + PCT_LT_WIDTH, PCT_LT_WIDTH);
        }
        pct_lt_bit_wires = calloc(
            (voleith_circuit_wire_count(pct_lt_bit_circuit) + 7u) / 8u, 1);
        if (!voleith_circuit_ok(pct_lt_bit_circuit) || pct_lt_bit_wires == NULL)
            abort();
    }
    memset(s->witness, 0, sizeof(s->witness));
    for (unsigned int e = 0; e < PCT_LT_COUNT; e++) {
        size_t pos = pct_lt_b_wire(cls, e);

        s->witness[pos / 8u] |= (uint8_t)(1u << (pos % 8u));
    }
}

static void
pct_lt_bit_run(const void *state)
{
    const pct_lt_bit_state_t *s = (const pct_lt_bit_state_t *)state;
    int ok;

    ok = voleith_circuit_eval(pct_lt_bit_circuit, s->witness, NULL,
                              pct_lt_bit_wires);
    prover_ct_sink ^= (uint8_t)ok;
}

static void
pct_lt_gf8_setup(int cls, void *state)
{
    pct_lt_gf8_state_t *s = (pct_lt_gf8_state_t *)state;

    if (pct_lt_gf8_circuit == NULL) {
        voleith_gf8_wire_id w[2u * PCT_LT_WIDTH];

        pct_lt_gf8_circuit = voleith_gf8_circuit_new();
        if (pct_lt_gf8_circuit == NULL)
            abort();
        for (unsigned int e = 0; e < PCT_LT_COUNT; e++) {
            for (unsigned int i = 0; i < 2u * PCT_LT_WIDTH; i++)
                w[i] = voleith_gf8_add_witness(pct_lt_gf8_circuit);
            voleith_gf8_assert_lt(pct_lt_gf8_circuit, w, w + PCT_LT_WIDTH,
                                  PCT_LT_WIDTH);
        }
        pct_lt_gf8_wires =
            calloc(voleith_gf8_circuit_wire_count(pct_lt_gf8_circuit), 1);
        if (!voleith_gf8_circuit_ok(pct_lt_gf8_circuit) ||
            pct_lt_gf8_wires == NULL)
            abort();
    }
    memset(s->witness, 0, sizeof(s->witness));
    for (unsigned int e = 0; e < PCT_LT_COUNT; e++)
        s->witness[pct_lt_b_wire(cls, e)] = 1;
}

static void
pct_lt_gf8_run(const void *state)
{
    const pct_lt_gf8_state_t *s = (const pct_lt_gf8_state_t *)state;
    int ok;

    ok = voleith_gf8_circuit_eval(pct_lt_gf8_circuit, s->witness, NULL,
                                  pct_lt_gf8_wires);
    prover_ct_sink ^= (uint8_t)ok;
}

static void
pct_lt_gf16_setup(int cls, void *state)
{
    pct_lt_gf16_state_t *s = (pct_lt_gf16_state_t *)state;

    if (pct_lt_gf16_circuit == NULL) {
        voleith_gf16_wire_id w[2u * PCT_LT_WIDTH];

        pct_lt_gf16_circuit = voleith_gf16_circuit_new();
        if (pct_lt_gf16_circuit == NULL)
            abort();
        for (unsigned int e = 0; e < PCT_LT_COUNT; e++) {
            for (unsigned int i = 0; i < 2u * PCT_LT_WIDTH; i++)
                w[i] = voleith_gf16_add_witness(pct_lt_gf16_circuit);
            voleith_gf16_assert_lt(pct_lt_gf16_circuit, w, w + PCT_LT_WIDTH,
                                   PCT_LT_WIDTH);
        }
        pct_lt_gf16_wires =
            calloc(voleith_gf16_circuit_wire_count(pct_lt_gf16_circuit),
                   sizeof(voleith_gf16_t));
        if (!voleith_gf16_circuit_ok(pct_lt_gf16_circuit) ||
            pct_lt_gf16_wires == NULL)
            abort();
    }
    memset(s->witness, 0, sizeof(s->witness));
    for (unsigned int e = 0; e < PCT_LT_COUNT; e++)
        s->witness[pct_lt_b_wire(cls, e)] = 1;
}

static void
pct_lt_gf16_run(const void *state)
{
    const pct_lt_gf16_state_t *s = (const pct_lt_gf16_state_t *)state;
    int ok;

    ok = voleith_gf16_circuit_eval(pct_lt_gf16_circuit, s->witness, NULL,
                                   pct_lt_gf16_wires);
    prover_ct_sink ^= (uint8_t)ok;
}

/* ----- registry -------------------------------------------------------- */

#define PCT_TARGET(sym, label, setup, runfn, type, reps)                       \
    const dudect_target_t sym = {                                              \
        .name = label,                                                         \
        .setup_class = setup,                                                  \
        .run = runfn,                                                          \
        .state_size = sizeof(type),                                            \
        .reps_per_trial = reps,                                                \
    }

PCT_TARGET(target_voleith_prover_transpose_bit, "voleith_prover_transpose_bit",
           pct_tr_setup, pct_tr_bit_run, pct_tr_state_t, 1);
PCT_TARGET(target_voleith_prover_transpose_gf8, "voleith_prover_transpose_gf8",
           pct_tr_setup, pct_tr_gf8_run, pct_tr_state_t, 1);
PCT_TARGET(target_voleith_prover_transpose_gf16,
           "voleith_prover_transpose_gf16", pct_tr_setup, pct_tr_gf16_run,
           pct_tr_state_t, 1);
PCT_TARGET(target_voleith_prover_mul_alpha_bit, "voleith_prover_mul_alpha_bit",
           pct_sp_setup, pct_sp_bit_run, pct_sp_state_t, 8);
PCT_TARGET(target_voleith_prover_mul_alpha_gf8, "voleith_prover_mul_alpha_gf8",
           pct_sp_setup, pct_sp_gf8_run, pct_sp_state_t, 8);
PCT_TARGET(target_voleith_prover_mul_alpha_gf16,
           "voleith_prover_mul_alpha_gf16", pct_sp_setup, pct_sp_gf16_run,
           pct_sp_state_t, 8);
PCT_TARGET(target_voleith_prover_syndrome_factors_bit,
           "voleith_prover_syndrome_factors_bit", pct_fb_setup, pct_fb_run,
           pct_fb_state_t, 32);
PCT_TARGET(target_voleith_circuit_eval_wires, "voleith_circuit_eval_wires",
           pct_ev_setup, pct_ev_run, pct_ev_state_t, 1);
PCT_TARGET(target_voleith_circuit_eval_lt, "voleith_circuit_eval_lt",
           pct_lt_bit_setup, pct_lt_bit_run, pct_lt_bit_state_t, 4);
PCT_TARGET(target_voleith_gf8_circuit_eval_lt, "voleith_gf8_circuit_eval_lt",
           pct_lt_gf8_setup, pct_lt_gf8_run, pct_lt_gf8_state_t, 4);
PCT_TARGET(target_voleith_gf16_circuit_eval_lt, "voleith_gf16_circuit_eval_lt",
           pct_lt_gf16_setup, pct_lt_gf16_run, pct_lt_gf16_state_t, 4);
