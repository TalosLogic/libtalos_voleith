/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_seed_floor.c - the one-shot seed floor is on the witness, not on the
 * committed length.
 *
 * One-shot proving with a NULL seed is deterministic in (witness, instance,
 * fs_seed), so anyone who can guess the witness can recompute the proof and
 * confirm the guess.  The provers therefore refuse a witness of fewer than
 * lambda bits without a seed (S7 / SEC-5).  The length that matters is the
 * declared witness: the output of an AND or multiplication gate is committed
 * too, but it is a function of the witness.  A floor on the committed length
 * let a 32-bit witness through once the circuit had enough gates.
 *
 * For each of the three fields, on a v2 and a v3 set at lambda 128 and 256,
 * with a circuit of W witness bits and enough gates to commit more than
 * 2 * lambda bits:
 *   - W = 32 and W = lambda - one element, NULL seed: refused;
 *   - the same with a seed: proves and verifies, and two seeds give two
 *     proofs;
 *   - W = lambda, NULL seed: proves and verifies, and a second call gives the
 *     same proof (the floor is "fewer than", and the proof is deterministic).
 * The gate-free circuit with W = 32 is refused as before.
 */

#include "circuit.h"
#include "field16.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "proof.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int pass_count = 0;
static int test_count = 0;

static void
check(const char *set, const char *field, unsigned int wbits, const char *what,
      int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: [%s %s, witness %u bits] %s\n", set, field, wbits,
               what);
}

static const uint8_t FS[] = "test_seed_floor fs_seed";
static const uint8_t SEED_A[32] = "seed A seed A seed A seed A see";
static const uint8_t SEED_B[32] = "seed B seed B seed B seed B see";

#define MAX_WIT_BITS 256u

/* What one (circuit, witness) pair must do.  The three callbacks hide the
 * field. */
typedef struct {
    int (*prove)(void *ctx, voleith_proof_t *out, const uint8_t *seed);
    int (*verify)(void *ctx, const voleith_proof_t *proof);
    void *ctx;
} stmt_t;

static int
same_proof(const voleith_proof_t *a, const voleith_proof_t *b)
{
    return a->len == b->len && a->len != 0 &&
           memcmp(a->data, b->data, a->len) == 0;
}

static void
run_stmt(const char *set, const char *field, unsigned int wbits,
         unsigned int lambda, int with_gates, const stmt_t *s)
{
    voleith_proof_t p1 = {NULL, 0}, p2 = {NULL, 0};
    int r1, r2;

    if (wbits < lambda) {
        r1 = s->prove(s->ctx, &p1, NULL);
        check(set, field, wbits,
              with_gates ? "NULL seed refused although the gates commit more "
                           "than lambda bits"
                         : "NULL seed refused (no gates)",
              r1 != 0);
        voleith_proof_free(&p1);
        memset(&p1, 0, sizeof(p1));

        r1 = s->prove(s->ctx, &p1, SEED_A);
        check(set, field, wbits, "proves with a seed", r1 == 0);
        if (r1 == 0)
            check(set, field, wbits, "seeded proof verifies",
                  s->verify(s->ctx, &p1) == 0);
        r2 = s->prove(s->ctx, &p2, SEED_B);
        check(set, field, wbits, "another seed gives another proof",
              r1 == 0 && r2 == 0 && !same_proof(&p1, &p2));
    } else {
        r1 = s->prove(s->ctx, &p1, NULL);
        check(set, field, wbits, "witness of lambda bits proves with NULL seed",
              r1 == 0);
        if (r1 == 0)
            check(set, field, wbits, "that proof verifies",
                  s->verify(s->ctx, &p1) == 0);
        r2 = s->prove(s->ctx, &p2, NULL);
        check(set, field, wbits, "a second call gives the same proof",
              r1 == 0 && r2 == 0 && same_proof(&p1, &p2));
    }
    voleith_proof_free(&p1);
    voleith_proof_free(&p2);
}

/* ---------------------------------------------------------------- GF(2) */

typedef struct {
    const voleith_params_t *params;
    voleith_circuit_t *c;
    uint8_t wit[MAX_WIT_BITS / 8u];
    uint8_t inst[1];
} bit_ctx_t;

static int
bit_prove(void *ctx, voleith_proof_t *out, const uint8_t *seed)
{
    bit_ctx_t *b = ctx;

    return voleith_prove(out, b->params, b->c, b->wit,
                         voleith_circuit_witness_byte_len(b->c), b->inst,
                         voleith_circuit_instance_byte_len(b->c), FS,
                         sizeof(FS), NULL, seed);
}

static int
bit_verify(void *ctx, const voleith_proof_t *proof)
{
    bit_ctx_t *b = ctx;

    return voleith_verify(proof, b->params, b->c, b->inst,
                          voleith_circuit_instance_byte_len(b->c), FS,
                          sizeof(FS), NULL);
}

static void
run_bit(const char *set, const voleith_params_t *params, unsigned int wbits,
        unsigned int n_and)
{
    bit_ctx_t b;
    voleith_wire_id x[MAX_WIT_BITS], a;
    uint8_t *vals;
    stmt_t s = {bit_prove, bit_verify, &b};

    memset(&b, 0, sizeof(b));
    b.params = params;
    b.c = voleith_circuit_new();
    if (b.c == NULL || wbits > MAX_WIT_BITS) {
        check(set, "GF(2)", wbits, "setup", 0);
        return;
    }
    for (unsigned int i = 0; i < wbits; i++)
        x[i] = voleith_circuit_add_witness(b.c);
    a = x[0];
    for (unsigned int i = 0; i < n_and; i++)
        a = voleith_circuit_add_and(
            b.c, a,
            voleith_circuit_add_xor(b.c, x[(i + 1u) % wbits],
                                    x[(i + 7u) % wbits]));
    voleith_circuit_assert_equal(b.c, a, voleith_circuit_add_instance(b.c));
    for (unsigned int i = 0; i < wbits / 8u; i++)
        b.wit[i] = (uint8_t)(0x35u + 29u * i);
    vals = calloc(voleith_circuit_wire_count(b.c) / 8u + 8u, 1);
    if (vals == NULL || !voleith_circuit_ok(b.c)) {
        check(set, "GF(2)", wbits, "setup", 0);
    } else {
        /* The instance bit is the value of the last wire for this witness. */
        (void)voleith_circuit_eval(b.c, b.wit, b.inst, vals);
        b.inst[0] = (uint8_t)((vals[a / 8u] >> (a % 8u)) & 1u);
        check(set, "GF(2)", wbits, "evaluator accepts the witness",
              voleith_circuit_eval(b.c, b.wit, b.inst, vals) == 1);
        run_stmt(set, "GF(2)", wbits, params->lambda, n_and != 0, &s);
    }
    free(vals);
    voleith_circuit_free(b.c);
}

/* -------------------------------------------------------------- GF(2^8) */

typedef struct {
    const voleith_params_t *params;
    voleith_gf8_circuit_t *c;
    uint8_t wit[MAX_WIT_BITS / 8u];
    uint8_t inst[1];
} gf8_ctx_t;

static int
gf8_prove(void *ctx, voleith_proof_t *out, const uint8_t *seed)
{
    gf8_ctx_t *g = ctx;

    return voleith_gf8_prove(out, g->params, g->c, g->wit,
                             voleith_gf8_circuit_witness_byte_len(g->c),
                             g->inst,
                             voleith_gf8_circuit_instance_byte_len(g->c), FS,
                             sizeof(FS), NULL, seed);
}

static int
gf8_verify(void *ctx, const voleith_proof_t *proof)
{
    gf8_ctx_t *g = ctx;

    return voleith_gf8_verify(proof, g->params, g->c, g->inst,
                              voleith_gf8_circuit_instance_byte_len(g->c), FS,
                              sizeof(FS), NULL);
}

static void
run_gf8(const char *set, const voleith_params_t *params, unsigned int wbits,
        unsigned int n_mul)
{
    gf8_ctx_t g;
    voleith_gf8_wire_id x[MAX_WIT_BITS / 8u], a;
    unsigned int n = wbits / 8u;
    uint8_t *vals;
    stmt_t s = {gf8_prove, gf8_verify, &g};

    memset(&g, 0, sizeof(g));
    g.params = params;
    g.c = voleith_gf8_circuit_new();
    if (g.c == NULL || wbits > MAX_WIT_BITS) {
        check(set, "GF(2^8)", wbits, "setup", 0);
        return;
    }
    for (unsigned int i = 0; i < n; i++)
        x[i] = voleith_gf8_add_witness(g.c);
    a = x[0];
    for (unsigned int i = 1; i < n; i++)
        a = voleith_gf8_add_xor(g.c, a, x[i]);
    for (unsigned int i = 0; i < n_mul; i++)
        a = voleith_gf8_add_mul(g.c, a, x[i % n]);
    voleith_gf8_assert_equal(g.c, a, voleith_gf8_add_instance(g.c));
    for (unsigned int i = 0; i < n; i++)
        g.wit[i] = (uint8_t)(0x35u + 29u * i);
    vals = malloc(voleith_gf8_circuit_wire_count(g.c));
    if (vals == NULL || !voleith_gf8_circuit_ok(g.c)) {
        check(set, "GF(2^8)", wbits, "setup", 0);
    } else {
        (void)voleith_gf8_circuit_eval(g.c, g.wit, g.inst, vals);
        g.inst[0] = vals[a];
        check(set, "GF(2^8)", wbits, "evaluator accepts the witness",
              voleith_gf8_circuit_eval(g.c, g.wit, g.inst, vals) == 1);
        run_stmt(set, "GF(2^8)", wbits, params->lambda, n_mul != 0, &s);
    }
    free(vals);
    voleith_gf8_circuit_free(g.c);
}

/* ------------------------------------------------------------- GF(2^16) */

typedef struct {
    const voleith_params_t *params;
    voleith_gf16_circuit_t *c;
    voleith_gf16_t wit[MAX_WIT_BITS / 16u];
    voleith_gf16_t inst[1];
} gf16_ctx_t;

static int
gf16_prove(void *ctx, voleith_proof_t *out, const uint8_t *seed)
{
    gf16_ctx_t *g = ctx;

    return voleith_gf16_prove(out, g->params, g->c, g->wit,
                              voleith_gf16_circuit_witness_len(g->c), g->inst,
                              voleith_gf16_circuit_instance_len(g->c), FS,
                              sizeof(FS), NULL, seed);
}

static int
gf16_verify(void *ctx, const voleith_proof_t *proof)
{
    gf16_ctx_t *g = ctx;

    return voleith_gf16_verify(proof, g->params, g->c, g->inst,
                               voleith_gf16_circuit_instance_len(g->c), FS,
                               sizeof(FS), NULL);
}

static void
run_gf16(const char *set, const voleith_params_t *params, unsigned int wbits,
         unsigned int n_mul)
{
    gf16_ctx_t g;
    voleith_gf16_wire_id x[MAX_WIT_BITS / 16u], a;
    unsigned int n = wbits / 16u;
    voleith_gf16_t cur;
    stmt_t s = {gf16_prove, gf16_verify, &g};

    memset(&g, 0, sizeof(g));
    g.params = params;
    g.c = voleith_gf16_circuit_new();
    if (g.c == NULL || wbits > MAX_WIT_BITS) {
        check(set, "GF(2^16)", wbits, "setup", 0);
        return;
    }
    for (unsigned int i = 0; i < n; i++) {
        x[i] = voleith_gf16_add_witness(g.c);
        g.wit[i] = (voleith_gf16_t)(0x1235u + 0x0b3du * i);
    }
    a = x[0];
    cur = g.wit[0];
    for (unsigned int i = 1; i < n; i++) {
        a = voleith_gf16_add_xor(g.c, a, x[i]);
        cur ^= g.wit[i];
    }
    for (unsigned int i = 0; i < n_mul; i++) {
        a = voleith_gf16_add_mul(g.c, a, x[i % n]);
        cur = voleith_gf16_mul(cur, g.wit[i % n]);
    }
    voleith_gf16_assert_equal(g.c, a, voleith_gf16_add_instance(g.c));
    g.inst[0] = cur;
    if (!voleith_gf16_circuit_ok(g.c))
        check(set, "GF(2^16)", wbits, "setup", 0);
    else
        run_stmt(set, "GF(2^16)", wbits, params->lambda, n_mul != 0, &s);
    voleith_gf16_circuit_free(g.c);
}

int
main(void)
{
    static const struct {
        const char *name;
        const voleith_params_t *params;
    } sets[] = {
        {"em_128f", &voleith_params_em_128f},
        {"em_128f_v3", &voleith_params_em_128f_v3},
        {"em_256f", &voleith_params_em_256f},
        {"em_256f_v3", &voleith_params_em_256f_v3},
    };

    printf("=== one-shot seed floor: witness bits, not committed bits ===\n");
    for (size_t i = 0; i < sizeof(sets) / sizeof(sets[0]); i++) {
        const voleith_params_t *p = sets[i].params;
        unsigned int lambda = p->lambda;
        /* Enough gates to commit more than 2 * lambda bits in every field. */
        unsigned int n_and = 2u * lambda, n_mul8 = lambda / 4u,
                     n_mul16 = lambda / 8u;

        run_bit(sets[i].name, p, 32u, 0u);
        run_bit(sets[i].name, p, 32u, n_and);
        run_bit(sets[i].name, p, lambda - 8u, n_and);
        run_bit(sets[i].name, p, lambda, n_and);

        run_gf8(sets[i].name, p, 32u, 0u);
        run_gf8(sets[i].name, p, 32u, n_mul8);
        run_gf8(sets[i].name, p, lambda - 8u, n_mul8);
        run_gf8(sets[i].name, p, lambda, n_mul8);

        run_gf16(sets[i].name, p, 32u, 0u);
        run_gf16(sets[i].name, p, 32u, n_mul16);
        run_gf16(sets[i].name, p, lambda - 16u, n_mul16);
        run_gf16(sets[i].name, p, lambda, n_mul16);
    }
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
