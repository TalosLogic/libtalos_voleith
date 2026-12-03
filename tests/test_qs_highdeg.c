/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_qs_highdeg.c - Delta-coefficient polynomial arithmetic.
 *
 * Validates the core identity the high-degree QuickSilver framework rests on,
 * without touching the proof path: for committed wires with lines
 * L_i(X) = V_i + w_i*X and verifier values q_i = L_i(Delta), the product
 * polynomial P(X) = prod_i L_i(X) satisfies
 *   - P(Delta) == prod_i q_i            (eval == field product of VOLE values)
 *   - coeff of X^n in P == embed(AND_i w_i)   (top coeff == the constraint value)
 * and poly add is linear under evaluation.  This is exactly the correspondence a
 * degree-d constraint sink uses (prover accumulates P's coefficients, verifier
 * evaluates on the q_i).
 */

#include "qs_highdeg.h"
#include <stdio.h>
#include <string.h>

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: %s\n", name);
}

/* Deterministic xorshift64 byte stream for reproducible test data. */
static uint64_t rng_state = 0x243F6A8885A308D3ULL;

static uint64_t
rng_next(void)
{
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static void
rng_bytes(uint8_t *out, unsigned int n)
{
    for (unsigned int i = 0; i < n; i++)
        out[i] = (uint8_t)(rng_next() & 0xffu);
}

/* Run the product identity for n wires at a given lambda. */
static void
test_product_identity(unsigned int lambda, unsigned int n)
{
    unsigned int nb = lambda / 8u;
    uint8_t V[32][VOLEITH_QS_NB_MAX];
    unsigned int w[32];
    uint8_t delta[VOLEITH_QS_NB_MAX];
    uint8_t q[32][VOLEITH_QS_NB_MAX];
    char nm[96];

    rng_bytes(delta, nb);
    for (unsigned int i = 0; i < n; i++) {
        rng_bytes(V[i], nb);
        w[i] = (unsigned int)(rng_next() & 1u);
        /* q_i = V_i + w_i*Delta, computed directly as the reference. */
        for (unsigned int k = 0; k < nb; k++)
            q[i][k] = V[i][k] ^ (w[i] ? delta[k] : 0u);
    }

    /* Cross-check: eval of the degree-1 line at Delta equals q_i. */
    int line_ok = 1;
    for (unsigned int i = 0; i < n; i++) {
        uint8_t line[2][32], e[VOLEITH_QS_NB_MAX];
        voleith_qs_poly_line(line, V[i], w[i], lambda);
        voleith_qs_poly_eval(e, line, 1, delta, lambda);
        if (memcmp(e, q[i], nb) != 0)
            line_ok = 0;
    }
    snprintf(nm, sizeof(nm), "lambda=%u n=%u: line eval at Delta == q_i",
             lambda, n);
    check(nm, line_ok);

    /* P(X) = prod_i L_i(X), built by repeated convolution. */
    uint8_t acc[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t tmp[VOLEITH_QS_COEFFS_MAX][32];
    unsigned int accdeg;

    voleith_qs_poly_line(acc, V[0], w[0], lambda);
    accdeg = 1;
    for (unsigned int i = 1; i < n; i++) {
        uint8_t line[2][32];
        voleith_qs_poly_line(line, V[i], w[i], lambda);
        voleith_qs_poly_mul(tmp, acc, accdeg, line, 1, lambda);
        accdeg += 1;
        for (unsigned int k = 0; k <= accdeg; k++)
            memcpy(acc[k], tmp[k], nb);
    }

    /* Identity 1: P(Delta) == prod_i q_i. */
    uint8_t pe[VOLEITH_QS_NB_MAX];
    voleith_qs_poly_eval(pe, acc, accdeg, delta, lambda);
    uint8_t prod[VOLEITH_QS_NB_MAX];
    memcpy(prod, q[0], nb);
    for (unsigned int i = 1; i < n; i++) {
        uint8_t t[VOLEITH_QS_NB_MAX];
        voleith_qs_gf_mul(t, prod, q[i], lambda);
        memcpy(prod, t, nb);
    }
    snprintf(nm, sizeof(nm), "lambda=%u n=%u: P(Delta) == prod q_i", lambda, n);
    check(nm, memcmp(pe, prod, nb) == 0);

    /* Identity 2: top coeff == embed(AND_i w_i). */
    unsigned int and_bits = 1u;
    for (unsigned int i = 0; i < n; i++)
        and_bits &= w[i];
    uint8_t top_expect[VOLEITH_QS_NB_MAX];
    memset(top_expect, 0, nb);
    top_expect[0] = (uint8_t)and_bits;
    snprintf(nm, sizeof(nm), "lambda=%u n=%u: top coeff == embed(AND w_i)",
             lambda, n);
    check(nm, memcmp(acc[accdeg], top_expect, nb) == 0);
}

/* poly add is linear under evaluation: eval(a+b) == eval(a) ^ eval(b). */
static void
test_add_linearity(unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    unsigned int deg = 5;
    uint8_t a[VOLEITH_QS_COEFFS_MAX][32], b[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t s[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t point[VOLEITH_QS_NB_MAX];
    uint8_t ea[VOLEITH_QS_NB_MAX], eb[VOLEITH_QS_NB_MAX], es[VOLEITH_QS_NB_MAX];
    char nm[96];

    rng_bytes(point, nb);
    for (unsigned int k = 0; k <= deg; k++) {
        rng_bytes(a[k], nb);
        rng_bytes(b[k], nb);
    }
    voleith_qs_poly_add(s, a, b, deg, lambda);
    voleith_qs_poly_eval(ea, a, deg, point, lambda);
    voleith_qs_poly_eval(eb, b, deg, point, lambda);
    voleith_qs_poly_eval(es, s, deg, point, lambda);
    for (unsigned int k = 0; k < nb; k++)
        ea[k] ^= eb[k];
    snprintf(nm, sizeof(nm), "lambda=%u: eval(a+b) == eval(a) ^ eval(b)",
             lambda);
    check(nm, memcmp(es, ea, nb) == 0);
}

int
main(void)
{
    printf("test_qs_highdeg: Delta-coefficient polynomial arithmetic\n");

    const unsigned int lambdas[3] = {128, 192, 256};
    for (unsigned int li = 0; li < 3; li++) {
        for (unsigned int n = 2; n <= 16; n++)
            test_product_identity(lambdas[li], n);
        test_add_linearity(lambdas[li]);
    }

    printf("  %d / %d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
