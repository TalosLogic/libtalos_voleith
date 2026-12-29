/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_crt_bilinear.c - direct known-answer test for the bilinear
 * product algorithms (block-1 T1.2, product-engine core).
 *
 * For each supported width it builds the full and short products
 * (crt/crt_bilinear.c) and checks two things:
 *
 *   1. the gate count equals mu(n) / mu_sh(n) of Appendix B.3, confirming
 *      the construction search found the optimal decomposition;
 *   2. the bilinear identity holds on EVERY pair of width-n inputs:
 *      out = O . ((L . a) AND (R . b)) equals the true convolution (full)
 *      or its low n coefficients (short).
 *
 * The exhaustive identity check (at most 64 x 64 input pairs) is the real
 * correctness gate for the derive-the-output solver and every
 * construction feeding it.
 */

#include "crt_bilinear.h"

#include <stdint.h>
#include <stdio.h>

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

/* Spec Appendix B.3, n = 1..6. */
static const unsigned int mu[7] = {0, 1, 3, 6, 9, 13, 18};
static const unsigned int mu_sh[7] = {0, 1, 3, 5, 8, 11, 15};

/* Evaluate the algorithm on inputs a, b (coefficient bitmasks). */
static uint32_t
eval(const vcrt_bilin_t *alg, uint32_t a, uint32_t b)
{
    uint64_t gates = 0;
    uint32_t out = 0;

    for (unsigned int e = 0; e < alg->ngate; e++) {
        unsigned int la = (unsigned int)__builtin_parity(alg->L[e] & a);
        unsigned int rb = (unsigned int)__builtin_parity(alg->R[e] & b);

        if (la & rb)
            gates |= (uint64_t)1 << e;
    }
    for (unsigned int k = 0; k < alg->nout; k++)
        if (__builtin_parityll(alg->O[k] & gates))
            out |= (uint32_t)1 << k;
    return out;
}

/* True convolution of two width-n inputs (bits 0 .. 2n-2). */
static uint32_t
conv_full(uint32_t a, uint32_t b, unsigned int n)
{
    uint32_t c = 0;

    for (unsigned int i = 0; i < n; i++)
        if ((a >> i) & 1)
            for (unsigned int j = 0; j < n; j++)
                if ((b >> j) & 1)
                    c ^= (uint32_t)1 << (i + j);
    return c;
}

static int
identity_holds(const vcrt_bilin_t *alg, unsigned int n, uint32_t out_mask)
{
    uint32_t lim = (uint32_t)1 << n;

    for (uint32_t a = 0; a < lim; a++)
        for (uint32_t b = 0; b < lim; b++)
            if ((eval(alg, a, b) ^ conv_full(a, b, n)) & out_mask)
                return 0;
    return 1;
}

/* Reference field multiplication a*b mod q over F2 (small degree). */
static uint32_t
fieldmul(uint32_t a, uint32_t b, uint32_t q)
{
    int dq = 31 - __builtin_clz(q);
    uint32_t p = 0;

    while (b != 0) {
        if (b & 1)
            p ^= a;
        b >>= 1;
        a <<= 1;
    }
    while (p != 0) {
        int dp = 31 - __builtin_clz(p);

        if (dp < dq)
            break;
        p ^= q << (dp - dq);
    }
    return p;
}

/* The F4-tower residue must equal a*b mod q on every input pair. */
static int
residue_holds(const vcrt_bilin_t *alg, uint32_t q, unsigned int d)
{
    uint32_t lim = (uint32_t)1 << d;
    uint32_t mask = ((uint32_t)1 << d) - 1;

    for (uint32_t a = 0; a < lim; a++)
        for (uint32_t b = 0; b < lim; b++)
            if ((eval(alg, a, b) ^ fieldmul(a, b, q)) & mask)
                return 0;
    return 1;
}

int
main(void)
{
    /* Monic irreducibles of degree 6 (x^6+x+1, x^6+x^5+1) and 8 (the AES
     * polynomial x^8+x^4+x^3+x+1, and x^8+x^4+x^3+x^2+1). */
    static const uint32_t q6[2] = {0x43, 0x61};
    static const uint32_t q8[2] = {0x11b, 0x11d};
    char name[80];

    for (unsigned int n = 1; n <= 6; n++) {
        vcrt_bilin_t alg;

        snprintf(name, sizeof(name), "full n=%u builds", n);
        if (voleith_vcrt_bilin_full(n, &alg) != 0) {
            check(name, 0);
        } else {
            check(name, 1);
            snprintf(name, sizeof(name), "full n=%u gates == mu(%u)=%u", n, n,
                     mu[n]);
            if (alg.ngate != mu[n])
                printf("    got %u gates\n", alg.ngate);
            check(name, alg.ngate == mu[n] && alg.nout == 2 * n - 1);
            snprintf(name, sizeof(name), "full n=%u bilinear identity", n);
            check(name,
                  identity_holds(&alg, n, ((uint32_t)1 << (2 * n - 1)) - 1));
        }

        snprintf(name, sizeof(name), "short n=%u builds", n);
        if (voleith_vcrt_bilin_short(n, &alg) != 0) {
            check(name, 0);
        } else {
            check(name, 1);
            snprintf(name, sizeof(name), "short n=%u gates == mu_sh(%u)=%u", n,
                     n, mu_sh[n]);
            if (alg.ngate != mu_sh[n])
                printf("    got %u gates\n", alg.ngate);
            check(name, alg.ngate == mu_sh[n] && alg.nout == n);
            snprintf(name, sizeof(name), "short n=%u bilinear identity", n);
            check(name, identity_holds(&alg, n, ((uint32_t)1 << n) - 1));
        }
    }

    /* The CRT-over-small-places degrees. */
    for (unsigned int i = 0; i < 2; i++) {
        unsigned int n = (i == 0) ? 7 : 9;
        unsigned int want = (i == 0) ? 22 : 30;
        vcrt_bilin_t alg;

        snprintf(name, sizeof(name), "full n=%u builds", n);
        if (voleith_vcrt_bilin_full(n, &alg) != 0) {
            check(name, 0);
            continue;
        }
        check(name, 1);
        snprintf(name, sizeof(name), "full n=%u gates == mu(%u)=%u", n, n,
                 want);
        if (alg.ngate != want)
            printf("    got %u gates\n", alg.ngate);
        check(name, alg.ngate == want && alg.nout == 2 * n - 1);
        snprintf(name, sizeof(name), "full n=%u bilinear identity", n);
        check(name, identity_holds(&alg, n, ((uint32_t)1 << (2 * n - 1)) - 1));
    }

    for (unsigned int t = 0; t < 2; t++) {
        vcrt_bilin_t alg;

        snprintf(name, sizeof(name), "f4 deg6 q=0x%x builds", q6[t]);
        if (voleith_vcrt_bilin_residue_f4(q6[t], 6, &alg) != 0) {
            check(name, 0);
        } else {
            check(name, 1);
            snprintf(name, sizeof(name), "f4 deg6 q=0x%x gates == 15", q6[t]);
            if (alg.ngate != 15)
                printf("    got %u gates\n", alg.ngate);
            check(name, alg.ngate == 15 && alg.nout == 6);
            snprintf(name, sizeof(name), "f4 deg6 q=0x%x residue identity",
                     q6[t]);
            check(name, residue_holds(&alg, q6[t], 6));
        }

        snprintf(name, sizeof(name), "f4 deg8 q=0x%x builds", q8[t]);
        if (voleith_vcrt_bilin_residue_f4(q8[t], 8, &alg) != 0) {
            check(name, 0);
        } else {
            check(name, 1);
            snprintf(name, sizeof(name), "f4 deg8 q=0x%x gates == 24", q8[t]);
            if (alg.ngate != 24)
                printf("    got %u gates\n", alg.ngate);
            check(name, alg.ngate == 24 && alg.nout == 8);
            snprintf(name, sizeof(name), "f4 deg8 q=0x%x residue identity",
                     q8[t]);
            check(name, residue_holds(&alg, q8[t], 8));
        }
    }

    printf("test_crt_bilinear: %d/%d checks passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
