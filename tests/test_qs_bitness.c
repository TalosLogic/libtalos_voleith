/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_qs_bitness.c - FAEST v3 witness bit-ness constraint (spec Section 7.9,
 * Figs 7.18 / 7.19).
 *
 * The constraint is <w>*(1 - <w>) = 0, DegLifted to the proof degree d.  This
 * test validates the three soundness-relevant properties on synthetic field
 * elements (real OWFProve/OWFVerify wiring is the next, Section 3d, step):
 *   - prover/verifier consistency: rho_z(Delta) == gamma_z for a committed bit;
 *   - the value coefficient z[d] is 0 for a bit;
 *   - a non-bit commitment makes gamma_z differ from the honest (z[d]=0)
 *     evaluation by w*(1+w)*Delta^d != 0, so the verifier catches it.
 * Checked at lambda = 128, 192, 256 and proof degrees d = 2 and d = 7.
 */

#include "gf2x.h"
#include "qs_bitness.h"

#include <stdio.h>
#include <stdint.h>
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

static uint64_t rng_state = 0x0f1e2d3c4b5a6978ULL;

static void
fill(uint8_t *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        rng_state = rng_state * 6364136223846793005ULL + 1442695040888963407ULL;
        b[i] = (uint8_t)(rng_state >> 56);
    }
}

/* r = a * b mod P_lambda on lambda/8-byte little-endian field elements. */
static void
field_mul(unsigned int lambda, const uint8_t *a, const uint8_t *b, uint8_t *r)
{
    size_t lb = lambda / 8u;
    uint64_t red = (lambda == 256) ? 0x425u : 0x87u;
    gf2x_t ga, gb, gm, gr;
    unsigned int k;

    voleith_gf2x_load_bytes(&ga, a, lb);
    voleith_gf2x_load_bytes(&gb, b, lb);
    voleith_gf2x_zero(&gm);
    voleith_gf2x_setbit(&gm, lambda);
    for (k = 0; k < 12u; k++)
        if ((red >> k) & 1u)
            voleith_gf2x_setbit(&gm, k);
    voleith_gf2x_mulmod(&gr, &ga, &gb, &gm);
    voleith_gf2x_store_bytes(&gr, r, lb);
}

/* gamma_z = Horner_X(zc, Delta): evaluate the degree-d coefficient vector. */
static void
horner(unsigned int lambda, const uint8_t *zc, unsigned int d,
       const uint8_t *delta, uint8_t *out)
{
    size_t lb = lambda / 8u;
    uint8_t acc[32], tmp[32];
    unsigned int k, j;

    memset(acc, 0, lb);
    /* coefficient d is the top power; walk down to 0. */
    for (k = 0; k <= d; k++) {
        unsigned int idx = d - k;
        field_mul(lambda, acc, delta, tmp);
        for (j = 0; j < lb; j++)
            acc[j] = tmp[j] ^ zc[(size_t)idx * lb + j];
    }
    memcpy(out, acc, lb);
}

static void
run(unsigned int lambda, unsigned int d)
{
    size_t lb = lambda / 8u;
    char nm[80];
    uint8_t V[32], delta[32], gamma_w[32], gz[32], gz_horner[32];
    uint8_t zc[(VOLEITH_QS_D_MAX + 1u) * 32u];
    unsigned int w, j;

    fill(V, lb);
    fill(delta, lb);

    for (w = 0; w <= 1u; w++) {
        /* gamma_w = V + w*Delta (the verifier's commitment value for bit w). */
        for (j = 0; j < lb; j++)
            gamma_w[j] = V[j] ^ (uint8_t)(w ? delta[j] : 0u);

        voleith_qs_bitness_prove(zc, V, d, lambda);
        voleith_qs_bitness_verify(gz, gamma_w, delta, d, lambda);
        horner(lambda, zc, d, delta, gz_horner);

        snprintf(nm, sizeof(nm), "l=%u d=%u w=%u rho_z(D)==gamma_z", lambda, d,
                 w);
        check(nm, memcmp(gz, gz_horner, lb) == 0);

        snprintf(nm, sizeof(nm), "l=%u d=%u w=%u value z[d]==0", lambda, d, w);
        {
            uint8_t zero[32];
            memset(zero, 0, lb);
            check(nm, memcmp(zc + (size_t)d * lb, zero, lb) == 0);
        }
    }

    /* Non-bit: commit to a random field element wf, not in {0,1}.  The honest
     * (z[d]=0) evaluation must differ from the true gamma_z by wf*(1+wf)*D^d. */
    {
        uint8_t wf[32], onepw[32], val[32], gw[32], gz_fake[32];
        memset(wf, 0, lb);
        fill(wf, lb);
        wf[0] |= 0x02u; /* ensure wf != 0 and wf != 1 */

        /* gamma_w = V + wf*Delta */
        field_mul(lambda, wf, delta, gw);
        for (j = 0; j < lb; j++)
            gw[j] ^= V[j];

        /* true value coeff wf*(1+wf) */
        memcpy(onepw, wf, lb);
        onepw[0] ^= 0x01u; /* 1 + wf */
        field_mul(lambda, wf, onepw, val);

        voleith_qs_bitness_verify(gz, gw, delta, d, lambda);

        /* honest-looking zc with value forced to 0 */
        voleith_qs_bitness_prove(zc, V, d, lambda);
        horner(lambda, zc, d, delta, gz_fake);

        snprintf(nm, sizeof(nm), "l=%u d=%u non-bit value != 0", lambda, d);
        {
            uint8_t zero[32];
            memset(zero, 0, lb);
            check(nm, memcmp(val, zero, lb) != 0);
        }
        snprintf(nm, sizeof(nm), "l=%u d=%u non-bit caught", lambda, d);
        check(nm, memcmp(gz, gz_fake, lb) != 0);
    }
}

int
main(void)
{
    unsigned int lam[3] = {128, 192, 256};
    unsigned int di[2] = {2, 7};
    unsigned int a, b;

    for (a = 0; a < 3u; a++)
        for (b = 0; b < 2u; b++)
            run(lam[a], di[b]);

    printf("test_qs_bitness: %d/%d checks passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
