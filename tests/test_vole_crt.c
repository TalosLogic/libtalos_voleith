/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_vole_crt.c - FAEST v3 CRT VOLE primitives.
 *
 * This block: structural checks on H5 (the free-XOR gate-label hash).  No
 * faest-ref KAT here (byte-exact commit parity is a later item); this pins
 * the construction's shape: determinism, output length / high-bit clearing,
 * and sensitivity to each input, at both SHAKE widths.
 */

#include "vole_crt.h"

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

static void
run(unsigned int lambda)
{
    char nm[64];
    uint8_t iv[16];
    uint8_t label[32];             /* holds lambda/8 bytes, lambda <= 256 */
    unsigned int nmask = 20;       /* not a multiple of 8 */
    size_t nb = (nmask + 7u) / 8u; /* 3 bytes */
    uint8_t a[8], b[8], c[8];
    unsigned int i;

    for (i = 0; i < 16u; i++)
        iv[i] = (uint8_t)(i + 1u);
    for (i = 0; i < lambda / 8u; i++)
        label[i] = (uint8_t)(0xA0u ^ i);

    /* Determinism. */
    voleith_crt_h5(lambda, iv, 7u, label, nmask, a);
    voleith_crt_h5(lambda, iv, 7u, label, nmask, b);
    snprintf(nm, sizeof(nm), "lambda=%u determinism", lambda);
    check(nm, memcmp(a, b, nb) == 0);

    /* High bits past nmask cleared in the final byte. */
    snprintf(nm, sizeof(nm), "lambda=%u high bits cleared", lambda);
    check(nm, (a[nb - 1u] & (uint8_t) ~((1u << (nmask % 8u)) - 1u)) == 0u);

    /* Sensitivity to the gate index e. */
    voleith_crt_h5(lambda, iv, 8u, label, nmask, c);
    snprintf(nm, sizeof(nm), "lambda=%u e-sensitive", lambda);
    check(nm, memcmp(a, c, nb) != 0);

    /* Sensitivity to the label L. */
    label[0] ^= 0x01u;
    voleith_crt_h5(lambda, iv, 7u, label, nmask, c);
    snprintf(nm, sizeof(nm), "lambda=%u L-sensitive", lambda);
    check(nm, memcmp(a, c, nb) != 0);
    label[0] ^= 0x01u;

    /* Sensitivity to iv. */
    iv[0] ^= 0x01u;
    voleith_crt_h5(lambda, iv, 7u, label, nmask, c);
    snprintf(nm, sizeof(nm), "lambda=%u iv-sensitive", lambda);
    check(nm, memcmp(a, c, nb) != 0);
}

int
main(void)
{
    run(128);
    run(192);
    run(256);
    printf("test_vole_crt: %d/%d checks passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
