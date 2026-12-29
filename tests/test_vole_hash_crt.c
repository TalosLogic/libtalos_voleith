/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_vole_hash_crt.c - FAEST v3 four-output VOLEHash (spec Section 4.2.3).
 *
 * Checks the property the KOS consistency check depends on: VOLEHash is
 * F2^lambda-linear, so for VOLE-correlated inputs Qh = Vh + Delta*uh
 * (elementwise) the outputs satisfy e~Q = e~V + Delta*e~u.  That is exactly
 * what lets the verifier form D = e~Q + Delta*e~u = e~V for an honest prover.
 * Also checks determinism and input sensitivity, on synthetic field elements.
 *
 * Known answers (N7 / SEC-10): the hash is compared with the FAEST v3
 * reference test vectors at lambda 128, 192 and 256
 * (tests/vole_hash_crt_kat.inc).  These pin all of spec Fig 4.4, including
 * the parse of the key string sd = r0 | r1 | r2 | r3 | s0 | s1 | s2 | s3 | t:
 * with the r and s blocks in any other order the digests do not match.
 */

#include "gf2x.h"
#include "vole_hash.h"

#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "vole_hash_crt_kat.inc"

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

/* Deterministic byte source (not cryptographic; just reproducible inputs). */
static uint64_t rng_state = 0x123456789abcdef0ULL;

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

static void
run(unsigned int lambda)
{
    size_t nb = lambda / 8u;
    const size_t n0 = 20;
    char name[64];
    uint8_t sd[8u * 32u + 8u];
    uint8_t uh0[20 * 32], uh1[4 * 32], delta[32];
    uint8_t Vh0[20 * 32], Vh1[4 * 32];
    uint8_t Qh0[20 * 32], Qh1[4 * 32];
    uint8_t eu[4 * 32], eV[4 * 32], eQ[4 * 32], e2[4 * 32];
    uint8_t prod[32];
    size_t i;
    unsigned int j, k;
    int ok;

    fill(sd, 8u * nb + 8u);
    fill(uh0, n0 * nb);
    fill(uh1, 4u * nb);
    fill(Vh0, n0 * nb);
    fill(Vh1, 4u * nb);
    fill(delta, nb);

    /* Qh = Vh + Delta * uh, elementwise in F2^lambda. */
    for (i = 0; i < n0; i++) {
        field_mul(lambda, delta, uh0 + i * nb, prod);
        for (k = 0; k < nb; k++)
            Qh0[i * nb + k] = Vh0[i * nb + k] ^ prod[k];
    }
    for (j = 0; j < 4u; j++) {
        field_mul(lambda, delta, uh1 + (size_t)j * nb, prod);
        for (k = 0; k < nb; k++)
            Qh1[(size_t)j * nb + k] = Vh1[(size_t)j * nb + k] ^ prod[k];
    }

    voleith_vole_hash_crt(eu, sd, uh0, n0, uh1, lambda);
    voleith_vole_hash_crt(eV, sd, Vh0, n0, Vh1, lambda);
    voleith_vole_hash_crt(eQ, sd, Qh0, n0, Qh1, lambda);

    /* Determinism. */
    voleith_vole_hash_crt(e2, sd, uh0, n0, uh1, lambda);
    snprintf(name, sizeof(name), "lambda=%u determinism", lambda);
    check(name, memcmp(eu, e2, 4u * nb) == 0);

    /* e~Q = e~V + Delta * e~u. */
    ok = 1;
    for (j = 0; j < 4u && ok; j++) {
        field_mul(lambda, delta, eu + (size_t)j * nb, prod);
        for (k = 0; k < nb; k++)
            if ((eV[(size_t)j * nb + k] ^ prod[k]) != eQ[(size_t)j * nb + k])
                ok = 0;
    }
    snprintf(name, sizeof(name), "lambda=%u eQ = eV + Delta*eu", lambda);
    check(name, ok);

    /* Input sensitivity: flipping one x0 bit changes the output. */
    uh0[0] ^= 0x01u;
    voleith_vole_hash_crt(e2, sd, uh0, n0, uh1, lambda);
    snprintf(name, sizeof(name), "lambda=%u x0-sensitive", lambda);
    check(name, memcmp(eu, e2, 4u * nb) != 0);
    uh0[0] ^= 0x01u;

    /* Blinder x1 adds in directly: flipping x1 changes the output. */
    uh1[0] ^= 0x01u;
    voleith_vole_hash_crt(e2, sd, uh0, n0, uh1, lambda);
    snprintf(name, sizeof(name), "lambda=%u x1-sensitive", lambda);
    check(name, memcmp(eu, e2, 4u * nb) != 0);
    uh1[0] ^= 0x01u;
}

/* Known answers: the FAEST v3 reference vectors. */
static void
run_kat(void)
{
    const struct vole_hash_crt_kat *kat;
    uint8_t out[4 * 32];
    char name[64];
    size_t i, nb;

    for (i = 0; i < sizeof(vole_hash_crt_kats) / sizeof(vole_hash_crt_kats[0]);
         i++) {
        kat = &vole_hash_crt_kats[i];
        nb = kat->lambda / 8u;
        memset(out, 0, sizeof(out));
        voleith_vole_hash_crt(out, kat->sd, kat->x, VOLE_HASH_CRT_KAT_N0,
                              kat->x + (size_t)VOLE_HASH_CRT_KAT_N0 * nb,
                              kat->lambda);
        snprintf(name, sizeof(name), "lambda=%u FAEST v3 known answer",
                 kat->lambda);
        check(name, memcmp(out, kat->digest, 4u * nb) == 0);
    }
}

int
main(void)
{
    run(128);
    run(192);
    run(256);
    run_kat();
    printf("test_vole_hash_crt: %d/%d checks passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
