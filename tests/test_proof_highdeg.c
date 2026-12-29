/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_proof_highdeg.c - base GF(2) high-degree constraint sink round trip.
 *
 * Exercises the high-degree plumbing (circuit_highdeg.h + prover.c Step 5b +
 * verifier.c Step 3b) end to end on the FAEST v3 CRT path, using the scaffold
 * relation VOLEITH_HIGHDEG_TEST_MONOMIAL (product of n committed bits == 0) at
 * degrees n = 2..16.  The VOLE is synthesized directly as in test_qs_crt.c.
 * A satisfying witness (at least one zero bit) recovers the same a_0 on both
 * sides; tampering a sent coefficient must break it.
 */

#include "circuit.h"
#include "circuit_highdeg.h"
#include "qs_degree.h" /* VOLEITH_QS_COEFFS_MAX */
#include "prover.h"
#include "verifier.h"
#include "gf2x.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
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

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;

static void
fill(uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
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

    voleith_gf2x_load_bytes(&ga, a, lb);
    voleith_gf2x_load_bytes(&gb, b, lb);
    voleith_gf2x_zero(&gm);
    voleith_gf2x_setbit(&gm, lambda);
    for (unsigned int k = 0; k < 12u; k++)
        if ((red >> k) & 1u)
            voleith_gf2x_setbit(&gm, k);
    voleith_gf2x_mulmod(&gr, &ga, &gb, &gm);
    voleith_gf2x_store_bytes(&gr, r, lb);
}

static void
set_bit(uint8_t *b, size_t i, unsigned int v)
{
    if (v)
        b[i >> 3] |= (uint8_t)(1u << (i & 7u));
    else
        b[i >> 3] &= (uint8_t) ~(1u << (i & 7u));
}

/* One round trip: a degree-n monomial constraint over n committed bits. */
static void
run(unsigned int lambda, unsigned int n)
{
    unsigned int nb = lambda / 8u;
    char name[80];

    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id ws[16];
    for (unsigned int i = 0; i < n; i++)
        ws[i] = voleith_circuit_add_witness(c);
    voleith_circuit_add_highdeg(c, VOLEITH_HIGHDEG_TEST_MONOMIAL, ws, n, n, 0u);

    unsigned int d = voleith_circuit_qs_degree(c);
    snprintf(name, sizeof(name), "lambda=%u n=%u: qs_degree==n", lambda, n);
    check(name, d == n);

    size_t ell = voleith_qs_ell(c); /* GF(2): one committed bit per element */
    size_t n_cbits = ell;
    size_t ell_bytes = (ell + 7u) / 8u;
    unsigned int nmask = d + 3u;

    uint8_t *witness = calloc(ell_bytes, 1);
    uint8_t instance[1] = {0};
    uint8_t *u = calloc(ell_bytes, 1);
    uint8_t *delta = calloc(1, nb);
    uint8_t *chall_2 = calloc(1, 3u * nb + 8u);
    uint8_t *Vd = calloc(n_cbits, nb);
    uint8_t *Qd = calloc(n_cbits, nb);
    const uint8_t **Vc = calloc(n_cbits, sizeof(*Vc));
    const uint8_t **Qc = calloc(n_cbits, sizeof(*Qc));
    uint8_t *ubar = calloc(nmask, nb);
    uint8_t *vbar = calloc(nmask, nb);
    uint8_t *qbar = calloc(nmask, nb);
    uint8_t *d_out = calloc(ell_bytes, 1);
    uint8_t a_buf[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t a0_v[32];
    uint8_t *a_out[VOLEITH_QS_COEFFS_MAX];
    const uint8_t *a_in[VOLEITH_QS_COEFFS_MAX];
    int pr, vr, ok;

    if (!witness || !u || !delta || !chall_2 || !Vd || !Qd || !Vc || !Qc ||
        !ubar || !vbar || !qbar || !d_out) {
        check("alloc", 0);
        goto out;
    }
    for (unsigned int i = 0; i <= d; i++) {
        a_out[i] = a_buf[i];
        a_in[i] = (i == 0) ? NULL : a_buf[i];
    }

    /* Satisfying witness: bit 0 = 0 (so the product is 0), the rest 1. */
    for (unsigned int i = 0; i < n; i++)
        set_bit(witness, i, i == 0 ? 0u : 1u);

    fill(u, ell_bytes);
    fill(delta, nb);
    fill(chall_2, 3u * nb + 8u);
    fill(Vd, n_cbits * nb);
    fill(ubar, (size_t)nmask * nb);
    fill(vbar, (size_t)nmask * nb);

    for (size_t j = 0; j < n_cbits; j++) {
        unsigned int ub = (u[j >> 3] >> (j & 7u)) & 1u;
        Vc[j] = Vd + j * nb;
        Qc[j] = Qd + j * nb;
        for (unsigned int k = 0; k < nb; k++)
            Qd[j * nb + k] = Vd[j * nb + k] ^ (uint8_t)(ub ? delta[k] : 0u);
    }
    for (size_t m = 0; m < nmask; m++) {
        uint8_t prod[32];
        field_mul(lambda, ubar + m * nb, delta, prod);
        for (unsigned int k = 0; k < nb; k++)
            qbar[m * nb + k] = vbar[m * nb + k] ^ prod[k];
    }

    pr = voleith_qs_prove_crt(c, witness, instance, lambda, u, Vc, ubar, vbar,
                              chall_2, d_out, a_out);
    snprintf(name, sizeof(name), "lambda=%u n=%u: prove_crt ok", lambda, n);
    check(name, pr == 0);

    vr = voleith_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta,
                               chall_2, a_in, a0_v);
    snprintf(name, sizeof(name), "lambda=%u n=%u: verify_crt ok", lambda, n);
    check(name, vr == 0);

    ok = (pr == 0 && vr == 0 && memcmp(a_buf[0], a0_v, nb) == 0);
    snprintf(name, sizeof(name), "lambda=%u n=%u: a0 matches", lambda, n);
    check(name, ok);

    /* Soundness of the plumbing: tampering a sent coefficient breaks recovery. */
    a_buf[1][0] ^= 0x01u;
    voleith_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta, chall_2,
                          a_in, a0_v);
    snprintf(name, sizeof(name), "lambda=%u n=%u: tamper a1 detected", lambda,
             n);
    check(name, memcmp(a_buf[0], a0_v, nb) != 0);
    a_buf[1][0] ^= 0x01u;

out:
    voleith_circuit_free(c);
    free(witness);
    free(u);
    free(delta);
    free(chall_2);
    free(Vd);
    free(Qd);
    free(Vc);
    free(Qc);
    free(ubar);
    free(vbar);
    free(qbar);
    free(d_out);
}

int
main(void)
{
    printf("test_proof_highdeg: base GF(2) high-degree sink round trip\n");

    const unsigned int lambdas[3] = {128, 192, 256};
    for (unsigned int li = 0; li < 3; li++)
        for (unsigned int n = 2; n <= 16; n++)
            run(lambdas[li], n);

    printf("  %d / %d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
