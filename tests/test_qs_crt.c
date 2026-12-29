/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_qs_crt.c - FAEST v3 base GF(2) QuickSilver prove/verify round trip
 * (spec Section 7.9 OWFProve/OWFVerify, zero-form dzk+3).
 *
 * Exercises voleith_qs_prove_crt / voleith_qs_verify_crt: the v3 path that
 * sources the response masks from the CRT masks (ubar/vbar/qbar) and prepends
 * the ell committed-bit bit-ness constraints.  GF(2): one committed bit per
 * element.  The VOLE is synthesized directly: per-bit tags V_T[j] with
 * Q_T[j] = V_T[j] + u_bit[j]*Delta, and masks with qbar[m] = vbar[m] +
 * ubar[m]*Delta.  A correct proof recovers the same a_0 on both sides;
 * tampering a sent coefficient must break it.
 */

#include "circuit.h"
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

static uint64_t rng_state = 0xb5297a4d1b2c3f17ULL;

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
set_bit(uint8_t *b, size_t i, unsigned int v)
{
    if (v)
        b[i >> 3] |= (uint8_t)(1u << (i & 7u));
    else
        b[i >> 3] &= (uint8_t) ~(1u << (i & 7u));
}

static void
run(unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    char name[64];

    /* Circuit: wa, wb witnesses; wc instance; assert (wa AND wb) == wc. */
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id wa = voleith_circuit_add_witness(c);
    voleith_wire_id wb = voleith_circuit_add_witness(c);
    voleith_wire_id wc = voleith_circuit_add_instance(c);
    voleith_wire_id wand = voleith_circuit_add_and(c, wa, wb);
    voleith_wire_id diff = voleith_circuit_add_xor(c, wand, wc);
    unsigned int a_bit = 1, b_bit = 1;

    size_t ell = voleith_qs_ell(c);
    size_t n_cbits = ell; /* GF(2): one committed bit per element */
    size_t ell_bytes = (ell + 7u) / 8u;
    /* Zero-form (dzk+3): (d-1) response masks + 4 check masks.  The degree-d
     * zero error is dropped, so the verifier opens only a_1..a_{d-1}. */
    unsigned int d = 2u, nmask = d + 3u;
    size_t j, m;
    unsigned int i, k;
    int pr, vr, ok;

    uint8_t witness[1] = {0}, instance[1] = {0};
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
    uint8_t a0[32], a1[32], a2[32], a0_v[32];
    uint8_t *a_out[3] = {a0, a1, a2};
    const uint8_t *a_in[3] = {NULL, a1, a2};

    voleith_circuit_assert_zero(c, diff);
    set_bit(witness, 0, a_bit);
    set_bit(witness, 1, b_bit);
    set_bit(instance, 0, a_bit & b_bit);

    if (!u || !delta || !chall_2 || !Vd || !Qd || !Vc || !Qc || !ubar ||
        !vbar || !qbar || !d_out) {
        check("alloc", 0);
        goto out;
    }

    fill(u, ell_bytes);
    fill(delta, nb);
    fill(chall_2, 3u * nb + 8u);
    fill(Vd, n_cbits * nb);
    fill(ubar, (size_t)nmask * nb);
    fill(vbar, (size_t)nmask * nb);

    for (j = 0; j < n_cbits; j++) {
        unsigned int ub = (u[j >> 3] >> (j & 7u)) & 1u;
        Vc[j] = Vd + j * nb;
        Qc[j] = Qd + j * nb;
        for (k = 0; k < nb; k++)
            Qd[j * nb + k] = Vd[j * nb + k] ^ (uint8_t)(ub ? delta[k] : 0u);
    }
    for (m = 0; m < nmask; m++) {
        uint8_t prod[32];
        field_mul(lambda, ubar + m * nb, delta, prod);
        for (k = 0; k < nb; k++)
            qbar[m * nb + k] = vbar[m * nb + k] ^ prod[k];
    }

    pr = voleith_qs_prove_crt(c, witness, instance, lambda, u, Vc, ubar, vbar,
                              chall_2, d_out, a_out);
    snprintf(name, sizeof(name), "lambda=%u prove_crt ok", lambda);
    check(name, pr == 0);

    vr = voleith_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta,
                               chall_2, a_in, a0_v);
    snprintf(name, sizeof(name), "lambda=%u verify_crt ok", lambda);
    check(name, vr == 0);

    ok = (pr == 0 && vr == 0 && memcmp(a0, a0_v, nb) == 0);
    snprintf(name, sizeof(name), "lambda=%u a0 matches", lambda);
    check(name, ok);

    /* Soundness: tampering a sent coefficient breaks the recovery. */
    a1[0] ^= 0x01u;
    voleith_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta, chall_2,
                          a_in, a0_v);
    snprintf(name, sizeof(name), "lambda=%u tamper a1 detected", lambda);
    check(name, memcmp(a0, a0_v, nb) != 0);
    a1[0] ^= 0x01u;

out:
    voleith_circuit_free(c);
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
    run(128);
    run(192);
    run(256);
    printf("test_qs_crt: %d/%d checks passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
