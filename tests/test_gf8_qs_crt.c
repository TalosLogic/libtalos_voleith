/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_gf8_qs_crt.c - FAEST v3 gf8 QuickSilver prove/verify round trip
 * (spec Section 7.9 OWFProve/OWFVerify, zero-form dzk+3).
 *
 * Exercises voleith_gf8_qs_prove_crt / voleith_gf8_qs_verify_crt: the v3 path
 * that sources the response masks from the CRT masks (ubar/vbar/qbar) and
 * prepends the ell*8 committed-bit bit-ness constraints.  The VOLE is
 * synthesized directly (as in test_vole_hash_crt): witness/mul bit-tags
 * V_T[j] with Q_T[j] = V_T[j] + u_bit[j]*Delta, and masks with
 * qbar[m] = vbar[m] + ubar[m]*Delta.  A correct proof recovers the same a_0 on
 * both sides; tampering a sent coefficient must break that.
 */

#include "gf8_circuit.h"
#include "gf8_prover.h"
#include "gf8_verifier.h"
#include "gf2x.h"
#include "field.h"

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

static uint64_t rng_state = 0x243f6a8885a308d3ULL;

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
    unsigned int nb = lambda / 8u;
    char name[64];

    /* Circuit: a, b witnesses; wout = a*b; assert wout == public instance. */
    uint8_t val_a = 0x53, val_b = 0xca;
    uint8_t val_c = voleith_gf8_mul(val_a, val_b);
    uint8_t witness[2] = {val_a, val_b};
    uint8_t instance[1];
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id wa = voleith_gf8_add_witness(c);
    voleith_gf8_wire_id wb = voleith_gf8_add_witness(c);
    voleith_gf8_wire_id wout = voleith_gf8_add_mul(c, wa, wb);
    voleith_gf8_wire_id wexp = voleith_gf8_add_instance(c);

    size_t ell = voleith_gf8_qs_ell(c);
    size_t n_cbits = ell * 8u;
    unsigned int d = voleith_gf8_circuit_qs_degree(c);
    /* Zero-form (dzk+3): (d-1) response masks + 4 check masks.  The degree-d
     * zero error is dropped, so the verifier opens only a_1..a_{d-1}. */
    unsigned int nmask = d + 3u;
    size_t j, m;
    unsigned int i, k;
    int pr, vr, ok;

    uint8_t *u = calloc(ell ? ell : 1u, 1);
    uint8_t *delta = calloc(1, nb);
    uint8_t *chall_2 = calloc(1, 3u * nb + 8u);
    uint8_t *Vd = calloc(n_cbits, nb);
    uint8_t *Qd = calloc(n_cbits, nb);
    const uint8_t **Vc = calloc(n_cbits, sizeof(*Vc));
    const uint8_t **Qc = calloc(n_cbits, sizeof(*Qc));
    uint8_t *ubar = calloc(nmask, nb);
    uint8_t *vbar = calloc(nmask, nb);
    uint8_t *qbar = calloc(nmask, nb);
    uint8_t *d_out = calloc(ell ? ell : 1u, 1);
    uint8_t *ad = calloc((size_t)d + 1u, nb);
    uint8_t **a_out = calloc((size_t)d + 1u, sizeof(*a_out));
    const uint8_t **a_in = calloc((size_t)d + 1u, sizeof(*a_in));
    uint8_t a0_v[32];

    instance[0] = val_c;
    voleith_gf8_assert_equal(c, wout, wexp);

    if (!u || !delta || !chall_2 || !Vd || !Qd || !Vc || !Qc || !ubar ||
        !vbar || !qbar || !d_out || !ad || !a_out || !a_in) {
        check("alloc", 0);
        goto out;
    }

    fill(u, ell);
    fill(delta, nb);
    fill(chall_2, 3u * nb + 8u);
    fill(Vd, n_cbits * nb);
    fill(ubar, (size_t)nmask * nb);
    fill(vbar, (size_t)nmask * nb);

    for (j = 0; j < n_cbits; j++) {
        Vc[j] = Vd + j * nb;
        Qc[j] = Qd + j * nb;
        /* Q_T[j] = V_T[j] + u_bit[j]*Delta, u_bit = (u[j/8] >> (j%8)) & 1. */
        {
            unsigned int ub = (u[j >> 3] >> (j & 7u)) & 1u;
            for (k = 0; k < nb; k++)
                Qd[j * nb + k] = Vd[j * nb + k] ^ (uint8_t)(ub ? delta[k] : 0u);
        }
    }
    /* qbar[m] = vbar[m] + ubar[m]*Delta. */
    for (m = 0; m < nmask; m++) {
        uint8_t prod[32];
        field_mul(lambda, ubar + m * nb, delta, prod);
        for (k = 0; k < nb; k++)
            qbar[m * nb + k] = vbar[m * nb + k] ^ prod[k];
    }
    for (i = 0; i <= d; i++)
        a_out[i] = ad + (size_t)i * nb;

    pr = voleith_gf8_qs_prove_crt(c, witness, instance, lambda, u, Vc, ubar,
                                  vbar, chall_2, d_out, a_out, 0);
    snprintf(name, sizeof(name), "lambda=%u prove_crt ok", lambda);
    check(name, pr == 0);

    a_in[0] = NULL;
    for (i = 1; i <= d; i++)
        a_in[i] = a_out[i];
    vr = voleith_gf8_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta,
                                   chall_2, a_in, a0_v, 0);
    snprintf(name, sizeof(name), "lambda=%u verify_crt ok", lambda);
    check(name, vr == 0);

    /* Honest proof: verifier recovers the same a_0. */
    ok = (pr == 0 && vr == 0 && memcmp(a_out[0], a0_v, nb) == 0);
    snprintf(name, sizeof(name), "lambda=%u a0 matches", lambda);
    check(name, ok);

    /* Soundness: a tampered sent coefficient breaks the recovery. */
    {
        uint8_t saved = a_out[1][0];
        a_out[1][0] ^= 0x01u;
        a_in[1] = a_out[1];
        voleith_gf8_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta,
                                  chall_2, a_in, a0_v, 0);
        snprintf(name, sizeof(name), "lambda=%u tamper a1 detected", lambda);
        check(name, memcmp(a_out[0], a0_v, nb) != 0);
        a_out[1][0] = saved;
    }

out:
    voleith_gf8_circuit_free(c);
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
    free(ad);
    free(a_out);
    free(a_in);
}

int
main(void)
{
    run(128);
    run(192);
    run(256);
    printf("test_gf8_qs_crt: %d/%d checks passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
