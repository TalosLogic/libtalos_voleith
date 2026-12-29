/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_keccak_proof.c - degree-16 Keccak-f[1600] permutation proof round trip.
 *
 * Builds the standalone permutation circuit (5 committed states, 4 degree-16
 * round-match constraints), witnesses it from a random input state, and runs
 * the FAEST v3 CRT prove/verify (synthesizing the VOLE directly, as in
 * test_qs_crt.c).  A valid Keccak execution recovers the same a_0 on both
 * sides; tampering a sent coefficient breaks it.  A state that is not the
 * permutation of the one before it is refused by the prover, and the proof
 * the unchecked prover (prover_internal.h) makes from it is rejected by the
 * verifier.
 */

#include "circuit.h"
#include "keccak_circuit.h"
#include "qs_degree.h" /* VOLEITH_QS_COEFFS_MAX */
#include "prover.h"
#include "prover_internal.h" /* voleith_qs_prove_crt_unchecked */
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

static uint64_t rng_state = 0x2545f4914f6cdd1dULL;

static void
fill(uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        rng_state = rng_state * 6364136223846793005ULL + 1442695040888963407ULL;
        b[i] = (uint8_t)(rng_state >> 56);
    }
}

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
run(unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    char name[64];

    voleith_circuit_t *c = voleith_circuit_new();
    voleith_keccak_f1600_circuit(c);

    unsigned int d = voleith_circuit_qs_degree(c);
    size_t ell = voleith_qs_ell(c); /* 8000 committed bits */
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
    uint64_t in_state[25];
    int pr, vr, ok;

    snprintf(name, sizeof(name), "lambda=%u: qs_degree==16", lambda);
    check(name, d == 16u);

    if (!witness || !u || !delta || !chall_2 || !Vd || !Qd || !Vc || !Qc ||
        !ubar || !vbar || !qbar || !d_out || !voleith_circuit_ok(c)) {
        check("alloc / circuit ok", 0);
        goto out;
    }
    for (unsigned int i = 0; i <= d; i++) {
        a_out[i] = a_buf[i];
        a_in[i] = (i == 0) ? NULL : a_buf[i];
    }

    /* Valid witness: the 5 committed states of a real permutation. */
    for (unsigned int l = 0; l < 25; l++)
        in_state[l] = 0x9e3779b97f4a7c15ULL * (l + 1u) ^ ((uint64_t)l << 11);
    voleith_keccak_f1600_build_witness(in_state, witness);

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
    snprintf(name, sizeof(name), "lambda=%u: prove_crt ok", lambda);
    check(name, pr == 0);

    vr = voleith_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta,
                               chall_2, a_in, a0_v);
    snprintf(name, sizeof(name), "lambda=%u: verify_crt ok", lambda);
    check(name, vr == 0);

    ok = (pr == 0 && vr == 0 && memcmp(a_buf[0], a0_v, nb) == 0);
    snprintf(name, sizeof(name), "lambda=%u: a0 matches (valid permutation)",
             lambda);
    check(name, ok);

    a_buf[1][0] ^= 0x01u;
    voleith_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta, chall_2,
                          a_in, a0_v);
    snprintf(name, sizeof(name), "lambda=%u: tamper a1 detected", lambda);
    check(name, memcmp(a_buf[0], a0_v, nb) != 0);
    a_buf[1][0] ^= 0x01u;

    /* Tampered state: flip a bit of committed state st6 (an invalid Keccak
     * execution) and re-prove.  The prover evaluates the round match and
     * refuses the witness, so this half shows the prover's refusal only. */
    witness[VOLEITH_KECCAK_STATE_BYTES] ^= 0x01u;
    pr = voleith_qs_prove_crt(c, witness, instance, lambda, u, Vc, ubar, vbar,
                              chall_2, d_out, a_out);
    snprintf(name, sizeof(name), "lambda=%u: prove refuses a tampered state",
             lambda);
    check(name, pr != 0);
    witness[VOLEITH_KECCAK_STATE_BYTES] ^= 0x01u;

    /*
     * The verifier's half, with a proof no honest prover makes: the
     * unchecked prover (prover_internal.h) proves the tampered state and
     * the verifier must reject that proof.  A bit changed in the d of the
     * honest proof would not show this: such a proof is rejected whatever
     * the circuit is, because a_1 .. a_{d-1} were made from the other
     * witness.  First the control, that the unchecked prover's proof of
     * the honest witness verifies.
     */
    pr = voleith_qs_prove_crt_unchecked(c, witness, instance, lambda, u, Vc,
                                        ubar, vbar, chall_2, d_out, a_out);
    vr = voleith_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta,
                               chall_2, a_in, a0_v);
    snprintf(name, sizeof(name),
             "lambda=%u: the unchecked prover's honest proof verifies", lambda);
    check(name, pr == 0 && vr == 0 && memcmp(a_buf[0], a0_v, nb) == 0);
    witness[VOLEITH_KECCAK_STATE_BYTES] ^= 0x01u;
    pr = voleith_qs_prove_crt_unchecked(c, witness, instance, lambda, u, Vc,
                                        ubar, vbar, chall_2, d_out, a_out);
    vr = voleith_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta,
                               chall_2, a_in, a0_v);
    witness[VOLEITH_KECCAK_STATE_BYTES] ^= 0x01u;
    snprintf(name, sizeof(name),
             "lambda=%u: the unchecked prover proves a tampered state", lambda);
    check(name, pr == 0);
    snprintf(name, sizeof(name),
             "lambda=%u: verify rejects the proof of a tampered state", lambda);
    check(name, pr == 0 && (vr != 0 || memcmp(a_buf[0], a0_v, nb) != 0));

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
    printf("test_keccak_proof: degree-16 Keccak-f[1600] permutation proof\n");

    run(128);
    run(256);

    printf("  %d / %d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
