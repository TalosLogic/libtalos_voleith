/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_syndrome_bit.c - base GF(2) QC-MDPC syndrome constraint round trip.
 *
 * Exercises the base-GF(2) syndrome sink (circuit_syndrome.h + prover.c Step 5c
 * + verifier.c Step 3c) end to end on the FAEST v3 CRT path, the base analogue
 * of test_syndrome_gf8.c.  The t support index bits are committed (witness); the
 * p syndrome bits are public (instance).  A well-formed (indices, s) with
 * s = M*e^T recovers the same a_0 on both sides, under BOTH the collapsed
 * production accumulator and the reference cross-check (voleith_syndrome_bit_
 * ref_mode); a wrong syndrome is rejected in the clear domain, and tampering a
 * sent coefficient breaks a_0 recovery.
 *
 * The VOLE is synthesized directly as in test_proof_highdeg.c, with the
 * committed VOLE u set equal to the witness bits (key = tag + bit*delta).
 */

#include "circuit.h"
#include "circuit_syndrome.h"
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

static uint64_t rng_state = 0x243f6a8885a308d3ULL;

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

    gf2x_load_bytes(&ga, a, lb);
    gf2x_load_bytes(&gb, b, lb);
    gf2x_zero(&gm);
    gf2x_setbit(&gm, lambda);
    for (unsigned int k = 0; k < 12u; k++)
        if ((red >> k) & 1u)
            gf2x_setbit(&gm, k);
    gf2x_mulmod(&gr, &ga, &gb, &gm);
    gf2x_store_bytes(&gr, r, lb);
}

static void
set_bit(uint8_t *b, size_t i, unsigned int v)
{
    if (v)
        b[i >> 3] |= (uint8_t)(1u << (i & 7u));
    else
        b[i >> 3] &= (uint8_t) ~(1u << (i & 7u));
}

/* Independent oracle: dense circulant syndrome s = M0*e0 + e_{n0-1}. */
static void
oracle_syndrome(uint8_t *s, uint32_t p, uint32_t n0, uint32_t t,
                const uint32_t *indices, const uint8_t *M)
{
    size_t block_bytes = ((size_t)p + 7u) / 8u;
    uint8_t *e = calloc((size_t)n0 * p, 1);

    for (uint32_t k = 0; k < t; k++)
        if (indices[k] < (uint32_t)n0 * p)
            e[indices[k]] = 1;
    for (uint32_t j = 0; j < p; j++)
        s[j] = 0;
    for (uint32_t j = 0; j < p; j++)
        s[j] ^= e[(size_t)(n0 - 1u) * p + j];
    for (uint32_t b = 0; b + 1u < n0; b++) {
        const uint8_t *mb = M + (size_t)b * block_bytes;
        for (uint32_t a = 0; a < p; a++) {
            if (!((mb[a >> 3] >> (a & 7u)) & 1u))
                continue;
            for (uint32_t cpos = 0; cpos < p; cpos++)
                s[(a + cpos) % p] ^= e[(size_t)b * p + cpos];
        }
    }
    free(e);
}

/*
 * One round trip.  ref_mode selects the collapsed (0) or reference (1)
 * accumulator.  tamper nonzero flips a sent coefficient and expects mismatch.
 * Returns 1 if the observed outcome matched expectation.
 */
static int
run(unsigned int lambda, int ref_mode, int tamper)
{
    const uint32_t p = 11, n0 = 2, t = 3,
                   idx_bits = 5;             /* n = 22, ceil(log2)=5 */
    const uint32_t indices[3] = {2, 13, 20}; /* distinct, < n */
    size_t block_bytes = ((size_t)p + 7u) / 8u;
    unsigned int nb = lambda / 8u;

    /* Deterministic non-identity circulant block (p bits). */
    uint8_t M[2] = {0};
    for (uint32_t a = 0; a < p; a++)
        if (a == 0 || a == 3 || a == 7)
            M[a >> 3] |= (uint8_t)(1u << (a & 7u));

    uint8_t s[16] = {0};
    oracle_syndrome(s, p, n0, t, indices, M);

    voleith_circuit_t *c = voleith_circuit_new();
    size_t nib = (size_t)t * idx_bits;
    wire_id *idx_w = malloc(nib * sizeof(wire_id));
    wire_id *s_w = malloc((size_t)p * sizeof(wire_id));
    for (uint32_t k = 0; k < t; k++)
        for (uint32_t b = 0; b < idx_bits; b++)
            idx_w[k * idx_bits + b] = voleith_circuit_add_witness(c);
    for (uint32_t j = 0; j < p; j++)
        s_w[j] = voleith_circuit_add_instance(c);
    voleith_assert_syndrome_bit(c, idx_w, s_w, t, idx_bits, p, n0, M);

    unsigned int d = voleith_circuit_qs_degree(c);
    size_t ell = voleith_qs_ell(c); /* GF(2): one committed bit per element */
    size_t ell_bytes = (ell + 7u) / 8u;
    size_t inst_bytes = (p + 7u) / 8u;
    unsigned int nmask = d + 3u;

    uint8_t *witness = calloc(ell_bytes, 1);
    uint8_t *instance = calloc(inst_bytes, 1);
    uint8_t *u = calloc(ell_bytes, 1);
    uint8_t *delta = calloc(1, nb);
    uint8_t *chall_2 = calloc(1, 3u * nb + 8u);
    uint8_t *Vd = calloc(ell, nb);
    uint8_t *Qd = calloc(ell, nb);
    const uint8_t **Vc = calloc(ell, sizeof(*Vc));
    const uint8_t **Qc = calloc(ell, sizeof(*Qc));
    uint8_t *ubar = calloc(nmask, nb);
    uint8_t *vbar = calloc(nmask, nb);
    uint8_t *qbar = calloc(nmask, nb);
    uint8_t *d_out = calloc(ell_bytes, 1);
    uint8_t a_buf[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t a0_v[32];
    uint8_t *a_out[VOLEITH_QS_COEFFS_MAX];
    const uint8_t *a_in[VOLEITH_QS_COEFFS_MAX];
    int pr, vr, matched = 0;

    if (!witness || !instance || !u || !delta || !chall_2 || !Vd || !Qd ||
        !Vc || !Qc || !ubar || !vbar || !qbar || !d_out) {
        check("alloc", 0);
        goto out;
    }
    for (unsigned int i = 0; i <= d; i++) {
        a_out[i] = a_buf[i];
        a_in[i] = (i == 0) ? NULL : a_buf[i];
    }

    /* Witness: MSB-first index bits.  u = witness (committed VOLE values). */
    for (uint32_t k = 0; k < t; k++)
        for (uint32_t b = 0; b < idx_bits; b++) {
            unsigned int bit = (indices[k] >> (idx_bits - 1u - b)) & 1u;
            set_bit(witness, k * idx_bits + b, bit);
            set_bit(u, k * idx_bits + b, bit);
        }
    for (uint32_t j = 0; j < p; j++)
        set_bit(instance, j, s[j] & 1u);

    fill(delta, nb);
    fill(chall_2, 3u * nb + 8u);
    fill(Vd, ell * nb);
    fill(ubar, (size_t)nmask * nb);
    fill(vbar, (size_t)nmask * nb);

    for (size_t j = 0; j < ell; j++) {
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

    voleith_syndrome_bit_ref_mode = ref_mode;

    pr = voleith_qs_prove_crt(c, witness, instance, lambda, u, Vc, ubar, vbar,
                              chall_2, d_out, a_out);
    vr = voleith_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta,
                               chall_2, a_in, a0_v);

    if (tamper) {
        a_buf[1][0] ^= 0x01u;
        voleith_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta,
                              chall_2, a_in, a0_v);
        matched = (pr == 0 && memcmp(a_buf[0], a0_v, nb) != 0);
        a_buf[1][0] ^= 0x01u;
    } else {
        matched = (pr == 0 && vr == 0 && memcmp(a_buf[0], a0_v, nb) == 0);
    }

    voleith_syndrome_bit_ref_mode = 0;

out:
    voleith_circuit_free(c);
    free(idx_w);
    free(s_w);
    free(witness);
    free(instance);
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
    return matched;
}

/* Clear-domain rejection: a wrong syndrome bit fails the prover's circuit eval. */
static int
run_wrong_syndrome(unsigned int lambda)
{
    const uint32_t p = 11, n0 = 2, t = 3, idx_bits = 5;
    const uint32_t indices[3] = {2, 13, 20};
    unsigned int nb = lambda / 8u;

    uint8_t M[2] = {0};
    M[0] = (uint8_t)((1u << 0) | (1u << 3) | (1u << 7));
    uint8_t s[16] = {0};
    oracle_syndrome(s, p, n0, t, indices, M);
    s[0] ^= 1u; /* corrupt one syndrome bit */

    voleith_circuit_t *c = voleith_circuit_new();
    size_t nib = (size_t)t * idx_bits;
    wire_id *idx_w = malloc(nib * sizeof(wire_id));
    wire_id *s_w = malloc((size_t)p * sizeof(wire_id));
    for (uint32_t k = 0; k < t; k++)
        for (uint32_t b = 0; b < idx_bits; b++)
            idx_w[k * idx_bits + b] = voleith_circuit_add_witness(c);
    for (uint32_t j = 0; j < p; j++)
        s_w[j] = voleith_circuit_add_instance(c);
    voleith_assert_syndrome_bit(c, idx_w, s_w, t, idx_bits, p, n0, M);

    unsigned int d = voleith_circuit_qs_degree(c);
    size_t ell = voleith_qs_ell(c);
    size_t ell_bytes = (ell + 7u) / 8u;
    size_t inst_bytes = (p + 7u) / 8u;
    unsigned int nmask = d + 3u;

    uint8_t *witness = calloc(ell_bytes, 1);
    uint8_t *instance = calloc(inst_bytes, 1);
    uint8_t *u = calloc(ell_bytes, 1);
    uint8_t *Vd = calloc(ell, nb);
    const uint8_t **Vc = calloc(ell, sizeof(*Vc));
    uint8_t *ubar = calloc(nmask, nb);
    uint8_t *vbar = calloc(nmask, nb);
    uint8_t *chall_2 = calloc(1, 3u * nb + 8u);
    uint8_t *d_out = calloc(ell_bytes, 1);
    uint8_t a_buf[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t *a_out[VOLEITH_QS_COEFFS_MAX];
    int pr = 0, rejected = 0;

    if (!witness || !instance || !u || !Vd || !Vc || !ubar || !vbar ||
        !chall_2 || !d_out)
        goto out;
    for (unsigned int i = 0; i <= d; i++)
        a_out[i] = a_buf[i];

    for (uint32_t k = 0; k < t; k++)
        for (uint32_t b = 0; b < idx_bits; b++) {
            unsigned int bit = (indices[k] >> (idx_bits - 1u - b)) & 1u;
            set_bit(witness, k * idx_bits + b, bit);
            set_bit(u, k * idx_bits + b, bit);
        }
    for (uint32_t j = 0; j < p; j++)
        set_bit(instance, j, s[j] & 1u);

    fill(chall_2, 3u * nb + 8u);
    fill(Vd, ell * nb);
    for (size_t j = 0; j < ell; j++)
        Vc[j] = Vd + j * nb;

    /* prove must fail: the clear-domain syndrome check rejects the witness. */
    pr = voleith_qs_prove_crt(c, witness, instance, lambda, u, Vc, ubar, vbar,
                              chall_2, d_out, a_out);
    rejected = (pr != 0);

out:
    voleith_circuit_free(c);
    free(idx_w);
    free(s_w);
    free(witness);
    free(instance);
    free(u);
    free(Vd);
    free(Vc);
    free(ubar);
    free(vbar);
    free(chall_2);
    free(d_out);
    return rejected;
}

int
main(void)
{
    printf("test_syndrome_bit: base GF(2) QC-MDPC syndrome round trip\n");

    const unsigned int lambdas[3] = {128, 192, 256};
    char name[96];
    for (unsigned int li = 0; li < 3; li++) {
        unsigned int lam = lambdas[li];

        snprintf(name, sizeof(name), "lambda=%u: collapsed a0 matches", lam);
        check(name, run(lam, 0, 0));

        snprintf(name, sizeof(name), "lambda=%u: reference a0 matches", lam);
        check(name, run(lam, 1, 0));

        snprintf(name, sizeof(name), "lambda=%u: collapsed tamper detected",
                 lam);
        check(name, run(lam, 0, 1));

        snprintf(name, sizeof(name), "lambda=%u: reference tamper detected",
                 lam);
        check(name, run(lam, 1, 1));

        snprintf(name, sizeof(name), "lambda=%u: wrong syndrome rejected", lam);
        check(name, run_wrong_syndrome(lam));
    }

    printf("  %d / %d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
