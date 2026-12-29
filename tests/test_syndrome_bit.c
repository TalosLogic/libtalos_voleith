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
 * sent coefficient breaks a_0 recovery.  test_r2_weight_key checks that a
 * wrong syndrome bit cannot cancel against a violated assertion (REV-1 R2).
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
    voleith_wire_id *idx_w = malloc(nib * sizeof(voleith_wire_id));
    voleith_wire_id *s_w = malloc((size_t)p * sizeof(voleith_wire_id));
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
    voleith_wire_id *idx_w = malloc(nib * sizeof(voleith_wire_id));
    voleith_wire_id *s_w = malloc((size_t)p * sizeof(voleith_wire_id));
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

/* =====================================================================
 * R2: the collapsed accumulator's weights are not the hash keys
 * (REV-1 finding R2, 2026-12-22; the GF(2) twin of test_r2_weight_key in
 * test_syndrome_gf8.c and test_syndrome_gf16.c)
 *
 * The collapsed accumulator folds the p syndrome bits into one zk_hash item.
 * In releases 1.11.0 - 1.13.0 its weights were the powers of the hash's own
 * key s.  A wrong syndrome bit j and a violated constraint j places earlier
 * in the stream then cancelled in the s-keyed half of the hash for every s;
 * when the syndrome item was not the last item, the 64-bit key t = 0 made
 * the other half vanish too and the proof was accepted.
 *
 * Circuit: assert_zero(w) on a witness bit, then two syndrome constraints
 * (p = 7, n0 = 2, t = 1, idx_bits = 4), so the first syndrome item is not
 * the last item and the assert_zero sits one place before it.
 *
 * The GF(2) prover has no unchecked entry: it refuses a witness that does
 * not satisfy the circuit.  The cheating prover is therefore built from an
 * honest run.  The coefficients a prover sends do not depend on the value
 * of w or on the public syndrome bits: both enter only the coefficient of
 * the check degree, which is never sent (the lower coefficients of
 * key[w] = tag + w * Delta and of a public s_j * Delta^D are the tag and
 * zero).  So a prover that commits w = 1 and claims a wrong syndrome bit
 * sends the honest coefficients with the correction bit of w flipped, and
 * the verifier is given the wrong syndrome as the instance.  chall_2 is
 * chosen by the test, with its t part forced to zero when t_zero is set.
 * ===================================================================== */

#define R2_P 7u
#define R2_N0 2u
#define R2_W 4u

/* Syndrome bits of the single support index g; the last block is identity. */
static void
r2_synd(uint8_t s[R2_P], unsigned int g, uint8_t m_row)
{
    unsigned int b = g / R2_P, l = g % R2_P;

    for (unsigned int j = 0; j < R2_P; j++)
        s[j] = 0;
    if (g >= R2_N0 * R2_P)
        return;
    if (b == R2_N0 - 1u) {
        s[l] ^= 1;
        return;
    }
    for (unsigned int a = 0; a < R2_P; a++)
        if ((m_row >> a) & 1u)
            s[(l + a) % R2_P] ^= 1;
}

/*
 * zero_viol: the cheating prover commits w = 1 (assert_zero violated).
 * flip1:     syndrome bit of the first entry the verifier is given wrong,
 *            or -1.
 * Returns 1 if the verifier's a_0 equals the prover's, 0 if not, -1 on error.
 */
static int
r2_run(int zero_viol, int flip1, int t_zero, unsigned int lambda)
{
    const unsigned int g1 = 3, g2 = 9;
    unsigned int nb = lambda / 8u;
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id w, idx1[R2_W], idx2[R2_W], s1[R2_P], s2[R2_P];
    uint8_t m_blk[1] = {0x2d};
    uint8_t witness[2] = {0}, u[2] = {0}, instance[2] = {0}, d_out[2] = {0};
    uint8_t sb[2 * R2_P];
    uint8_t delta[32], chall_2[3 * 32 + 8], a0_v[32];
    uint8_t a_buf[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t *a_out[VOLEITH_QS_COEFFS_MAX];
    const uint8_t *a_in[VOLEITH_QS_COEFFS_MAX];
    uint8_t *Vd = NULL, *Qd = NULL, *ubar = NULL, *vbar = NULL, *qbar = NULL;
    const uint8_t **Vc = NULL, **Qc = NULL;
    unsigned int d, nmask;
    size_t ell;
    int ret = -1;

    if (c == NULL)
        return -1;
    w = voleith_circuit_add_witness(c);
    for (unsigned int i = 0; i < R2_W; i++)
        idx1[i] = voleith_circuit_add_witness(c);
    for (unsigned int i = 0; i < R2_W; i++)
        idx2[i] = voleith_circuit_add_witness(c);
    for (unsigned int i = 0; i < R2_P; i++)
        s1[i] = voleith_circuit_add_instance(c);
    for (unsigned int i = 0; i < R2_P; i++)
        s2[i] = voleith_circuit_add_instance(c);
    voleith_circuit_assert_zero(c, w);
    voleith_assert_syndrome_bit(c, idx1, s1, 1, R2_W, R2_P, R2_N0, m_blk);
    voleith_assert_syndrome_bit(c, idx2, s2, 1, R2_W, R2_P, R2_N0, m_blk);
    d = voleith_circuit_qs_degree(c);
    ell = voleith_qs_ell(c);
    if (!voleith_circuit_ok(c) || d >= VOLEITH_QS_COEFFS_MAX ||
        ell != 1u + 2u * R2_W)
        goto out;
    nmask = d + 3u;

    Vd = calloc(ell, nb);
    Qd = calloc(ell, nb);
    Vc = calloc(ell, sizeof(*Vc));
    Qc = calloc(ell, sizeof(*Qc));
    ubar = calloc(nmask, nb);
    vbar = calloc(nmask, nb);
    qbar = calloc(nmask, nb);
    if (!Vd || !Qd || !Vc || !Qc || !ubar || !vbar || !qbar)
        goto out;

    /* The honest statement: w = 0 (witness bit 0), the two indices MSB-first
     * (bits 1..4 and 5..8), their true syndromes.  u = witness. */
    for (unsigned int b = 0; b < R2_W; b++) {
        set_bit(witness, 1u + b, (g1 >> (R2_W - 1u - b)) & 1u);
        set_bit(witness, 1u + R2_W + b, (g2 >> (R2_W - 1u - b)) & 1u);
    }
    memcpy(u, witness, sizeof(u));
    r2_synd(sb, g1, m_blk[0]);
    r2_synd(sb + R2_P, g2, m_blk[0]);
    for (unsigned int j = 0; j < 2u * R2_P; j++)
        set_bit(instance, j, sb[j]);

    fill(delta, nb);
    fill(chall_2, 3u * nb + 8u);
    if (t_zero)
        memset(chall_2 + 3u * nb, 0, 8);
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
    memset(a_buf, 0, sizeof(a_buf));
    for (unsigned int i = 0; i <= d; i++) {
        a_out[i] = a_buf[i];
        a_in[i] = (i == 0) ? NULL : a_buf[i];
    }
    if (voleith_qs_prove_crt(c, witness, instance, lambda, u, Vc, ubar, vbar,
                             chall_2, d_out, a_out) != 0)
        goto out;

    /* What the cheating prover and the verifier's instance differ by. */
    if (zero_viol)
        d_out[0] ^= 1u; /* correction bit of w: committed value 1 */
    if (flip1 >= 0)
        instance[(unsigned int)flip1 >> 3] ^=
            (uint8_t)(1u << ((unsigned int)flip1 & 7u));
    if (voleith_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta,
                              chall_2, a_in, a0_v) != 0)
        goto out;
    ret = (memcmp(a0_v, a_buf[0], nb) == 0) ? 1 : 0;
out:
    voleith_circuit_free(c);
    free(Vd);
    free(Qd);
    free(Vc);
    free(Qc);
    free(ubar);
    free(vbar);
    free(qbar);
    return ret;
}

static void
test_r2_weight_key(void)
{
    static const unsigned int lambdas[2] = {128u, 256u};

    for (unsigned int li = 0; li < 2; li++) {
        unsigned int lam = lambdas[li];

        check("R2: valid, random t, accepted", r2_run(0, -1, 0, lam) == 1);
        check("R2: valid, t = 0, accepted", r2_run(0, -1, 1, lam) == 1);
        check("R2: assert_zero violated and syndrome bit 1 wrong, random t, "
              "rejected",
              r2_run(1, 1, 0, lam) == 0);
        /* The case that was accepted with the hash key as the weight. */
        check("R2: assert_zero violated and syndrome bit 1 wrong, t = 0, "
              "rejected",
              r2_run(1, 1, 1, lam) == 0);
        check("R2: only syndrome bit 1 wrong, t = 0, rejected",
              r2_run(0, 1, 1, lam) == 0);
        check("R2: only assert_zero violated, t = 0, rejected",
              r2_run(1, -1, 1, lam) == 0);
    }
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
    test_r2_weight_key();

    printf("  %d / %d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
