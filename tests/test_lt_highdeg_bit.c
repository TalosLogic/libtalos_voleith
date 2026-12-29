/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_lt_highdeg_bit.c - the zero-slot less-than constraint of the base-GF(2)
 * stack (VOLEITH_HIGHDEG_LT, voleith_assert_lt_highdeg_bit).
 *
 * The constraint asserts a < b for two w-bit operands with one polynomial of
 * degree w + 1 over the lines L_x(X) = tag[x] + bit[x]*X of the operand bits,
 * most significant bit first:
 *
 *   G(X) = sum_i X^(w-1-i) * L_a_i * (L_b_i + X) * prod_{j<i} (L_a_j + L_b_j + X)
 *          + X * prod_j (L_a_j + L_b_j + X)
 *
 * Its X^(w+1) coefficient is [a >= b] on the committed bits.  The verifier
 * evaluates G at delta on its keys; the prover sends the coefficients below
 * X^(w+1), hashed.  The check is sound when a prover who committed a >= b
 * cannot make it pass.
 *
 * What is checked here:
 *
 *   1. Evaluator: voleith_circuit_eval accepts exactly a < b, every pair of
 *      every width 1..8, and against every constant.
 *   2. Builder: invalid arguments clear the ok flag; the degree is w + 1.
 *   3. Library prover and verifier, v3 QuickSilver layer: every pair of every
 *      width 1..6; a < b is proved and accepted, a >= b is refused by the
 *      prover (it evaluates the circuit first).
 *   4. A prover written by hand, against the library's verifier.  The item 3
 *      result only shows the library's prover does not make an accepting
 *      proof for a >= b.  Here the committed bits are whatever the test
 *      chooses and the coefficients sent are the true ones of G for those
 *      bits, computed in this file from the definition above (each product
 *      from its linear factors), not with the library's routine.  The
 *      verifier must accept exactly when a < b: every pair of every width
 *      1..6, against constants, and two constraints of different widths in
 *      one circuit (the smaller is raised to the circuit's degree).
 *   5. The same prover committing a >= b and sending the coefficients of a
 *      different pair with a' < b': rejected.
 *   6. Full proof (voleith_prove / voleith_verify, em_128f_v3) of an
 *      ascending chain with a constant bound, the shape the opener circuit
 *      uses: verifies; the pooled proof equals the serial one; a chain that
 *      is not ascending, or reaches the bound, is not proved.
 *
 * The hand-written prover is the v3 one of tests/test_quicksilver.c (R1),
 * generalized to any degree.
 */

#include "prover.h"
#include "verifier.h"
#include "circuit.h"
#include "circuit_highdeg.h"
#include "proof.h"
#include "qs_degree.h"
#include "field.h"

#include <stdint.h>
#include <stdio.h>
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

static uint32_t g_prng = 0x4c543031u;

static uint8_t
prng_byte(void)
{
    g_prng ^= g_prng << 13;
    g_prng ^= g_prng >> 17;
    g_prng ^= g_prng << 5;
    return (uint8_t)(g_prng >> 11);
}

static void
prng_fill(uint8_t *buf, size_t n)
{
    for (size_t i = 0; i < n; i++)
        buf[i] = prng_byte();
}

static void
set_bit(uint8_t *b, size_t i, unsigned int v)
{
    if (v)
        b[i >> 3] |= (uint8_t)(1u << (i & 7u));
    else
        b[i >> 3] &= (uint8_t) ~(1u << (i & 7u));
}

/* ====================================================================
 * HAND-WRITTEN PROVER (v3 QuickSilver layer, lambda = 128)
 * ==================================================================== */

#define HW_L 128u
#define HW_NB 16u
#define HW_DMAX 9u           /* largest circuit degree used here */
#define HW_NC (HW_DMAX + 1u) /* coefficients / hash streams 0..d */
#define HW_BITS 16u          /* most committed bits in one circuit */
#define HW_ITEMS 4u          /* most high-degree items in one circuit */

static void
hw_mul(uint8_t *o, const uint8_t *x, const uint8_t *y)
{
    voleith_gf128_t X, Y, Z;

    voleith_gf128_from_bytes(&X, x);
    voleith_gf128_from_bytes(&Y, y);
    voleith_gf128_mul(&Z, &X, &Y);
    voleith_gf128_to_bytes(o, &Z);
}

static void
hw_xor(uint8_t *o, const uint8_t *x)
{
    for (unsigned int k = 0; k < HW_NB; k++)
        o[k] ^= x[k];
}

/* A polynomial over GF(2^128): c[k] is the coefficient of X^k, k = 0..deg. */
typedef struct {
    uint8_t c[HW_NC][HW_NB];
    unsigned int deg;
} hw_poly_t;

/* The line of one operand bit: tag + bit * X.  A constant has tag 0. */
typedef struct {
    uint8_t tag[HW_NB];
    unsigned int bit;
} hw_line_t;

/* p *= (c0 + c1 * X). */
static void
hw_mul_linear(hw_poly_t *p, const uint8_t *c0, const uint8_t *c1)
{
    hw_poly_t r;
    uint8_t m[HW_NB];

    memset(&r, 0, sizeof(r));
    r.deg = p->deg + 1u;
    for (unsigned int k = 0; k <= p->deg; k++) {
        hw_mul(m, p->c[k], c0);
        hw_xor(r.c[k], m);
        hw_mul(m, p->c[k], c1);
        hw_xor(r.c[k + 1u], m);
    }
    *p = r;
}

/* Three hash-stream sets: h0 keyed by s, h1 keyed by t, streams 0..d. */
typedef struct {
    uint8_t h0[HW_NC][HW_NB], h1[HW_NC][HW_NB], s[HW_NB], t[HW_NB];
    unsigned int d;
} hw_hash_t;

/* One constraint: v[j] is its coefficient on stream j (zero where none). */
static void
hw_push(hw_hash_t *h, const uint8_t v[HW_NC][HW_NB])
{
    uint8_t m[HW_NB];

    for (unsigned int j = 0; j <= h->d; j++) {
        hw_mul(m, h->h0[j], h->s);
        memcpy(h->h0[j], m, HW_NB);
        hw_xor(h->h0[j], v[j]);
        hw_mul(m, h->h1[j], h->t);
        memcpy(h->h1[j], m, HW_NB);
        hw_xor(h->h1[j], v[j]);
    }
}

/*
 * The items of a circuit's high-degree entries, in entry order, for the
 * committed bits and tags of this run.  tag[col] is the tag of committed bit
 * col (the circuits here commit witness bits only, so col is the witness
 * index and the wire id).  Returns the number of items.
 */
typedef unsigned int (*hw_items_fn)(void *ud, const unsigned int *bit,
                                    const uint8_t (*tag)[HW_NB],
                                    hw_poly_t *items);

/*
 * Run the hand-written prover on circuit c (witness wires and high-degree
 * entries only; n_bits committed bits with values bit[]), and let the
 * library's verifier judge.  The proof sends the true coefficients of every
 * constraint polynomial for the committed bits, whatever the bits are.
 * Returns 1 if the verifier's a_0 equals the prover's (accepted), 0 if not,
 * -1 on a setup error.
 */
static int
hw_run(const voleith_circuit_t *c, const unsigned int *bit, unsigned int n_bits,
       hw_items_fn items_fn, void *ud)
{
    unsigned int d = voleith_circuit_qs_degree(c);
    unsigned int nmask = d + 3u;
    uint8_t tag[HW_BITS][HW_NB], Qc[HW_BITS][HW_NB];
    uint8_t ubar[HW_DMAX + 3u][HW_NB], vbar[HW_DMAX + 3u][HW_NB];
    uint8_t qbar[(HW_DMAX + 3u) * HW_NB];
    uint8_t A[HW_NC][HW_NB], a0v[HW_NB];
    uint8_t delta[HW_NB], ch2[3u * HW_NB + 8u], m[HW_NB];
    uint8_t v[HW_NC][HW_NB];
    uint8_t dbits[(HW_BITS + 7u) / 8u] = {0}, inst = 0;
    const uint8_t *Q[HW_BITS], *a_in[HW_NC];
    hw_poly_t items[HW_ITEMS];
    unsigned int n_items;
    hw_hash_t h;
    int rc;

    if (d < 2u || d > HW_DMAX || n_bits > HW_BITS ||
        voleith_qs_ell(c) != n_bits || !voleith_circuit_ok(c))
        return -1;

    prng_fill(delta, HW_NB);
    prng_fill(ch2, sizeof(ch2));
    memset(&h, 0, sizeof(h));
    h.d = d;
    memcpy(h.s, ch2 + 2u * HW_NB, HW_NB);
    memcpy(h.t, ch2 + 3u * HW_NB, 8);

    /* One field tag per committed bit; q = tag + u * delta, d = bit + u. */
    for (unsigned int col = 0; col < n_bits; col++) {
        unsigned int ub = prng_byte() & 1u;

        prng_fill(tag[col], HW_NB);
        memcpy(Qc[col], tag[col], HW_NB);
        if (ub)
            hw_xor(Qc[col], delta);
        set_bit(dbits, col, (bit[col] ^ ub) & 1u);
        Q[col] = Qc[col];
    }
    /* The masks: qbar_j = vbar_j + ubar_j * delta. */
    for (unsigned int j = 0; j < nmask; j++) {
        prng_fill(ubar[j], HW_NB);
        prng_fill(vbar[j], HW_NB);
        hw_mul(m, ubar[j], delta);
        for (unsigned int k = 0; k < HW_NB; k++)
            qbar[j * HW_NB + k] = vbar[j][k] ^ m[k];
    }

    /* Bit constraints, one per committed bit: (V + bX)(V + (b+1)X) raised
     * by X^(d-2): V^2 on stream d-2, V on stream d-1, b(b+1) = 0 on d. */
    for (unsigned int col = 0; col < n_bits; col++) {
        memset(v, 0, sizeof(v));
        hw_mul(v[d - 2u], tag[col], tag[col]);
        memcpy(v[d - 1u], tag[col], HW_NB);
        hw_push(&h, v);
    }
    /* High-degree entries: coefficient k of an item of degree deg goes to
     * stream k + (d - deg).  The value coefficient lands on stream d, which
     * is not sent. */
    n_items = items_fn(ud, bit, (const uint8_t(*)[HW_NB])tag, items);
    if (n_items > HW_ITEMS)
        return -1;
    for (unsigned int it = 0; it < n_items; it++) {
        unsigned int shift;

        if (items[it].deg > d)
            return -1;
        shift = d - items[it].deg;
        memset(v, 0, sizeof(v));
        for (unsigned int k = 0; k <= items[it].deg; k++)
            memcpy(v[k + shift], items[it].c[k], HW_NB);
        hw_push(&h, v);
    }

    /* a_j = r0 * h0_j + r1 * h1_j + mask_j, j = 0..d-1.  The mask
     * polynomial is sum_{j<d-1} X^j * (vbar_j + ubar_j * X). */
    for (unsigned int j = 0; j < d; j++) {
        uint8_t p0[HW_NB], p1[HW_NB];

        hw_mul(p0, ch2, h.h0[j]);
        hw_mul(p1, ch2 + HW_NB, h.h1[j]);
        for (unsigned int k = 0; k < HW_NB; k++)
            A[j][k] = p0[k] ^ p1[k];
        if (j + 1u < d)
            hw_xor(A[j], vbar[j]);
        if (j >= 1u)
            hw_xor(A[j], ubar[j - 1u]);
    }
    a_in[0] = NULL;
    for (unsigned int j = 1; j <= d; j++)
        a_in[j] = (j < d) ? A[j] : NULL;

    rc = voleith_qs_verify_crt(c, &inst, HW_L, Q, dbits, qbar, delta, ch2, a_in,
                               a0v);
    if (rc != 0)
        return -1;
    return (memcmp(a0v, A[0], HW_NB) == 0) ? 1 : 0;
}

/* ====================================================================
 * END HAND-WRITTEN PROVER
 * ==================================================================== */

/*
 * The less-than polynomial from its definition: every term is built from
 * its linear factors, one at a time.  a[i], b[i] are the lines of the
 * operand bits, most significant first.
 */
static void
lt_def_poly(hw_poly_t *out, const hw_line_t *a, const hw_line_t *b,
            unsigned int w)
{
    static const uint8_t zero[HW_NB] = {0};
    static const uint8_t one[HW_NB] = {1};

    memset(out, 0, sizeof(*out));
    out->deg = w + 1u;
    for (unsigned int i = 0; i <= w; i++) {
        hw_poly_t term;
        uint8_t c0[HW_NB], c1[HW_NB];

        memset(&term, 0, sizeof(term));
        term.c[0][0] = 0x01;
        /* the bits above i are equal: prod_{j<i} (L_a_j + L_b_j + X) */
        for (unsigned int j = 0; j < i; j++) {
            memcpy(c0, a[j].tag, HW_NB);
            hw_xor(c0, b[j].tag);
            memset(c1, 0, HW_NB);
            c1[0] = (uint8_t)((a[j].bit ^ b[j].bit ^ 1u) & 1u);
            hw_mul_linear(&term, c0, c1);
        }
        if (i < w) {
            /* a_i = 1 and b_i = 0: L_a_i * (L_b_i + X), then X^(w-1-i) */
            memset(c1, 0, HW_NB);
            c1[0] = (uint8_t)(a[i].bit & 1u);
            hw_mul_linear(&term, a[i].tag, c1);
            memset(c1, 0, HW_NB);
            c1[0] = (uint8_t)((b[i].bit ^ 1u) & 1u);
            hw_mul_linear(&term, b[i].tag, c1);
            for (unsigned int k = 0; k + 1u + i < w; k++)
                hw_mul_linear(&term, zero, one);
        } else {
            /* all bits equal: times X */
            hw_mul_linear(&term, zero, one);
        }
        for (unsigned int k = 0; k <= term.deg; k++)
            hw_xor(out->c[k], term.c[k]);
    }
}

/* ====================================================================
 * Circuits
 * ==================================================================== */

/* One or two less-than entries over witness bits, or one against a
 * constant.  Witness bits: a (w0), b (w0) [, a' (w1), b' (w1)]. */
typedef struct {
    unsigned int w0, w1; /* w1 == 0: one entry */
    int b_const;         /* entry 0 compares a against the constant n */
    unsigned int n;
    /* For the "other pair" prover: bits to compute entry 0 with, in place
     * of the committed ones (NULL = the committed ones). */
    const unsigned int *claim;
} lt_case_t;

static voleith_circuit_t *
lt_circuit(const lt_case_t *cs, unsigned int *n_bits_out)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id a[8], b[8];
    unsigned int nb = 0;

    if (c == NULL)
        return NULL;
    for (unsigned int i = 0; i < cs->w0; i++, nb++)
        a[i] = voleith_circuit_add_witness(c);
    if (!cs->b_const)
        for (unsigned int i = 0; i < cs->w0; i++, nb++)
            b[i] = voleith_circuit_add_witness(c);
    if (cs->w1 > 0) {
        voleith_wire_id a1[8], b1[8];

        for (unsigned int i = 0; i < cs->w1; i++, nb++)
            a1[i] = voleith_circuit_add_witness(c);
        for (unsigned int i = 0; i < cs->w1; i++, nb++)
            b1[i] = voleith_circuit_add_witness(c);
        if (cs->b_const)
            for (unsigned int i = 0; i < cs->w0; i++)
                b[i] = voleith_circuit_add_const(
                    c, (uint8_t)((cs->n >> (cs->w0 - 1u - i)) & 1u));
        voleith_assert_lt_highdeg_bit(c, a, b, cs->w0);
        voleith_assert_lt_highdeg_bit(c, a1, b1, cs->w1);
    } else {
        if (cs->b_const)
            for (unsigned int i = 0; i < cs->w0; i++)
                b[i] = voleith_circuit_add_const(
                    c, (uint8_t)((cs->n >> (cs->w0 - 1u - i)) & 1u));
        voleith_assert_lt_highdeg_bit(c, a, b, cs->w0);
    }
    *n_bits_out = nb;
    return c;
}

/* hw_items_fn for lt_circuit. */
static unsigned int
lt_items(void *ud, const unsigned int *bit, const uint8_t (*tag)[HW_NB],
         hw_poly_t *items)
{
    const lt_case_t *cs = ud;
    hw_line_t a[8], b[8];
    unsigned int col = 0, n = 0;
    const unsigned int *use = cs->claim ? cs->claim : bit;

    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    for (unsigned int i = 0; i < cs->w0; i++, col++) {
        memcpy(a[i].tag, tag[col], HW_NB);
        a[i].bit = use[col];
    }
    for (unsigned int i = 0; i < cs->w0; i++) {
        if (cs->b_const) {
            b[i].bit = (cs->n >> (cs->w0 - 1u - i)) & 1u; /* tag 0 */
        } else {
            memcpy(b[i].tag, tag[col], HW_NB);
            b[i].bit = use[col];
            col++;
        }
    }
    lt_def_poly(&items[n++], a, b, cs->w0);
    if (cs->w1 > 0) {
        memset(a, 0, sizeof(a));
        memset(b, 0, sizeof(b));
        for (unsigned int i = 0; i < cs->w1; i++, col++) {
            memcpy(a[i].tag, tag[col], HW_NB);
            a[i].bit = bit[col];
        }
        for (unsigned int i = 0; i < cs->w1; i++, col++) {
            memcpy(b[i].tag, tag[col], HW_NB);
            b[i].bit = bit[col];
        }
        lt_def_poly(&items[n++], a, b, cs->w1);
    }
    return n;
}

/* Bits of v, w of them, most significant first, into out[]. */
static void
msb_bits(unsigned int *out, unsigned int v, unsigned int w)
{
    for (unsigned int i = 0; i < w; i++)
        out[i] = (v >> (w - 1u - i)) & 1u;
}

/* ====================================================================
 * 1. Evaluator
 * ==================================================================== */

static void
test_evaluator(void)
{
    char name[96];

    printf("evaluator\n");
    for (unsigned int w = 1; w <= 8u; w++) {
        lt_case_t cs = {w, 0, 0, 0, NULL};
        unsigned int nb, wrong = 0;
        voleith_circuit_t *c = lt_circuit(&cs, &nb);
        uint8_t wit[2] = {0}, vals[8], inst = 0;

        for (unsigned int a = 0; a < (1u << w); a++)
            for (unsigned int b = 0; b < (1u << w); b++) {
                unsigned int bits[16];

                msb_bits(bits, a, w);
                msb_bits(bits + w, b, w);
                for (unsigned int i = 0; i < 2u * w; i++)
                    set_bit(wit, i, bits[i]);
                if (voleith_circuit_eval(c, wit, &inst, vals) != (a < b))
                    wrong++;
            }
        snprintf(name, sizeof(name),
                 "evaluator, width %u: accepts exactly a < b (%u pairs)", w,
                 1u << (2u * w));
        check(name, wrong == 0);
        voleith_circuit_free(c);
    }
    {
        unsigned int wrong = 0;

        for (unsigned int n = 0; n < 32u; n++) {
            lt_case_t cs = {5, 0, 1, n, NULL};
            unsigned int nb;
            voleith_circuit_t *c = lt_circuit(&cs, &nb);
            uint8_t wit[1], vals[8], inst = 0;

            for (unsigned int a = 0; a < 32u; a++) {
                unsigned int bits[5];

                msb_bits(bits, a, 5);
                wit[0] = 0;
                for (unsigned int i = 0; i < 5u; i++)
                    set_bit(wit, i, bits[i]);
                if (voleith_circuit_eval(c, wit, &inst, vals) != (a < n))
                    wrong++;
            }
            voleith_circuit_free(c);
        }
        check("evaluator, width 5 against every constant: exactly a < n",
              wrong == 0);
    }
}

/* ====================================================================
 * 2. Builder
 * ==================================================================== */

static void
test_builder(void)
{
    voleith_wire_id w[64];
    voleith_circuit_t *c;

    printf("builder\n");
    c = voleith_circuit_new();
    for (unsigned int i = 0; i < 64u; i++)
        w[i] = voleith_circuit_add_witness(c);
    voleith_assert_lt_highdeg_bit(c, w, w + 7, 7);
    check("width 7: ok, degree 8, one entry of 14 wires, validates",
          voleith_circuit_ok(c) && voleith_circuit_qs_degree(c) == 8u &&
              voleith_circuit_highdeg_count(c) == 1u &&
              voleith_circuit_highdeg_entries(c)[0].relation ==
                  VOLEITH_HIGHDEG_LT &&
              voleith_circuit_highdeg_entries(c)[0].n_wires == 14u &&
              voleith_circuit_highdeg_entries(c)[0].degree == 8u &&
              voleith_circuit_and_gate_count(c) == 0u &&
              voleith_qs_ell(c) == 64u && voleith_circuit_validate(c) == 0);
    voleith_assert_lt_highdeg_bit(c, w, w + 31, 31);
    check("width 31: ok, degree 32 (the largest)",
          voleith_circuit_ok(c) && voleith_circuit_qs_degree(c) == 32u);
    voleith_circuit_free(c);

    c = voleith_circuit_new();
    for (unsigned int i = 0; i < 64u; i++)
        w[i] = voleith_circuit_add_witness(c);
    voleith_assert_lt_highdeg_bit(c, w, w + 32, 32);
    check("width 32 (degree 33): ok flag cleared, nothing added",
          !voleith_circuit_ok(c) && voleith_circuit_highdeg_count(c) == 0u);
    voleith_circuit_free(c);

    c = voleith_circuit_new();
    w[0] = voleith_circuit_add_witness(c);
    voleith_assert_lt_highdeg_bit(c, w, w, 0);
    check("width 0: ok flag cleared", !voleith_circuit_ok(c));
    voleith_circuit_free(c);

    c = voleith_circuit_new();
    w[0] = voleith_circuit_add_witness(c);
    voleith_assert_lt_highdeg_bit(c, NULL, w, 1);
    check("NULL a: ok flag cleared", !voleith_circuit_ok(c));
    voleith_circuit_free(c);

    c = voleith_circuit_new();
    w[0] = voleith_circuit_add_witness(c);
    voleith_assert_lt_highdeg_bit(c, w, NULL, 1);
    check("NULL b: ok flag cleared", !voleith_circuit_ok(c));
    voleith_circuit_free(c);
}

/* ====================================================================
 * 3. Library prover and verifier, v3 QuickSilver layer
 * ==================================================================== */

/* 1 accepted, 0 rejected by the verifier, -1 refused by the prover. */
static int
lib_run(const voleith_circuit_t *c, const uint8_t *wit)
{
    unsigned int d = voleith_circuit_qs_degree(c), nmask = d + 3u;
    size_t ell = voleith_qs_ell(c);
    uint8_t u[4], dd[4] = {0}, inst = 0;
    uint8_t Vd[HW_BITS][HW_NB], Qd[HW_BITS][HW_NB];
    uint8_t ubar[(VOLEITH_QS_D_MAX + 3u) * HW_NB];
    uint8_t vbar[(VOLEITH_QS_D_MAX + 3u) * HW_NB];
    uint8_t qbar[(VOLEITH_QS_D_MAX + 3u) * HW_NB];
    uint8_t delta[HW_NB], ch2[3u * HW_NB + 8u], m[HW_NB];
    uint8_t A[VOLEITH_QS_COEFFS_MAX][32], a0v[32];
    uint8_t *a_out[VOLEITH_QS_COEFFS_MAX];
    const uint8_t *a_in[VOLEITH_QS_COEFFS_MAX];
    const uint8_t *Vc[HW_BITS], *Qc[HW_BITS];

    if (ell > HW_BITS)
        return -2;
    prng_fill(u, sizeof(u));
    prng_fill(delta, HW_NB);
    prng_fill(ch2, sizeof(ch2));
    for (size_t j = 0; j < ell; j++) {
        prng_fill(Vd[j], HW_NB);
        memcpy(Qd[j], Vd[j], HW_NB);
        if ((u[j >> 3] >> (j & 7u)) & 1u)
            hw_xor(Qd[j], delta);
        Vc[j] = Vd[j];
        Qc[j] = Qd[j];
    }
    for (unsigned int j = 0; j < nmask; j++) {
        prng_fill(ubar + j * HW_NB, HW_NB);
        prng_fill(vbar + j * HW_NB, HW_NB);
        hw_mul(m, ubar + j * HW_NB, delta);
        for (unsigned int k = 0; k < HW_NB; k++)
            qbar[j * HW_NB + k] = vbar[j * HW_NB + k] ^ m[k];
    }
    memset(A, 0, sizeof(A));
    for (unsigned int i = 0; i <= d; i++) {
        a_out[i] = A[i];
        a_in[i] = (i == 0) ? NULL : A[i];
    }
    if (voleith_qs_prove_crt(c, wit, &inst, HW_L, u, Vc, ubar, vbar, ch2, dd,
                             a_out) != 0)
        return -1;
    if (voleith_qs_verify_crt(c, &inst, HW_L, Qc, dd, qbar, delta, ch2, a_in,
                              a0v) != 0)
        return -2;
    return (memcmp(a0v, A[0], HW_NB) == 0) ? 1 : 0;
}

static void
test_library_roundtrip(void)
{
    char name[96];

    printf("library prover and verifier\n");
    for (unsigned int w = 1; w <= 6u; w++) {
        lt_case_t cs = {w, 0, 0, 0, NULL};
        unsigned int nb, wrong = 0;
        voleith_circuit_t *c = lt_circuit(&cs, &nb);

        for (unsigned int a = 0; a < (1u << w); a++)
            for (unsigned int b = 0; b < (1u << w); b++) {
                unsigned int bits[16];
                uint8_t wit[2] = {0};
                int r;

                msb_bits(bits, a, w);
                msb_bits(bits + w, b, w);
                for (unsigned int i = 0; i < 2u * w; i++)
                    set_bit(wit, i, bits[i]);
                r = lib_run(c, wit);
                if (r != ((a < b) ? 1 : -1))
                    wrong++;
            }
        snprintf(name, sizeof(name),
                 "library, width %u: a < b accepted, a >= b not proved", w);
        check(name, wrong == 0);
        voleith_circuit_free(c);
    }
}

/* ====================================================================
 * 4. and 5. Hand-written prover against the library's verifier
 * ==================================================================== */

static void
test_hand_prover(void)
{
    char name[128];

    printf("hand-written prover\n");
    for (unsigned int w = 1; w <= 6u; w++) {
        lt_case_t cs = {w, 0, 0, 0, NULL};
        unsigned int nb, wrong = 0, err = 0, acc = 0;
        voleith_circuit_t *c = lt_circuit(&cs, &nb);

        for (unsigned int a = 0; a < (1u << w); a++)
            for (unsigned int b = 0; b < (1u << w); b++) {
                unsigned int bits[16];
                int r;

                msb_bits(bits, a, w);
                msb_bits(bits + w, b, w);
                r = hw_run(c, bits, nb, lt_items, &cs);
                if (r < 0)
                    err++;
                else if (r != (a < b))
                    wrong++;
                acc += (r == 1);
            }
        snprintf(name, sizeof(name),
                 "hand prover, width %u: verifier accepts exactly a < b "
                 "(%u pairs, %u accepted)",
                 w, 1u << (2u * w), acc);
        check(name, wrong == 0 && err == 0 &&
                        acc == (1u << w) * ((1u << w) - 1u) / 2u);
        voleith_circuit_free(c);
    }

    /* Against a constant (the range check idx < n). */
    {
        unsigned int wrong = 0, err = 0;

        for (unsigned int n = 0; n < 16u; n++) {
            lt_case_t cs = {4, 0, 1, n, NULL};
            unsigned int nb;
            voleith_circuit_t *c = lt_circuit(&cs, &nb);

            for (unsigned int a = 0; a < 16u; a++) {
                unsigned int bits[4];
                int r;

                msb_bits(bits, a, 4);
                r = hw_run(c, bits, nb, lt_items, &cs);
                if (r < 0)
                    err++;
                else if (r != (a < n))
                    wrong++;
            }
            voleith_circuit_free(c);
        }
        check("hand prover, width 4 against every constant: exactly a < n",
              wrong == 0 && err == 0);
    }

    /* Two entries, widths 2 and 5: the circuit's degree is 6 and the
     * width-2 entry (degree 3) is raised by 3. */
    {
        lt_case_t cs = {2, 5, 0, 0, NULL};
        unsigned int nb, wrong = 0, err = 0;
        voleith_circuit_t *c = lt_circuit(&cs, &nb);
        static const unsigned int big[4][2] = {
            {3, 17}, {17, 3}, {30, 31}, {12, 12}};

        for (unsigned int a = 0; a < 4u; a++)
            for (unsigned int b = 0; b < 4u; b++)
                for (unsigned int k = 0; k < 4u; k++) {
                    unsigned int bits[14];
                    int want = (a < b) && (big[k][0] < big[k][1]);
                    int r;

                    msb_bits(bits, a, 2);
                    msb_bits(bits + 2, b, 2);
                    msb_bits(bits + 4, big[k][0], 5);
                    msb_bits(bits + 9, big[k][1], 5);
                    r = hw_run(c, bits, nb, lt_items, &cs);
                    if (r < 0)
                        err++;
                    else if (r != want)
                        wrong++;
                }
        check("hand prover, widths 2 and 5 in one circuit (degree 6): "
              "accepted exactly when both hold",
              voleith_circuit_qs_degree(c) == 6u && wrong == 0 && err == 0);
        voleith_circuit_free(c);
    }
}

static void
test_hand_prover_other_pair(void)
{
    lt_case_t cs = {4, 0, 0, 0, NULL};
    unsigned int nb, accepted = 0, err = 0, n = 0;
    voleith_circuit_t *c = lt_circuit(&cs, &nb);

    printf("hand-written prover, coefficients of another pair\n");
    /* Commit (a, b) with a >= b; send the coefficients G would have for
     * (a', b') with a' < b', on the same tags. */
    for (unsigned int a = 0; a < 16u; a++)
        for (unsigned int b = 0; b <= a; b++)
            for (unsigned int k = 0; k < 3u; k++) {
                static const unsigned int other[3][2] = {
                    {0, 15}, {7, 8}, {0, 1}};
                unsigned int bits[8], claim[8];
                int r;

                msb_bits(bits, a, 4);
                msb_bits(bits + 4, b, 4);
                msb_bits(claim, other[k][0], 4);
                msb_bits(claim + 4, other[k][1], 4);
                cs.claim = claim;
                r = hw_run(c, bits, nb, lt_items, &cs);
                n++;
                if (r < 0)
                    err++;
                else if (r == 1)
                    accepted++;
            }
    check("a >= b committed, coefficients of a true pair sent: all rejected",
          n == 408u && accepted == 0 && err == 0);
    voleith_circuit_free(c);
}

/* ====================================================================
 * 6. Full proof: an ascending chain with a constant bound
 * ==================================================================== */

#define CH_T 6u
#define CH_W 16u
#define CH_N 39145u /* n of the 128_5 opener set; below 2^16 */

static voleith_circuit_t *
chain_circuit(void)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id idx[CH_T * CH_W], nw[CH_W];

    if (c == NULL)
        return NULL;
    for (unsigned int i = 0; i < CH_T * CH_W; i++)
        idx[i] = voleith_circuit_add_witness(c);
    for (unsigned int k = 0; k + 1u < CH_T; k++)
        voleith_assert_lt_highdeg_bit(c, idx + k * CH_W, idx + (k + 1u) * CH_W,
                                      CH_W);
    for (unsigned int b = 0; b < CH_W; b++)
        nw[b] = voleith_circuit_add_const(
            c, (uint8_t)((CH_N >> (CH_W - 1u - b)) & 1u));
    voleith_assert_lt_highdeg_bit(c, idx + (CH_T - 1u) * CH_W, nw, CH_W);
    return c;
}

static void
chain_witness(uint8_t *wit, const uint32_t *idx)
{
    memset(wit, 0, (CH_T * CH_W + 7u) / 8u);
    for (unsigned int k = 0; k < CH_T; k++)
        for (unsigned int b = 0; b < CH_W; b++)
            set_bit(wit, k * CH_W + b, (idx[k] >> (CH_W - 1u - b)) & 1u);
}

static void
test_full_proof(void)
{
    const voleith_params_t *P = &voleith_params_em_128f_v3;
    static const uint32_t good[CH_T] = {0, 1, 7829, 7830, 39000, 39144};
    static const uint32_t swapped[CH_T] = {1, 0, 7829, 7830, 39000, 39144};
    static const uint32_t dup[CH_T] = {0, 1, 7829, 7829, 39000, 39144};
    static const uint32_t at_n[CH_T] = {0, 1, 7829, 7830, 39000, 39145};
    static const uint32_t above[CH_T] = {0, 1, 7829, 7830, 39000, 65535};
    const size_t wlen = (CH_T * CH_W + 7u) / 8u;
    uint8_t wit[(CH_T * CH_W + 7u) / 8u], inst = 0, fs[32], seed[16];
    voleith_circuit_t *c = chain_circuit();
    voleith_proof_t p1 = {NULL, 0}, p2 = {NULL, 0}, pbad = {NULL, 0};
    voleith_threading_opts_t pool = {.nthreads = 4};
    int r;

    printf("full proof, ascending chain with a bound\n");
    for (unsigned int i = 0; i < sizeof(fs); i++)
        fs[i] = (uint8_t)(0x30u + i);
    /* The chain commits 96 bits, fewer than lambda, and one-shot proving
     * refuses such a witness without caller randomness (proof.h, "seed").
     * Every prove call below passes the same seed, so the negative cases
     * differ from the accepted one in the witness only. */
    for (unsigned int i = 0; i < sizeof(seed); i++)
        seed[i] = (uint8_t)(0xa7u ^ (5u * i));
    check("chain circuit: ok, degree 17, 6 entries, no AND gate",
          c != NULL && voleith_circuit_ok(c) &&
              voleith_circuit_qs_degree(c) == CH_W + 1u &&
              voleith_circuit_highdeg_count(c) == CH_T &&
              voleith_circuit_and_gate_count(c) == 0u &&
              voleith_circuit_validate(c) == 0);

    chain_witness(wit, good);
    r = voleith_prove(&p1, P, c, wit, wlen, &inst, 0, fs, sizeof(fs), NULL,
                      seed);
    check("ascending chain below n: proved", r == 0);
    check("ascending chain below n: verifies",
          r == 0 &&
              voleith_verify(&p1, P, c, &inst, 0, fs, sizeof(fs), NULL) == 0);
    r = voleith_prove(&p2, P, c, wit, wlen, &inst, 0, fs, sizeof(fs), &pool,
                      seed);
    check("pooled proof equals the serial proof",
          r == 0 && p1.len == p2.len && p1.data != NULL &&
              memcmp(p1.data, p2.data, p1.len) == 0);
    check("pooled verify accepts",
          r == 0 &&
              voleith_verify(&p2, P, c, &inst, 0, fs, sizeof(fs), &pool) == 0);
    if (p1.data != NULL && p1.len > 40u) {
        /* A changed proof byte is rejected. */
        p1.data[p1.len / 2u] ^= 0x01;
        check("a changed proof byte is rejected",
              voleith_verify(&p1, P, c, &inst, 0, fs, sizeof(fs), NULL) != 0);
        p1.data[p1.len / 2u] ^= 0x01;
    }

    check("the same chain without a seed is refused (96 committed bits)",
          voleith_prove(&pbad, P, c, wit, wlen, &inst, 0, fs, sizeof(fs), NULL,
                        NULL) != 0);
    voleith_proof_free(&pbad);

    chain_witness(wit, swapped);
    check("two indices swapped: not proved",
          voleith_prove(&pbad, P, c, wit, wlen, &inst, 0, fs, sizeof(fs), NULL,
                        seed) != 0);
    voleith_proof_free(&pbad);
    chain_witness(wit, dup);
    check("a repeated index: not proved",
          voleith_prove(&pbad, P, c, wit, wlen, &inst, 0, fs, sizeof(fs), NULL,
                        seed) != 0);
    voleith_proof_free(&pbad);
    chain_witness(wit, at_n);
    check("last index equal to n: not proved",
          voleith_prove(&pbad, P, c, wit, wlen, &inst, 0, fs, sizeof(fs), NULL,
                        seed) != 0);
    voleith_proof_free(&pbad);
    chain_witness(wit, above);
    check("last index above n: not proved",
          voleith_prove(&pbad, P, c, wit, wlen, &inst, 0, fs, sizeof(fs), NULL,
                        seed) != 0);
    voleith_proof_free(&pbad);

    voleith_proof_free(&p1);
    voleith_proof_free(&p2);
    voleith_circuit_free(c);
}

int
main(void)
{
    printf("=== zero-slot less-than constraint, base GF(2) ===\n");
    test_evaluator();
    test_builder();
    test_library_roundtrip();
    test_hand_prover();
    test_hand_prover_other_pair();
    test_full_proof();
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
