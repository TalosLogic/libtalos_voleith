/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * crt_bilinear.c - bilinear polynomial-product algorithms over F2 (spec
 * Appendix B.3).  See crt_bilinear.h for the representation, the
 * derive-the-output approach, and the public-data / not-constant-time
 * note.
 *
 * The constructions implemented here are: the base case mu(1) = 1; the
 * Karatsuba two-term and all-pairs three-term primitives; Montgomery's
 * five-term formula (its thirteen index-set gate forms, reconstruction
 * derived); the Karatsuba/Toom block split mu(n) <= mu(s) * mu(b); and
 * the short-product split mu_sh(n) <= mu(m) + 2 mu_sh(n - m).  Each
 * builder enumerates the applicable constructions and keeps the one with
 * the fewest gates, reproducing the mu / mu_sh table of Appendix B.3.
 *
 * Still to come (needed by a few places, built later in T1.2): the
 * CRT-over-small-places construction (mu(7), mu(9)) and the F4 tower for
 * degree-6 and degree-8 residues.  voleith_vcrt_bilin_full returns -1 for widths
 * that would need them.
 */

#include "crt_bilinear.h"

#include <string.h>

/*
 * A bilinear form over width-M inputs is the M x M F2 matrix with entry
 * (i, j) stored at bit i*M + j.  M <= 16, so M*M <= 256 bits, held in a
 * four-word little-endian bit vector.
 */
#define BVWORDS 4

static void
bv_zero(uint64_t v[BVWORDS])
{
    for (int i = 0; i < BVWORDS; i++)
        v[i] = 0;
}

static void
bv_copy(uint64_t d[BVWORDS], const uint64_t s[BVWORDS])
{
    for (int i = 0; i < BVWORDS; i++)
        d[i] = s[i];
}

static void
bv_xor(uint64_t d[BVWORDS], const uint64_t s[BVWORDS])
{
    for (int i = 0; i < BVWORDS; i++)
        d[i] ^= s[i];
}

static void
bv_setbit(uint64_t v[BVWORDS], unsigned int b)
{
    v[b >> 6] |= (uint64_t)1 << (b & 63);
}

/* Index of the highest set bit, or -1 if the vector is zero. */
static int
bv_high(const uint64_t v[BVWORDS])
{
    for (int w = BVWORDS - 1; w >= 0; w--)
        if (v[w] != 0)
            return w * 64 + 63 - __builtin_clzll(v[w]);
    return -1;
}

/* The rank-one form L^T R as an M x M matrix, entry (i, j) = Li AND Rj. */
static void
outer_form(uint64_t m[BVWORDS], uint32_t L, uint32_t R, unsigned int width)
{
    bv_zero(m);
    for (unsigned int i = 0; i < width; i++) {
        if (((L >> i) & 1) == 0)
            continue;
        for (unsigned int j = 0; j < width; j++)
            if ((R >> j) & 1)
                bv_setbit(m, i * width + j);
    }
}

/*
 * Derive a->O so that output coordinate k equals the target bilinear form
 * tgt[k] (an a->width x a->width matrix, entry (i, j) at bit i*width + j),
 * for k in [0, nout).  The gates a->L / a->R define rank-one forms;
 * Gaussian elimination over them expresses each target as a gate
 * combination.  Returns 0 on success, -1 if some target lies outside the
 * gates' span (a malformed construction).
 */
static int
derive_core(vcrt_bilin_t *a, const uint64_t tgt[][BVWORDS], unsigned int nout)
{
    uint64_t pval[256][BVWORDS];
    uint64_t ptag[256];
    uint8_t used[256];
    unsigned int W = a->width;

    if (nout > VCRT_BL_MAX_OUT || a->ngate > 64)
        return -1;

    /* Reduce the gate forms into a pivot-indexed echelon basis. */
    memset(used, 0, sizeof(used));
    for (unsigned int e = 0; e < a->ngate; e++) {
        uint64_t cv[BVWORDS], ct;

        outer_form(cv, a->L[e], a->R[e], W);
        ct = (uint64_t)1 << e;
        for (;;) {
            int h = bv_high(cv);
            if (h < 0)
                break; /* dependent gate: its information is already held */
            if (!used[h]) {
                used[h] = 1;
                bv_copy(pval[h], cv);
                ptag[h] = ct;
                break;
            }
            bv_xor(cv, pval[h]);
            ct ^= ptag[h];
        }
    }

    /* Express each target coordinate as a gate combination. */
    for (unsigned int k = 0; k < nout; k++) {
        uint64_t cv[BVWORDS], ct = 0;

        bv_copy(cv, tgt[k]);
        for (;;) {
            int h = bv_high(cv);
            if (h < 0)
                break;
            if (!used[h])
                return -1; /* target outside the span of the gate forms */
            bv_xor(cv, pval[h]);
            ct ^= ptag[h];
        }
        a->O[k] = ct;
    }
    a->nout = nout;
    return 0;
}

/*
 * Derive O for the convolution: output k is the sum of products a_i b_j
 * with i + j == k (k in [0, nout), nout = 2*width-1 for a full product or
 * width for a short product modulo x^width).
 */
static int
derive_conv(vcrt_bilin_t *a, unsigned int nout)
{
    uint64_t tgt[VCRT_BL_MAX_OUT][BVWORDS];
    unsigned int W = a->width;

    if (nout > VCRT_BL_MAX_OUT)
        return -1;
    for (unsigned int k = 0; k < nout; k++) {
        bv_zero(tgt[k]);
        for (unsigned int i = 0; i < W; i++)
            for (unsigned int j = 0; j < W; j++)
                if (i + j == k)
                    bv_setbit(tgt[k], i * W + j);
    }
    return derive_core(a, tgt, nout);
}

/*
 * Fill the gate forms of the primitive construction for width n, or
 * return -1 if none applies.  L == R for all of these.
 */
static int
set_primitive(unsigned int n, vcrt_bilin_t *a)
{
    /* Montgomery's thirteen index sets over five coefficients (B.3). */
    static const uint32_t mont5[13] = {0x1f, 0x1d, 0x17, 0x1b, 0x0d, 0x16, 0x18,
                                       0x03, 0x11, 0x10, 0x08, 0x02, 0x01};
    /* Three-term product: faest-ref's six index sets (order and forms
     * pinned byte-exact against the reference tables). */
    static const uint32_t pair3[6] = {0x4, 0x1, 0x7, 0x6, 0x5, 0x3};
    /* Karatsuba two-term in the reference's order: a1, a0, a0 + a1 (high
     * coefficient first), which propagates through the block split and the
     * short-product split to match faest-ref. */
    static const uint32_t karat2[3] = {0x2, 0x1, 0x3};
    /* The single-coefficient base case mu(1). */
    static const uint32_t base1[1] = {0x1};
    const uint32_t *masks;
    unsigned int g;

    switch (n) {
    case 1:
        masks = base1;
        g = 1;
        break;
    case 2:
        masks = karat2;
        g = 3;
        break;
    case 3:
        masks = pair3;
        g = 6;
        break;
    case 5:
        masks = mont5;
        g = 13;
        break;
    default:
        return -1;
    }
    a->width = n;
    a->ngate = g;
    for (unsigned int e = 0; e < g; e++) {
        a->L[e] = masks[e];
        a->R[e] = masks[e];
    }
    return 0;
}

static int build_full(unsigned int n, vcrt_bilin_t *out);
static int build_short(unsigned int n, vcrt_bilin_t *out);
static int build_crt(unsigned int n, vcrt_bilin_t *out);

static void
keep_best(const vcrt_bilin_t *cand, vcrt_bilin_t *best, int *have)
{
    if (!*have || cand->ngate < best->ngate) {
        *best = *cand;
        *have = 1;
    }
}

/*
 * Tensor the gate forms of the outer (s-term) and inner (b-term)
 * algorithms into a width-n block-split algorithm.  Input coefficient p
 * is block p/b, position p%b; gate (i, j) ANDs the two sub-forms.
 */
static void
tensor_forms(const vcrt_bilin_t *as, const vcrt_bilin_t *ab, unsigned int n,
             unsigned int b, vcrt_bilin_t *out)
{
    unsigned int g = 0;

    for (unsigned int i = 0; i < as->ngate; i++) {
        for (unsigned int j = 0; j < ab->ngate; j++) {
            uint32_t lm = 0, rm = 0;

            for (unsigned int p = 0; p < n; p++) {
                unsigned int blk = p / b, pos = p % b;

                if (((as->L[i] >> blk) & 1) && ((ab->L[j] >> pos) & 1))
                    lm |= (uint32_t)1 << p;
                if (((as->R[i] >> blk) & 1) && ((ab->R[j] >> pos) & 1))
                    rm |= (uint32_t)1 << p;
            }
            out->L[g] = lm;
            out->R[g] = rm;
            g++;
        }
    }
    out->width = n;
    out->ngate = g;
}

static int
build_full(unsigned int n, vcrt_bilin_t *out)
{
    vcrt_bilin_t cand, best;
    int have = 0;

    if (n == 0 || n > VCRT_BL_MAX_WIDTH)
        return -1;

    if (set_primitive(n, &cand) == 0 && derive_conv(&cand, 2 * n - 1) == 0)
        keep_best(&cand, &best, &have);

    for (unsigned int s = 2; s < n; s++) {
        vcrt_bilin_t as, ab;
        unsigned int b = (n + s - 1) / s;

        if (build_full(s, &as) != 0 || build_full(b, &ab) != 0)
            continue;
        if (as.ngate * ab.ngate > VCRT_BL_MAX_GATES)
            continue;
        tensor_forms(&as, &ab, n, b, &cand);
        if (derive_conv(&cand, 2 * n - 1) == 0)
            keep_best(&cand, &best, &have);
    }

    /* Degrees that the primitives and block split cannot reach optimally
     * (7, 9) are served by the CRT-over-small-places construction. */
    if (build_crt(n, &cand) == 0)
        keep_best(&cand, &best, &have);

    if (!have)
        return -1;
    *out = best;
    return 0;
}

/*
 * Assemble the short-product split at m: the full product of the low m
 * coefficients, plus the two cross short products of size n - m (the
 * A1*B1 term vanishes modulo x^n since 2m >= n).
 */
static void
assemble_short_split(const vcrt_bilin_t *am, const vcrt_bilin_t *sm,
                     unsigned int m, unsigned int n, vcrt_bilin_t *out)
{
    unsigned int g = 0;

    for (unsigned int e = 0; e < am->ngate; e++) {
        out->L[g] = am->L[e];
        out->R[g] = am->R[e];
        g++;
    }
    for (unsigned int e = 0; e < sm->ngate; e++) {
        out->L[g] = sm->L[e];      /* A0 low n - m */
        out->R[g] = sm->R[e] << m; /* B1 high n - m */
        g++;
    }
    for (unsigned int e = 0; e < sm->ngate; e++) {
        out->L[g] = sm->L[e] << m; /* A1 high n - m */
        out->R[g] = sm->R[e];      /* B0 low n - m */
        g++;
    }
    out->width = n;
    out->ngate = g;
}

static int
build_short(unsigned int n, vcrt_bilin_t *out)
{
    vcrt_bilin_t cand, best;
    int have = 0;

    if (n == 0 || n > VCRT_BL_MAX_WIDTH)
        return -1;

    /* Truncate the full product to its low n coordinates. */
    if (build_full(n, &cand) == 0 && derive_conv(&cand, n) == 0)
        keep_best(&cand, &best, &have);

    for (unsigned int m = (n + 1) / 2; m < n; m++) {
        vcrt_bilin_t am, sm;

        if (build_full(m, &am) != 0 || build_short(n - m, &sm) != 0)
            continue;
        if (am.ngate + 2 * sm.ngate > VCRT_BL_MAX_GATES)
            continue;
        assemble_short_split(&am, &sm, m, n, &cand);
        if (derive_conv(&cand, n) == 0)
            keep_best(&cand, &best, &have);
    }

    if (!have)
        return -1;
    *out = best;
    return 0;
}

/*
 * The CRT-over-small-places full product (spec Appendix B.3): recover the
 * degree-(2n-2) product from its residues at sub-places whose degrees sum
 * to at least 2n-1.  Each sub-place contributes the gates of its own
 * residue-of-product algorithm (a short product for x^e / (x+1)^e /
 * infinity, a full product for a small irreducible), with the sub-place's
 * residue map pre-composed onto the gate forms; the global output O is
 * derived against the full convolution.
 *
 * Only degrees 7 and 9 need this (the primitives and block split are
 * optimal below, the F4 tower handles the even places above), and both
 * use only degree-<=3 sub-places, so the recursion bottoms out at once.
 * The two portfolios reproduce mu(7)=22 and mu(9)=30 under the B.3 cost
 * model; the gate-count assertion in tests/test_crt_bilinear.c pins that.
 */
static int
build_crt(unsigned int n, vcrt_bilin_t *out)
{
    enum { SUB_INF, SUB_X, SUB_XP1, SUB_IRRED };
    struct subplace {
        int kind;
        unsigned int mult;
        uint32_t q;      /* the irreducible, for SUB_IRRED */
        unsigned int qd; /* its degree */
    };
    /* infinity^1, x^1, (x+1)^3, (x^2+x+1), and two cubics: degrees sum to
     * 13 = 2*7-1 at cost 1 + 1 + 5 + 3 + 6 + 6 = 22.  The x / (x+1)
     * multiplicities follow the reference generator's crt_search order. */
    static const struct subplace p7[6] = {
        {SUB_INF, 1, 0, 0},     {SUB_X, 1, 0, 0},       {SUB_XP1, 3, 0, 0},
        {SUB_IRRED, 1, 0x7, 2}, {SUB_IRRED, 1, 0xb, 3}, {SUB_IRRED, 1, 0xd, 3}};
    /* infinity^3, x^3, (x+1)^3, (x^2+x+1), and two cubics: degrees sum to
     * 17 = 2*9-1 at cost 5 + 5 + 5 + 3 + 6 + 6 = 30. */
    static const struct subplace p9[6] = {
        {SUB_INF, 3, 0, 0},     {SUB_X, 3, 0, 0},       {SUB_XP1, 3, 0, 0},
        {SUB_IRRED, 1, 0x7, 2}, {SUB_IRRED, 1, 0xb, 3}, {SUB_IRRED, 1, 0xd, 3}};
    const struct subplace *sp;
    unsigned int ns = 6, g = 0;

    if (n == 7)
        sp = p7;
    else if (n == 9)
        sp = p9;
    else
        return -1;

    for (unsigned int s = 0; s < ns; s++) {
        uint32_t res[VCRT_BL_MAX_WIDTH];
        vcrt_bilin_t a;
        unsigned int deg;

        switch (sp[s].kind) {
        case SUB_X: /* residue mod x^mult: the low coefficients */
            deg = sp[s].mult;
            if (build_short(deg, &a) != 0)
                return -1;
            for (unsigned int c = 0; c < deg; c++)
                res[c] = (uint32_t)1 << c;
            break;
        case SUB_XP1: /* mod (x+1)^mult in the shifted basis: C(j, c) mod 2 */
            deg = sp[s].mult;
            if (build_short(deg, &a) != 0)
                return -1;
            for (unsigned int c = 0; c < deg; c++) {
                res[c] = 0;
                for (unsigned int j = 0; j < n; j++)
                    if ((j & c) == c)
                        res[c] |= (uint32_t)1 << j;
            }
            break;
        case SUB_INF: /* residue at infinity: the top coefficients, reversed */
            deg = sp[s].mult;
            if (build_short(deg, &a) != 0)
                return -1;
            for (unsigned int c = 0; c < deg; c++)
                res[c] = (uint32_t)1 << (n - 1 - c);
            break;
        default: { /* SUB_IRRED, multiplicity 1: residue mod q via x^j mod q */
            uint32_t xj = 1;

            deg = sp[s].qd;
            if (build_full(deg, &a) != 0)
                return -1;
            for (unsigned int c = 0; c < deg; c++)
                res[c] = 0;
            for (unsigned int j = 0; j < n; j++) {
                for (unsigned int c = 0; c < deg; c++)
                    if ((xj >> c) & 1)
                        res[c] |= (uint32_t)1 << j;
                xj <<= 1;
                if (xj & ((uint32_t)1 << deg))
                    xj ^= sp[s].q;
            }
            break;
        }
        }

        if (g + a.ngate > VCRT_BL_MAX_GATES)
            return -1;
        for (unsigned int e = 0; e < a.ngate; e++) {
            uint32_t ln = 0, rn = 0;

            for (unsigned int c = 0; c < deg; c++) {
                if ((a.L[e] >> c) & 1)
                    ln ^= res[c];
                if ((a.R[e] >> c) & 1)
                    rn ^= res[c];
            }
            out->L[g] = ln;
            out->R[g] = rn;
            g++;
        }
    }
    out->width = n;
    out->ngate = g;
    return derive_conv(out, 2 * n - 1);
}

/*
 * F4 tower for even-degree residues (spec Appendix B.3).  A degree-d = 2m
 * irreducible q makes F_{2^d} an m-dimensional F4-vector space, so
 * multiplication modulo q is an F4-polynomial product, evaluated at the
 * rational points {0, 1, w, w^2, infinity} of the F4 projective line and,
 * for m = 4, one degree-2 place (an F16 point).  Each F4-multiplication is
 * three bit multiplications (Karatsuba over F4), so the residue costs
 * 5*3 = 15 gates at degree 6 and 5*3 + 9 = 24 at degree 8, matching
 * cost(q) in crt_places.c.
 *
 * Only the gate forms are produced here; the F4-linear evaluation and
 * interpolation are free and folded into the derived output O, which is
 * solved against the multiply-modulo-q target rather than the convolution.
 *
 * The representation follows the reference generator so the gates come out
 * byte-identical (App. B.3 fixes the construction but not these choices; the
 * spec delegates them to the reference tables, Remark B.1).  F4 is built as
 * F2[w]/(w^2+w+1) with the standard multiplication table, F_{2^d} as the
 * tower F4[y]/Q where Q is the first monic irreducible F4 polynomial of
 * degree m = d/2 (constant coefficient varying slowest), and x is embedded
 * as the first root of q in that tower under the same enumeration.  The
 * evaluation points are 0, 1, w, w^2, infinity (and for d = 8 one degree-2
 * place built from the first degree-2 F4 irreducible), and each
 * F4-multiplication expands to the three bit gates (c0, c1, c0 + c1).
 */

/* a modulo q over F2 (q nonzero). */
static uint32_t
pmod(uint32_t a, uint32_t q)
{
    int dq = 31 - __builtin_clz(q);

    while (a != 0) {
        int da = 31 - __builtin_clz(a);

        if (da < dq)
            break;
        a ^= q << (da - dq);
    }
    return a;
}

/*
 * F4 = {0, 1, 2, 3} with 2 = w, 3 = w^2 and the multiplication table below
 * (the reference convention).  An F4 polynomial is a little-endian array of
 * these nibbles; F4POLY_MAX bounds every length arising here (m + 1 for the
 * tower modulus, 2m - 1 for a product, m <= 4).
 */
static const unsigned int f4m[4][4] = {
    {0, 0, 0, 0}, {0, 1, 2, 3}, {0, 2, 3, 1}, {0, 3, 1, 2}};

#define F4POLY_MAX 10

static unsigned int
f4_mul(unsigned int a, unsigned int b)
{
    return f4m[a][b];
}

static unsigned int
f4_pow(unsigned int a, unsigned int e)
{
    unsigned int r = 1;

    for (unsigned int i = 0; i < e; i++)
        r = f4_mul(r, a);
    return r;
}

/* Evaluate the F4 polynomial p (length n) at u in F4. */
static unsigned int
f4_eval(const unsigned int *p, unsigned int n, unsigned int u)
{
    unsigned int acc = 0;

    for (int i = (int)n - 1; i >= 0; i--)
        acc = f4_mul(acc, u) ^ p[i];
    return acc;
}

/* Return 1 if the F4 polynomial p (length n) has a root in F4. */
static int
f4_has_root(const unsigned int *p, unsigned int n)
{
    for (unsigned int u = 0; u < 4; u++)
        if (f4_eval(p, n, u) == 0)
            return 1;
    return 0;
}

/* r := a (length la) times b (length lb) over F4; returns the length. */
static unsigned int
f4_polymul(const unsigned int *a, unsigned int la, const unsigned int *b,
           unsigned int lb, unsigned int *r)
{
    unsigned int lr = la + lb - 1;

    for (unsigned int i = 0; i < lr; i++)
        r[i] = 0;
    for (unsigned int i = 0; i < la; i++)
        if (a[i])
            for (unsigned int j = 0; j < lb; j++)
                r[i + j] ^= f4_mul(a[i], b[j]);
    return lr;
}

/*
 * r := a (length la) mod the monic F4 polynomial q (length lq); r has the
 * fixed length lq - 1 (zero-padded as needed).
 */
static void
f4_polymod(const unsigned int *a, unsigned int la, const unsigned int *q,
           unsigned int lq, unsigned int *r)
{
    unsigned int w[F4POLY_MAX], dq = lq - 1;

    for (unsigned int i = 0; i < F4POLY_MAX; i++)
        w[i] = (i < la) ? a[i] : 0;
    for (int i = (int)la - 1; i >= (int)dq; i--) {
        unsigned int c = w[i];

        if (c)
            for (unsigned int j = 0; j <= dq; j++)
                w[i - dq + j] ^= f4_mul(c, q[j]);
    }
    for (unsigned int i = 0; i < dq; i++)
        r[i] = w[i];
}

/*
 * The first monic irreducible F4 polynomial of degree m (the tower
 * modulus), enumerating coefficient tuples with the constant term varying
 * slowest, into q (its m + 1 coefficients).  Degrees 2 and 3 are
 * irreducible iff root-free; degree 4 must also have no quadratic factor.
 */
static void
f4_first_irreducible(unsigned int m, unsigned int *q)
{
    unsigned int quads[16][3], nq = 0;

    if (m == 4) {
        for (unsigned int n = 0; n < 16; n++) {
            unsigned int p[3];

            p[0] = (n >> 2) & 3;
            p[1] = n & 3;
            p[2] = 1;
            if (!f4_has_root(p, 3)) {
                quads[nq][0] = p[0];
                quads[nq][1] = p[1];
                quads[nq][2] = p[2];
                nq++;
            }
        }
    }
    for (unsigned long n = 0;; n++) {
        unsigned int p[F4POLY_MAX];
        int ok = 1;

        for (unsigned int j = 0; j < m; j++)
            p[j] = (unsigned int)(n >> (2 * (m - 1 - j))) & 3;
        p[m] = 1;
        if (f4_has_root(p, m + 1))
            continue;
        for (unsigned int k = 0; k < nq && ok; k++) {
            unsigned int rem[F4POLY_MAX];

            f4_polymod(p, m + 1, quads[k], 3, rem);
            if (rem[0] == 0 && rem[1] == 0)
                ok = 0;
        }
        if (ok) {
            for (unsigned int j = 0; j <= m; j++)
                q[j] = p[j];
            return;
        }
    }
}

/*
 * The bit forms (c0, c1) of one F4 evaluation form `l` (length m), read off
 * the tower-coordinate forms `mrows` (mrows[2j] / mrows[2j+1] give F4
 * coordinate j of the input over the residue coordinates).
 */
static void
f4_form_bits(const unsigned int *l, unsigned int m, const uint32_t *mrows,
             uint32_t *p, uint32_t *r)
{
    *p = 0;
    *r = 0;
    for (unsigned int j = 0; j < m; j++) {
        unsigned int c = l[j];

        if (c == 0)
            continue;
        if (c & 1) {
            *p ^= mrows[2 * j];
            *r ^= mrows[2 * j + 1];
        }
        if (c & 2) {
            *p ^= mrows[2 * j + 1];
            *r ^= mrows[2 * j] ^ mrows[2 * j + 1];
        }
    }
}

static int
build_f4(uint32_t q, unsigned int d, vcrt_bilin_t *out)
{
    uint64_t tgt[VCRT_BL_MAX_OUT][BVWORDS];
    unsigned int tower[F4POLY_MAX], rho[F4POLY_MAX], power[F4POLY_MAX];
    unsigned int forms[8][VCRT_BL_MAX_WIDTH]; /* up to 8 F4 evaluation forms */
    uint32_t cols[VCRT_BL_MAX_WIDTH], mrows[VCRT_BL_MAX_WIDTH];
    unsigned int m = d / 2, nf = 0, g = 0;
    int found = 0;

    if ((d != 6 && d != 8) || d > VCRT_BL_MAX_WIDTH)
        return -1;

    f4_first_irreducible(m, tower);

    /* x's image: the first root of q in the tower F4[y]/tower, enumerating
     * tower elements with the constant F4 coordinate varying slowest. */
    for (unsigned long n = 0; n < (1UL << (2 * m)) && !found; n++) {
        unsigned int cand[F4POLY_MAX], acc[F4POLY_MAX];
        int zero = 1;

        for (unsigned int j = 0; j < m; j++)
            cand[j] = (unsigned int)(n >> (2 * (m - 1 - j))) & 3;
        for (unsigned int j = 0; j < m; j++)
            acc[j] = 0;
        for (int i = (int)d; i >= 0; i--) {
            unsigned int prod[F4POLY_MAX];

            f4_polymul(acc, m, cand, m, prod);
            f4_polymod(prod, 2 * m - 1, tower, m + 1, acc);
            if ((q >> (unsigned int)i) & 1)
                acc[0] ^= 1;
        }
        for (unsigned int j = 0; j < m; j++)
            if (acc[j])
                zero = 0;
        if (zero) {
            for (unsigned int j = 0; j < m; j++)
                rho[j] = cand[j];
            found = 1;
        }
    }
    if (!found)
        return -1;

    /* Columns rho^i (i in [0, d)) as d-bit tower elements; transpose to the
     * residue-coordinate form of each tower coordinate. */
    for (unsigned int j = 0; j < m; j++)
        power[j] = (j == 0) ? 1 : 0;
    for (unsigned int i = 0; i < d; i++) {
        unsigned int prod[F4POLY_MAX];
        uint32_t v = 0;

        for (unsigned int j = 0; j < m; j++)
            v |= (uint32_t)power[j] << (2 * j);
        cols[i] = v;
        f4_polymul(power, m, rho, m, prod);
        f4_polymod(prod, 2 * m - 1, tower, m + 1, power);
    }
    for (unsigned int r = 0; r < d; r++) {
        mrows[r] = 0;
        for (unsigned int i = 0; i < d; i++)
            if ((cols[i] >> r) & 1)
                mrows[r] |= (uint32_t)1 << i;
    }

    /* Evaluation forms: points 0, 1, w, w^2, infinity, and for d = 8 the
     * degree-2 (F16) place from the first degree-2 F4 irreducible. */
    for (unsigned int t = 0; t < 4; t++) {
        for (unsigned int j = 0; j < m; j++)
            forms[nf][j] = f4_pow(t, j);
        nf++;
    }
    for (unsigned int j = 0; j < m; j++)
        forms[nf][j] = (j == m - 1) ? 1 : 0;
    nf++;
    if (m == 4) {
        unsigned int q2[F4POLY_MAX], cur[2];
        unsigned int r0[VCRT_BL_MAX_WIDTH], r1[VCRT_BL_MAX_WIDTH];

        f4_first_irreducible(2, q2);
        cur[0] = 1;
        cur[1] = 0;
        for (unsigned int i = 0; i < m; i++) {
            unsigned int shifted[3], next[F4POLY_MAX];

            r0[i] = cur[0];
            r1[i] = cur[1];
            shifted[0] = 0;
            shifted[1] = cur[0];
            shifted[2] = cur[1];
            f4_polymod(shifted, 3, q2, 3, next);
            cur[0] = next[0];
            cur[1] = next[1];
        }
        for (unsigned int j = 0; j < m; j++)
            forms[nf][j] = r0[j];
        nf++;
        for (unsigned int j = 0; j < m; j++)
            forms[nf][j] = r1[j];
        nf++;
        for (unsigned int j = 0; j < m; j++)
            forms[nf][j] = r0[j] ^ r1[j];
        nf++;
    }

    /* Each F4 multiplication expands to three bit gates (c0, c1, c0 + c1),
     * with L == R over the residue coordinates. */
    for (unsigned int f = 0; f < nf; f++) {
        uint32_t p, r;

        f4_form_bits(forms[f], m, mrows, &p, &r);
        out->L[g] = p;
        out->R[g] = p;
        g++;
        out->L[g] = r;
        out->R[g] = r;
        g++;
        out->L[g] = p ^ r;
        out->R[g] = p ^ r;
        g++;
    }
    out->width = d;
    out->ngate = g;

    /* Target: coordinate k of (x^{i+j} mod q), the multiply-mod-q table. */
    for (unsigned int k = 0; k < d; k++) {
        bv_zero(tgt[k]);
        for (unsigned int i = 0; i < d; i++)
            for (unsigned int j = 0; j < d; j++)
                if ((pmod((uint32_t)1 << (i + j), q) >> k) & 1)
                    bv_setbit(tgt[k], i * d + j);
    }
    return derive_core(out, tgt, d);
}

int
voleith_vcrt_bilin_full(unsigned int n, vcrt_bilin_t *out)
{
    if (out == NULL)
        return -1;
    return build_full(n, out);
}

int
voleith_vcrt_bilin_short(unsigned int n, vcrt_bilin_t *out)
{
    if (out == NULL)
        return -1;
    return build_short(n, out);
}

int
voleith_vcrt_bilin_residue_f4(uint32_t q, unsigned int d, vcrt_bilin_t *out)
{
    if (out == NULL)
        return -1;
    return build_f4(q, d, out);
}
