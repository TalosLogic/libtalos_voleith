/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * crt_assemble.c - FAEST v3 CRT table assembly (spec Appendix B.5).  See
 * crt_assemble.h for the per-place outputs and the public-data /
 * not-constant-time note.
 *
 * For an extra place P the product residue is (ubar mod P)(delta mod P)
 * mod P.  The small-width bilinear algorithm (crt_bilinear.c) computes it
 * from the reduced inputs; this module composes that algorithm's gate
 * forms with the place's residue map at the full input widths (lambda for
 * ubar, n_delta for delta, N for the product columns) and, on the right,
 * with Wcrt so the form acts on delta' directly.
 *
 * Residue maps, by place kind (coordinate c of the residue over `width`
 * input coefficients):
 *   x^e           : the low coefficients, res[c] = x^c.
 *   (x+1)^e       : the shifted basis, res[c] = sum of x^k with C(k,c) odd.
 *   infinity^m    : the top coefficients reversed, res[c] = x^(width-1-c).
 *   irreducible   : res[c][k] = coefficient c of x^k mod q^e.
 * The first three match the short-product basis the algorithm uses; the
 * irreducible map matches the full product (then reduced mod q^e) or the
 * F4 tower (already reduced mod q).
 */

#include <stdlib.h>
#include <string.h>

#include "crt_assemble.h"

/* Low 32 bits of a small polynomial (a place modulus of degree <= 8). */
static uint32_t
gf2x_low_u32(const gf2x_t *p)
{
    return (uint32_t)(p->w[0] & 0xffffffffu);
}

/* M := place->q ^ place->mult (the place modulus q^e). */
static void
place_modulus(const vcrt_place_t *place, gf2x_t *m)
{
    voleith_gf2x_copy(m, &place->q);
    for (unsigned int e = 1; e < place->mult; e++) {
        gf2x_t tmp;

        voleith_gf2x_mul(&tmp, m, &place->q);
        voleith_gf2x_copy(m, &tmp);
    }
}

/*
 * Residue map of an irreducible-power modulus `mod` over `width` input
 * coefficients: rows[c][k] = coefficient c of x^k mod `mod`, for c in
 * [0, nres) and k in [0, width).  Also used for the tree moduli M_i and
 * for the reduction map modulo the field polynomial P_lambda.
 */
static void
irred_residue_rows(const gf2x_t *mod, unsigned int nres, unsigned int width,
                   gf2x_t *rows)
{
    gf2x_t xk;

    for (unsigned int c = 0; c < nres; c++)
        voleith_gf2x_zero(&rows[c]);
    voleith_gf2x_zero(&xk);
    voleith_gf2x_setbit(&xk, 0); /* x^0 = 1 */
    for (unsigned int k = 0; k < width; k++) {
        gf2x_t tmp;

        for (unsigned int c = 0; c < nres; c++)
            if (voleith_gf2x_getbit(&xk, c))
                voleith_gf2x_setbit(&rows[c], k);
        voleith_gf2x_shl(&tmp, &xk, 1);
        voleith_gf2x_mod(&xk, &tmp, mod);
    }
}

/*
 * Residue map of `place` over `width` input coefficients: rows[c] is the
 * F2-linear form (a mask over the width coefficients) giving residue
 * coordinate c, for c in [0, nres).  `mod` is the place modulus q^e, used
 * only for the irreducible kinds.
 */
static void
residue_rows(const vcrt_place_t *place, const gf2x_t *mod, unsigned int nres,
             unsigned int width, gf2x_t *rows)
{
    for (unsigned int c = 0; c < nres; c++)
        voleith_gf2x_zero(&rows[c]);

    switch (place->kind) {
    case VCRT_PLACE_X:
        for (unsigned int c = 0; c < nres; c++)
            if (c < width)
                voleith_gf2x_setbit(&rows[c], c);
        break;
    case VCRT_PLACE_X_PLUS_1:
        for (unsigned int c = 0; c < nres; c++)
            for (unsigned int k = 0; k < width; k++)
                if ((k & c) == c)
                    voleith_gf2x_setbit(&rows[c], k);
        break;
    case VCRT_PLACE_INFINITY:
        for (unsigned int c = 0; c < nres; c++)
            if (c < width)
                voleith_gf2x_setbit(&rows[c], width - 1 - c);
        break;
    default: /* VCRT_PLACE_IRRED: coefficient c of x^k mod q^e */
        irred_residue_rows(mod, nres, width, rows);
        break;
    }
}

int
voleith_vcrt_place_algo_build(const vcrt_tables_t *t, const vcrt_place_t *place,
                              vcrt_place_algo_t *out)
{
    gf2x_t mod;
    gf2x_t rho_l[VCRT_PLACE_DEG_MAX], rho_n[VCRT_PLACE_DEG_MAX];
    vcrt_bilin_t a;
    unsigned int nres, N;
    int full_based = 0;

    if (t == NULL || place == NULL || out == NULL)
        return -1;
    if (place->degree > VCRT_PLACE_DEG_MAX)
        return -1;

    /* The reduced-input product algorithm and residue-coordinate count. */
    switch (place->kind) {
    case VCRT_PLACE_INFINITY:
    case VCRT_PLACE_X:
    case VCRT_PLACE_X_PLUS_1:
        if (voleith_vcrt_bilin_short(place->mult, &a) != 0)
            return -1;
        nres = place->mult;
        break;
    default: /* VCRT_PLACE_IRRED */
        place_modulus(place, &mod);
        if ((place->qdeg == 6 || place->qdeg == 8) && place->mult == 1) {
            if (voleith_vcrt_bilin_residue_f4(gf2x_low_u32(&place->q),
                                              place->qdeg, &a) != 0)
                return -1;
            nres = place->qdeg;
        } else {
            if (voleith_vcrt_bilin_full(place->degree, &a) != 0)
                return -1;
            nres = place->degree;
            full_based = 1;
        }
        break;
    }
    if (nres > VCRT_PLACE_DEG_MAX || a.ngate > VCRT_BL_MAX_GATES)
        return -1;

    /* Residue maps at the mask width and the residue-vector width. */
    residue_rows(place, &mod, nres, t->lambda, rho_l);
    residue_rows(place, &mod, nres, t->n_delta, rho_n);

    /* F[e]: left form over lambda; G[e]: right form over n_delta, then
     * composed with Wcrt so it acts on delta' directly. */
    for (unsigned int e = 0; e < a.ngate; e++) {
        gf2x_t gpre;

        voleith_gf2x_zero(&out->F[e]);
        for (unsigned int c = 0; c < nres; c++)
            if ((a.L[e] >> c) & 1)
                voleith_gf2x_add(&out->F[e], &out->F[e], &rho_l[c]);

        voleith_gf2x_zero(&gpre);
        for (unsigned int c = 0; c < nres; c++)
            if ((a.R[e] >> c) & 1)
                voleith_gf2x_add(&gpre, &gpre, &rho_n[c]);
        voleith_gf2x_zero(&out->G[e]);
        for (unsigned int j = 0; j < t->n_delta; j++) {
            gf2x_t tmp;
            int bit = 0;

            voleith_gf2x_copy(&tmp, &gpre);
            for (unsigned int w = 0; w < GF2X_WORDS; w++)
                bit ^= __builtin_popcountll(tmp.w[w] & t->wcrt[j].w[w]);
            if (bit & 1)
                voleith_gf2x_setbit(&out->G[e], j);
        }
    }

    /* O[c]: residue coordinate c as an XOR of this place's gates.  Short
     * products and the F4 tower give the residue directly; the full
     * product is reduced modulo q^e. */
    if (!full_based) {
        for (unsigned int c = 0; c < nres; c++)
            out->O[c] = a.O[c];
    } else {
        gf2x_t red[VCRT_PLACE_DEG_MAX];

        residue_rows(place, &mod, nres, a.nout, red);
        for (unsigned int c = 0; c < nres; c++) {
            out->O[c] = 0;
            for (unsigned int k = 0; k < a.nout; k++)
                if (voleith_gf2x_getbit(&red[c], k))
                    out->O[c] ^= a.O[k];
        }
    }

    /* Residue map over the N product columns (for the ev stack). */
    N = t->lambda + t->n_delta - 1;
    residue_rows(place, &mod, nres, N, out->resN);

    out->nres = nres;
    out->ngate = a.ngate;
    return 0;
}

/* Set bit i of a global gate mask. */
static void
gatemask_setbit(vcrt_gatemask_t *m, unsigned int i)
{
    m->w[i / 64] |= (uint64_t)1 << (i % 64);
}

/* a ^= b over a global gate mask. */
static void
gatemask_xor(vcrt_gatemask_t *a, const vcrt_gatemask_t *b)
{
    for (unsigned int w = 0; w < VCRT_GATEMASK_WORDS; w++)
        a->w[w] ^= b->w[w];
}

/*
 * The FAEST field polynomial P_lambda (values from core/field.h): P_128 =
 * P_192 low part x^7 + x^2 + x + 1 (0x87), P_256 low part x^10 + x^5 + x^2
 * + 1 (0x425), each above the leading x^lambda.  Returns 0, or -1 for a
 * lambda outside the three FAEST levels.
 */
static int
field_poly(unsigned int lambda, gf2x_t *p)
{
    uint32_t low;

    switch (lambda) {
    case 128:
    case 192:
        low = 0x87u;
        break;
    case 256:
        low = 0x425u;
        break;
    default:
        return -1;
    }
    voleith_gf2x_zero(p);
    voleith_gf2x_setbit(p, lambda);
    for (unsigned int b = 0; b < 32; b++)
        if ((low >> b) & 1u)
            voleith_gf2x_setbit(p, b);
    return 0;
}

/*
 * Working storage for the global assembly.  Large (~220 KiB); heap it.
 */
struct assemble_scratch {
    gf2x_t ev[VCRT_NRES_MAX];   /* residue rows over N product columns */
    gf2x_t Arow[VCRT_NRES_MAX]; /* Gauss-Jordan working copy of ev */
    gf2x_t tag[VCRT_NRES_MAX];  /* provenance: mask over residue coords */
    gf2x_t Xmat[VCRT_NRES_MAX]; /* X[c]: coeff c as XOR of residue coords */
    gf2x_t R[VCRT_LAMBDA_MAX];  /* reduction rows mod P_lambda */
    vcrt_gatemask_t
        gO[VCRT_NRES_MAX]; /* residue coordinate -> gate-output mask */
    vcrt_place_algo_t alg;
    int pivrow[VCRT_NRES_MAX]; /* pivot row index per product column, or -1 */
};

int
voleith_vcrt_assemble_build(const vcrt_tables_t *t, const vcrt_portfolio_t *pf,
                            vcrt_assembled_t *out)
{
    gf2x_t p;
    struct assemble_scratch *s;
    unsigned int N, ntree, res_base, gate_base, nres_total, piv;
    int rc = -1;

    if (t == NULL || pf == NULL || out == NULL)
        return -1;
    if (t->lambda > VCRT_LAMBDA_MAX)
        return -1;

    N = t->lambda + t->n_delta - 1;
    ntree = t->n_delta;
    if (N > VCRT_NRES_MAX)
        return -1;

    s = calloc(1, sizeof(*s));
    if (s == NULL)
        return -1;
    memset(out, 0, sizeof(*out));

    /* Step 1: tree residue rows (first ntree coordinates, zero gates). */
    for (unsigned int i = 0; i < t->tau; i++)
        irred_residue_rows(&t->Mi[i], t->di[i], N, &s->ev[t->start[i]]);

    /* Step 2: per extra place, append gates, residue rows over N columns,
     * and each residue coordinate's gate-output mask over the global gate
     * indices. */
    res_base = ntree;
    gate_base = 0;
    for (unsigned int pidx = 0; pidx < pf->n_places; pidx++) {
        const vcrt_place_algo_t *a;

        if (voleith_vcrt_place_algo_build(t, &pf->place[pidx], &s->alg) != 0)
            goto done;
        a = &s->alg;
        if (gate_base + a->ngate > VCRT_NMULT_MAX ||
            res_base + a->nres > VCRT_NRES_MAX)
            goto done;
        for (unsigned int e = 0; e < a->ngate; e++) {
            voleith_gf2x_copy(&out->F[gate_base + e], &a->F[e]);
            voleith_gf2x_copy(&out->G[gate_base + e], &a->G[e]);
        }
        for (unsigned int c = 0; c < a->nres; c++) {
            voleith_gf2x_copy(&s->ev[res_base + c], &a->resN[c]);
            for (unsigned int e = 0; e < a->ngate; e++)
                if ((a->O[c] >> e) & 1)
                    gatemask_setbit(&s->gO[res_base + c], gate_base + e);
        }
        res_base += a->nres;
        gate_base += a->ngate;
    }
    nres_total = res_base;

    /* Step 3a: left inverse X of ev by Gauss-Jordan over the N product
     * columns, each row tagged with its residue-coordinate provenance. */
    for (unsigned int r = 0; r < nres_total; r++) {
        voleith_gf2x_copy(&s->Arow[r], &s->ev[r]);
        voleith_gf2x_zero(&s->tag[r]);
        voleith_gf2x_setbit(&s->tag[r], r);
    }
    for (unsigned int c = 0; c < N; c++)
        s->pivrow[c] = -1;
    piv = 0;
    for (unsigned int c = 0; c < N && piv < nres_total; c++) {
        unsigned int sel = piv;

        while (sel < nres_total && !voleith_gf2x_getbit(&s->Arow[sel], c))
            sel++;
        if (sel == nres_total)
            continue;
        if (sel != piv) {
            gf2x_t tmp;

            voleith_gf2x_copy(&tmp, &s->Arow[piv]);
            voleith_gf2x_copy(&s->Arow[piv], &s->Arow[sel]);
            voleith_gf2x_copy(&s->Arow[sel], &tmp);
            voleith_gf2x_copy(&tmp, &s->tag[piv]);
            voleith_gf2x_copy(&s->tag[piv], &s->tag[sel]);
            voleith_gf2x_copy(&s->tag[sel], &tmp);
        }
        for (unsigned int i = 0; i < nres_total; i++) {
            if (i != piv && voleith_gf2x_getbit(&s->Arow[i], c)) {
                voleith_gf2x_add(&s->Arow[i], &s->Arow[i], &s->Arow[piv]);
                voleith_gf2x_add(&s->tag[i], &s->tag[i], &s->tag[piv]);
            }
        }
        s->pivrow[c] = (int)piv;
        piv++;
    }
    for (unsigned int c = 0; c < N; c++) {
        if (s->pivrow[c] < 0)
            goto done; /* ev lacks full column rank N */
        voleith_gf2x_copy(&s->Xmat[c], &s->tag[s->pivrow[c]]);
    }

    /* Step 3b: reduction rows R of f -> f mod P_lambda over N columns. */
    if (field_poly(t->lambda, &p) != 0)
        goto done;
    irred_residue_rows(&p, t->lambda, N, s->R);

    /* Step 3c: per output coordinate r, the residue selector sigma_r, split
     * into the tree selector Wtree[r] and the gate expansion Wgate[r]. */
    for (unsigned int r = 0; r < t->lambda; r++) {
        gf2x_t sigma;

        voleith_gf2x_zero(&sigma);
        for (unsigned int c = 0; c < N; c++)
            if (voleith_gf2x_getbit(&s->R[r], c))
                voleith_gf2x_add(&sigma, &sigma, &s->Xmat[c]);
        for (unsigned int j = 0; j < ntree; j++)
            if (voleith_gf2x_getbit(&sigma, j))
                voleith_gf2x_setbit(&out->Wtree[r], j);
        for (unsigned int j = ntree; j < nres_total; j++)
            if (voleith_gf2x_getbit(&sigma, j))
                gatemask_xor(&out->Wgate[r], &s->gO[j]);
    }

    out->lambda = t->lambda;
    out->n_delta = t->n_delta;
    out->N = N;
    out->nmult = gate_base;
    out->nres = nres_total;
    rc = 0;

done:
    free(s);
    return rc;
}
