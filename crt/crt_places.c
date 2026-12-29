/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * crt_places.c - FAEST v3 CRT place selection (spec Appendix B.2 / B.3).
 * See crt_places.h for the role and the public-data / not-constant-time
 * note.
 *
 * The bilinear-complexity tables mu(n) and mu_sh(n) are the gate counts
 * of, respectively, the full product of two n-coefficient polynomials
 * (2n - 1 coefficients) and that product reduced modulo x^n.  Appendix
 * B.3 derives them by dynamic programming over its small-n constructions;
 * they are reproduced here directly from the spec table (n = 1..12),
 * since only the costs, not the constructions, are needed to select
 * places.  The gate algorithms themselves are built later (B.5 assembly).
 *
 * The cost of a place (Appendix B.3):
 *   x^e, (x + 1)^e, infinity^m : short products, cost mu_sh of the degree;
 *   irreducible q^e, deg q in {6, 8}, e = 1 : the F4-tower residue, 15 / 24;
 *   any other q^e : cost mu(e * deg q).
 *
 * Place selection is the exact multiple-choice knapsack of Appendix B.3:
 * minimise the total gate count so the place degrees sum to at least the
 * deficit D = lambda - 1, at most one multiplicity per irreducible, the
 * tau tree moduli excluded.  Appendix B.3 fixes that higher multiplicities
 * are ever taken only for x, x + 1, infinity and the unique degree-2
 * irreducible x^2 + x + 1; every other irreducible is used at e = 1 only.
 * The knapsack is therefore over four multiplicity-choice groups (one per
 * special place) and one bounded-supply count group per irreducible degree
 * d >= 3.
 */

#include "crt_places.h"

#include <limits.h>

#include "gf2x.h"

#define MU_MAX 12
/*
 * Single irreducibles are considered up to the degree at which mu(n) is
 * tabulated (Appendix B.3 stops at 12).  Degrees 3..8 carry almost every
 * portfolio, but when tree moduli exhaust the low-degree supply (em_256f,
 * whose trees take deg-7 and deg-8 irreducibles) the knapsack reaches for
 * degree 9, which is cheaper per degree than driving the special places to
 * their steep high multiplicities.  Degrees 10..12 stay available for
 * completeness but are never optimal for lambda <= 256: degree 9 alone
 * supplies 56 irreducibles (504 degree), dwarfing any deficit, and is
 * strictly cheaper per degree, so no cover ever needs a higher one.
 */
#define VCRT_DEG_MAX 12

/* Spec Appendix B.3, indexed by n (entry 0 is the empty product). */
static const unsigned int mu[MU_MAX + 1] = {0,  1,  3,  6,  9,  13, 18,
                                            22, 26, 30, 35, 39, 44};
static const unsigned int mu_sh[MU_MAX + 1] = {0,  1,  3,  5,  8,  11, 15,
                                               19, 23, 28, 32, 36, 40};

/* Knapsack groups: four multiplicity groups, then one per degree 3..12. */
enum {
    G_INF = 0,
    G_X,
    G_XP1,
    G_D2,
    G_D3,
    G_D4,
    G_D5,
    G_D6,
    G_D7,
    G_D8,
    G_D9,
    G_D10,
    G_D11,
    G_D12,
    G_COUNT
};

/* Per-unit gate cost of a single degree-d irreducible (e = 1). */
static unsigned int
irred_unit_cost(unsigned int d)
{
    if (d == 6)
        return 15;
    if (d == 8)
        return 24;
    return mu[d];
}

/*
 * Enumerate the monic irreducibles of degree d that are NOT tree moduli
 * of *t, in VCRT_IRRED_ORDER, into out (capacity maxout).  Returns the
 * count written.
 */
static size_t
enum_irreds(const vcrt_tables_t *t, unsigned int d, gf2x_t *out, size_t maxout)
{
    gf2x_t all[64];
    size_t n, k;

    n = voleith_gf2x_irreducibles(d, all, sizeof(all) / sizeof(all[0]),
                                  VCRT_IRRED_ORDER);
    k = 0;
    for (size_t i = 0; i < n && k < maxout; i++) {
        int is_tree = 0;
        for (unsigned int j = 0; j < t->tau; j++) {
            if (t->di[j] == d && voleith_gf2x_equal(&all[i], &t->Mi[j])) {
                is_tree = 1;
                break;
            }
        }
        if (!is_tree)
            voleith_gf2x_copy(&out[k++], &all[i]);
    }
    return k;
}

/*
 * Degree and gate cost of option o of knapsack group g (o = 0 is "skip",
 * degree 0, cost 0).  supply[d] holds the number of available degree-d
 * irreducibles.  Returns 1 for a valid option, 0 once o runs past the
 * group's range.
 */
static int
group_option(int g, unsigned int o, const unsigned int supply[VCRT_DEG_MAX + 1],
             unsigned int *deg, unsigned int *cost)
{
    switch (g) {
    case G_INF:
    case G_X:
    case G_XP1:
        if (o > MU_MAX)
            return 0;
        *deg = o;
        *cost = mu_sh[o];
        return 1;
    case G_D2:
        if (2u * o > MU_MAX)
            return 0;
        *deg = 2u * o;
        *cost = mu[2u * o];
        return 1;
    default: {
        unsigned int d = (unsigned int)(g - G_D3) + 3u;
        if (o > supply[d])
            return 0;
        *deg = d * o;
        *cost = irred_unit_cost(d) * o;
        return 1;
    }
    }
}

static int
place_rank(const vcrt_place_t *p)
{
    switch (p->kind) {
    case VCRT_PLACE_INFINITY:
        return 0;
    case VCRT_PLACE_X:
        return 1;
    case VCRT_PLACE_X_PLUS_1:
        return 2;
    default:
        return 3;
    }
}

/*
 * Stable insertion sort into Remark B.1 portfolio order: by place rank
 * (infinity, x, x + 1, irreducibles), then irreducibles by increasing
 * degree.  Equal keys keep their input order, which for same-degree
 * irreducibles is the VCRT_IRRED_ORDER they were appended in.
 */
static void
sort_portfolio(vcrt_place_t *p, unsigned int n)
{
    for (unsigned int i = 1; i < n; i++) {
        vcrt_place_t key = p[i];
        int kr = place_rank(&key);
        unsigned int j = i;

        while (j > 0) {
            int pr = place_rank(&p[j - 1]);
            if (pr < kr)
                break;
            if (pr == kr && (kr != 3 || p[j - 1].qdeg <= key.qdeg))
                break;
            p[j] = p[j - 1];
            j--;
        }
        p[j] = key;
    }
}

static void
add_place(vcrt_place_t *p, unsigned int *n, vcrt_place_kind_t kind,
          unsigned int mult, unsigned int qdeg, unsigned int cost,
          const gf2x_t *q)
{
    vcrt_place_t *e = &p[*n];

    e->kind = kind;
    e->mult = mult;
    e->qdeg = qdeg;
    e->degree = (kind == VCRT_PLACE_INFINITY) ? mult : mult * qdeg;
    e->cost = cost;
    if (q != NULL)
        voleith_gf2x_copy(&e->q, q);
    else
        voleith_gf2x_zero(&e->q);
    (*n)++;
}

int
voleith_vcrt_portfolio_build(const vcrt_tables_t *t, vcrt_portfolio_t *pf)
{
    unsigned int supply[VCRT_DEG_MAX + 1];
    unsigned int chosen[G_COUNT];
    gf2x_t x, xp1, x2;
    int dp[G_COUNT + 1][256];
    int prev[G_COUNT][256];
    unsigned char par[G_COUNT][256];
    unsigned int D, n;
    int j;

    if (t == NULL || pf == NULL)
        return -1;
    if (t->lambda < 1 || t->lambda - 1 > 255)
        return -1;
    D = t->lambda - 1;

    /* The three distinguished small polynomials. */
    voleith_gf2x_zero(&x);
    voleith_gf2x_setbit(&x, 1); /* x */
    voleith_gf2x_zero(&xp1);
    voleith_gf2x_setbit(&xp1, 0);
    voleith_gf2x_setbit(&xp1, 1); /* x + 1 */
    voleith_gf2x_zero(&x2);
    voleith_gf2x_setbit(&x2, 0);
    voleith_gf2x_setbit(&x2, 1);
    voleith_gf2x_setbit(&x2, 2); /* x^2 + x + 1 */

    /* Available-irreducible counts per degree (tree moduli excluded). */
    for (unsigned int d = 0; d <= VCRT_DEG_MAX; d++)
        supply[d] = 0;
    for (unsigned int d = 3; d <= VCRT_DEG_MAX; d++) {
        gf2x_t buf[VCRT_PLACES_MAX];
        supply[d] =
            (unsigned int)enum_irreds(t, d, buf, sizeof(buf) / sizeof(buf[0]));
    }

    /* Multiple-choice knapsack: min gate count, degree sum >= D. */
    for (int g = 0; g <= G_COUNT; g++)
        for (unsigned int k = 0; k <= D; k++)
            dp[g][k] = INT_MAX;
    dp[0][0] = 0;
    for (int g = 0; g < G_COUNT; g++) {
        for (unsigned int k = 0; k <= D; k++) {
            unsigned int o;

            if (dp[g][k] == INT_MAX)
                continue;
            for (o = 0;; o++) {
                unsigned int dg, dc, nj;
                int nc;

                if (!group_option(g, o, supply, &dg, &dc))
                    break;
                nj = k + dg;
                if (nj > D)
                    nj = D;
                nc = dp[g][k] + (int)dc;
                if (nc < dp[g + 1][nj]) {
                    dp[g + 1][nj] = nc;
                    par[g][nj] = (unsigned char)o;
                    prev[g][nj] = (int)k;
                }
            }
        }
    }
    if (dp[G_COUNT][D] == INT_MAX)
        return -1;

    /* Reconstruct the chosen option of each group. */
    j = (int)D;
    for (int g = G_COUNT - 1; g >= 0; g--) {
        chosen[g] = par[g][j];
        j = prev[g][j];
    }

    /* Materialise the places, then sort into portfolio order. */
    n = 0;
    if (chosen[G_INF] > 0)
        add_place(pf->place, &n, VCRT_PLACE_INFINITY, chosen[G_INF], 0,
                  mu_sh[chosen[G_INF]], NULL);
    if (chosen[G_X] > 0)
        add_place(pf->place, &n, VCRT_PLACE_X, chosen[G_X], 1,
                  mu_sh[chosen[G_X]], &x);
    if (chosen[G_XP1] > 0)
        add_place(pf->place, &n, VCRT_PLACE_X_PLUS_1, chosen[G_XP1], 1,
                  mu_sh[chosen[G_XP1]], &xp1);
    if (chosen[G_D2] > 0)
        add_place(pf->place, &n, VCRT_PLACE_IRRED, chosen[G_D2], 2,
                  mu[2u * chosen[G_D2]], &x2);
    for (unsigned int d = 3; d <= VCRT_DEG_MAX; d++) {
        unsigned int k = chosen[G_D3 + (int)(d - 3)];
        gf2x_t buf[VCRT_PLACES_MAX];

        if (k == 0)
            continue;
        enum_irreds(t, d, buf, k);
        for (unsigned int i = 0; i < k; i++)
            add_place(pf->place, &n, VCRT_PLACE_IRRED, 1, d, irred_unit_cost(d),
                      &buf[i]);
    }
    sort_portfolio(pf->place, n);

    pf->n_places = n;
    pf->deficit = D;
    pf->nmult = 0;
    pf->covered = 0;
    for (unsigned int i = 0; i < n; i++) {
        pf->nmult += pf->place[i].cost;
        pf->covered += pf->place[i].degree;
    }
    return 0;
}
