/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * crt_places.h - FAEST v3 CRT place selection (clean-room, spec App. B.2
 * / B.3).  This is the first half of the T1.2 table engine: it chooses
 * the "extra places" whose AND gates cover the degree deficit D = lambda
 * - 1 left after the tau tree places, by the multiple-choice knapsack of
 * Appendix B.3.  The chosen portfolio drives B.5 assembly of F, G, Wtree
 * and Wgate (built on top of this, later in T1.2).
 *
 * A place is a power q(x)^e of a monic irreducible q, or the place at
 * infinity with a multiplicity m (its "degree").  Appendix B.3 fixes the
 * cost of a place in AND gates via the bilinear-complexity tables
 * mu(n) / mu_sh(n); the knapsack minimises the total gate count subject
 * to the place degrees summing to at least D, taking at most one
 * multiplicity per irreducible and excluding the tau tree moduli.
 *
 * All public parameter data; not constant-time (see gf2x.h).  The output
 * is validated against Table B.1 (#places, nmult) and the explicit
 * lambda=128 portfolio by tests/test_crt_portfolio.c.
 */

#ifndef VOLEITH_CRT_PLACES_H
#define VOLEITH_CRT_PLACES_H

#include "crt_tables.h"
#include "gf2x.h"

/*
 * Upper bound on the number of extra places.  Table B.1 tops out at 41
 * (lambda=256); the headroom covers intermediate search state.
 */
#define VCRT_PLACES_MAX 64

typedef enum {
    VCRT_PLACE_INFINITY = 0, /* top m coefficients; degree m */
    VCRT_PLACE_X,            /* x^e; the bottom e coefficients */
    VCRT_PLACE_X_PLUS_1,     /* (x + 1)^e; bottom e in the shifted basis */
    VCRT_PLACE_IRRED         /* q^e, q a monic irreducible of degree >= 2 */
} vcrt_place_kind_t;

/*
 * One extra place.  For the finite kinds q holds the monic irreducible
 * (x, x + 1, or the degree->=2 irreducible) and qdeg its degree; for the
 * place at infinity q is unused.  degree is the place degree (mult *
 * qdeg, or mult for infinity) and cost its gate count.
 */
typedef struct {
    vcrt_place_kind_t kind;
    unsigned int mult;   /* e, or m for the place at infinity */
    unsigned int qdeg;   /* deg q (1 for x / x + 1, 0 for infinity) */
    unsigned int degree; /* place degree */
    unsigned int cost;   /* gate count (AND gates) */
    gf2x_t q;            /* the irreducible, for the finite kinds */
} vcrt_place_t;

/*
 * The selected portfolio for one parameter set, in the fixed Remark B.1
 * order: the place at infinity, then x^e, then (x + 1)^e, then
 * irreducibles by increasing degree and, within a degree, ascending
 * coefficient-integer value (VCRT_IRRED_ORDER).
 */
typedef struct {
    unsigned int n_places; /* extra places (excludes the tau tree places) */
    unsigned int nmult;    /* total AND-gate count over all extra places */
    unsigned int deficit;  /* D = lambda - 1 */
    unsigned int covered;  /* sum of place degrees (>= D) */
    vcrt_place_t place[VCRT_PLACES_MAX];
} vcrt_portfolio_t;

/*
 * Choose the extra-place portfolio for the parameter set described by
 * *t (which must already be built by voleith_vcrt_build, so its tree moduli are
 * available for exclusion).  Fills *pf in portfolio order.  Returns 0 on
 * success, -1 on a NULL argument or if no portfolio covers the deficit
 * within the search bounds (which does not happen for the shipped sets).
 */
int voleith_vcrt_portfolio_build(const vcrt_tables_t *t, vcrt_portfolio_t *pf);

#endif /* VOLEITH_CRT_PLACES_H */
