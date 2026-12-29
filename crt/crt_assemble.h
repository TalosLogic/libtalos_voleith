/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * crt_assemble.h - FAEST v3 CRT table assembly (spec Appendix B.5).  The
 * final stage of the T1.2 engine: it lifts the small-width product
 * algorithms (crt/crt_bilinear.c) onto the full lambda / n_delta inputs
 * and, place by place, produces the gate forms F and G and the residue
 * data that the global interpolation turns into Wtree and Wgate.
 *
 * This header exposes the per-place stage.  For one extra place P it
 * builds:
 *   - F[e]: the left form of gate e, over the lambda coefficients of the
 *     mask ubar (the place's algorithm left form composed with the place's
 *     residue map at width lambda);
 *   - G[e]: the right form of gate e, over the n_delta coefficients of the
 *     CRT residue vector delta' (the algorithm right form composed with
 *     the residue map at width n_delta, then with Wcrt);
 *   - O[c]: residue coordinate c of the product at P as an XOR of this
 *     place's gates;
 *   - resN[c]: residue coordinate c as an F2-linear map over the N product
 *     coefficients (for the interpolation stack ev).
 *
 * The per-place bilinear identity
 *   (ubar . delta mod P)[c] == O[c] . ((F . ubar) AND (G . delta'))
 * (delta = Wcrt . delta') is checked by tests/test_crt_assemble.c.  The
 * global stage (ev, interpolation, Wtree, Wgate) builds on this.
 *
 * All public parameter data; not constant-time (see gf2x.h).
 */

#ifndef VOLEITH_CRT_ASSEMBLE_H
#define VOLEITH_CRT_ASSEMBLE_H

#include "crt_bilinear.h"
#include "crt_places.h"
#include "crt_tables.h"
#include "gf2x.h"

/* Max residue coordinates for one place (its degree). */
#define VCRT_PLACE_DEG_MAX 16

typedef struct {
    unsigned int nres;              /* residue coordinates (the place degree) */
    unsigned int ngate;             /* gates contributed by this place */
    gf2x_t F[VCRT_BL_MAX_GATES];    /* gate left forms over lambda */
    gf2x_t G[VCRT_BL_MAX_GATES];    /* gate right forms over n_delta */
    uint64_t O[VCRT_PLACE_DEG_MAX]; /* residue coord c = XOR of local gates */
    gf2x_t resN[VCRT_PLACE_DEG_MAX]; /* residue map over N product columns */
} vcrt_place_algo_t;

/*
 * Build the per-place algorithm for `place` (an extra place of the
 * portfolio for the parameter set *t, already built by voleith_vcrt_build).
 * Returns 0 on success, -1 on a NULL argument, an unsupported place, or a
 * product-algorithm failure.
 */
int voleith_vcrt_place_algo_build(const vcrt_tables_t *t,
                                  const vcrt_place_t *place,
                                  vcrt_place_algo_t *out);

/*
 * The global stage (spec Appendix B.5).  It stacks the per-place residue
 * maps into the interpolation matrix ev, inverts it, composes the inverse
 * with reduction modulo the field polynomial P_lambda, and splits the
 * result into Wtree (the tree residue selector) and Wgate (the gate-output
 * expansion), while concatenating the per-place gate forms into the global
 * F and G.  The product is
 *
 *   ToBits(ubar . delta; lambda)
 *     = Wtree . res_tau(ubar, delta) XOR Wgate . ((F . ubar) AND (G . delta'))
 *
 * with res_tau the tree-moduli residues of the product (from the GGM trees
 * at zero gate cost) and delta = Wcrt . delta'.  Checked end to end on the
 * lambda * n_delta basis by tests/test_crt_b6.c (spec Appendix B.6).
 */

/* Largest lambda and gate count (nmult) over the six FAEST-EM sets. */
#define VCRT_LAMBDA_MAX 256
#define VCRT_NMULT_MAX 704

/*
 * Largest residue-coordinate / product-coefficient count N = lambda +
 * n_delta - 1 (505 at em_256s), rounded up.
 */
#define VCRT_NRES_MAX 512

/* 64-bit words to hold one nmult-wide gate mask (704 bits -> 11 words). */
#define VCRT_GATEMASK_WORDS ((VCRT_NMULT_MAX + 63) / 64)

/* A mask over the nmult global AND gates (wider than gf2x_t). */
typedef struct {
    uint64_t w[VCRT_GATEMASK_WORDS];
} vcrt_gatemask_t;

/*
 * The assembled tables for one parameter set.  Large (~140 KiB); allocate
 * with calloc rather than on the stack.
 */
typedef struct {
    unsigned int lambda;
    unsigned int n_delta; /* = ntree, the tree residue-bit count */
    unsigned int N;       /* lambda + n_delta - 1 */
    unsigned int nmult;   /* total AND gates */
    unsigned int nres;    /* total residue coordinates (n_delta + covered) */
    gf2x_t F[VCRT_NMULT_MAX];      /* gate e left form over lambda */
    gf2x_t G[VCRT_NMULT_MAX];      /* gate e right form over n_delta */
    gf2x_t Wtree[VCRT_LAMBDA_MAX]; /* row r: mask over n_delta tree bits */
    vcrt_gatemask_t Wgate[VCRT_LAMBDA_MAX]; /* row r: mask over nmult gates */
} vcrt_assembled_t;

/*
 * Assemble F, G, Wtree and Wgate for the parameter set *t using its chosen
 * portfolio *pf (both already built).  Returns 0 on success, -1 on a NULL
 * argument, a size overflow, a per-place failure, or an interpolation
 * matrix of deficient rank (none of which occur for the shipped sets).
 */
int voleith_vcrt_assemble_build(const vcrt_tables_t *t,
                                const vcrt_portfolio_t *pf,
                                vcrt_assembled_t *out);

#endif /* VOLEITH_CRT_ASSEMBLE_H */
