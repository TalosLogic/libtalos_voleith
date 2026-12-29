/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * crt_tables.h - FAEST v3 CRT table engine (clean-room, from the spec).
 *
 * This is the FAEST-specific half of the engine; the generic F2[x]
 * arithmetic it stands on is in gf2x.{h,c}.  T1.1 scope is the CRT lift
 * map Wcrt only (spec Appendix B.4, Section 6.2 property 1): the tree
 * moduli M_i, their product Mtree, the CRT idempotents E_i, and the
 * columns of Wcrt.  The gate machinery (F, G, Wtree, Wgate, the place
 * portfolio and knapsack) is T1.2 and is NOT built here.
 *
 * Derivation, all public data (spec Appendix B.8):
 *   n_delta = lambda - w_grind
 *   k       = floor(n_delta / tau) + 1
 *   tau1    = n_delta mod tau
 *   d_i     = k      for i < tau1
 *           = k - 1  otherwise
 *   M_i     = the lexicographically smallest distinct irreducibles of
 *             those degrees (degree-k trees first, then degree-(k-1)).
 *   Mtree   = prod_i M_i,  of degree n_delta.
 *   Q_i     = Mtree / M_i
 *   E_i     = Q_i * (Q_i^{-1} mod M_i) mod Mtree          (idempotent)
 *   Wcrt column (start_i + b) = E_i * x^b mod Mtree,  b in [0, d_i)
 *
 * voleith is FAEST-EM only, so the engine is keyed by the six EM sets.
 * This computation is offline and runs on public parameters; it is not
 * constant-time (see gf2x.h).
 */

#ifndef VOLEITH_CRT_TABLES_H
#define VOLEITH_CRT_TABLES_H

#include <stddef.h>
#include <stdint.h>

#include "gf2x.h"

/*
 * The fixed same-degree irreducible ordering for the FAEST v3 tree
 * moduli: ascending coefficient-integer value (the "lexicographically
 * smallest ... as hexadecimal integers" convention).  Determined
 * byte-exact against faest-ref v3.0.3 by tests/test_crt_wcrt.c; it is a
 * protocol constant, not a tuning knob.
 */
#define VCRT_IRRED_ORDER GF2X_ORDER_INT

/* Largest tau (em_256f) and largest n_delta (em_256s) across the sets. */
#define VCRT_TAU_MAX 33
#define VCRT_NDELTA_MAX 250

typedef enum {
    VCRT_SET_EM_128S = 0,
    VCRT_SET_EM_128F,
    VCRT_SET_EM_192S,
    VCRT_SET_EM_192F,
    VCRT_SET_EM_256S,
    VCRT_SET_EM_256F,
    VCRT_SET_COUNT
} vcrt_set_t;

/*
 * Built CRT tables for one parameter set.  Large (~20 KiB); allocate
 * with calloc rather than on the stack.
 */
typedef struct {
    unsigned int lambda;
    unsigned int tau;
    unsigned int w_grind;
    unsigned int n_delta; /* lambda - w_grind = sum of d_i */
    unsigned int k;       /* larger tree degree */
    unsigned int tau1;    /* number of degree-k trees */
    unsigned int di[VCRT_TAU_MAX];
    unsigned int start[VCRT_TAU_MAX]; /* prefix sums of d_i */
    gf2x_t Mi[VCRT_TAU_MAX];
    gf2x_t Mtree;
    gf2x_t wcrt[VCRT_NDELTA_MAX]; /* column j, j in [0, n_delta) */
} vcrt_tables_t;

/*
 * Fill the parameter layout for `set` (lambda, tau, w_grind, n_delta,
 * k, tau1, di, start) into *t.  Does not build moduli or Wcrt.  Returns
 * 0 on success, -1 on an out-of-range set.
 */
int voleith_vcrt_set_params(vcrt_tables_t *t, vcrt_set_t set);

/*
 * Build the moduli M_i, Mtree, and the Wcrt columns for `set` into *t
 * (also fills the parameter layout).  The same-degree irreducible
 * ordering is the fixed FAEST v3 convention VCRT_IRRED_ORDER
 * (ascending coefficient-integer value), pinned byte-exact against
 * faest-ref v3.0.3 by tests/test_crt_wcrt.c; it is not a caller choice.
 * Returns 0 on success, -1 on failure: out-of-range set, too few
 * irreducibles of a needed degree, or a non-invertible Q_i (none of
 * which occur for the shipped sets).
 */
int voleith_vcrt_build(vcrt_tables_t *t, vcrt_set_t set);

/*
 * Compute ToField(Wcrt * delta_prime, lambda).  Reads the low n_delta
 * bits of `delta_prime` (little-endian, bit j -> byte j/8 bit j%8),
 * XOR-accumulates the selected Wcrt columns, and stores the lambda-bit
 * result little-endian into `out`.  `out_len` must equal lambda/8.
 * Returns 0 on success, -1 on a NULL argument or wrong out_len.
 */
int voleith_vcrt_apply_wcrt(const vcrt_tables_t *t, const uint8_t *delta_prime,
                            uint8_t *out, size_t out_len);

#endif /* VOLEITH_CRT_TABLES_H */
