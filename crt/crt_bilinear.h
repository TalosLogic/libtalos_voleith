/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * crt_bilinear.h - bilinear polynomial-product algorithms over F2 (spec
 * Appendix B.3).  This is the second half of the T1.2 table engine: the
 * small-degree multiplication algorithms whose AND gates the extra places
 * are built from.  crt_places.c chose the places and their gate budgets
 * (mu / mu_sh); this module realises the actual gate forms.
 *
 * A bilinear algorithm multiplies two width-M coefficient vectors a, b
 * over F2 as a set of AND gates: gate e computes <L[e], a> AND <R[e], b>,
 * and output coordinate k is the XOR of the gates named in O[k].  The
 * identity it realises is
 *
 *     out[k] = XOR_{e in O[k]} ( <L[e], a> AND <R[e], b> ),
 *
 * with out the full convolution (2M - 1 coordinates) for a full product
 * or its low M coordinates for a short product (modulo x^M).
 *
 * Only the gate forms L, R are fixed by each construction (base,
 * Karatsuba/Toom block split, Montgomery's five-term formula, the
 * short-product split).  The output matrix O is DERIVED by solving the
 * F2-linear system out[k] = sum_e O[k][e] * (L[e]^T R[e]) over the gates'
 * rank-one forms (Gaussian elimination), so a construction need only
 * supply correct gate forms; a form set that fails to span the target is
 * rejected rather than silently miscomputing.  This also supplies the
 * recombination the spec omits (Montgomery's five-term reconstruction).
 *
 * All public parameter data; not constant-time (see gf2x.h).  Validated
 * directly by tests/test_crt_bilinear.c against the mu / mu_sh gate counts
 * of Appendix B.3 and by exhaustive check of the bilinear identity.
 */

#ifndef VOLEITH_CRT_BILINEAR_H
#define VOLEITH_CRT_BILINEAR_H

#include <stdint.h>

/*
 * Width caps.  Inputs here are reduced residues of small degree; 16
 * covers every width that arises (block-split padding, future F4 towers),
 * while a single primitive stays within 64 gates and 32 output
 * coordinates.  Forms are bitmasks (coefficient i is bit i); O[k] is a
 * bitmask over the gate indices.
 */
#define VCRT_BL_MAX_WIDTH 16
#define VCRT_BL_MAX_GATES 64
#define VCRT_BL_MAX_OUT 32

typedef struct {
    unsigned int width;            /* M: number of coefficients in each input */
    unsigned int nout;             /* number of output coordinates */
    unsigned int ngate;            /* number of AND gates */
    uint32_t L[VCRT_BL_MAX_GATES]; /* left form of gate e, mask over width */
    uint32_t R[VCRT_BL_MAX_GATES]; /* right form of gate e, mask over width */
    uint64_t O[VCRT_BL_MAX_OUT];   /* output k = XOR of gates in this mask */
} vcrt_bilin_t;

/*
 * Build the minimum-gate full product of two width-n inputs (2n - 1
 * output coordinates, the complete convolution).  Returns 0 on success,
 * -1 if no supported construction reaches width n (degrees needing the
 * CRT-over-places or F4-tower constructions are not yet built here).
 */
int voleith_vcrt_bilin_full(unsigned int n, vcrt_bilin_t *out);

/*
 * Build the minimum-gate short product of two width-n inputs (n output
 * coordinates, the product modulo x^n).  Returns 0 on success, -1 if no
 * supported construction reaches width n.
 */
int voleith_vcrt_bilin_short(unsigned int n, vcrt_bilin_t *out);

/*
 * Build the F4-tower residue algorithm for the degree-d monic irreducible
 * q (passed as a bitmask, coefficient i in bit i), with d = 6 or 8: width
 * d, d output coordinates giving the product modulo q.  Uses 15 gates at
 * degree 6 and 24 at degree 8 (cost(q) in crt_places.c).  Returns 0 on
 * success, -1 on an unsupported degree or a non-field modulus.
 */
int voleith_vcrt_bilin_residue_f4(uint32_t q, unsigned int d,
                                  vcrt_bilin_t *out);

#endif /* VOLEITH_CRT_BILINEAR_H */
