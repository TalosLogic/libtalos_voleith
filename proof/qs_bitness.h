/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * qs_bitness.h - FAEST v3 witness bit-ness constraint (spec Section 7.9,
 * Figs 7.18 / 7.19).
 *
 * The v3 CRT-mask VOLE and its KOS consistency check (Section 6) guarantee the
 * committed VOLE is consistent (Q = V + Delta*u), but no longer that each
 * committed witness element is a bit.  So v3 adds, for every witness bit i, the
 * degree-2 constraint
 *
 *     <w[i]> * (ConstantToVOLE(1) - <w[i]>) = 0   i.e.  w[i]*(1 - w[i]) = 0,
 *
 * which forces w[i] in {0,1}.  Each such constraint is DegLifted to the proof
 * degree d (= d_zk) so it shares a degree with the OWF constraints and the
 * degree-d CRT masks, and all ell bit-ness constraints are prepended to the OWF
 * constraints and folded into the single ZKHash (no per-constraint signature
 * bytes).  This header provides the per-bit primitive; the ell-fold and the
 * ZKHash masking are the v3 OWFProve / OWFVerify plumbing.
 *
 * A VOLE commitment <w> to w in F2 is the degree-1 polynomial
 *   rho_w(X) = V + w*X,   with the verifier holding gamma_w = rho_w(Delta).
 * The complement 1 - <w> = ConstantToVOLE(1) - <w> has rho = V + (1+w)*X.
 * Their product is the degree-2 polynomial
 *   rho_z(X) = V^2 + V*X + w*(1+w)*X^2,
 * whose value coefficient w*(1+w) is 0 exactly when w is a bit.  DegLift by
 * X^(d-2) raises this to degree d (value coefficient at index d).  Note the
 * two lower coefficients (V^2, V) depend only on the tag V, not on the bit
 * value: for a real bit the honest constraint polynomial is fixed by V alone.
 * All arithmetic is in F2^lambda (little-endian byte layout, core/field.h).
 */

#ifndef VOLEITH_QS_BITNESS_H
#define VOLEITH_QS_BITNESS_H

#include <stdint.h>

#include "qs_degree.h"

/*
 * Prover side.  From the tag `V` of the degree-1 commitment <w> to a witness
 * bit, write the d+1 coefficients z[0..d] of the DegLifted bit-ness constraint,
 * each lambda/8 bytes, little-endian, into `zc` (zc + k*lambda/8 is coefficient
 * k):
 *   z[d-2] = V^2,  z[d-1] = V,  z[d] = 0,
 * all other coefficients zero.  `d` is the proof degree (= d_zk), d >= 2.  The
 * value coefficient z[d] is 0 because the committed w is a bit; a non-bit would
 * make it w*(1+w) != 0, which the verifier's evaluation exposes.
 */
void voleith_qs_bitness_prove(uint8_t *zc, const uint8_t *V, unsigned int d,
                              unsigned int lambda);

/*
 * Verifier side.  From the commitment value `gamma_w` (= Q + d_bit*Delta) and
 * the challenge `delta`, write the single evaluation
 *   gamma_z = gamma_w * (gamma_w + delta) * delta^(d-2)
 * (= rho_z(Delta)) into `gz`, lambda/8 bytes.  `d` >= 2.
 */
void voleith_qs_bitness_verify(uint8_t *gz, const uint8_t *gamma_w,
                               const uint8_t *delta, unsigned int d,
                               unsigned int lambda);

#endif /* VOLEITH_QS_BITNESS_H */
