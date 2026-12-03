/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * qs_highdeg.h - Delta-coefficient polynomial arithmetic for high-degree
 * QuickSilver constraints over GF(2^lambda) (the base GF(2) stack).
 *
 * Background.  A committed bit w with VOLE tag V has the "line"
 *   L(X) = V + w*X        (degree 1 in X, coefficients in GF(2^lambda))
 * and the verifier's VOLE value for that wire is q = L(Delta) = V + w*Delta.
 *
 * A degree-d constraint C(w_1, ..., w_n) = 0 (a GF(2) polynomial in committed
 * bits) lifts to the univariate polynomial C(L_1(X), ..., L_n(X)) of degree d
 * in X, whose
 *   - coefficient of X^d is C(w_1, ..., w_n)       (the constraint value; 0 when
 *                                                   the witness satisfies it),
 *   - value at X = Delta is C(q_1, ..., q_n)       (what the verifier computes
 *                                                   from its VOLE values).
 * The prover builds this coefficient vector with the operations below (XOR of
 * committed wires = poly add; AND of committed wires = poly mul / convolution)
 * and folds the d+1 coefficients into zk_hash_3, exactly as qs_bitness does for
 * its degree-2 relation.  The verifier evaluates C on the q_i directly (a single
 * field element), which equals the committed coefficient vector at X = Delta.
 *
 * This is the base GF(2) stack's analog of the GF(2^8) prover's gf8p_poly_mul:
 * the same GF(2^lambda) coefficient field, so the convolution is identical; only
 * the per-wire "line" differs (one bit here vs a byte-combine there).  Keeping it
 * here lets any base-stack high-degree circuit (Keccak degree-16, future sinks)
 * reuse it rather than re-deriving the coefficient math.
 *
 * Coefficient layout: a polynomial of degree deg is (deg + 1) consecutive
 * coefficients, each lambda/8 bytes, little-endian GF(2^lambda) (core/field.h,
 * the same field as vole_crt / vole_hash / qs_bitness).  Fixed-width rows of 32
 * bytes (lambda/8 <= 32) match the [][32] convention used across the provers.
 */

#ifndef VOLEITH_QS_HIGHDEG_H
#define VOLEITH_QS_HIGHDEG_H

#include "qs_degree.h" /* VOLEITH_QS_D_MAX, VOLEITH_QS_COEFFS_MAX */
#include <stdint.h>

/* Fixed coefficient-row width in bytes (lambda/8 <= 32 for all parameter sets). */
#define VOLEITH_QS_NB_MAX 32u

/*
 * GF(2^lambda) field multiply / add, little-endian bytes (lambda in {128,192,
 * 256}).  out may alias neither a nor b for mul; add is a plain byte XOR over
 * lambda/8 bytes.  Exposed so sinks and tests share one field dispatch.
 */
void voleith_qs_gf_mul(uint8_t *out, const uint8_t *a, const uint8_t *b,
                       unsigned int lambda);
void voleith_qs_gf_add(uint8_t *out, const uint8_t *a, const uint8_t *b,
                       unsigned int lambda);

/*
 * Build the line L(X) = V + w*X of a committed wire into out[0..1]:
 *   out[0] = V (the lambda-byte VOLE tag), out[1] = embed(w) (field 0 or 1).
 * V is lambda/8 bytes; w is a single bit (0/1).
 */
void voleith_qs_poly_line(uint8_t out[][32], const uint8_t *V, unsigned int w,
                          unsigned int lambda);

/*
 * Polynomial product over GF(2^lambda): out(deg da+db) = a(deg da) * b(deg db).
 * Requires da + db <= VOLEITH_QS_D_MAX and out distinct from a and b.  out is
 * fully written (coefficients 0..da+db).
 */
void voleith_qs_poly_mul(uint8_t out[][32], const uint8_t a[][32],
                         unsigned int da, const uint8_t b[][32],
                         unsigned int db, unsigned int lambda);

/*
 * Polynomial add (coefficient-wise XOR): out[0..deg] = a[0..deg] ^ b[0..deg].
 * Both operands are treated as degree deg (zero-pad the shorter one first).
 * out may alias a or b.
 */
void voleith_qs_poly_add(uint8_t out[][32], const uint8_t a[][32],
                         const uint8_t b[][32], unsigned int deg,
                         unsigned int lambda);

/*
 * Evaluate a polynomial at X = point (Horner): out = sum_k poly[k] * point^k.
 * out is lambda/8 bytes and must not alias poly or point.
 */
void voleith_qs_poly_eval(uint8_t *out, const uint8_t poly[][32],
                          unsigned int deg, const uint8_t *point,
                          unsigned int lambda);

#endif /* VOLEITH_QS_HIGHDEG_H */
