/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * vole_hash.h - VOLEHash universal hash (FAEST spec Section 4.3.3, Figure 4.4)
 *
 * Compresses a VOLE vector x into lambda/8 + VOLEITH_VOLE_HASH_B bytes using
 * a two-polynomial Horner evaluation scheme parameterized by the seed sd.
 *
 * The seed sd is the output of H_2^1 (chall_1), 5*lambda/8 + 8 bytes:
 *   sd = r0 | r1 | r2 | r3 | s | t
 * where r0,r1,r2,r3,s are GF(2^lambda) elements (lambda/8 bytes each)
 * and t is a GF(2^64) element (8 bytes).
 *
 * The input x is the full VOLE vector (ellhat_bytes), split at bit x0_bits:
 *   x0 = bits [0, x0_bits)                  (data portion: x0_bits bits)
 *   x1 = bits [x0_bits, x0_bits + lambda + 8*VOLEITH_VOLE_HASH_B)  (blinding)
 * x0_bits is supplied by the caller as an explicit bit count, so the data
 * portion is unambiguous whatever field the circuit works over.  It need not
 * be a multiple of 8: the last data chunk is zero-padded to lambda bits and
 * x1 is gathered from the bit offset x0_bits (GF(2) ell is any value).
 *
 * Algorithm (from x0):
 *   h0 = Horner eval in GF(2^lambda) of lambda-bit chunks of x0 using key s
 *   h1 = Horner eval in GF(2^64) of 64-bit words of x0 using key t
 *   h2 = r0*h0 + r1*h1_ext   (h1 zero-extended to lambda bits)
 *   h3 = r2*h0 + r3*h1_ext
 *   output = (h2 || h3[0..VOLEITH_VOLE_HASH_B-1]) XOR x1
 */

#ifndef VOLEITH_VOLE_HASH_H
#define VOLEITH_VOLE_HASH_H

#include <stdint.h>
#include <stddef.h>

/* Blinding bytes appended to VOLEHash output (= UNIVERSAL_HASH_B in faest-ref) */
#define VOLEITH_VOLE_HASH_B 2

/*
 * VOLEHash: compress a VOLE vector into lambda/8 + VOLEITH_VOLE_HASH_B bytes.
 *
 * h_out:   output buffer, lambda/8 + VOLEITH_VOLE_HASH_B bytes
 * sd:      hash seed (= chall_1), 5*lambda/8 + 8 bytes
 * x:       input VOLE vector; x0_bits data bits followed by the
 *          lambda + 8*VOLEITH_VOLE_HASH_B-bit blinding tail
 * x0_bits: number of data bits of x that are hashed (the witness and gate
 *          rows plus the d constraint-mask blocks, d the QuickSilver
 *          degree), excluding the trailing blinding block.  Given in bits by
 *          the caller so an element count (GF(2^8), GF(2^16)) cannot be
 *          passed where a bit count is meant.  The row count in bits is ell
 *          for GF(2), 8*ell for GF(2^8) and 16*ell for GF(2^16), so x0_bits
 *          is that plus d*lambda (d = 2 for the v2 baseline).
 * lambda:  security parameter: 128, 192, or 256
 */
void voleith_vole_hash(uint8_t *h_out, const uint8_t *sd, const uint8_t *x,
                       size_t x0_bits, unsigned int lambda);

/*
 * VOLEHash-CRT (FAEST v3, spec Section 4.2.3): the four-output F2^lambda-linear
 * universal hash used by the v3 KOS consistency check (spec Section 6 / 10.6).
 *
 * Input is two field-element arrays: x0 of `n0` elements (the hashed data) and
 * x1 of exactly 4 elements (the hiding blinders), each element lambda/8 bytes.
 * Output `out` is 4 lambda-bit elements (4 * lambda/8 bytes).
 *
 * Keys come from chall1 (8*lambda + 64 bits = 8*(lambda/8) + 8 bytes), parsed
 * as in spec Fig 4.4 line 3:
 *   sd = r0 | r1 | r2 | r3 | s0 | s1 | s2 | s3 | t
 * with r0..r3, s0..s3 in F2^lambda (lambda/8 bytes each) and t 64 bits
 * (8 bytes); s4 = t zero-extended to lambda bits.  Pinned by the known-answer
 * vectors in tests/vole_hash_crt_kat.inc.
 *
 *   y_j   = Horner_{F2^lambda}(x0, s_j)   for j in [0..5)   (chunk 0 = top power)
 *           (s4 is a 64-bit-valued F2^lambda element, high bits zero; the
 *            evaluation stays in F2^lambda, so VOLEHash is F2^lambda-linear)
 *   out_i = r_i * y_0 + y_{i+1} + x1[i]   for i in [0..4)
 *
 * out is lambda-linear in (x0, x1): VOLEHash(V + Delta*u) = VOLEHash(V) +
 * Delta*VOLEHash(u), which is what lets the verifier form
 * D = e~Q + Delta*e~u = e~V for an honest prover.
 */
void voleith_vole_hash_crt(uint8_t *out, const uint8_t *sd, const uint8_t *x0,
                           size_t n0, const uint8_t *x1, unsigned int lambda);

/*
 * v3 KOS consistency-check assembly (spec Section 6, analyzed Section 10.6).
 *
 * Runs the committed CRT VOLE through the four-output VOLEHash above.  The
 * hashed data x0 is the ell witness rows followed by the first nmask-4 masks
 * (spec Cor 10.27 / Fig 8.2 lines 8-13: x0 = (rows, mask_0..mask_{dzk-2}),
 * dzk-1 = nmask-4 of them, the masks that also ride the QuickSilver response);
 * the four hiding blinders x1 are the last four of the nmask CRT masks.
 * Because VOLEHash is F2^lambda-linear and the committed VOLE
 * satisfies Q = V + Delta*u (rows) and qbar = vbar + Delta*ubar (masks), the
 * digests satisfy e~Q = e~V + Delta*e~u, so the verifier's
 *   D := e~Q + Delta*e~u
 * equals the prover's e~V exactly when the committed VOLE is consistent.  The
 * prover transmits e~u; e~u and e~V (= D on the verifier) then bind into
 * chall2 on each side.
 *
 * The input split (which masks are hashed, which four blind) is that of spec
 * Fig 8.2 lines 8-11, and the chall1 parse that of Fig 4.4 (see
 * voleith_vole_hash_crt).  The linearity the check relies on is independent
 * of both.
 *
 * All field elements are lambda/8 bytes.  nmask must be >= 4.  Return 0 on
 * success, -1 on bad argument / allocation failure.
 */

/* Prover side: e~u (4 elts) from (u, ubar) and e~V (4 elts) from (V, vbar).
 * u is ceil(ell/8) witness bits; each bit j is lifted to the F2^lambda element
 * 0 or 1.  V is ell row pointers (CRT-lifted tags).  x0 appends ubar/vbar[0..
 * nmask-4); the blinders x1 are ubar/vbar[nmask-4..nmask).  eu and eV are
 * 4*lambda/8 bytes each. */
int voleith_vole_check_prove_crt(uint8_t *eu, uint8_t *eV, const uint8_t *sd,
                                 const uint8_t *u, const uint8_t *const *V,
                                 size_t ell, const uint8_t *ubar,
                                 const uint8_t *vbar, unsigned int nmask,
                                 unsigned int lambda);

/* Verifier side: e~Q from (Q, qbar) with x0 appending qbar[0..nmask-4) and the
 * blinders x1 = qbar[nmask-4..nmask), then D = e~Q + Delta*e~u.  Q is ell row
 * pointers (CRT-lifted q-tags); delta is the lambda-bit Delta; eu is the
 * prover's transmitted e~u (4 elts).  D is 4*lambda/8 bytes. */
int voleith_vole_check_verify_crt(uint8_t *D, const uint8_t *sd,
                                  const uint8_t *const *Q, size_t ell,
                                  const uint8_t *qbar, unsigned int nmask,
                                  const uint8_t *delta, const uint8_t *eu,
                                  unsigned int lambda);

#endif /* VOLEITH_VOLE_HASH_H */
