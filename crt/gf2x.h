/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * gf2x.h - general polynomial arithmetic over F2[x].
 *
 * This is the generic (FAEST-agnostic) half of the CRT table engine
 * (crt/crt_tables.c).  It provides arbitrary-modulus polynomial
 * arithmetic over F2[x]: unreduced products, long division with
 * remainder, reduction and multiplication modulo an arbitrary modulus,
 * inversion modulo an arbitrary irreducible via the extended Euclidean
 * algorithm, an irreducibility test, and an irreducible enumerator.
 *
 * This is NOT ichor's gf2x: ichor's gf2x is circulant arithmetic over
 * the single fixed ring F2[x]/(x^p - 1) (QC-MDPC, constant-time).  The
 * CRT tables need general F2[x] over varying moduli, which that ring
 * cannot express.  The 64x64 carry-less multiply primitive underneath
 * is reused from ichor (ichor_clmul64), so the ARM PMULL / x86 PCLMUL /
 * scalar backends and their dispatch are not duplicated here.
 *
 * NOT constant-time, with three exceptions.  The arithmetic routines
 * (multiplication, division, gcd, the irreducibility test) run on PUBLIC
 * parameter data (lambda, tau, w_grind and quantities derived from them)
 * during offline table construction, never on secret material, so their
 * degree-dependent control flow is intentional and carries no
 * timing-side-channel obligation.  Do not reuse them on secret inputs.
 *
 * The exceptions are voleith_gf2x_zero, voleith_gf2x_load_bytes and
 * voleith_gf2x_store_bytes.  The prover's commit path calls them on secret
 * rows (vole/vole_crt.c; voleith_vcrt_apply_wcrt in crt_tables.c).  Each is
 * a fixed loop over a public length with no branch and no index taken from
 * the data, and must stay so.
 *
 * Representation.  A polynomial is a fixed-width little-endian bit
 * vector: coefficient of x^i is bit (i % 64) of word (i / 64), word 0
 * holding the lowest coefficients.  GF2X_WORDS caps the degree; it is
 * sized to hold any intermediate arising in the CRT construction (two
 * degree-<256 operands multiply to degree < 512, plus headroom).
 */

#ifndef VOLEITH_CRT_GF2X_H
#define VOLEITH_CRT_GF2X_H

#include <stddef.h>
#include <stdint.h>

/*
 * 9 x 64 = 576 bits.  n_delta (= lambda - w_grind) is at most 250 and
 * Mtree has that degree; the widest intermediate is an unreduced
 * product of two degree-<256 operands (degree < 512, 8 words), so 9
 * words leaves a full word of headroom for shifts.
 */
#define GF2X_WORDS 9
#define GF2X_BITS (GF2X_WORDS * 64)

typedef struct {
    uint64_t w[GF2X_WORDS];
} gf2x_t;

/* r := 0 */
void voleith_gf2x_zero(gf2x_t *r);

/* r := a */
void voleith_gf2x_copy(gf2x_t *r, const gf2x_t *a);

/* Return 1 if a == 0, else 0. */
int voleith_gf2x_is_zero(const gf2x_t *a);

/* Return 1 if a == b, else 0. */
int voleith_gf2x_equal(const gf2x_t *a, const gf2x_t *b);

/*
 * Degree of a, i.e. the index of its highest set bit; -1 for the zero
 * polynomial.
 */
int voleith_gf2x_degree(const gf2x_t *a);

/* Set / get the coefficient of x^i (bit i).  i must be < GF2X_BITS. */
void voleith_gf2x_setbit(gf2x_t *r, unsigned int i);
unsigned int voleith_gf2x_getbit(const gf2x_t *a, unsigned int i);

/*
 * Load / store the low `nbytes` bytes as a little-endian bit vector
 * (byte b holds coefficients x^{8b} .. x^{8b+7}, LSB first).  Load
 * zero-extends; store writes exactly nbytes.  nbytes must be
 * <= GF2X_WORDS * 8.
 */
void voleith_gf2x_load_bytes(gf2x_t *r, const uint8_t *in, size_t nbytes);
void voleith_gf2x_store_bytes(const gf2x_t *a, uint8_t *out, size_t nbytes);

/* r := a + b  (coefficient-wise XOR).  r may alias a and/or b. */
void voleith_gf2x_add(gf2x_t *r, const gf2x_t *a, const gf2x_t *b);

/*
 * r := a * x^n  (shift coefficients up by n).  Coefficients that would
 * land at or beyond GF2X_BITS are dropped.  r may alias a.
 */
void voleith_gf2x_shl(gf2x_t *r, const gf2x_t *a, unsigned int n);

/*
 * r := a * b  (unreduced carry-less product).  deg(a) + deg(b) must be
 * < GF2X_BITS.  r must not alias a or b.
 */
void voleith_gf2x_mul(gf2x_t *r, const gf2x_t *a, const gf2x_t *b);

/*
 * (q, rem) := a divmod b over F2[x]: a = q * b + rem with
 * deg(rem) < deg(b).  b must be nonzero.  q and/or rem may be NULL if
 * not wanted.  q and rem must not alias each other or a or b.
 */
void voleith_gf2x_divmod(gf2x_t *q, gf2x_t *rem, const gf2x_t *a,
                         const gf2x_t *b);

/* rem := a mod b.  Thin wrapper over voleith_gf2x_divmod with q == NULL. */
void voleith_gf2x_mod(gf2x_t *rem, const gf2x_t *a, const gf2x_t *b);

/* r := (a * b) mod m.  r must not alias a, b or m. */
void voleith_gf2x_mulmod(gf2x_t *r, const gf2x_t *a, const gf2x_t *b,
                         const gf2x_t *m);

/*
 * r := a^{-1} mod m, via the extended Euclidean algorithm.  Returns 0
 * on success, -1 if a is not invertible modulo m (gcd(a, m) != 1).  m
 * must be nonzero; when m is irreducible every nonzero a (mod m) is
 * invertible.  r must not alias a or m.
 */
int voleith_gf2x_invmod(gf2x_t *r, const gf2x_t *a, const gf2x_t *m);

/*
 * Return 1 if the monic polynomial f (of the given positive degree) is
 * irreducible over F2, else 0.  Uses the Rabin test.  deg(f) must equal
 * `degree`; the caller sets this since f carries no explicit degree.
 */
int voleith_gf2x_is_irreducible(const gf2x_t *f, unsigned int degree);

/*
 * Ordering of same-degree irreducibles.  The two genuinely differ (e.g.
 * at degree 3: x^3 + x^2 + 1 precedes x^3 + x + 1 under LEX, the reverse
 * under INT); the spec fixes the moduli only up to this convention, so
 * the Wcrt KAT selects it.
 *
 *   GF2X_ORDER_INT -> ascending coefficient-integer value (the "smallest
 *                     hexadecimal integer" reading).
 *   GF2X_ORDER_LEX -> coefficient-vector lexicographic order (compare
 *                     c0, then c1, ...; Remark B.1's wording).
 */
typedef enum { GF2X_ORDER_INT = 0, GF2X_ORDER_LEX = 1 } gf2x_irred_order_t;

/*
 * Enumerate the monic irreducible polynomials of degree `degree` into
 * `out`, ascending under `order`.  Writes at most `max` of them and
 * returns the number written.  Enough to cover every tree degree needed
 * by the parameter sets.
 */
size_t voleith_gf2x_irreducibles(unsigned int degree, gf2x_t *out, size_t max,
                                 gf2x_irred_order_t order);

#endif /* VOLEITH_CRT_GF2X_H */
