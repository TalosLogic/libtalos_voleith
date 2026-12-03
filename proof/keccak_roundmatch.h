/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * keccak_roundmatch.h - degree-16 Keccak round-match symbolic engine (internal).
 *
 * The coefficient computation behind the VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH sink.
 * Evaluates Keccak rounds in the Delta-coefficient domain over committed-bit
 * "lines" L_w(X) = V_w + w*X (see qs_highdeg.h), reusing the FIPS wiring in
 * core/keccak_wiring.h (the exact bit structure validated by the bit-level round
 * in circuits/keccak_circuit.c).
 *
 * Degree bookkeeping is level-uniform: a Keccak round is linear (theta/rho/pi,
 * degree-preserving) except chi, which is degree 2, so forward each round
 * doubles the degree (1 -> 2 -> 4 -> 8 -> 16).  Each wire's polynomial keeps its
 * clear value at the top coefficient of its current degree, so after Round^4 the
 * clear bit of Round^4(state) sits at coefficient KECCAK_D16_DEGREE.
 *
 * This is prover-side (polynomial) code; the verifier evaluates the same wiring
 * on field-element q-values (added with the backward pass).  Internal to the
 * proof layer; not a public API.
 */

#ifndef VOLEITH_KECCAK_ROUNDMATCH_H
#define VOLEITH_KECCAK_ROUNDMATCH_H

#include "../core/keccak_wiring.h"
#include <stdint.h>

/* A round-match polynomial: KECCAK_D16_DEGREE+1 coefficients, each a 32-byte
 * (lambda/8 <= 32) little-endian GF(2^lambda) element. */
#define KECCAK_RM_COEFFS (KECCAK_D16_DEGREE + 1u) /* 17 */
#define KECCAK_RM_ROW 32u

/*
 * Forward Round^4 over committed-bit lines (prover side).
 *
 * in_lines[p]: the line of committed state bit p (FIPS bit index), degree 1:
 *   coeff[0] = V_p (the VOLE tag), coeff[1] = embed(w_p), higher coeffs 0.
 * out[p]: the degree-16 polynomial of bit p of Round^4(state); the clear value
 *   (bit p of Round^4) is at coefficient KECCAK_D16_DEGREE.
 *
 * Returns 0 on success, -1 on allocation failure.
 */
int voleith_keccak_rm_forward_poly(
    uint8_t in_lines[KECCAK_STATE_BITS][KECCAK_RM_COEFFS][KECCAK_RM_ROW],
    uint8_t out[KECCAK_STATE_BITS][KECCAK_RM_COEFFS][KECCAK_RM_ROW],
    unsigned int lambda);

/*
 * Prover side: the degree-16 round-match coefficient vectors for one segment.
 * a_lines / b_lines are the committed-bit lines of st_g and st_{g+1}; base_round
 * = 6*g.  out[p] receives the degree-16 polynomial forward ^ (backward<<X^7) for
 * output bit p, whose coefficient KECCAK_D16_DEGREE is 0 iff the committed
 * states are a valid 6-round Keccak execution.  Returns 0 / -1 (alloc).
 */
int voleith_keccak_rm_segment_poly(
    uint8_t a_lines[KECCAK_STATE_BITS][KECCAK_RM_COEFFS][KECCAK_RM_ROW],
    uint8_t b_lines[KECCAK_STATE_BITS][KECCAK_RM_COEFFS][KECCAK_RM_ROW],
    unsigned int base_round,
    uint8_t out[KECCAK_STATE_BITS][KECCAK_RM_COEFFS][KECCAK_RM_ROW],
    unsigned int lambda);

/*
 * Verifier side: the segment's value on the committed q-values.  qa / qb are the
 * VOLE q-values of st_g and st_{g+1} (one field element per committed bit);
 * out[p] receives the single field element equal to voleith_keccak_rm_segment_poly's
 * polynomial for bit p evaluated at X = delta.  Returns 0 / -1 (alloc).
 */
int
voleith_keccak_rm_segment_field(uint8_t qa[KECCAK_STATE_BITS][KECCAK_RM_ROW],
                                uint8_t qb[KECCAK_STATE_BITS][KECCAK_RM_ROW],
                                const uint8_t *delta, unsigned int base_round,
                                uint8_t out[KECCAK_STATE_BITS][KECCAK_RM_ROW],
                                unsigned int lambda);

/*
 * Precompute the process-global theta^{-1} parity table that the segment
 * helpers above depend on.  The table is a pure constant (it depends only on
 * the Keccak state geometry), built once and then read-only for the lifetime
 * of the process.  The segment helpers build it lazily on first use, which is
 * unsafe when several thread-pool workers call them concurrently.  Callers that
 * drive the helpers across a pool must call this once on the serial thread,
 * before dispatching the workers, so the table is fully built (and the ready
 * flag set) under a happens-before edge and every worker only ever reads it.
 * Idempotent and cheap after the first call.
 */
void voleith_keccak_rm_init(void);

#endif /* VOLEITH_KECCAK_ROUNDMATCH_H */
