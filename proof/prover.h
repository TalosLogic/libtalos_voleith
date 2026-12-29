/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * prover.h - QuickSilver prover (FAEST spec Section 6)
 *
 * Implements the bit-level QuickSilver prover for any Boolean circuit.
 * Takes a circuit, witness, and VOLE correlation (u, V) and produces
 * the QuickSilver proof elements (d, a0_tilde, a1_tilde, a2_tilde).
 *
 * VOLE slot layout:
 *   Slots 0..witness_count-1:         witness wire i → slot i
 *   Slots witness_count..ell-1:        AND gate j → slot witness_count+j
 *   where ell = witness_count + and_gate_count
 *
 * The d vector is the VOLE correction: d[w] = bit[w] XOR bit(u, slot[w])
 * for each wire w with a VOLE slot. This is the only thing the prover
 * sends that reveals information about the witness - the Fiat-Shamir
 * challenge delta must be derived AFTER committing d to the transcript.
 *
 * The (a0_tilde, a1_tilde, a2_tilde) triple holds the hashed coefficients of
 * delta^0, delta^1 and delta^2 of the constraint polynomials, accumulated
 * across all AND gates and assert_zero constraints.  Every constraint is
 * raised to degree 3 (FAEST v2.0 Fig. 6.23); its delta^3 coefficient is the
 * value of the constraint and is never sent.  See the header of prover.c.
 *
 * Verification check (verifier reconstructs a0_tilde from Q, d, delta):
 *   a0_tilde_verifier = q_tilde + delta*a1_tilde + delta^2*a2_tilde
 * This matches the prover's a0_tilde only if the hashed delta^3 coefficient
 * is zero (up to the soundness error of the check), i.e. the circuit is
 * satisfied.
 *
 * chall_2 format (4*lambda/8 + 8 bytes):
 *   [0..lambda/8-1]:         r0 (GF(2^lambda) hash key)
 *   [lambda/8..2*lambda/8-1]: r1 (GF(2^lambda) hash key)
 *   [2*lambda/8..3*lambda/8-1]: s (GF(2^lambda) Horner key for h0)
 *   [3*lambda/8..3*lambda/8+7]: t (GF(2^64) Horner key for h1)
 */

#ifndef VOLEITH_PROVER_H
#define VOLEITH_PROVER_H

#include <stdint.h>
#include <stddef.h>
#include "circuit.h"
#include "proof.h"

/*
 * Compute ellhat = ell + (d + 1)*lambda + UNIVERSAL_HASH_B_BITS, d the
 * circuit QuickSilver degree (the FAEST v2 VOLE layout, in bits).
 *
 * ellhat is the total VOLE output length required by the protocol.
 */
size_t voleith_qs_ellhat(const voleith_circuit_t *circuit, unsigned int lambda);

/*
 * ellhat (in bits) for the VOLE kind selected by `params`.  v2 (default):
 * voleith_qs_ellhat(circuit, params->lambda).  v3 (CRT): ell + nmask*d0
 * (spec Fig 6.1), nmask = circuit QuickSilver degree + 3 (d_zk + 3 =
 * (d_zk - 1) response masks + 4 KOS-check masks, FAEST_V3_MIGRATION_DESIGN.md
 * 3c/3d), d0 = voleith_crt_d0(params).  The proof layer calls this; the
 * two-argument form above stays the v2 sizing primitive the tests exercise
 * directly.
 */
size_t voleith_qs_ellhat_params(const voleith_circuit_t *circuit,
                                const voleith_params_t *params);

/*
 * QuickSilver prover.
 *
 * Proves knowledge of a witness satisfying the circuit using the provided
 * VOLE correlation (u, V). Computes d (the VOLE correction) and the
 * three zk_hash outputs (a0_tilde, a1_tilde, a2_tilde).
 *
 * circuit:   the Boolean circuit to prove
 * witness:   bit-packed witness (witness_count bits, LE bit order)
 * instance:  bit-packed instance (instance_count bits, LE bit order)
 * lambda:    security parameter (128, 192, or 256)
 * u:         VOLE u vector, ellhat_bytes = ceil(ellhat/8) bytes
 * V:         array of lambda pointers, each pointing to ellhat_bytes of
 *            the VOLE V matrix row
 * chall_2:   zk_hash parameters, 3*lambda/8+8 bytes (see format above)
 * d_out:     output: VOLE correction bits, ell_bytes = ceil(ell/8) bytes
 *            Only bits 0..ell-1 are meaningful; remaining bits are 0.
 * a0_tilde:  output: degree-0 hash, lambda/8 bytes
 * a1_tilde:  output: degree-1 hash, lambda/8 bytes
 * a2_tilde:  output: degree-2 hash, lambda/8 bytes
 *
 * Returns 0 on success, -1 on allocation failure or invalid parameters.
 */
int voleith_qs_prove(const voleith_circuit_t *circuit, const uint8_t *witness,
                     const uint8_t *instance, unsigned int lambda,
                     const uint8_t *u, const uint8_t **V,
                     const uint8_t *chall_2, uint8_t *d_out, uint8_t *a0_tilde,
                     uint8_t *a1_tilde, uint8_t *a2_tilde);

/*
 * As voleith_qs_prove, threading the accumulate across `pool` (NULL or a
 * single-worker pool = the serial voleith_qs_prove).  The opened coefficients
 * are byte-identical to the serial path at any worker count.
 */
int voleith_qs_prove_ex(const voleith_circuit_t *circuit,
                        const uint8_t *witness, const uint8_t *instance,
                        unsigned int lambda, const uint8_t *u,
                        const uint8_t **V, const uint8_t *chall_2,
                        uint8_t *d_out, uint8_t *a0_tilde, uint8_t *a1_tilde,
                        uint8_t *a2_tilde, struct ichor_pool *pool);

/*
 * FAEST v3 (CRT) QuickSilver prove (base GF(2)).  As voleith_qs_prove, but the
 * response masks come from the CRT mask field elements ubar/vbar (the nmask
 * masks from VOLECommit: first d-1 response, last 4
 * consistency-check) rather than the VOLE correction columns, and the ell
 * committed-bit bit-ness constraints are prepended (spec Figs 7.18/7.19).  V
 * carries only the ell witness+and bit-columns (CRT-lifted tags).  ubar/vbar
 * are nmask*(lambda/8) bytes.  a_out is the degree-generic opening vector:
 * a_out[0..d] receive a_0..a_d.  a_out[d] is the hash of the constraint
 * values: zero when the witness satisfies the circuit, and never sent.
 */
int voleith_qs_prove_crt(const voleith_circuit_t *circuit,
                         const uint8_t *witness, const uint8_t *instance,
                         unsigned int lambda, const uint8_t *u,
                         const uint8_t **V, const uint8_t *ubar,
                         const uint8_t *vbar, const uint8_t *chall_2,
                         uint8_t *d_out, uint8_t *const *a_out);

/*
 * As voleith_qs_prove_crt, threading the accumulate across `pool` (NULL or a
 * single-worker pool = the serial voleith_qs_prove_crt).  The opened
 * coefficients are byte-identical to the serial path at any worker count.
 */
/* ell_pfx: S8 (SEC-6) derived-prefix rows prepended to the committed vector
 * (lambda on the v3 proof path, 0 for a prefix-free committed vector); u / V /
 * d must be sized for ell_pfx + the circuit's committed rows. */
int voleith_qs_prove_crt_ex(const voleith_circuit_t *circuit,
                            const uint8_t *witness, const uint8_t *instance,
                            unsigned int lambda, const uint8_t *u,
                            const uint8_t **V, const uint8_t *ubar,
                            const uint8_t *vbar, const uint8_t *chall_2,
                            uint8_t *d_out, uint8_t *const *a_out,
                            struct ichor_pool *pool, size_t ell_pfx);

/*
 * Compute only the VOLE correction d, without the full QuickSilver hash.
 *
 * d[slot] = bit[wire] XOR bit(u, slot) for each wire with a VOLE slot
 * (witness wires and AND gate outputs, in slot order).
 *
 * Used to pre-compute d before chall_2 is available, since chall_2 is
 * derived from d and voleith_qs_prove needs chall_2 as input.
 *
 * circuit:  the Boolean circuit
 * witness:  bit-packed witness (witness_count bits, LE bit order)
 * instance: bit-packed instance (instance_count bits, LE bit order)
 * u:        VOLE u vector, ceil(ellhat/8) bytes
 * d_out:    output: VOLE correction bits, ceil(ell/8) bytes; caller zeros first
 * ell_pfx:  S8 (SEC-6) derived-prefix rows prepended to the committed vector
 *           (lambda on v3, 0 on v2); circuit slots shift up by ell_pfx and
 *           ell = ell_pfx + witness_count + and_count.
 * prefix:   ell_pfx derived secret bits (bit-packed), or NULL when ell_pfx = 0.
 *
 * Returns 0 on success, -1 on allocation failure or invalid parameters.
 */
int voleith_qs_compute_d(const voleith_circuit_t *circuit,
                         const uint8_t *witness, const uint8_t *instance,
                         const uint8_t *u, uint8_t *d_out, size_t ell_pfx,
                         const uint8_t *prefix);

#endif /* VOLEITH_PROVER_H */
