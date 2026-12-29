/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * gf8_verifier.h - Element-level (GF(2⁸)) QuickSilver verifier
 *
 * Reconstructs a0_tilde from the verifier's VOLE Q matrix, the VOLE
 * correction d, the challenge delta, and the prover's a1_tilde, a2_tilde.
 *
 * Verifier key for element slot s:
 *   key[w] = ByteCombine(Q columns s*8..s*8+7) + Δ * embed(d[s])
 *
 * For GF(2)-linear gates:
 *   XOR:       key[out] = key[a] XOR key[b]
 *   XOR_CONST: key[out] = key[a] + Δ * embed(const_val)
 *   LINEAR_MAP/SQUARE: propagated via the 8 bit-level key components
 *   INSTANCE/CONST:    key[w] = Δ * embed(public_val)
 *
 * Final check:
 *   a0_tilde_out = q_tilde + Δ * a1_tilde + Δ² * a2_tilde
 */

#ifndef VOLEITH_GF8_VERIFIER_H
#define VOLEITH_GF8_VERIFIER_H

#include <stdint.h>
#include <stddef.h>
#include "gf8_circuit.h"

struct ichor_pool;

/*
 * Element-level QuickSilver verifier.
 *
 * Reconstructs a0_tilde from the circuit, the verifier's VOLE Q matrix,
 * the correction d, the VOLE challenge delta, and the prover's transmitted
 * coefficients a_1..a_d.  The caller compares a0_tilde_out against the
 * prover's a_0.  d is the opening count for this circuit
 * (voleith_gf8_circuit_qs_degree, 2 today).
 *
 * circuit:      the GF(2⁸) circuit being verified
 * instance:     instance bytes (instance_count bytes)
 * lambda:       security parameter (128, 192, or 256)
 * Q:            array of lambda pointers, each pointing to ellhat_bytes of Q matrix row
 * d:            VOLE correction bytes from prover, ell bytes
 * delta:        VOLE challenge, lambda/8 bytes
 * chall_2:      ZKHash parameters, 3*lambda/8+8 bytes
 * a_in:         prover's transmitted coefficients; a_in[i] = a_i for i = 1..d
 *               (a_in[0] is unused), each lambda/8 bytes
 * a0_tilde_out: output: reconstructed degree-0 hash, lambda/8 bytes
 *
 * Returns 0 on success, -1 on allocation failure or invalid parameters.
 */
int voleith_gf8_qs_verify(const voleith_gf8_circuit_t *circuit,
                          const uint8_t *instance, unsigned int lambda,
                          const uint8_t **Q, const uint8_t *d,
                          const uint8_t *delta, const uint8_t *chall_2,
                          const uint8_t *const *a_in, uint8_t *a0_tilde_out);

/*
 * Threaded twin (T3.4b): same contract, plus `pool`.  With pool != NULL and
 * size > 1, the Q transpose and the Step-2 zk_hash accumulate run across the
 * pool; the result is bit-identical to the serial path.  pool == NULL is
 * exactly voleith_gf8_qs_verify.
 */
int voleith_gf8_qs_verify_ex(const voleith_gf8_circuit_t *circuit,
                             const uint8_t *instance, unsigned int lambda,
                             const uint8_t **Q, const uint8_t *d,
                             const uint8_t *delta, const uint8_t *chall_2,
                             const uint8_t *const *a_in, uint8_t *a0_tilde_out,
                             struct ichor_pool *pool);

/*
 * FAEST v3 (CRT) QuickSilver verify.  As voleith_gf8_qs_verify_ex, but q_star
 * comes from the CRT mask q-shares qbar (the nmask masks from VOLEReconstruct;
 * first d used, last 4 are consistency-check masks) rather than the Q
 * correction columns, and the ell*8 committed-bit bit-ness constraints are
 * prepended (spec Figs 7.18/7.19).  Q carries only the ell*8 witness+mul
 * bit-columns (CRT-lifted q-tags).  qbar is nmask*(lambda/8) bytes.  Serial.
 */
/* ell_pfx: S8 (SEC-6) derived-prefix elements prepended to the committed
 * vector (lambda/8 = nb on the v3 proof path, 0 for a prefix-free committed
 * vector); Q (8*ell bit-rows) and d are sized for ell_pfx + the circuit's
 * committed elements.  The verifier never needs the prefix value. */
int voleith_gf8_qs_verify_crt(const voleith_gf8_circuit_t *circuit,
                              const uint8_t *instance, unsigned int lambda,
                              const uint8_t **Q, const uint8_t *d,
                              const uint8_t *qbar, const uint8_t *delta,
                              const uint8_t *chall_2,
                              const uint8_t *const *a_in, uint8_t *a0_tilde_out,
                              size_t ell_pfx);

#endif /* VOLEITH_GF8_VERIFIER_H */
