/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * verifier.h - QuickSilver verifier (FAEST spec Section 6)
 *
 * Reconstructs a0_tilde from the verifier's VOLE keys (Q), the VOLE
 * correction d from the prover, the challenge delta, and the prover's
 * a1_tilde and a2_tilde.
 *
 * Verification check (degree-2 circuit on a v2 set; every constraint is
 * raised to degree 3 and its delta^3 coefficient, the value, is never sent):
 *   a0_tilde_out = q_tilde + delta*a1_tilde + delta^2*a2_tilde
 *
 * The caller then checks a0_tilde_out == a0_tilde (from the prover's proof).
 * In Fiat-Shamir mode (Phase 8), both values feed into the transcript hash
 * and the check is implicit.
 *
 * For each AND gate (a AND b = c), the verifier contributes:
 *   key[a]*key[b] + key[c]
 * to the zk_hash accumulator, where:
 *   key[w] = GF(2^lambda) from Q column s[w] + delta * d[s[w]]
 *
 * For each assert_zero constraint on wire w:
 *   key[w]
 * is added to the accumulator.
 *
 * Key propagation through gates:
 *   XOR(a,b): key[out] = key[a] + key[b]
 *   NOT(a):   key[out] = key[a] + delta   (adding key of const-1 = delta)
 *   CONST 0:  key[w] = 0
 *   CONST 1:  key[w] = delta
 *   INSTANCE: key[w] = delta * v   (v is the public instance bit)
 */

#ifndef VOLEITH_VERIFIER_H
#define VOLEITH_VERIFIER_H

#include <stdint.h>
#include <stddef.h>
#include "circuit.h"

struct ichor_pool;

/*
 * QuickSilver verifier.
 *
 * Reconstructs a0_tilde from the verifier's perspective and returns it.
 * The caller must compare a0_tilde_out against the prover's a0_tilde
 * to determine if the proof is valid.
 *
 * circuit:     the Boolean circuit
 * instance:    bit-packed instance (instance_count bits, LE bit order)
 * lambda:      security parameter (128, 192, or 256)
 * Q:           array of lambda pointers, each ellhat_bytes wide (VOLE Q matrix)
 * d:           VOLE correction from prover, ell_bytes = ceil(ell/8) bytes
 * delta:       GF(2^lambda) challenge, lambda/8 bytes
 * chall_2:     zk_hash parameters, 3*lambda/8+8 bytes (same format as prover)
 * a1_tilde:    degree-1 hash from prover, lambda/8 bytes
 * a2_tilde:    degree-2 hash from prover, lambda/8 bytes
 * a0_tilde_out: output: reconstructed degree-0 hash, lambda/8 bytes
 *
 * Returns 0 on success, -1 on allocation failure or invalid parameters.
 */
int voleith_qs_verify(const voleith_circuit_t *circuit, const uint8_t *instance,
                      unsigned int lambda, const uint8_t **Q, const uint8_t *d,
                      const uint8_t *delta, const uint8_t *chall_2,
                      const uint8_t *a1_tilde, const uint8_t *a2_tilde,
                      uint8_t *a0_tilde_out);

/* As voleith_qs_verify, threading the accumulate across `pool` (NULL / single
 * worker = serial).  Reconstructs the identical a0_tilde at any worker count. */
int voleith_qs_verify_ex(const voleith_circuit_t *circuit,
                         const uint8_t *instance, unsigned int lambda,
                         const uint8_t **Q, const uint8_t *d,
                         const uint8_t *delta, const uint8_t *chall_2,
                         const uint8_t *a1_tilde, const uint8_t *a2_tilde,
                         uint8_t *a0_tilde_out, struct ichor_pool *pool);

/*
 * FAEST v3 (CRT) QuickSilver verify (base GF(2)).  As voleith_qs_verify, but
 * q_star comes from the CRT mask q-shares qbar (the nmask masks from
 * VOLEReconstruct: first d-1 response, last 4 consistency-check)
 * rather than the Q correction columns, and the ell committed-bit bit-ness
 * constraints are prepended (spec Figs 7.18/7.19).  Q carries only the ell
 * witness+and bit-columns (CRT-lifted q-tags).  qbar is nmask*(lambda/8) bytes.
 * a_in is the degree-generic opening vector (a_in[0] unused; a_in[1..d-1]).
 */
int voleith_qs_verify_crt(const voleith_circuit_t *circuit,
                          const uint8_t *instance, unsigned int lambda,
                          const uint8_t **Q, const uint8_t *d,
                          const uint8_t *qbar, const uint8_t *delta,
                          const uint8_t *chall_2, const uint8_t *const *a_in,
                          uint8_t *a0_tilde_out);

/* As voleith_qs_verify_crt, threading the accumulate across `pool` (NULL /
 * single worker = serial).  Reconstructs the identical a0_tilde at any count.
 * ell_pfx: S8 (SEC-6) derived-prefix rows prepended to the committed vector
 * (lambda on the v3 proof path, 0 for a prefix-free committed vector); Q and d
 * must be sized for ell_pfx + the circuit's committed rows.  The verifier
 * never needs the prefix value. */
int voleith_qs_verify_crt_ex(const voleith_circuit_t *circuit,
                             const uint8_t *instance, unsigned int lambda,
                             const uint8_t **Q, const uint8_t *d,
                             const uint8_t *qbar, const uint8_t *delta,
                             const uint8_t *chall_2, const uint8_t *const *a_in,
                             uint8_t *a0_tilde_out, struct ichor_pool *pool,
                             size_t ell_pfx);

#endif /* VOLEITH_VERIFIER_H */
