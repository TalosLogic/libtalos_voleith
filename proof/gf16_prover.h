/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * gf16_prover.h - Element-level (GF(2^16)) QuickSilver prover
 *
 * The GF(2^16) counterpart to gf8_prover.h.  Each VOLE slot carries one
 * GF(2^16) element (16 bits / 2 bytes).
 *
 * VOLE slot layout:
 *   Slots 0..witness_count-1:      witness element i -> slot i
 *   Slots witness_count..ell-1:    MUL gate j -> slot witness_count+j
 *   ell = witness_count + mul_gate_count  (in GF(2^16) elements)
 *
 * The d vector is 2*ell bytes: d[s] = wire_element[s] XOR u[s], stored as a
 * little-endian 16-bit value per slot (two bytes), the GF(2^16) analogue of
 * the gf8 prover's one-byte-per-slot d.
 *
 * The chall_2 format and (a0_tilde, a1_tilde, a2_tilde) output format are
 * identical to the gf8 / bit-level prover: the GF(2^lambda) ZKHash layer is
 * unchanged.
 *
 *   ellhat_bits  = ell*16 + 3*lambda + 16   (FAEST spec Table 5.1, k=16)
 *   ellhat_bytes = 2*ell + ceil((3*lambda+16)/8)
 */

#ifndef VOLEITH_GF16_PROVER_H
#define VOLEITH_GF16_PROVER_H

#include <stdint.h>
#include <stddef.h>
#include "gf16_circuit.h"
#include "proof.h"

/* Opaque ichor worker pool (see voleith_gf16_qs_prove_ex). */
struct ichor_pool;

/* Compute ellhat_bytes = 2*ell + ceil((3*lambda + 16) / 8) (FAEST v2). */
size_t voleith_gf16_qs_ellhat(const voleith_gf16_circuit_t *circuit,
                              unsigned int lambda);

/*
 * ellhat_bytes for the VOLE kind selected by `params`.  v2 (default):
 * voleith_gf16_qs_ellhat(circuit, params->lambda).  v3 (CRT): 2*ell +
 * ceil(nmask*d0 / 8) (spec Fig 6.1), nmask = circuit QuickSilver degree + 3
 * (d_zk + 3 = (d_zk - 1) response masks + 4 KOS-check masks, see
 * FAEST_V3_MIGRATION_DESIGN.md 3c/3d), d0 = voleith_crt_d0(params).  The proof
 * layer calls this; the two-argument
 * form above stays the v2 sizing primitive the tests exercise directly.
 */
size_t voleith_gf16_qs_ellhat_params(const voleith_gf16_circuit_t *circuit,
                                     const voleith_params_t *params);

/*
 * Element-level QuickSilver prover.
 *
 * circuit:   the GF(2^16) circuit to prove
 * witness:   witness elements, one per witness wire (witness_count elements)
 * instance:  instance elements, one per instance wire (instance_count)
 * lambda:    security parameter (128, 192, or 256)
 * u:         VOLE u vector, ellhat_bytes long
 * V:         array of lambda pointers, each ellhat_bytes of a V matrix row
 * chall_2:   ZKHash parameters, 3*lambda/8+8 bytes
 * d_out:     output: VOLE correction, 2*ell bytes (16-bit LE per slot)
 * a_out:     array of d+1 output buffers; a_out[i] receives coefficient a_i
 *            (a_out[0] = degree-0 hash), each lambda/8 bytes.  d is the opening
 *            count for this circuit (voleith_gf16_circuit_qs_degree, 2 today).
 *
 * Returns 0 on success, -1 on allocation failure or invalid parameters.
 */
int voleith_gf16_qs_prove(const voleith_gf16_circuit_t *circuit,
                          const voleith_gf16_t *witness,
                          const voleith_gf16_t *instance, unsigned int lambda,
                          const uint8_t *u, const uint8_t **V,
                          const uint8_t *chall_2, uint8_t *d_out,
                          uint8_t *const *a_out);

/*
 * FAEST v3 (CRT) QuickSilver prove (GF(2^16)).  As voleith_gf16_qs_prove, but
 * the response masks come from the CRT mask field elements ubar/vbar (the nmask
 * masks from VOLECommit; first d response, last 4 consistency-check) rather
 * than the VOLE correction columns, and the ell*16 committed-bit bit-ness
 * constraints are prepended (spec Figs 7.18/7.19).  V carries only the ell*16
 * witness+mul bit-columns (CRT-lifted tags).  ubar/vbar are nmask*(lambda/8)
 * bytes.  Serial.
 */
/* ell_pfx: S8 (SEC-6) derived-prefix elements prepended to the committed
 * vector (lambda/16 on the v3 proof path, 0 for a prefix-free committed
 * vector); u / V / d must be sized for ell_pfx + the circuit's committed
 * elements (V has 16*(ell_pfx + ell) bit-rows). */
int voleith_gf16_qs_prove_crt(const voleith_gf16_circuit_t *circuit,
                              const voleith_gf16_t *witness,
                              const voleith_gf16_t *instance,
                              unsigned int lambda, const uint8_t *u,
                              const uint8_t **V, const uint8_t *ubar,
                              const uint8_t *vbar, const uint8_t *chall_2,
                              uint8_t *d_out, uint8_t *const *a_out,
                              size_t ell_pfx);

/*
 * As voleith_gf16_qs_prove, but threads the QuickSilver accumulate across
 * `pool`'s workers (T3.1).  A NULL pool, or size <= 1, is the serial path and is
 * bit-identical; a larger pool splits the ordered update stream into contiguous
 * blocks hashed in parallel and folded in order, producing the same proof bytes.
 * The pool must not be one whose worker is the calling thread.
 */
int voleith_gf16_qs_prove_ex(const voleith_gf16_circuit_t *circuit,
                             const voleith_gf16_t *witness,
                             const voleith_gf16_t *instance,
                             unsigned int lambda, const uint8_t *u,
                             const uint8_t **V, const uint8_t *chall_2,
                             uint8_t *d_out, uint8_t *const *a_out,
                             struct ichor_pool *pool);

/*
 * Compute only the VOLE correction d, without the full QuickSilver hash.
 * d[s] = wire_element[s] XOR u[s] (16-bit LE per slot) for s = 0..ell-1.
 *
 * u:     VOLE u vector, ellhat_bytes long
 * d_out: output: 2*ell bytes
 *
 * Returns 0 on success, -1 on error.
 */
int voleith_gf16_qs_compute_d(const voleith_gf16_circuit_t *circuit,
                              const voleith_gf16_t *witness,
                              const voleith_gf16_t *instance, const uint8_t *u,
                              uint8_t *d_out);

/* S8 (SEC-6): as voleith_gf16_qs_compute_d, prepending ell_pfx derived secret
 * elements (prefix, 2*ell_pfx bytes) as the first committed elements; the
 * circuit's d elements shift up by ell_pfx and d[0..ell_pfx) = prefix XOR u. */
int voleith_gf16_qs_compute_d_crt(const voleith_gf16_circuit_t *circuit,
                                  const voleith_gf16_t *witness,
                                  const voleith_gf16_t *instance,
                                  const uint8_t *u, uint8_t *d_out,
                                  size_t ell_pfx, const uint8_t *prefix);

#endif /* VOLEITH_GF16_PROVER_H */
