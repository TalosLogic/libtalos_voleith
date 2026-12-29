/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * gf8_prover.h - Element-level (GF(2⁸)) QuickSilver prover
 *
 * Implements the element-level QuickSilver prover for GF(2⁸) circuits.
 * Each VOLE slot carries one GF(2⁸) element (one byte).
 *
 * VOLE slot layout:
 *   Slots 0..witness_count-1:         witness byte i → slot i
 *   Slots witness_count..ell-1:        MUL gate j → slot witness_count+j
 *   where ell = witness_count + mul_gate_count  (in GF(2⁸) elements)
 *
 * The d vector is ell bytes: d[s] = wire_element[s] XOR u[s]
 * (one byte per slot, not one bit as in bit-level QuickSilver).
 *
 * The chall_2 format and (a0_tilde, a1_tilde, a2_tilde) output format
 * are identical to the bit-level prover - the ZKHash layer is unchanged.
 *
 * ellhat_bits  = ell*8 + 3*lambda + 16    (FAEST spec Table 5.1, k=8)
 * ellhat_bytes = ell + ceil((3*lambda+16)/8)
 */

#ifndef VOLEITH_GF8_PROVER_H
#define VOLEITH_GF8_PROVER_H

#include <stdint.h>
#include <stddef.h>
#include "gf8_circuit.h"
#include "proof.h"

/* Opaque ichor worker pool (see voleith_gf8_qs_prove_ex); only ever used by
 * pointer here, so a forward declaration suffices. */
struct ichor_pool;

/*
 * Compute ellhat_bytes = ell + ceil((3*lambda + 16) / 8).
 *
 * This is the total VOLE output length in bytes required by the protocol
 * (FAEST v2 VOLE layout).  (ell = voleith_gf8_qs_ell(circuit) is already
 * declared in gf8_circuit.h.)
 */
size_t voleith_gf8_qs_ellhat(const voleith_gf8_circuit_t *circuit,
                             unsigned int lambda);

/*
 * ellhat_bytes for the VOLE kind selected by `params`.  v2 (default):
 * voleith_gf8_qs_ellhat(circuit, params->lambda).  v3 (CRT): ell +
 * ceil(nmask*d0 / 8) (spec Fig 6.1), nmask = circuit QuickSilver degree + 3
 * (d_zk + 3 = (d_zk - 1) response masks + 4 KOS-check masks, see
 * FAEST_V3_MIGRATION_DESIGN.md 3c/3d), d0 = voleith_crt_d0(params).  The proof
 * layer calls this; the two-argument
 * form above stays the v2 sizing primitive the tests exercise directly.
 */
size_t voleith_gf8_qs_ellhat_params(const voleith_gf8_circuit_t *circuit,
                                    const voleith_params_t *params);

/*
 * Element-level QuickSilver prover.
 *
 * Proves knowledge of a witness satisfying the GF(2⁸) circuit using
 * the provided VOLE correlation (u, V). Computes d (the VOLE correction)
 * and the d+1 ZKHash coefficient outputs a_0..a_d, where d is the opening
 * count for this circuit (voleith_gf8_circuit_qs_degree, 2 today).
 *
 * circuit:   the GF(2⁸) circuit to prove
 * witness:   witness bytes, one per witness wire (witness_count bytes)
 * instance:  instance bytes, one per instance wire (instance_count bytes)
 * lambda:    security parameter (128, 192, or 256)
 * u:         VOLE u vector, ellhat_bytes long
 * V:         array of lambda pointers, each pointing to ellhat_bytes of V matrix row
 * chall_2:   ZKHash parameters, 3*lambda/8+8 bytes
 * d_out:     output: VOLE correction bytes, ell bytes (one byte per element slot)
 * a_out:     array of d+1 output buffers; a_out[i] receives coefficient a_i
 *            (a_out[0] = degree-0 hash), each lambda/8 bytes.
 *
 * Returns 0 on success, -1 on allocation failure or invalid parameters.
 */
int voleith_gf8_qs_prove(const voleith_gf8_circuit_t *circuit,
                         const uint8_t *witness, const uint8_t *instance,
                         unsigned int lambda, const uint8_t *u,
                         const uint8_t **V, const uint8_t *chall_2,
                         uint8_t *d_out, uint8_t *const *a_out);

/*
 * FAEST v3 (CRT) QuickSilver prove.  As voleith_gf8_qs_prove, but the response
 * masks come from the CRT mask field elements ubar/vbar (the nmask masks from
 * VOLECommit; the first d response masks are used, the last 4 are the
 * consistency-check masks) rather than the VOLE correction columns, and the
 * ell*8 committed-bit bit-ness constraints are prepended to the OWF
 * constraints (spec Figs 7.18/7.19).  V carries only the ell*8 witness+mul
 * bit-columns (no correction region).  ubar/vbar are nmask*(lambda/8) bytes.
 * Serial (no threading) for now.
 */
/* ell_pfx: S8 (SEC-6) derived-prefix elements prepended to the committed
 * vector (lambda/8 = nb on the v3 proof path, 0 for a prefix-free committed
 * vector); u / V / d must be sized for ell_pfx + the circuit's committed
 * elements (V has 8*(ell_pfx + ell) bit-rows). */
int voleith_gf8_qs_prove_crt(const voleith_gf8_circuit_t *circuit,
                             const uint8_t *witness, const uint8_t *instance,
                             unsigned int lambda, const uint8_t *u,
                             const uint8_t **V, const uint8_t *ubar,
                             const uint8_t *vbar, const uint8_t *chall_2,
                             uint8_t *d_out, uint8_t *const *a_out,
                             size_t ell_pfx);

/*
 * As voleith_gf8_qs_prove, but threads the QuickSilver accumulate (Steps 4-5)
 * across `pool`'s workers (T3.1).  A NULL pool, or a pool of size <= 1, runs the
 * serial path and is bit-identical to voleith_gf8_qs_prove; a larger pool splits
 * the ordered update stream into contiguous blocks hashed in parallel and folded
 * back in order, producing the same proof bytes.  The pool must not be one whose
 * worker is the calling thread.
 */
int voleith_gf8_qs_prove_ex(const voleith_gf8_circuit_t *circuit,
                            const uint8_t *witness, const uint8_t *instance,
                            unsigned int lambda, const uint8_t *u,
                            const uint8_t **V, const uint8_t *chall_2,
                            uint8_t *d_out, uint8_t *const *a_out,
                            struct ichor_pool *pool);

/*
 * Compute only the VOLE correction d, without the full QuickSilver hash.
 *
 * d[s] = wire_element[s] XOR u[s]  for each element slot s = 0..ell-1.
 *
 * Used to pre-compute d before chall_2 is available (chicken-and-egg
 * same as the bit-level voleith_qs_compute_d).
 *
 * circuit:  the GF(2⁸) circuit
 * witness:  witness bytes (witness_count bytes)
 * instance: instance bytes (instance_count bytes)
 * u:        VOLE u vector, ellhat_bytes long
 * d_out:    output: ell bytes (caller zeros first)
 *
 * Returns 0 on success, -1 on error.
 */
int voleith_gf8_qs_compute_d(const voleith_gf8_circuit_t *circuit,
                             const uint8_t *witness, const uint8_t *instance,
                             const uint8_t *u, uint8_t *d_out);

/* S8 (SEC-6): as voleith_gf8_qs_compute_d, prepending ell_pfx derived secret
 * elements (prefix, ell_pfx bytes) as the first committed elements; the
 * circuit's d bytes shift up by ell_pfx and d[0..ell_pfx) = prefix XOR u. */
int voleith_gf8_qs_compute_d_crt(const voleith_gf8_circuit_t *circuit,
                                 const uint8_t *witness,
                                 const uint8_t *instance, const uint8_t *u,
                                 uint8_t *d_out, size_t ell_pfx,
                                 const uint8_t *prefix);

#endif /* VOLEITH_GF8_PROVER_H */
