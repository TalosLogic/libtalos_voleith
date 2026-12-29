/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * gf16_proof.h - Full VOLEitH non-interactive proof system (GF(2^16))
 *
 * Fiat-Shamir wrapper for the GF(2^16) element-level QuickSilver proof
 * system.  Protocol structure, grinding loop, BAVC open/reconstruct, proof
 * layout, and two-phase split are identical to gf8_proof.h.  Differences from
 * the GF(2^8) variant:
 *
 *   - circuit type: voleith_gf16_circuit_t
 *   - d vector is 2*ell bytes (one 16-bit LE element per slot)
 *   - ellhat_bytes = 2*ell + ceil((3*lambda+16)/8)
 *   - witness and instance arrays are GF(2^16) element arrays
 *     (voleith_gf16_t, one element per wire), not byte arrays
 *
 * The voleith_params_t, voleith_proof_t, parameter set constants, and
 * voleith_chall1_bytes(params) are reused unchanged from proof.h.
 *
 * Proof layout (same structure as gf8, d size differs):
 *   [c_0 | ... | c_{tau-2}]        (tau-1) x ellhat_bytes
 *   [u_tilde]                        lambda/8 + 2 bytes
 *   [d]                              2*ell bytes  (GF(2^16): 16-bit LE / slot)
 *   [a1_tilde]                       lambda/8 bytes
 *   [a2_tilde]                       lambda/8 bytes
 *   [decom_i]                        n_leafcom x tau x (lambda/8) + ...
 *   [chall_3]                        lambda/8 bytes
 *   [iv]                             16 bytes
 *   [ctr]                            4 bytes (uint32_t little-endian)
 */

#ifndef VOLEITH_GF16_PROOF_H
#define VOLEITH_GF16_PROOF_H

#include <stdint.h>
#include <stddef.h>
#include "proof.h"        /* voleith_params_t, voleith_proof_t, param sets */
#include "gf16_circuit.h" /* voleith_gf16_circuit_t, voleith_gf16_t */

/* ================================================================
 * Proof size
 * ================================================================ */

/*
 * Size in bytes of a proof of `circuit` on `params`: the value voleith_gf16_prove() writes
 * to proof.len.  Correct for v2 and v3 parameter sets; a proof's size is
 * fixed by the parameter set and the circuit.
 *
 * Returns 0 on NULL input and when the set does not prove the circuit: a v2
 * set and a circuit above the baseline QuickSilver degree.  A v3 set also
 * rejects a circuit above its committed-length limit when proving; this
 * function does not check that limit.
 */
size_t voleith_gf16_proof_byte_size(const voleith_params_t *params,
                                    const voleith_gf16_circuit_t *circuit);

/* ================================================================
 * Prove and verify
 * ================================================================ */

/*
 * Generate a non-interactive proof for a GF(2^16) element-level circuit.
 *
 * witness:  private input, one GF(2^16) element per witness wire
 * instance: public input, one GF(2^16) element per instance wire; may be NULL
 *           if instance_count == 0
 * fs_seed:  Fiat-Shamir seed.  SECURITY (M-N2, same as gf8): the transcript
 *           binds the circuit / params identity through the metadata
 *           header that rides inside the commitment blob.  fs_seed is
 *           public and needs no randomness (see fiat_shamir.h).
 * witness_len / instance_len: lengths in GF(2^16) elements.  Must equal
 *           voleith_gf16_circuit_witness_len(circuit) /
 *           voleith_gf16_circuit_instance_len(circuit); a mismatch is
 *           rejected before any read.
 * opts:     threading options, or NULL for single-threaded.  Pass
 *           &(voleith_threading_opts_t){ .nthreads = 0 } for every physical
 *           core; see voleith_threading_opts_t.
 * seed:     optional lambda/8 bytes of caller randomness, absorbed as rho
 *           exactly as the two-phase commit does.  NULL keeps one-shot
 *           proving deterministic in (witness, instance, fs_seed).  A
 *           deterministic proof hides the witness only when the witness is
 *           hard to guess.  A seed is REQUIRED when the circuit's witness
 *           has fewer than lambda bits (16 per element of
 *           voleith_gf16_circuit_witness_count; multiplication gate outputs
 *           are functions of the witness and do not count): the library
 *           enforces this floor and returns -1 for a short witness with a
 *           NULL seed.  A seed is also strongly advised for any
 *           longer but guessable witness (such as the hash of a PIN), which
 *           the library cannot detect.  A supplied seed must be fresh,
 *           strong randomness.
 *           Faults: two runs over equal inputs with no seed (or a repeated
 *           one) make the same commitment; if a fault after the commit
 *           changes the challenge in one of them, the two outputs together
 *           reveal the witness.  The library does not detect faults.  Where
 *           faults are in the threat model, pass a fresh seed to every call.
 *
 * Returns 0 on success, -1 on error (including a length mismatch and, on a
 * v3 set, a statement above the committed-length limit: see
 * voleith_v3_max_hash_rows() in proof.h; verify rejects the same).
 */
int voleith_gf16_prove(voleith_proof_t *proof, const voleith_params_t *params,
                       const voleith_gf16_circuit_t *circuit,
                       const voleith_gf16_t *witness, size_t witness_len,
                       const voleith_gf16_t *instance, size_t instance_len,
                       const uint8_t *fs_seed, size_t fs_seed_len,
                       const voleith_threading_opts_t *opts,
                       const uint8_t *seed);

/*
 * Expected length (in GF(2^16) elements) of the witness / instance buffer for
 * the GF(2^16) prove/verify API.  GF(2^16) circuits use one element per wire,
 * so the buffer length is the wire count directly.  Returns 0 if circuit is
 * NULL.
 */
size_t voleith_gf16_circuit_witness_len(const voleith_gf16_circuit_t *circuit);
size_t voleith_gf16_circuit_instance_len(const voleith_gf16_circuit_t *circuit);

/*
 * Verify a non-interactive proof for a GF(2^16) element-level circuit.
 * instance_len is in GF(2^16) elements and must equal
 * voleith_gf16_circuit_instance_len(circuit).
 *
 * opts carries the threading options; NULL = single-threaded.  It threads the
 * tau-rep VOLE reconstruct.  The QuickSilver verify that follows is serial
 * in this release.  The verdict does not depend on the worker count.
 *
 * Returns 0 if valid, -1 if invalid, malformed, or the length does not match.
 */
int voleith_gf16_verify(const voleith_proof_t *proof,
                        const voleith_params_t *params,
                        const voleith_gf16_circuit_t *circuit,
                        const voleith_gf16_t *instance, size_t instance_len,
                        const uint8_t *fs_seed, size_t fs_seed_len,
                        const voleith_threading_opts_t *opts);

/* ================================================================
 * Two-phase prove/verify API (for hybrid proof systems)
 *
 * Mirrors the gf8 two-phase API.  The split point is chall_1: phase 1
 * produces the commitment blob, the caller derives chall_1 over a shared
 * transcript, phase 2 completes the proof / verification.
 * ================================================================ */

typedef struct voleith_gf16_prover_commit_t voleith_gf16_prover_commit_t;
typedef struct voleith_gf16_verifier_reconstruct_t
    voleith_gf16_verifier_reconstruct_t;

/* Commitment blob size: header + 2*(lambda/8) + (tau-1)*ellhat_bytes + 16.
 * Returns 0 if params or circuit is NULL. */
size_t voleith_gf16_commit_blob_size(const voleith_params_t *params,
                                     const voleith_gf16_circuit_t *circuit);

/*
 * Phase 1 (Prove): VOLEitH commit.  Writes header || hcom || c || iv into
 * commitment_out (voleith_gf16_commit_blob_size bytes).  On success *ctx_out
 * is heap-allocated; free with voleith_gf16_prover_commit_free().
 *
 * SECURITY: rho is params->lambda / 8 bytes of randomness supplied by the
 * caller.  It must come from a strong random source and must be fresh for
 * every call; the library has no random source of its own.  rho is mixed
 * into the root seed, so two calls with different rho give unrelated
 * commitments.  This is required: the caller chooses chall_1 afterwards, and
 * two answers for one commitment reveal the witness.  A repeated rho with
 * equal inputs repeats the commitment.  Returns -1 if rho is NULL.
 * Answer each commitment with voleith_*_prove_respond at most once.
 *
 * opts carries threading options for the commit context's worker pool
 * (NULL = single-threaded; see voleith_threading_opts_t).
 */
int voleith_gf16_prove_commit(
    voleith_gf16_prover_commit_t **ctx_out, const voleith_params_t *params,
    const voleith_gf16_circuit_t *circuit, const voleith_gf16_t *witness,
    const voleith_gf16_t *instance, const uint8_t *fs_seed, size_t fs_seed_len,
    uint8_t *commitment_out, const voleith_threading_opts_t *opts,
    const uint8_t *rho);

/*
 * Phase 2 (Prove): complete the proof given the external chall_1 of
 * chall_1_len bytes.  chall_1_len must be voleith_chall1_bytes(params) for
 * the set the context was committed under (the length differs between v2 and
 * v3 sets); any other length returns -1.  circuit must be the circuit passed
 * to voleith_gf16_prove_commit(): its fingerprint is compared with the
 * committed one and a different circuit (or the same object with gates added
 * since) returns -1.  A context answers once: a second call returns -1.
 * witness and instance must match voleith_gf16_prove_commit().  On success
 * proof_out->data is malloc'd; free with voleith_proof_free().
 */
int voleith_gf16_prove_respond(voleith_proof_t *proof_out,
                               voleith_gf16_prover_commit_t *ctx,
                               const voleith_gf16_circuit_t *circuit,
                               const voleith_gf16_t *witness,
                               const voleith_gf16_t *instance,
                               const uint8_t *chall_1, size_t chall_1_len);

void voleith_gf16_prover_commit_free(voleith_gf16_prover_commit_t *ctx);

/*
 * Phase 1 (Verify): BAVC reconstruct and extract the commitment blob.  Writes
 * header || hcom_rec || c || iv into commitment_out.  On success *ctx_out is
 * heap-allocated; free with voleith_gf16_verifier_reconstruct_free().
 *
 * opts carries threading options for the tau-rep reconstruct loop (T3.4a);
 * NULL = single-threaded.  The commitment blob is bit-identical regardless of
 * thread count.
 *
 * instance / fs_seed must be the same bytes used to prove; on v3 they are
 * bound into iv = H_4(iv_pre || mu) (SEC-7 / S9), so a different statement
 * reconstructs a different seed tree and is rejected here.  On v2 they are
 * not read (iv = H_4(iv_pre), as FAEST v2).
 * instance_len is in GF(2^16) elements and must equal
 * voleith_gf16_circuit_instance_len(circuit).
 */
int voleith_gf16_verify_reconstruct(
    voleith_gf16_verifier_reconstruct_t **ctx_out, const voleith_proof_t *proof,
    const voleith_params_t *params, const voleith_gf16_circuit_t *circuit,
    uint8_t *commitment_out, const voleith_threading_opts_t *opts,
    const voleith_gf16_t *instance, size_t instance_len, const uint8_t *fs_seed,
    size_t fs_seed_len);

/*
 * Phase 2 (Verify): complete verification given the external chall_1 of
 * chall_1_len bytes.  chall_1_len must be voleith_chall1_bytes(params) for
 * the set the context was reconstructed under, and circuit must be the
 * circuit passed to voleith_gf16_verify_reconstruct(); otherwise -1.
 * Returns 0 if valid, -1 if invalid.
 */
int voleith_gf16_verify_respond(voleith_gf16_verifier_reconstruct_t *ctx,
                                const voleith_gf16_circuit_t *circuit,
                                const voleith_gf16_t *instance,
                                const uint8_t *chall_1, size_t chall_1_len);

void voleith_gf16_verifier_reconstruct_free(
    voleith_gf16_verifier_reconstruct_t *ctx);

#endif /* VOLEITH_GF16_PROOF_H */
