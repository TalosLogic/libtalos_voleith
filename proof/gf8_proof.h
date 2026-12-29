/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * gf8_proof.h - Full VOLEitH non-interactive proof system (element-level)
 *
 * Fiat-Shamir wrapper for the GF(2⁸) element-level QuickSilver proof system.
 * Protocol structure, grinding loop, BAVC open/reconstruct, and proof layout
 * are identical to proof.h/proof.c.  The only differences from the bit-level
 * variant are:
 *
 *   - circuit type: voleith_gf8_circuit_t instead of voleith_circuit_t
 *   - d vector is ell bytes (one byte per GF(2⁸) slot), not ceil(ell/8) bytes
 *   - ellhat_bytes = ell + ceil((3λ+16)/8), computed directly in bytes
 *   - witness and instance arrays are byte-arrays (one byte per wire)
 *
 * The voleith_params_t, voleith_proof_t, parameter set constants, and
 * voleith_chall1_bytes(params) are reused unchanged from proof.h.
 *
 * Proof layout (same structure as bit-level, d size differs):
 *   [c_0 | ... | c_{τ-2}]          (τ-1) × ellhat_bytes
 *   [u_tilde]                        λ/8 + 2 bytes
 *   [d]                              ell bytes   (GF(2⁸): one byte per slot)
 *   [a1_tilde]                       λ/8 bytes
 *   [a2_tilde]                       λ/8 bytes
 *   [decom_i]                        n_leafcom×τ×(λ/8) + T_open×(λ/8) bytes
 *   [chall_3]                        λ/8 bytes
 *   [iv]                             16 bytes
 *   [ctr]                            4 bytes (uint32_t little-endian)
 */

#ifndef VOLEITH_GF8_PROOF_H
#define VOLEITH_GF8_PROOF_H

#include <stdint.h>
#include <stddef.h>
#include "proof.h"       /* voleith_params_t, voleith_proof_t, parameter sets */
#include "gf8_circuit.h" /* voleith_gf8_circuit_t */

/* ================================================================
 * Proof size
 * ================================================================ */

/*
 * Size in bytes of a proof of `circuit` on `params`: the value voleith_gf8_prove() writes
 * to proof.len.  Correct for v2 and v3 parameter sets; a proof's size is
 * fixed by the parameter set and the circuit.
 *
 * Returns 0 on NULL input and when the set does not prove the circuit: a v2
 * set and a circuit above the baseline QuickSilver degree.  A v3 set also
 * rejects a circuit above its committed-length limit when proving; this
 * function does not check that limit.
 */
size_t voleith_gf8_proof_byte_size(const voleith_params_t *params,
                                   const voleith_gf8_circuit_t *circuit);

/* ================================================================
 * Prove and verify
 * ================================================================ */

/*
 * Generate a non-interactive proof for a GF(2⁸) element-level circuit.
 *
 * params:      parameter set (security level, grinding, etc.)
 * circuit:     the GF(2⁸) element circuit
 * witness:     private input - one byte per witness wire (witness_count bytes);
 *              byte i corresponds to the i-th voleith_gf8_add_witness() call
 * instance:    public input - one byte per instance wire (instance_count bytes);
 *              may be NULL if instance_count == 0
 * fs_seed:     Fiat-Shamir seed; should incorporate all public data.
 *              PUBLIC - the verifier must be given the same bytes, so it
 *              cannot carry secrets and witness privacy does not depend on
 *              it.  The prover's VOLE root seed is derived from the witness,
 *              instance and fs_seed (see fiat_shamir.h); one-shot proving
 *              is deterministic in those inputs and needs no randomness in
 *              fs_seed.  The two-phase commit adds its own (see
 *              voleith_gf8_prove_commit).
 *
 *              SECURITY (M-N2): chall_1 absorbs fs_seed, the instance
 *              and the commitment blob.  The blob starts with the
 *              48-byte proof header (proof_header.h), which holds the
 *              format version, the parameter set and 16-byte
 *              fingerprints of the circuit and of `params`, so the
 *              library binds those itself and fs_seed need not repeat
 *              them.  The fingerprints are 16 bytes: where an adversary
 *              can choose the circuit, two circuits with one
 *              fingerprint cost about 2^64 to find, and the caller
 *              should put a longer circuit identifier in fs_seed
 *              (docs/FS_HASH_INPUTS.md, D4).  Everything else the proof
 *              is meant to be bound to (message, public key, protocol
 *              identifier) is the caller's to put in fs_seed.
 * fs_seed_len: length of fs_seed in bytes
 * witness_len / instance_len: byte lengths of the witness / instance
 *              buffers (one byte per GF(2^8) wire).  Must equal
 *              voleith_gf8_circuit_witness_byte_len(circuit) /
 *              voleith_gf8_circuit_instance_byte_len(circuit); a mismatch is
 *              rejected before any read.
 * opts:        threading options, or NULL for single-threaded.  Pass
 *              &(voleith_threading_opts_t){ .nthreads = 0 } for every
 *              physical core; see voleith_threading_opts_t.
 * seed:        optional lambda/8 bytes of caller randomness, absorbed as rho
 *              exactly as the two-phase commit does.  NULL keeps one-shot
 *              proving deterministic in (witness, instance, fs_seed).  A
 *              deterministic proof hides the witness only when the witness
 *              is hard to guess.  A seed is REQUIRED when the circuit's
 *              witness has fewer than lambda bits (8 per element of
 *              voleith_gf8_circuit_witness_count; multiplication gate outputs
 *              are functions of the witness and do not count): the library
 *              enforces this floor and returns -1 for a short witness with a
 *              NULL seed.  A seed is also strongly advised
 *              for any longer but guessable witness (such as the hash of a
 *              PIN), which the library cannot detect.  A supplied seed must
 *              be fresh, strong randomness.
 *              Faults: two runs over equal inputs with no seed (or a
 *              repeated one) make the same commitment; if a fault after
 *              the commit changes the challenge in one of them, the two
 *              outputs together reveal the witness.  The library does not
 *              detect faults.  Where faults are in the threat model, pass
 *              a fresh seed to every call.
 * proof:       output - proof->data is malloc'd; caller calls voleith_proof_free()
 *
 * Returns 0 on success, -1 on error (including a length mismatch and, on a
 * v3 set, a statement above the committed-length limit: see
 * voleith_v3_max_hash_rows() in proof.h; verify rejects the same).
 */
int voleith_gf8_prove(voleith_proof_t *proof, const voleith_params_t *params,
                      const voleith_gf8_circuit_t *circuit,
                      const uint8_t *witness, size_t witness_len,
                      const uint8_t *instance, size_t instance_len,
                      const uint8_t *fs_seed, size_t fs_seed_len,
                      const voleith_threading_opts_t *opts,
                      const uint8_t *seed);

/*
 * Expected byte length of the witness / instance buffer for the
 * GF(2⁸) prove/verify API.  GF(2⁸) circuits use one byte per
 * witness/instance wire, so the buffer size is the wire count
 * directly (no bit-packing).
 *
 * Use these to supply witness_len / instance_len without duplicating the
 * encoding convention at every call site:
 *
 *     voleith_gf8_prove(&p, params, c, witness,
 *                       voleith_gf8_circuit_witness_byte_len(c),
 *                       instance,
 *                       voleith_gf8_circuit_instance_byte_len(c),
 *                       fs_seed, fs_seed_len, NULL, NULL);
 *
 * Returns 0 if circuit is NULL (no read of the witness/instance
 * buffer is safe in that case anyway; voleith_gf8_prove will reject).
 */
size_t
voleith_gf8_circuit_witness_byte_len(const voleith_gf8_circuit_t *circuit);
size_t
voleith_gf8_circuit_instance_byte_len(const voleith_gf8_circuit_t *circuit);

/*
 * Verify a non-interactive proof for a GF(2⁸) element-level circuit.
 *
 * See voleith_gf8_prove() above for what the library binds itself and what
 * the caller puts in fs_seed (M-N2).  instance_len must equal
 * voleith_gf8_circuit_instance_byte_len(circuit); a mismatch is rejected
 * before any read.  opts carries threading options (NULL = single-threaded):
 * VOLE reconstruct and the QS-verify accumulate run across the pool,
 * bit-identically to the serial verify.
 *
 * Returns 0 if the proof is valid, -1 if invalid, malformed, or the instance
 * length does not match.
 */
int voleith_gf8_verify(const voleith_proof_t *proof,
                       const voleith_params_t *params,
                       const voleith_gf8_circuit_t *circuit,
                       const uint8_t *instance, size_t instance_len,
                       const uint8_t *fs_seed, size_t fs_seed_len,
                       const voleith_threading_opts_t *opts);

/* ================================================================
 * Two-phase prove/verify API (for hybrid proof systems)
 *
 * Mirrors the bit-level two-phase API in proof.h.  See proof.h for
 * the Signal KVAC shared-transcript usage pattern; replace all
 * voleith_* calls with voleith_gf8_* and voleith_circuit_t with
 * voleith_gf8_circuit_t.
 * ================================================================ */

typedef struct voleith_gf8_prover_commit_t voleith_gf8_prover_commit_t;
typedef struct voleith_gf8_verifier_reconstruct_t
    voleith_gf8_verifier_reconstruct_t;

/*
 * Size of the commitment blob in bytes.  On a v2 set it is 48 (proof
 * header) + 2*(λ/8) + (τ-1)*ellhat_bytes + 16; a v3 set has other lengths
 * and adds c_mult, so use the returned value.
 * Returns 0 if params or circuit is NULL.
 */
size_t voleith_gf8_commit_blob_size(const voleith_params_t *params,
                                    const voleith_gf8_circuit_t *circuit);

/*
 * Phase 1 (Prove): VOLEitH commit.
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
 * Writes header || hcom || c || iv_pre into commitment_out
 * (voleith_gf8_commit_blob_size bytes; a v3 set has c_mult before iv_pre).
 * On success, *ctx_out is heap-allocated; free with voleith_gf8_prover_commit_free().
 * Returns 0 on success, -1 on error.
 *
 * opts carries threading options for the commit context's worker pool
 * (NULL = single-threaded; see voleith_threading_opts_t).
 */
int voleith_gf8_prove_commit(voleith_gf8_prover_commit_t **ctx_out,
                             const voleith_params_t *params,
                             const voleith_gf8_circuit_t *circuit,
                             const uint8_t *witness, const uint8_t *instance,
                             const uint8_t *fs_seed, size_t fs_seed_len,
                             uint8_t *commitment_out,
                             const voleith_threading_opts_t *opts,
                             const uint8_t *rho);

/*
 * Phase 2 (Prove): Complete the proof given the external Fiat-Shamir challenge.
 *
 * chall_1 is chall_1_len bytes; chall_1_len must be
 * voleith_chall1_bytes(params) for the set the context was committed under
 * (the length differs between v2 and v3 sets), and any other length returns
 * -1.  circuit must be the circuit passed to voleith_gf8_prove_commit(): its
 * fingerprint is compared with the committed one and a different circuit (or
 * the same object with gates added since) returns -1.  A context answers
 * once: a second call on it returns -1.
 * witness and instance must be the same as passed to voleith_gf8_prove_commit().
 * On success, proof_out->data is malloc'd; caller must voleith_proof_free() it.
 * Returns 0 on success, -1 on error.
 */
int voleith_gf8_prove_respond(voleith_proof_t *proof_out,
                              voleith_gf8_prover_commit_t *ctx,
                              const voleith_gf8_circuit_t *circuit,
                              const uint8_t *witness, const uint8_t *instance,
                              const uint8_t *chall_1, size_t chall_1_len);

/* Free context from voleith_gf8_prove_commit().  Safe to call with NULL. */
void voleith_gf8_prover_commit_free(voleith_gf8_prover_commit_t *ctx);

/*
 * Phase 1 (Verify): BAVC reconstruct and extract commitment blob.
 *
 * Writes header || hcom_rec || c || iv_pre into commitment_out
 * (voleith_gf8_commit_blob_size bytes; a v3 set has c_mult before iv_pre).
 * opts carries threading options for the tau-rep reconstruct loop (T3.4a:
 * BAVC leaf commitment + ConvertToVOLE); NULL = single-threaded.  The
 * reconstructed commitment blob is bit-identical regardless of thread count.
 *
 * instance / fs_seed must be the same bytes used to prove; on v3 they are
 * bound into iv = H_4(iv_pre || mu) (SEC-7 / S9), so a different statement
 * reconstructs a different seed tree and is rejected here.  On v2 they are
 * not read (iv = H_4(iv_pre), as FAEST v2).
 * instance_len must equal voleith_gf8_circuit_instance_byte_len(circuit).
 *
 * On success, *ctx_out is heap-allocated; free with voleith_gf8_verifier_reconstruct_free().
 * Returns 0 on success, -1 if the proof is malformed or grinding check fails.
 */
int voleith_gf8_verify_reconstruct(voleith_gf8_verifier_reconstruct_t **ctx_out,
                                   const voleith_proof_t *proof,
                                   const voleith_params_t *params,
                                   const voleith_gf8_circuit_t *circuit,
                                   uint8_t *commitment_out,
                                   const voleith_threading_opts_t *opts,
                                   const uint8_t *instance, size_t instance_len,
                                   const uint8_t *fs_seed, size_t fs_seed_len);

/*
 * Phase 2 (Verify): Complete verification given the external Fiat-Shamir challenge.
 *
 * chall_1 is chall_1_len bytes; chall_1_len must be
 * voleith_chall1_bytes(params) for the set the context was reconstructed
 * under, and any other length returns -1.  circuit must be the circuit passed
 * to voleith_gf8_verify_reconstruct(); a different one returns -1.
 *
 * pool threads the Phase-2 QS-verify (Q transpose + Step-2 zk_hash
 * accumulate); NULL runs it serially, bit-identically.
 * Returns 0 if the proof is valid, -1 if invalid.
 */
int voleith_gf8_verify_respond(voleith_gf8_verifier_reconstruct_t *ctx,
                               const voleith_gf8_circuit_t *circuit,
                               const uint8_t *instance, const uint8_t *chall_1,
                               size_t chall_1_len, struct ichor_pool *pool);

/* Free context from voleith_gf8_verify_reconstruct().  Safe to call with NULL. */
void
voleith_gf8_verifier_reconstruct_free(voleith_gf8_verifier_reconstruct_t *ctx);

#endif /* VOLEITH_GF8_PROOF_H */
