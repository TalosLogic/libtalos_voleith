/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * fiat_shamir.h - Fiat-Shamir transcript and challenge derivation
 *
 * Implements the hash functions H_i and H_2^j from the FAEST spec Section 3.3,
 * instantiated using SHAKE128 (λ=128) or SHAKE256 (λ ∈ {192, 256}).
 *
 * Domain separation (FAEST spec Section 3.3):
 *   H_i(m; ℓ)   := SHAKE(m || i,     ℓ),  for i ∈ {0, 1, 3, 4}
 *   H_2^j(m; ℓ) := SHAKE(m || (8+j), ℓ),  for j ∈ {0, 1, 2, 3}
 *
 * The domain separator is a single byte appended to the message BEFORE
 * squeezing.  Different protocol steps use different domain separators so
 * that hash outputs at one step cannot be confused with those at another.
 *
 * The transcript API provides an incremental absorb/squeeze interface:
 *   1. voleith_transcript_init   - select SHAKE variant and domain separator
 *   2. voleith_transcript_absorb - feed data (may be called repeatedly)
 *   3. voleith_transcript_squeeze - append domain sep byte, finalize, squeeze
 *      (may be called repeatedly; outputs are concatenated XOF-style)
 *
 * Usage:
 *   voleith_transcript_t t;
 *   voleith_transcript_init(&t, 128, VOLEITH_FS_H2_1);
 *   voleith_transcript_absorb(&t, chall1, chall1_len);
 *   voleith_transcript_absorb(&t, u_tilde, u_len);
 *   voleith_transcript_squeeze(&t, chall2, 3*16+8);   // 3λ/8+8 bytes
 */

#ifndef VOLEITH_FIAT_SHAMIR_H
#define VOLEITH_FIAT_SHAMIR_H

#include <stdint.h>
#include <stddef.h>
#include "hash.h"

/* ================================================================
 * Domain separator constants (FAEST spec Section 3.3)
 * ================================================================ */

#define VOLEITH_FS_H0 ((uint8_t)0)    /* H_0:   commitment key hash */
#define VOLEITH_FS_H1 ((uint8_t)1)    /* H_1:   vector commitment hash */
#define VOLEITH_FS_H2_0 ((uint8_t)8)  /* H_2^0: message / public-key hash */
#define VOLEITH_FS_H2_1 ((uint8_t)9)  /* H_2^1: first Fiat-Shamir challenge */
#define VOLEITH_FS_H2_2 ((uint8_t)10) /* H_2^2: second Fiat-Shamir challenge */
#define VOLEITH_FS_H2_3 ((uint8_t)11) /* H_2^3: third Fiat-Shamir challenge */
#define VOLEITH_FS_H3 ((uint8_t)3)    /* H_3:   secret randomness derivation */
#define VOLEITH_FS_H4 ((uint8_t)4)    /* H_4:   IV derivation */
/*
 * Not a FAEST hash.  Derives the weight key of the collapsed syndrome
 * accumulators from chall_2 (voleith_fs_syndrome_weight below).  The value is
 * outside the domain bytes FAEST uses (0, 1, 3, 4, 5, 8..11).
 */
#define VOLEITH_FS_SYNW ((uint8_t)64)

/* ================================================================
 * Transcript object
 * ================================================================ */

/*
 * An incremental Fiat-Shamir transcript.
 *
 * Wraps a SHAKE context with a domain separator byte that is absorbed
 * automatically on the first squeeze call, following the FAEST spec.
 */
typedef struct {
    voleith_hash_ctx_t ctx; /* underlying SHAKE-128 or SHAKE-256 context */
    unsigned int lambda;    /* security parameter: 128, 192, or 256 */
    uint8_t domain_sep;     /* byte appended before first squeeze */
    int squeezed;           /* nonzero once squeeze has been called */
} voleith_transcript_t;

/*
 * Initialize a transcript.
 *
 * lambda:     security parameter (128, 192, or 256).
 *             Selects SHAKE128 when lambda==128, SHAKE256 otherwise.
 * domain_sep: domain separator byte appended before squeezing.
 *             Use VOLEITH_FS_* constants.
 */
void voleith_transcript_init(voleith_transcript_t *t, unsigned int lambda,
                             uint8_t domain_sep);

/*
 * Absorb data into the transcript.
 *
 * May be called any number of times before the first squeeze.
 * Must NOT be called after voleith_transcript_squeeze.
 */
void voleith_transcript_absorb(voleith_transcript_t *t, const uint8_t *data,
                               size_t len);

/*
 * Squeeze output from the transcript (XOF-style).
 *
 * First call: absorbs the domain separator byte, finalizes the SHAKE state,
 * then writes `len` bytes to `out`.
 * Subsequent calls: continue squeezing from the same state.
 * Outputs from successive squeeze calls are the same as one large squeeze.
 */
void voleith_transcript_squeeze(voleith_transcript_t *t, uint8_t *out,
                                size_t len);

/* ================================================================
 * One-shot convenience function
 * ================================================================ */

/*
 * Securely zero all state in the transcript.
 *
 * Call after the final squeeze when the transcript has absorbed secret
 * data (commitment seeds, VOLE vectors, witness-encoding values) so that
 * the sponge state is not retained in memory.
 */
void voleith_transcript_clear(voleith_transcript_t *t);

/*
 * One-shot hash: SHAKE(data || domain_sep; out_len bytes).
 *
 * Equivalent to init + absorb(data) + squeeze(out, out_len).
 *
 * lambda:     128, 192, or 256
 * domain_sep: see VOLEITH_FS_* constants
 * data:       input bytes (may be NULL when len == 0)
 * len:        input length
 * out:        output buffer
 * out_len:    number of output bytes to produce
 */
void voleith_fs_hash(unsigned int lambda, uint8_t domain_sep,
                     const uint8_t *data, size_t len, uint8_t *out,
                     size_t out_len);

/*
 * Weight key of the collapsed syndrome accumulators:
 *
 *     sigma = SHAKE(chall_2 || VOLEITH_FS_SYNW; lambda/8 bytes)
 *
 * chall_2 is the 3*lambda/8 + 8 byte second challenge (r0 || r1 || s || t).
 * A collapsed syndrome accumulator folds its p per-bit constraints into one
 * ZKHash item with weights sigma^j.  The weights must not be the hash's own
 * keys: with weights s^j the item's value depended on s, and a violated
 * syndrome bit could cancel against another violated item in the s-keyed
 * stream for every s (REV-1 finding R2).  sigma is a hash of chall_2 under
 * its own domain byte, so in the random-oracle model it is uniform and
 * independent of r0, r1, s and t, and the item's value is fixed before the
 * hash keys act on it.  Bound: FAEST v2.0 Lemma 4.11 for the hash, plus
 * (p - 1) / 2^lambda for sigma being a root of the error polynomial of one
 * syndrome constraint.
 *
 * out: lambda/8 bytes.
 */
void voleith_fs_syndrome_weight(unsigned int lambda, const uint8_t *chall_2,
                                uint8_t *out);

/* ================================================================
 * Prover root-seed derivation (H_3)
 * ================================================================ */

/*
 * root_seed || iv_pre = H_3(header || le64(witness_bits) || witness ||
 *                           le64(instance_bytes) || instance ||
 *                           le64(fs_seed_bytes) || fs_seed || rho)
 * iv                  = H_4(iv_pre) on v2, H_4(iv_pre || mu) on v3
 *                       (voleith_fs_iv below)
 *
 * rho is lambda/8 bytes supplied by the caller; the library has no random
 * source.  One-shot proving takes it as an optional seed (absent = all zero,
 * deterministic); the two-phase commit requires it, fresh for every commit.
 * The proof carries iv_pre; the verifier recomputes iv from it.
 *
 * The VOLE root seed is the prover's master secret: whoever knows it can
 * rebuild every GGM leaf, the VOLE mask u, and so the witness from the
 * proof's d field.  Two rules follow.
 *
 * 1. Secrecy.  header, instance and fs_seed are public (the verifier needs
 *    them for chall_1), so the derivation MUST also absorb prover-only secret
 *    input.  That input is the witness, the generalization of the secret key
 *    in FAEST's H_3(sk || mu || rho).
 *
 * 2. No reuse.  One root seed must never be opened under two different
 *    challenges: each opening hides a different GGM leaf, and together they
 *    reveal all of them.  The derivation therefore absorbs everything the
 *    one-shot prover's challenges depend on (header, instance, fs_seed), so
 *    equal root seeds imply an identical transcript.
 *
 *    A two-phase caller supplies chall_1 itself, after the commit, so
 *    nothing the commit can absorb determines it.  The two-phase commit
 *    therefore requires a fresh caller-supplied rho: every commit has its
 *    own root seed and is answered once.
 *
 * The verifier never evaluates H_3 (it reads iv_pre from the proof), so
 * this is a prover-side matter only.
 *
 * One-shot proving without a seed is deterministic (rho = 0, as FAEST
 * permits).  Its secrecy then rests on the witness being unpredictable to the
 * adversary, so a circuit witness of fewer than lambda bits requires a seed
 * (S7 / SEC-5; gate outputs do not count towards the length).
 *
 * Usage: begin; absorb exactly the witness (voleith_fs_root_seed_absorb_bits
 * for a packed bit / byte witness, or voleith_transcript_absorb with a
 * canonical serialization); voleith_fs_root_seed_instance, then absorb
 * exactly instance_bytes bytes of instance, the same bytes chall_1 absorbs;
 * finish.  finish clears the transcript.
 */

/* Initialize t for H_3 and absorb header || le64(witness_bits). */
void voleith_fs_root_seed_begin(voleith_transcript_t *t, unsigned int lambda,
                                const uint8_t *header, size_t header_len,
                                uint64_t witness_bits);

/*
 * Absorb a witness of `bits` bits, packed little-endian within bytes
 * (bit i = byte i/8, bit i%8).  Unused high bits of a final partial byte are
 * masked to zero, so the result depends only on the witness bits.
 */
void voleith_fs_root_seed_absorb_bits(voleith_transcript_t *t,
                                      const uint8_t *witness, size_t bits);

/* Absorb le64(instance_bytes); the caller then absorbs the instance. */
void voleith_fs_root_seed_instance(voleith_transcript_t *t,
                                   uint64_t instance_bytes);

/*
 * Absorb le64(fs_seed_len) || fs_seed || rho, squeeze
 * root_seed_len + iv_len + prefix_len bytes into root_seed_out, iv_pre_out and
 * prefix_out (in that order), and clear the transcript.
 *
 * rho: root_seed_len bytes, or NULL for root_seed_len zero bytes
 *      (deterministic proving).
 * prefix_out: S8 (SEC-6) derived v3 witness prefix, prefix_len bytes, or NULL
 *      with prefix_len 0 (v2, no prefix - byte-identical to before).
 * Requires root_seed_len <= 32 and root_seed_len + iv_len + prefix_len <= 96.
 */
void voleith_fs_root_seed_finish(voleith_transcript_t *t,
                                 const uint8_t *fs_seed, size_t fs_seed_len,
                                 const uint8_t *rho, uint8_t *root_seed_out,
                                 size_t root_seed_len, uint8_t *iv_pre_out,
                                 size_t iv_len, uint8_t *prefix_out,
                                 size_t prefix_len);

/*
 * mu = H_2^0( le64(instance_len) || instance || le64(fs_seed_len) || fs_seed ),
 * 2*lambda bits (2*lambda/8 bytes) at mu_out.  This is voleith's statement
 * digest, bound into the v3 iv (SEC-7 / S9); it mirrors FAEST v3's
 * mu = H_2^0(pk || msg).  instance is the canonical instance bytes (the same
 * bytes H_3 absorbs: bit-packed on GF(2), one byte per GF(2^8) element, two
 * little-endian bytes per GF(2^16) element), instance_len their byte count.
 * Prover and verifier derive the byte count from the circuit, so both compute
 * the same mu.  instance may be NULL with instance_len 0.  v2 does not use mu.
 */
void voleith_fs_mu(unsigned int lambda, const uint8_t *instance,
                   size_t instance_len, const uint8_t *fs_seed,
                   size_t fs_seed_len, uint8_t *mu_out);

/*
 * iv = H_4(iv_pre || mu) when mu != NULL and mu_len > 0 (v3: SEC-7 / S9 binds
 * the statement digest mu into the GGM tree, as FAEST v3), else iv = H_4(iv_pre)
 * (v2, and FAEST v2).  Prover and verifier both call this; iv_pre is the value
 * carried in the proof, mu is recomputed by each side via voleith_fs_mu.
 * Requires iv_len + mu_len <= 96 (holds for every defined set:
 * lambda/8 + 2*lambda/8 <= 96).
 */
void voleith_fs_iv(unsigned int lambda, const uint8_t *iv_pre, size_t iv_len,
                   const uint8_t *mu, size_t mu_len, uint8_t *iv_out);

/* ================================================================
 * Public-seed (pre-2.0.0) proof detection
 * ================================================================ */

/*
 * Releases 1.0.0 - 1.13.0 derived root_seed || iv = H_3(header || fs_seed)
 * (pre-1.3.0: H_3(fs_seed), no header) from public data only, so every such
 * proof discloses its witness.  Its iv field (the bytes a 2.0.0 proof uses
 * for iv_pre) is the second half of that same squeeze, so a verifier that
 * knows fs_seed can recognize such a proof.
 *
 * header:  the proof's metadata header, or NULL with header_len == 0 for a
 *          pre-header proof.
 * iv:      the proof's iv / iv_pre field, iv_len bytes
 *          (lambda/8 + iv_len <= 64).
 *
 * Returns 1 if iv matches the public-seed derivation, 0 otherwise.  A proof
 * made by a 2.0.0+ prover matches with probability 2^-(8*iv_len).
 */
int voleith_fs_iv_is_public_seed(unsigned int lambda, const uint8_t *header,
                                 size_t header_len, const uint8_t *fs_seed,
                                 size_t fs_seed_len, const uint8_t *iv,
                                 size_t iv_len);

#endif /* VOLEITH_FIAT_SHAMIR_H */
