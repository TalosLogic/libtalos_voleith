/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * proof.h - Full VOLEitH non-interactive proof system
 *
 * Top-level prove/verify API integrating:
 *   - VOLEitH commitment (GGM tree + ConvertToVOLE)
 *   - Fiat-Shamir transcript (challenge derivation via SHAKE)
 *   - QuickSilver prover/verifier
 *   - VOLEHash (universal hash for VOLE compression)
 *
 * Protocol flow (Prove):
 *   1. Derive root_seed || iv_pre  via
 *      H_3(header || witness || instance || fs_seed || rho)
 *      (prover only; the witness keeps root_seed secret, see fiat_shamir.h);
 *      iv = H_4(iv_pre) on a v2 set, H_4(iv_pre || mu) on a v3 set
 *   2. VOLEitH commit            → hcom, u, c[0..τ-2], V
 *   3. chall_1 = H_2^1(fs_seed || instance || header || hcom || c || iv_pre)
 *                                                                [5λ/8+8 bytes]
 *   4. u_tilde = VOLEHash(chall_1, u, ell)                        [λ/8+2 bytes]
 *   5. For each row i: V_tilde[i] = VOLEHash(chall_1, V[i], ell)  [λ/8+2 bytes]
 *   6. d = compute_d(circuit, witness, instance, u)               [⌈ell/8⌉ bytes]
 *   7. chall_2 = H_2^2(chall_1 || u_tilde || V_tilde[0..λ-1] || d)  [3λ/8+8 bytes]
 *   8. QS prove → (d, a0_tilde, a1_tilde, a2_tilde)
 *   9. chall_3 = H_2^3(chall_2 || a0_tilde || a1_tilde || a2_tilde || ctr_LE32)
 *      grinding: retry with ctr++ until top w_grind bits of chall_3 are 0
 *  10. i_delta = decode_challenge(chall_3)
 *  11. BAVC open at i_delta → decom_i
 *  12. σ = (header, c, u_tilde, d, a1_tilde, a2_tilde, decom_i, chall_3,
 *          iv_pre, ctr)
 *
 * Protocol flow (Verify):
 *   1. Check top w_grind bits of chall_3 are 0
 *   2. Decode i_delta from chall_3
 *   3. VOLEitH reconstruct: hcom, Q from (decom_i, c, chall_3, iv), with iv
 *      derived from iv_pre as in step 1 of Prove
 *   4. chall_1 = H_2^1(fs_seed || instance || header || hcom || c || iv_pre)
 *   5. For each row i: D[i] = VOLEHash(chall_1, Q[i], ell)
 *      If bit i of chall_3 is set: D[i] XOR= u_tilde
 *   6. chall_2 = H_2^2(chall_1 || u_tilde || D[0..λ-1] || d)
 *   7. QS verify(Q, d, chall_3_as_delta, chall_2, a1_tilde, a2_tilde) → a0_tilde_out
 *   8. chall_3' = H_2^3(chall_2 || a0_tilde_out || a1_tilde || a2_tilde || ctr)
 *   9. Accept iff chall_3 == chall_3'
 *
 * The two flows are those of a v2 parameter set.  A v3 set adds c_mult to
 * the chall_1 input, before iv_pre, and has other lengths.
 * docs/FS_HASH_INPUTS.md lists the input of every hash for both kinds.
 */

#ifndef VOLEITH_PROOF_H
#define VOLEITH_PROOF_H

#include <stdint.h>
#include <stddef.h>
#include "circuit.h"

/* ================================================================
 * Variant identifiers
 *
 * These enums describe the public variant choices that may be
 * persisted in a proof's metadata header.  They live in proof.h so
 * the params struct below can carry them directly without dragging
 * the proof_header.h dependency back through every translation unit.
 * The proof_header.h symbols of the same names are re-exported from
 * here.
 * ================================================================ */

typedef enum {
    VOLEITH_FS_SHAKE = 0, /* default; FAEST v2.0 spec-conformant */
    VOLEITH_FS_GROSTL =
        1, /* reserved, not implemented: rejected by voleith_params_validate */
} voleith_fs_kind_t;

typedef enum {
    VOLEITH_BAVC_STANDARD = 0, /* default; FAEST v2.0 GGM tree */
    VOLEITH_BAVC_HALF_TREE =
        1, /* reserved, not implemented: rejected by voleith_params_validate */
} voleith_bavc_kind_t;

typedef enum {
    VOLEITH_VOLE_V2 = 0, /* default; SoftSpokenOT / F2 consistency check */
    VOLEITH_VOLE_V3_CRT =
        1, /* FAEST v3 CRT masks + KOS check (FAEST_V3_MIGRATION_DESIGN.md §9) */
} voleith_vole_kind_t;

typedef enum {
    VOLEITH_PARAM_EM_128F = 0,
    VOLEITH_PARAM_EM_128S = 1,
    VOLEITH_PARAM_EM_192F = 2,
    VOLEITH_PARAM_EM_192S = 3,
    VOLEITH_PARAM_EM_256F = 4,
    VOLEITH_PARAM_EM_256S = 5,
} voleith_param_set_id_t;

/*
 * Upper bound on tau (the number of VOLE instances), used to size the
 * per-proof i_delta[] stack arrays in the prove / verify paths.  The largest
 * shipped set is FAEST v3 em_256f (tau = 33); 64 leaves headroom.
 * voleith_params_validate accepts the named sets only, all within it.
 */
#define VOLEITH_MAX_TAU 64

/* ================================================================
 * Parameter sets
 * ================================================================ */

/*
 * VOLEitH parameter set.
 *
 * Numeric fields are derived from the FAEST v2.0 spec (meson.build);
 * fs_kind, bavc_kind, and vole_kind select the Fiat-Shamir backend, BAVC
 * construction, and VOLE commitment variant respectively.  The three
 * variant fields default to VOLEITH_FS_SHAKE / VOLEITH_BAVC_STANDARD /
 * VOLEITH_VOLE_V2 (all value 0), so any pre-existing positional
 * initializer that omits them remains spec-conformant / v2 - though new
 * code should set them explicitly.
 *
 * Only the twelve named sets below are accepted by prove and verify
 * (voleith_params_validate); the struct is not a way to define new sets.
 */
typedef struct {
    unsigned int lambda; /* security parameter: 128, 192, or 256 */
    unsigned int tau;    /* number of VOLE instances */
    unsigned int
        w_grind; /* grinding parameter (top bits of chall_3 must be 0) */
    unsigned int T_open; /* max revealed seeds in BAVC opening */
    unsigned int
        n_leafcom; /* lambda-bit blocks per leaf commitment; must be 2 (EM) */
    voleith_fs_kind_t fs_kind;     /* Fiat-Shamir backend */
    voleith_bavc_kind_t bavc_kind; /* BAVC construction */
    voleith_vole_kind_t vole_kind; /* VOLE commitment: v2 (default) or v3 CRT */
} voleith_params_t;

/* FAEST-EM-128s: λ=128, τ=11, w_grind=7, T_open=103, n_leafcom=2 */
extern const voleith_params_t voleith_params_em_128s;

/* FAEST-EM-128f: λ=128, τ=16, w_grind=8, T_open=112, n_leafcom=2 */
extern const voleith_params_t voleith_params_em_128f;

/* FAEST-EM-192s: λ=192, τ=16, w_grind=8, T_open=162, n_leafcom=2 */
extern const voleith_params_t voleith_params_em_192s;

/* FAEST-EM-192f: λ=192, τ=24, w_grind=8, T_open=176, n_leafcom=2 */
extern const voleith_params_t voleith_params_em_192f;

/* FAEST-EM-256s: λ=256, τ=22, w_grind=6, T_open=218, n_leafcom=2 */
extern const voleith_params_t voleith_params_em_256s;

/* FAEST-EM-256f: λ=256, τ=32, w_grind=8, T_open=234, n_leafcom=2 */
extern const voleith_params_t voleith_params_em_256f;

/*
 * FAEST v3 variants (vole_kind = VOLEITH_VOLE_V3_CRT): CRT masks + KOS
 * 4-output check.  Numerics adopted from faest-ref v3.0.3; the fast (f)
 * sets retune (tau, T_open), the small (s) sets match their v2 twins.
 * See docs/private/FAEST_V3_MIGRATION_DESIGN.md §9.3.  Staged here ahead
 * of the prove / verify wiring, which lands in block-1 T3.1.
 */
/* FAEST-EM-128s/v3: λ=128, τ=11, w_grind=7, T_open=103, n_leafcom=2 */
extern const voleith_params_t voleith_params_em_128s_v3;

/* FAEST-EM-128f/v3: λ=128, τ=17, w_grind=8, T_open=105, n_leafcom=2 */
extern const voleith_params_t voleith_params_em_128f_v3;

/* FAEST-EM-192s/v3: λ=192, τ=16, w_grind=8, T_open=162, n_leafcom=2 */
extern const voleith_params_t voleith_params_em_192s_v3;

/* FAEST-EM-192f/v3: λ=192, τ=25, w_grind=8, T_open=171, n_leafcom=2 */
extern const voleith_params_t voleith_params_em_192f_v3;

/* FAEST-EM-256s/v3: λ=256, τ=22, w_grind=6, T_open=218, n_leafcom=2 */
extern const voleith_params_t voleith_params_em_256s_v3;

/* FAEST-EM-256f/v3: λ=256, τ=33, w_grind=8, T_open=229, n_leafcom=2 */
extern const voleith_params_t voleith_params_em_256f_v3;

/*
 * v3 committed-length limit (N4 / SEC-8).
 *
 * A v3 proof is rejected, at prove and at verify, when the input length of
 * its consistency hash exceeds the limit for the set's w_grind:
 *
 *     ell' = committed bits + d_zk - 1 <= voleith_v3_max_hash_rows(params)
 *
 * where d_zk is the circuit's QuickSilver degree and the committed bits
 * include the lambda-bit derived prefix every v3 proof carries:
 *
 *     GF(2)     lambda + (witness bits + AND gates)
 *     GF(2^8)   lambda + 8 * (witness elements + MUL gates)
 *     GF(2^16)  lambda + 16 * (witness elements + MUL gates)
 *
 *     w_grind   limit (ell')   sets
 *     6         123744         em_256s_v3
 *     7         187560         em_128s_v3
 *     8         284288         em_128f_v3, em_192s_v3, em_192f_v3, em_256f_v3
 *
 * The limit depends on w_grind only, not on lambda.  A statement above it
 * must use a v2 set (em_128f etc.), whose bound holds to about 2^30 bits.
 *
 * Origin.  FAEST v3 states its soundness for ell' <= 2^12 (spec v3.0,
 * Lemma 4.6, Lemma 10.40).  The proof of Lemma 4.6 bounds the hash error by
 * 2^(-4*lambda) * (1 + (ell' - 1)^5 / 2^64) for every ell', and Lemma 10.40
 * needs the first-round error, that value times C(2^(lambda - w_grind), 3),
 * to stay below 2^-lambda.  The limit is the largest ell' for which it does:
 * (ell' - 1)^5 < (6 * 2^(3 * w_grind) - 1) * 2^64.  Between 2^12 and the
 * limit the bound follows from the spec's proof but is not a statement the
 * spec makes.  See docs/SECURITY_FINDINGS.md (N4).
 *
 * Not limited: the degree.  The third-round error is d_zk / 2^lambda
 * (Lemma 7.3), a loss of log2(d_zk) bits: 2.8 at degree 7, 4.0 at 16,
 * 4.2 at 18.  The spec's own sets use 7 and its proof assumes 7 or 14.
 */
#define VOLEITH_V3_MAX_HASH_ROWS_W6 123744u
#define VOLEITH_V3_MAX_HASH_ROWS_W7 187560u
#define VOLEITH_V3_MAX_HASH_ROWS_W8 284288u

/*
 * The limit on ell' for a v3 parameter set (see above).  Returns 0 if
 * params is NULL, is not a v3 set, or does not validate.
 */
size_t voleith_v3_max_hash_rows(const voleith_params_t *params);

/*
 * v2 committed-length limit.
 *
 * A v2 proof is rejected, at prove and at verify, in all three fields, when
 * the length of its VOLE in bits (the committed bits plus the consistency
 * and mask tail of 3 * lambda + 16 bits) exceeds VOLEITH_V2_MAX_VOLE_BITS;
 * voleith_*_proof_byte_size returns 0 for such a statement.  The VOLE layer
 * holds that length in 32 bits, so this is an implementation limit: it keeps
 * a longer statement from being truncated.  The limit is 2^32 - 8 and not
 * 2^32 - 1, so that the length rounded up to whole bytes (length + 7) also
 * fits in 32 bits.  It is not the security bound of the v2 consistency hash,
 * which the note above puts at about 2^30 bits and which is not enforced.
 */
#define VOLEITH_V2_MAX_VOLE_BITS ((size_t)UINT32_MAX - 7u)

/*
 * Threading options for the prove / verify entry points and for the
 * signature and certificate functions built on them.
 *
 * nthreads: worker-thread count for the prover's internal pool.  0 means
 *     the physical-core count (ichor_cpu_physical_cores()).  Ignored when
 *     `pool` is non-NULL, and ignored entirely on a non-threaded ichor
 *     build (every job runs inline).
 * pool: a caller-owned ichor pool to borrow instead of creating one.  When
 *     non-NULL the prover uses it and does NOT destroy it, so a host that
 *     drives its own pool (e.g. shared-transcript composition) can avoid a
 *     second set of worker threads.  NULL means the prover creates and owns
 *     an internal pool sized by `nthreads`.
 *
 * A NULL options pointer behaves as nthreads = 1 and pool = NULL, i.e.
 * single-threaded.
 */
struct ichor_pool;
typedef struct {
    unsigned int nthreads;
    struct ichor_pool *pool;
} voleith_threading_opts_t;

/*
 * Construct a voleith_params_t from variant choices.
 *
 * set:  named parameter set (see voleith_param_set_id_t).
 * fs:   Fiat-Shamir backend selection.
 * bavc: BAVC construction selection.
 *
 * Returns a fully-populated params struct by value.  The returned
 * struct has fs_kind and bavc_kind set to the caller's choices and
 * lambda/tau/w_grind/T_open/n_leafcom drawn from the named set.
 *
 * On an out-of-range `set`, the returned struct is zero-initialized
 * (lambda == 0) and is rejected by voleith_params_validate.  So is any
 * struct built with fs != VOLEITH_FS_SHAKE or bavc != VOLEITH_BAVC_STANDARD:
 * those variants are not implemented.  This builder returns v2 sets only;
 * for v3 use the voleith_params_em_*_v3 structs.
 */
voleith_params_t voleith_params_build(voleith_param_set_id_t set,
                                      voleith_fs_kind_t fs,
                                      voleith_bavc_kind_t bavc);

/*
 * Validate a voleith_params_t at the public API boundary (N5 / SEC-9).
 *
 * Returns 0 only if every field of *params equals that of one of the twelve
 * named sets declared above: voleith_params_em_{128,192,256}{s,f} and their
 * _v3 forms.  Returns -1 for anything else, including NULL, a named set with
 * one field changed, n_leafcom = 3, VOLEITH_FS_GROSTL,
 * VOLEITH_BAVC_HALF_TREE, and a v2 set with only vole_kind flipped to v3
 * (the f sets use a different tau and T_open on v3).
 *
 * Custom parameter sets are not supported: the specifications give fixed
 * (tau, w_grind, T_open) rows and cover no other combination.  Use the named
 * structs directly, or a copy of one.
 *
 * Called at the top of every public prove / verify entry point.
 */
int voleith_params_validate(const voleith_params_t *params);

/* ================================================================
 * Proof object
 * ================================================================ */

/*
 * A serialized non-interactive proof.
 *
 * data: flat proof buffer (all components serialized back-to-back)
 * len:  proof length in bytes
 *
 * Proof layout (offsets depend on params and circuit ell):
 *   [c_0 | ... | c_{τ-2}]          (τ-1) × ellhat_bytes
 *   [u_tilde]                        λ/8 + 2 bytes
 *   [d]                              ⌈ell/8⌉ bytes
 *   [a1_tilde]                       λ/8 bytes
 *   [a2_tilde]                       λ/8 bytes
 *   [decom_i]                        n_leafcom×τ×(λ/8) + T_open×(λ/8) bytes
 *   [chall_3]                        λ/8 bytes
 *   [iv]                             16 bytes
 *   [ctr]                            4 bytes (uint32_t little-endian)
 */
typedef struct {
    uint8_t *data;
    size_t len;
} voleith_proof_t;

/* ================================================================
 * Proof size
 * ================================================================ */

/*
 * Size in bytes of a proof of `circuit` on `params`: the value voleith_prove() writes
 * to proof.len.  Correct for v2 and v3 parameter sets; a proof's size is
 * fixed by the parameter set and the circuit.
 *
 * Returns 0 on NULL input and when the set does not prove the circuit: a v2
 * set and a circuit above the baseline QuickSilver degree.  A v3 set also
 * rejects a circuit above its committed-length limit when proving; this
 * function does not check that limit.
 */
size_t voleith_proof_byte_size(const voleith_params_t *params,
                               const voleith_circuit_t *circuit);

/* ================================================================
 * Prove and verify
 * ================================================================ */

/*
 * Generate a non-interactive proof.
 *
 * params:      parameter set (security level, grinding, etc.)
 * circuit:     the Boolean circuit
 * witness:     bit-packed private input (witness_count bits, LE bit order)
 * instance:    bit-packed public input (instance_count bits, LE bit order);
 *              may be NULL if instance_count == 0
 * fs_seed:     Fiat-Shamir seed: a commitment to all public data (message,
 *              public key, etc.).  PUBLIC - the verifier must be given the
 *              same bytes, so it cannot carry secrets and witness privacy
 *              does not depend on it.  The prover's VOLE root seed is
 *              derived from the witness, instance and fs_seed (see
 *              fiat_shamir.h); one-shot proving is deterministic in
 *              those inputs and needs no randomness in fs_seed.  The
 *              two-phase commit takes the caller's (see prove_commit).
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
 *              buffers.  Must equal voleith_circuit_witness_byte_len(circuit)
 *              / voleith_circuit_instance_byte_len(circuit); a mismatch is
 *              rejected at the API boundary before any read.
 * opts:        threading options, or NULL for single-threaded.  Pass
 *              &(voleith_threading_opts_t){ .nthreads = 0 } to use every
 *              physical core without counting them; see
 *              voleith_threading_opts_t.
 * seed:        optional lambda/8 bytes of caller randomness, absorbed as
 *              rho exactly as the two-phase commit does.  NULL keeps
 *              one-shot proving deterministic in (witness, instance,
 *              fs_seed).  A deterministic proof hides the witness only when
 *              the witness is hard to guess, because anyone who guesses it
 *              can recompute the proof and confirm the guess.  A seed is
 *              therefore REQUIRED when the circuit's witness has fewer
 *              than lambda bits (voleith_circuit_witness_count; AND gate
 *              outputs are functions of the witness and do not count): the
 *              library enforces this floor and returns -1 for a short
 *              witness with a NULL seed.  A seed is also
 *              strongly advised for any longer but guessable witness, such
 *              as the hash of a PIN, which the library cannot detect.  When
 *              a seed is supplied it must be fresh, strong randomness.
 *              Faults: two runs over equal inputs with no seed (or a
 *              repeated one) make the same commitment; if a fault after
 *              the commit changes the challenge in one of them, the two
 *              outputs together reveal the witness.  The library does not
 *              detect faults.  Where faults are in the threat model, pass
 *              a fresh seed to every call.
 * proof:       output - proof->data is malloc'd by this function
 *
 * Returns 0 on success, -1 on error (including a length mismatch and, on a
 * v3 set, a statement above the committed-length limit: see
 * voleith_v3_max_hash_rows() in proof.h; verify rejects the same).
 * Caller must call voleith_proof_free(proof) after use.
 */
int voleith_prove(voleith_proof_t *proof, const voleith_params_t *params,
                  const voleith_circuit_t *circuit, const uint8_t *witness,
                  size_t witness_len, const uint8_t *instance,
                  size_t instance_len, const uint8_t *fs_seed,
                  size_t fs_seed_len, const voleith_threading_opts_t *opts,
                  const uint8_t *seed);

/*
 * Expected byte length of the witness / instance buffer for the
 * bit-level prove/verify API.  Witness and instance bits are
 * bit-packed LSB-first per byte, so the buffer size is
 * ceil(wire_count / 8).
 *
 * Use these to supply witness_len / instance_len without duplicating the
 * encoding math at every call site:
 *
 *     voleith_prove(&p, params, c, witness,
 *                   voleith_circuit_witness_byte_len(c),
 *                   instance,
 *                   voleith_circuit_instance_byte_len(c),
 *                   fs_seed, fs_seed_len, NULL, NULL);
 *
 * Returns 0 if circuit is NULL (no read of the witness/instance
 * buffer is safe in that case anyway; voleith_prove will reject).
 */
size_t voleith_circuit_witness_byte_len(const voleith_circuit_t *circuit);
size_t voleith_circuit_instance_byte_len(const voleith_circuit_t *circuit);

/*
 * Verify a non-interactive proof.
 *
 * params:      parameter set (must match the one used to prove)
 * circuit:     the Boolean circuit (must match the one used to prove)
 * instance:    bit-packed public input (same as used to prove)
 * fs_seed:     Fiat-Shamir seed (same as used to prove).  See
 *              voleith_prove() above for what the library binds itself
 *              and what the caller puts in fs_seed (M-N2).
 * fs_seed_len: length of fs_seed in bytes
 * instance_len: byte length of the instance buffer.  Must equal
 *              voleith_circuit_instance_byte_len(circuit); a mismatch is
 *              rejected before any read.
 * opts:        threading options, or NULL for single-threaded.  Threads the
 *              BAVC reconstruct and the QuickSilver-verify accumulate across
 *              opts->nthreads workers; the accept/reject verdict is
 *              independent of the worker count.  Pass
 *              &(voleith_threading_opts_t){ .nthreads = 0 } for every
 *              physical core.
 * proof:       the proof to verify
 *
 * Returns 0 if the proof is valid, -1 if it is invalid, malformed, or the
 * instance length does not match.
 */
int voleith_verify(const voleith_proof_t *proof, const voleith_params_t *params,
                   const voleith_circuit_t *circuit, const uint8_t *instance,
                   size_t instance_len, const uint8_t *fs_seed,
                   size_t fs_seed_len, const voleith_threading_opts_t *opts);

/*
 * Free all heap memory in a proof.
 */
void voleith_proof_free(voleith_proof_t *proof);

/*
 * Public-seed proof detection.
 *
 * Provers in releases 1.0.0 - 1.13.0 derived the VOLE root seed from public
 * data only (the proof header and fs_seed), so every proof they made
 * discloses its witness to anyone who holds the proof and its public inputs.
 * Such a proof is recognizable: its iv field is the second half of the same
 * public derivation.
 *
 * No verify entry point accepts such a proof, and there is no build option
 * to accept one.  2.0.0 changed the proof format (the proof carries iv_pre
 * and the commitment runs under H_4(iv_pre)), so an older proof fails
 * verification on every path, one-shot and two-phase.  The one-shot entry
 * points (voleith_verify*, voleith_gf8_verify*, voleith_gf16_verify*, and
 * everything layered on them) additionally run this check first.
 *
 * Use this function to tell "made by a vulnerable prover" apart from any
 * other verification failure; the secret behind such a proof is disclosed.
 *
 * Valid for proofs of all three provers (GF(2), GF(2^8), GF(2^16)), v2 and
 * v3, with or without the metadata header.
 *
 * Returns 1 if the proof was made with a public root seed, 0 if not, -1 if
 * an argument is NULL or the proof is too short to carry an iv.
 */
int voleith_proof_seed_is_public(const voleith_proof_t *proof,
                                 const voleith_params_t *params,
                                 const uint8_t *fs_seed, size_t fs_seed_len);

/* ================================================================
 * Two-phase prove/verify API (for hybrid proof systems)
 *
 * These functions split voleith_prove() and voleith_verify() at the
 * first Fiat-Shamir challenge (chall_1), so that chall_1 can be derived
 * from an external shared transcript rather than computed internally.
 *
 * SECURITY (M-N2): in the two-phase mode, chall_1 is produced by
 * the caller's shared transcript.  That transcript must absorb the
 * whole commitment blob, with the statement and any
 * classical-component commitments, before chall_1 is squeezed.  The
 * blob starts with the 48-byte proof header, so absorbing it binds the
 * format version, the parameter set and the fingerprints of the
 * circuit and of `params`, as the one-shot API does.  See
 * voleith_prove() for the limit of the 16-byte fingerprints.
 *
 * Signal KVAC usage pattern (prove side):
 *
 *   size_t blob_len = voleith_commit_blob_size(params, circuit);
 *   uint8_t *blob = malloc(blob_len);      // header || hcom || c || iv_pre
 *
 *   voleith_prover_commit_t *ctx;
 *   uint8_t rho[32];                 // fresh caller randomness, lambda / 8
 *   voleith_prove_commit(&ctx, params, circuit, witness, instance,
 *                        fs_seed, fs_seed_len, blob, rho);
 *
 *   // Mix blob into shared transcript; also absorb classical commitment;
 *   // squeeze chall_1 (exactly voleith_chall1_bytes(params) bytes: the
 *   // length depends on the parameter set, v2 or v3).
 *   uint8_t chall_1[VOLEITH_CHALL1_BYTES_MAX];
 *   size_t chall_1_len = voleith_chall1_bytes(params);
 *   shared_transcript_squeeze(chall_1, chall_1_len);
 *
 *   voleith_proof_t proof;
 *   voleith_prove_respond(&proof, ctx, circuit, witness, instance, chall_1,
 *                         chall_1_len);
 *   voleith_prover_commit_free(ctx);
 *   free(blob);
 *
 * Signal KVAC usage pattern (verify side):
 *
 *   size_t blob_len = voleith_commit_blob_size(params, circuit);
 *   uint8_t *blob = malloc(blob_len);
 *
 *   voleith_verifier_reconstruct_t *ctx;
 *   voleith_verify_reconstruct(&ctx, proof, params, circuit, blob, NULL,
 *                              instance, instance_len, fs_seed, fs_seed_len);
 *
 *   // Mix blob into shared transcript alongside classical verification data;
 *   // squeeze chall_1.
 *   uint8_t chall_1[VOLEITH_CHALL1_BYTES_MAX];
 *   size_t chall_1_len = voleith_chall1_bytes(params);
 *   shared_transcript_squeeze(chall_1, chall_1_len);
 *
 *   int ok = voleith_verify_respond(ctx, circuit, instance, chall_1,
 *                                   chall_1_len);
 *   voleith_verifier_reconstruct_free(ctx);
 *   free(blob);
 * ================================================================ */

/*
 * Opaque prover context between commit and respond phases.
 * Allocated by voleith_prove_commit(), freed by voleith_prover_commit_free().
 */
typedef struct voleith_prover_commit_t voleith_prover_commit_t;

/*
 * Opaque verifier context between reconstruct and respond phases.
 * Allocated by voleith_verify_reconstruct(), freed by voleith_verifier_reconstruct_free().
 */
typedef struct voleith_verifier_reconstruct_t voleith_verifier_reconstruct_t;

/*
 * Size of the commitment blob.  On a v2 set it is 48 (proof header) +
 * 2*(lambda/8) + (tau-1)*ellhat_bytes + 16 bytes; a v3 set has other
 * lengths and adds c_mult, so use the returned value.
 * Allocate this many bytes for the commitment_out buffer.  Returns 0 if
 * params or circuit is NULL.
 */
size_t voleith_commit_blob_size(const voleith_params_t *params,
                                const voleith_circuit_t *circuit);

/*
 * Size of chall_1 in bytes for a parameter set.  It depends on the set:
 *
 *   v2 sets: 5 * (lambda / 8) + 8.
 *   v3 sets: 8 * (lambda / 8) + 8 (8 * lambda + 64 bits, spec Fig 8.2 line
 *            6, H12(...; 8*lambda + 64)): the four-output VOLEHash-CRT keys
 *            off the longer chall_1 (sd = s0..s3 | s4(64b) | r0..r3).
 *
 * Single source of truth for the chall_1 length, in all three fields.  The
 * two-phase respond functions read exactly this many bytes and take the
 * length of the caller's buffer as an argument: any other length is refused
 * (-1), so a buffer sized for another set is an error and not an
 * out-of-bounds read.  Returns 0 for a NULL params.
 */
static inline size_t
voleith_chall1_bytes(const voleith_params_t *params)
{
    size_t nb;

    if (params == NULL)
        return 0;
    nb = params->lambda / 8u;
    return (params->vole_kind == VOLEITH_VOLE_V3_CRT ? 8u : 5u) * nb + 8u;
}

/* Upper bound on any chall_1 length (v2 or v3), for stack buffers. */
#define VOLEITH_CHALL1_BYTES_MAX (8u * 32u + 8u)

/*
 * FAEST v3 small-VOLE degree d0 = max_i d_i (spec Fig 6.1), from public
 * parameters alone: n_delta = lambda - w_grind and d0 = ceil(n_delta / tau).
 * This equals the CRT engine's "larger tree degree" k only when n_delta is not
 * a multiple of tau; when it divides evenly (tau1 = 0, e.g. EM-128s) every
 * d_i = k - 1, so d0 = k - 1.  d0 = vcrt_tables_t.di[0] in the engine.  The v3
 * VOLE layout is ellhat = ell + nmask * d0, with nmask = the circuit's
 * QuickSilver degree + 3 (dzk - 1 ZK masks + 4 KOS-check masks).  tau is
 * nonzero for every shipped set (enforced by voleith_params_validate).
 */
static inline unsigned int
voleith_crt_d0(const voleith_params_t *params)
{
    unsigned int n_delta = params->lambda - params->w_grind;
    return (n_delta + params->tau - 1u) / params->tau;
}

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
 * Performs steps 1-2 of the prove protocol (H_3 seed derivation + GGM commit).
 * Writes header || hcom || c || iv_pre into commitment_out
 * (voleith_commit_blob_size bytes; a v3 set has c_mult before iv_pre).
 * This blob should be absorbed into the shared Fiat-Shamir transcript.
 *
 * On success, *ctx_out is heap-allocated; free with voleith_prover_commit_free().
 * Returns 0 on success, -1 on error.
 *
 * opts carries threading options for the commit context's worker pool
 * (NULL = single-threaded; see voleith_threading_opts_t).
 */
int voleith_prove_commit(voleith_prover_commit_t **ctx_out,
                         const voleith_params_t *params,
                         const voleith_circuit_t *circuit,
                         const uint8_t *witness, const uint8_t *instance,
                         const uint8_t *fs_seed, size_t fs_seed_len,
                         uint8_t *commitment_out,
                         const voleith_threading_opts_t *opts,
                         const uint8_t *rho);

/*
 * Phase 2 (Prove): Complete the proof given the external Fiat-Shamir challenge.
 *
 * chall_1 is chall_1_len bytes derived from the shared transcript (which
 * must include the commitment blob).  chall_1_len must be
 * voleith_chall1_bytes(params) for the set the context was committed under;
 * any other length returns -1.
 * circuit must be the circuit passed to voleith_prove_commit(): its
 * fingerprint is compared with the committed one and a different circuit
 * (or the same object with gates added since) returns -1.
 * witness and instance must be the same as passed to voleith_prove_commit().
 * A context answers once: a second call on it returns -1.
 *
 * On success, proof_out->data is malloc'd; caller must voleith_proof_free() it.
 * Call voleith_prover_commit_free(ctx) after this returns regardless of result.
 * Returns 0 on success, -1 on error.
 */
int voleith_prove_respond(voleith_proof_t *proof_out,
                          voleith_prover_commit_t *ctx,
                          const voleith_circuit_t *circuit,
                          const uint8_t *witness, const uint8_t *instance,
                          const uint8_t *chall_1, size_t chall_1_len);

/*
 * Free context from voleith_prove_commit().  Safe to call with NULL.
 */
void voleith_prover_commit_free(voleith_prover_commit_t *ctx);

/*
 * Phase 1 (Verify): BAVC reconstruct and extract commitment blob.
 *
 * Performs steps 1-3 of the verify protocol (grinding check, i_delta decode,
 * BAVC reconstruct → hcom_rec).  Writes header || hcom_rec || c || iv_pre
 * into commitment_out (voleith_commit_blob_size bytes; a v3 set has c_mult
 * before iv_pre); absorb this blob into the shared transcript to reproduce
 * the prover's chall_1.
 *
 * opts carries the threading options (NULL = single-threaded).  The pool
 * threads the BAVC reconstruct here and stays with the context, so
 * voleith_verify_respond threads its QuickSilver verify with the same
 * workers.  The commitment blob and the verdict do not depend on the worker
 * count.  A caller-owned opts->pool must outlive the context.
 *
 * instance / fs_seed must be the same bytes used to prove; on v3 they are
 * bound into iv = H_4(iv_pre || mu) (SEC-7 / S9), so a different statement
 * reconstructs a different seed tree and is rejected here.  On v2 they are
 * not read (iv = H_4(iv_pre), as FAEST v2).
 * instance_len must equal voleith_circuit_instance_byte_len(circuit).
 *
 * On success, *ctx_out is heap-allocated; free with voleith_verifier_reconstruct_free().
 * Returns 0 on success, -1 if the proof is malformed or grinding check fails.
 */
int voleith_verify_reconstruct(voleith_verifier_reconstruct_t **ctx_out,
                               const voleith_proof_t *proof,
                               const voleith_params_t *params,
                               const voleith_circuit_t *circuit,
                               uint8_t *commitment_out,
                               const voleith_threading_opts_t *opts,
                               const uint8_t *instance, size_t instance_len,
                               const uint8_t *fs_seed, size_t fs_seed_len);

/*
 * Phase 2 (Verify): Complete verification given the external Fiat-Shamir challenge.
 *
 * chall_1 is chall_1_len bytes; chall_1_len must be
 * voleith_chall1_bytes(params) for the set the context was reconstructed
 * under, and any other length returns -1.
 * circuit must be the circuit passed to voleith_verify_reconstruct(); a
 * different one returns -1.
 * instance must be the same as used to prove.
 *
 * Call voleith_verifier_reconstruct_free(ctx) after this returns.
 * Returns 0 if the proof is valid, -1 if it is invalid.
 */
int voleith_verify_respond(voleith_verifier_reconstruct_t *ctx,
                           const voleith_circuit_t *circuit,
                           const uint8_t *instance, const uint8_t *chall_1,
                           size_t chall_1_len);

/*
 * Free context from voleith_verify_reconstruct().  Safe to call with NULL.
 */
void voleith_verifier_reconstruct_free(voleith_verifier_reconstruct_t *ctx);

#endif /* VOLEITH_PROOF_H */
