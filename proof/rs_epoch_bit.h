/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_epoch_bit.h - V6 forward-secure epoch key schedule for the base-GF(2)
 * (FIPS 202) ring-signature superset (out of circuit).  The SHAKE / SHA-3
 * analogue of rs_epoch_gf8.h: identical GGM / cover / advance / serialize
 * logic, typed on voleith_node_hash_bit_vt and bound to
 * voleith_rs_bit_config_t.
 *
 * Leaves 0 .. 2^depth_e - 1 are epochs; the leaf seed sk_t is the per-epoch
 * secret the in-circuit epoch subtree proves membership of (rs_bit_circuit
 * stage A0) and, when V2 is on, the key the nullifier is derived from.
 *
 * Forward security comes from a puncturable cover: the state holds the
 * minimal set of subtree-root seeds tiling the range [t, T) of not-yet-
 * retired epochs.  voleith_rs_epoch_bit_state_advance walks the cover
 * forward and zeroizes every seed that could reach an earlier epoch.  The
 * tree is expanded with the AES-CTR PRG (core/prg.h, the same engine as the
 * FAEST/BAVC GGM) under a V6-specific IV distinct from every other PRG use.
 *
 * NOTE: the GGM tree, the cover, and key evolution are pure software key
 * derivation; none of this runs in-circuit.  The only thing the proof sees
 * is a Merkle membership path over the epoch leaves, hashed with the
 * base-GF(2) node hash.  So this port carries NO AES gates.
 */

#ifndef VOLEITH_RS_EPOCH_BIT_H
#define VOLEITH_RS_EPOCH_BIT_H

#include "rs_bit.h"

#include <stddef.h>
#include <stdint.h>

/*
 * 16-byte AES-CTR PRG IV domain-separating the base-GF(2) V6 epoch GGM
 * expansion from the gf8 V6 schedule ("VOLEitH-RSv6-GGM") and every other
 * PRG use.  Exactly 16 visible bytes (no NUL stored).
 */
#define VOLEITH_RS_EPOCH_BIT_PRG_IV_TAG "VOLEitH-RSb6-GGM"

/*
 * The puncturable forward-secure key state.  The cover is `n_cover`
 * subtree-root seeds tiling [t, T), T = 2^depth_e.  Holds secret material;
 * zeroize with voleith_rs_epoch_bit_state_clear.
 */
typedef struct {
    size_t depth_e;
    size_t seed_bytes; /* epoch_sk_bytes; 16 or 32 */
    int lambda;        /* seed_bytes * 8 */
    uint64_t T;        /* 1 << depth_e */
    uint64_t t;        /* current epoch; cover tiles [t, T) */
    size_t n_cover;
    uint64_t cover_heap[VOLEITH_RS_BIT_EPOCH_MAX_DEPTH + 1];
    uint8_t cover_seed[(VOLEITH_RS_BIT_EPOCH_MAX_DEPTH + 1) *
                       VOLEITH_RS_BIT_EPOCH_SEED_MAX_BYTES];

    const voleith_node_hash_bit_vt *epoch_hash;
    size_t node_bytes;
    uint8_t *public_nodes; /* heap: (2T-1) * node_bytes, level-major,
                            * leaves first, root last.  Hashes, not keys,
                            * and not for publication: they identify the
                            * signer (rs_epoch_gf8.h, at the same field) */
    size_t public_nodes_len;
    uint8_t epoch_root[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES];
    size_t leaf_salt_bytes; /* 0 = none */
    uint8_t leaf_salt[VOLEITH_RS_BIT_EPOCH_SALT_MAX_BYTES];

    uint8_t cfg_fingerprint[VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES];
} voleith_rs_epoch_bit_state_t;

/* Seed the schedule at epoch 0 from the identity master seed. */
int voleith_rs_epoch_bit_state_init(voleith_rs_epoch_bit_state_t *st,
                                    size_t depth_e, size_t epoch_sk_bytes,
                                    const uint8_t *master_seed);

/* Retire epochs before target_t (forward-only). */
int voleith_rs_epoch_bit_state_advance(voleith_rs_epoch_bit_state_t *st,
                                       uint64_t target_t);

/* Derive the epoch seed sk_t (seed_bytes wide); t must be covered.  The
 * time of the call follows st->t and t, both public: it shows how far the
 * state lags behind the epoch, and nothing about a key. */
int voleith_rs_epoch_bit_derive_sk(const voleith_rs_epoch_bit_state_t *st,
                                   uint64_t t, uint8_t *sk_out);

/* Free the public-node store and zeroize the whole state. */
void voleith_rs_epoch_bit_state_clear(voleith_rs_epoch_bit_state_t *st);

/*
 * Build an identity's epoch tree: GGM-expand master_seed to T leaf seeds,
 * hash each, build the Merkle tree, keep all 2T-1 tree nodes, write the
 * root (the member's ring leaf anchor) to epoch_root_out, seed the
 * forward-secure state at epoch 0, and bind cfg.  cfg must validate with
 * depth_e > 0.  leaf_salt is cfg->leaf_salt_bytes wide (NULL iff 0).
 * On success state_out owns a heap allocation (release with _state_clear).
 */
int voleith_rs_epoch_bit_keygen(const voleith_rs_bit_config_t *cfg,
                                const uint8_t *master_seed,
                                const uint8_t *leaf_salt,
                                voleith_rs_epoch_bit_state_t *state_out,
                                uint8_t *epoch_root_out);

/*
 * Extract the depth_e * node_bytes epoch authentication path for epoch t
 * (leaf level first) from the stored tree nodes.  The siblings identify
 * the signer (with the epoch leaf they give epoch_root, the member's ring
 * leaf): witness inputs of a signature, not for a verifier.
 */
int voleith_rs_epoch_bit_path(const voleith_rs_epoch_bit_state_t *st,
                              uint64_t t, uint8_t *siblings_out);

/* ================================================================
 * Versioned on-disk serialization (see rs_epoch_gf8.h for the format
 * rationale and the backup warning).  Layout:
 *   magic "VRSB" | version 1 | cfg_fingerprint(16) | t_be8 | cover_be8 |
 *   cover_count * (heap_be8 || seed[seed_bytes]) | leaf_salt | public_nodes
 * ================================================================ */

#define VOLEITH_RS_EPOCH_BIT_STATE_MAGIC "VRSB"
#define VOLEITH_RS_EPOCH_BIT_STATE_VERSION 0x01u
#define VOLEITH_RS_EPOCH_BIT_STATE_HEADER_BYTES                                \
    (4u + 1u + VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES + 8u + 8u)

size_t voleith_rs_epoch_bit_state_serialized_len(
    const voleith_rs_epoch_bit_state_t *st);

int voleith_rs_epoch_bit_state_serialize(const voleith_rs_epoch_bit_state_t *st,
                                         uint8_t *out, size_t out_len,
                                         size_t *written_out);

int voleith_rs_epoch_bit_state_load(voleith_rs_epoch_bit_state_t *state_out,
                                    const voleith_rs_bit_config_t *cfg,
                                    const uint8_t *buf, size_t buf_len);

/*
 * Convenience signer: sign at pub->epoch, deriving sk_t, the epoch siblings
 * and the leaf salt from the state.  A thin wrapper over
 * voleith_rs_bit_sign: fills a copy of `path` with the epoch-derived fields
 * and forwards everything else.  The caller supplies the membership path and
 * other module inputs in `path`, the attributes, the V4 commitment opening
 * id / rand (NULL when off), and the public inputs (including pub->epoch).
 * state must have been built under cfg and cover pub->epoch.
 *
 * opts and seed are forwarded to voleith_rs_bit_sign unchanged: opts NULL is
 * single-threaded, and seed is the optional params->lambda / 8 bytes of
 * caller randomness.  With seed == NULL the signature is deterministic in
 * its inputs; see "Randomness" on voleith_rs_bit_sign.
 */
int voleith_rs_epoch_bit_sign(
    voleith_rs_bit_sig_t *sig_out, const voleith_rs_epoch_bit_state_t *state,
    const voleith_rs_bit_config_t *cfg, const voleith_params_t *params,
    const uint8_t *attrs, const voleith_rs_bit_path_t *path, const uint8_t *id,
    const uint8_t *rand, const voleith_rs_bit_public_t *pub, const uint8_t *m,
    size_t m_len, const voleith_threading_opts_t *opts, const uint8_t *seed);

#endif /* VOLEITH_RS_EPOCH_BIT_H */
