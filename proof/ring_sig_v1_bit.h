/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * ring_sig_v1_bit.h - base-GF(2) (FIPS 202) RSv1 signature layer
 * (ticket N3): the SHAKE / SHA-3 analogue of ring_sig_v1_gf8.h.
 *
 * Wraps the base-GF(2) membership core (proof/rs_membership_bit.h) in a
 * packaged anonymous-membership ring signature (with optional revocation
 * via the N2 indexed-Merkle non-membership circuit), signing over the
 * base-GF(2) voleith_prove / voleith_verify.  The config fingerprint and
 * message are bound into the Fiat-Shamir seed so parties that disagree on
 * the ring parameters cannot cross-verify.
 *
 * This stack is standalone: it shares no types with the gf8 ring-sig
 * family (ring_sig_v1_gf8.h) and does not touch it.  The RSv5 designated
 * opener does NOT port here (its opener syndrome needs gf8 S-box
 * primitives); linkable / claimable / forward-secure are each separate
 * future base-GF(2) ports.
 *
 * Parameters: the SHAKE / SHA-3 node hash commits every-6th Keccak state
 * at QuickSilver degree 16, so the whole proof opens at d = 16.  Use a
 * FAEST v3 parameter set (voleith_params_em_*_v3); a v2 set is correct
 * but hugely larger at that degree.
 */

#ifndef VOLEITH_RING_SIG_V1_BIT_H
#define VOLEITH_RING_SIG_V1_BIT_H

#include "params_fingerprint.h"
#include "proof.h"
#include "rs_membership_bit.h"

#include <stddef.h>
#include <stdint.h>

/* Config fingerprint (bound into fs_seed). */
#define VOLEITH_RSV1_BIT_CONFIG_FINGERPRINT_BYTES 16u
#define VOLEITH_RSV1_BIT_CONFIG_FINGERPRINT_DOMAIN_TAG "voleith-rsv1-bit-cf-v1"

/* fs_seed.  64 bytes: see VOLEITH_RSV1_FS_SEED_BYTES in ring_sig_v1_gf8.h. */
#define VOLEITH_RSV1_BIT_FS_SEED_BYTES 64u
#define VOLEITH_RSV1_BIT_FS_SEED_FMT_VERSION 0x01u
#define VOLEITH_RSV1_BIT_DOMAIN_TAG_BYTES 16u

extern const uint8_t
    voleith_rsv1_bit_domain_tag[VOLEITH_RSV1_BIT_DOMAIN_TAG_BYTES];

/*
 * voleith_ring_sig_bit_t - on-the-wire base-GF(2) ring signature (the
 * raw proof bytes).  Distinct from the gf8 voleith_ring_sig_t so the two
 * stacks stay decoupled.
 */
typedef struct {
    uint8_t *data;
    size_t len;
} voleith_ring_sig_bit_t;

void voleith_ring_sig_bit_free(voleith_ring_sig_bit_t *sig);

/*
 * Canonical config fingerprint: domain tag + the membership canonical
 * encoding, squeezed to VOLEITH_RSV1_BIT_CONFIG_FINGERPRINT_BYTES.
 * Returns 0 on success, -1 on a NULL arg or missing vt name.
 */
int voleith_rsv1_bit_config_fingerprint(
    const voleith_rs_membership_bit_config_t *cfg,
    uint8_t out[VOLEITH_RSV1_BIT_CONFIG_FINGERPRINT_BYTES]);

/*
 * Build a balanced ring from n_members secret keys: leaf_i =
 * owf_hash(sk_i), Merkle root -> root_out, and each member's sibling
 * path -> paths_out[i] (siblings written into siblings_storage, which
 * must hold n_members * depth_m * node_bytes bytes).  Unfilled leaves up
 * to the 2^depth_m capacity are the zero sentinel node.
 *
 * Returns 0 on success, -1 on a NULL arg, an invalid cfg, n_members == 0
 * or > capacity, or an oracle failure.
 */
int voleith_rsv1_bit_ring_build(const voleith_rs_membership_bit_config_t *cfg,
                                const uint8_t *sks, size_t n_members,
                                uint8_t *root_out,
                                voleith_rs_membership_bit_path_t *paths_out,
                                uint8_t *siblings_storage);

/*
 * Compute the fs_seed: version | domain tag | config fingerprint |
 * membership_root | revocation_root (zero node when NULL) | u64_be m_len
 * | m.  Returns 0 on success, -1 on error.
 */
int
voleith_rsv1_bit_compute_fs_seed(const voleith_rs_membership_bit_config_t *cfg,
                                 const uint8_t *membership_root,
                                 const uint8_t *revocation_root_or_null,
                                 const uint8_t *m, size_t m_len,
                                 uint8_t out[VOLEITH_RSV1_BIT_FS_SEED_BYTES]);

/*
 * Sign: prove membership of sk's leaf under membership_root (and, when
 * cfg->depth_r > 0, non-membership of that leaf under revocation_root),
 * binding m into the fs_seed.  The signer's leaf index and siblings stay
 * hidden.  sig_out->data is malloc'd (free with
 * voleith_ring_sig_bit_free).  Revocation args are required iff
 * cfg->depth_r > 0 and forbidden otherwise.
 *
 * opts is the threading options (voleith_threading_opts_t, proof.h): NULL is
 * single-threaded, and the signature bytes do not depend on the worker
 * count.  seed is an optional params->lambda / 8 bytes of caller randomness,
 * passed to voleith_prove and absorbed there as rho.
 *
 * Randomness.  The library has no random source.  With seed == NULL signing
 * is deterministic in (cfg, params, sk, roots, paths, m): the same inputs
 * give the same bytes, and anyone who holds them can recompute the signature
 * and compare.  A seed makes each signature different; it must come from the
 * caller's random source and be used once.
 *
 * Returns 0 on success, -1 on error (including a witness that does not
 * walk to membership_root).
 */
int voleith_rsv1_bit_sign(voleith_ring_sig_bit_t *sig_out,
                          const voleith_rs_membership_bit_config_t *cfg,
                          const voleith_params_t *params, const uint8_t *sk,
                          const uint8_t *membership_root,
                          const voleith_rs_membership_bit_path_t *membership,
                          const uint8_t *revocation_root,
                          const voleith_rs_membership_bit_path_t *revocation,
                          const uint8_t *m, size_t m_len,
                          const voleith_threading_opts_t *opts,
                          const uint8_t *seed);

/*
 * Verify a signature against (cfg, params, roots, m).  Returns 0 if
 * valid, -1 otherwise.  revocation_root_or_null must be non-NULL iff
 * cfg->depth_r > 0.  opts is the threading options; NULL is
 * single-threaded and the verdict does not depend on it.
 */
int voleith_rsv1_bit_verify(const voleith_ring_sig_bit_t *sig,
                            const voleith_rs_membership_bit_config_t *cfg,
                            const voleith_params_t *params,
                            const uint8_t *membership_root,
                            const uint8_t *revocation_root_or_null,
                            const uint8_t *m, size_t m_len,
                            const voleith_threading_opts_t *opts);

/* ================================================================
 * Serialization envelope ("VRB1").
 * ================================================================ */

#define VOLEITH_RING_SIG_BIT_MAGIC_0 'V'
#define VOLEITH_RING_SIG_BIT_MAGIC_1 'R'
#define VOLEITH_RING_SIG_BIT_MAGIC_2 'B'
#define VOLEITH_RING_SIG_BIT_MAGIC_3 '1'
/* Version 1 is the 1.x envelope: same layout, but the signature inside does
 * not verify under 2.0.0, so unpack rejects it on this byte. */
#define VOLEITH_RING_SIG_BIT_FORMAT_VERSION 2u

#define VOLEITH_RING_SIG_BIT_HEADER_BYTES                                      \
    (4u + 1u + VOLEITH_RSV1_BIT_CONFIG_FINGERPRINT_BYTES +                     \
     VOLEITH_PARAMS_FINGERPRINT_BYTES + 4u)

size_t voleith_ring_sig_bit_packed_len(const voleith_ring_sig_bit_t *sig);

int voleith_ring_sig_bit_pack(uint8_t *out_buf, size_t out_len,
                              size_t *written_out,
                              const voleith_ring_sig_bit_t *sig,
                              const voleith_rs_membership_bit_config_t *cfg,
                              const voleith_params_t *params);

int voleith_ring_sig_bit_unpack(voleith_ring_sig_bit_t *sig_out,
                                const uint8_t *buf, size_t buf_len,
                                const voleith_rs_membership_bit_config_t *cfg,
                                const voleith_params_t *params);

#endif /* VOLEITH_RING_SIG_V1_BIT_H */
