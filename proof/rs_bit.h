/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_bit.h - composable base-GF(2) (FIPS 202) ring-signature superset
 * (data layer).  The SHAKE / SHA-3 analogue of rs_gf8.h, restricted to
 * the modules that compose on the base-GF(2) stack:
 *
 *   V1  membership (+ revocation)        -- always on (baseline)
 *   V2  linkable nullifier (+ spent-set) -- scope_bytes > 0
 *   V3  attribute predicates             -- attr_schema != NULL
 *   V4  claimable commitment             -- enable_commitment
 *   V5  designated opener (SHAKE-XOF)    -- enable_opener (rs_opener_shake.h)
 *   V6  forward-secure epoch             -- depth_e > 0 (rs_epoch_bit.h)
 *
 * V5 on the base-GF(2) stack is the SHAKE / SHA-3 analogue of the gf8 Argus
 * opener: the QC-MDPC syndrome s = M*e^T (pure GF(2) bit logic, no S-box) plus
 * a SHAKE-XOF one-time-pad DEM of the member identity (rs_opener_shake.h,
 * rs_opener_dem_shake_bit.h), in place of gf8's AES-DM/Grostl KDF + AES-CTR.
 * The opener parameter sets are reused verbatim from the gf8 Argus module
 * (voleith_rs_opener_argus_set_t); only the KDF/DEM primitive differs.  As on
 * gf8, the encrypted id is a leaf-preimage field (shared with the V4 commitment
 * id), so the ciphertext binds to the ring member.  This layer is otherwise
 * standalone and does not touch the gf8 ring-sig family.
 *
 * All node hashes are voleith_node_hash_bit_vt (SHAKE / SHA-3 on the K2
 * sponge), so the proof opens at QuickSilver degree 16 (the Keccak round
 * match).  With an opener the degree is max(16, idx_bits + 1), from the
 * ordering constraints on the support: 16 for 128_2, 17 for 128_5, 18 for
 * 256_2 and 256_5.  Use a FAEST v3 parameter set.
 *
 * WITNESS ENCODING: the base prover witness is a bit-packed byte vector.
 * Every layout field is byte-aligned; the secret direction bit groups
 * (membership / revocation / spent-set) are padded to a byte boundary so
 * the committed-state regions that follow stay byte-aligned (see
 * rs_membership_bit.h).
 */

#ifndef VOLEITH_RS_BIT_H
#define VOLEITH_RS_BIT_H

#include "params_fingerprint.h"
#include "proof.h"
#include "rs_membership_bit.h"
#include "rs_opener_argus_gf8.h" /* V5 opener param sets (reused on base) */

#include <stddef.h>
#include <stdint.h>

/* ================================================================
 * Attribute schema (V3).
 * ================================================================ */

typedef enum {
    VOLEITH_RS_BIT_ATTR_PRED_NONE = 0,  /* hidden, unconstrained */
    VOLEITH_RS_BIT_ATTR_PRED_EQ = 1,    /* attr == target (target public) */
    VOLEITH_RS_BIT_ATTR_PRED_RANGE = 2, /* low <= attr <= high (public) */
} voleith_rs_bit_attr_pred_kind_t;

typedef struct {
    size_t width_bytes; /* field width (>= 1) */
    voleith_rs_bit_attr_pred_kind_t pred;
} voleith_rs_bit_attr_field_t;

typedef struct {
    size_t n_fields;
    const voleith_rs_bit_attr_field_t *fields;
} voleith_rs_bit_attr_schema_t;

/* Cap on the total attribute payload width (leaf-preimage extension). */
#define VOLEITH_RS_BIT_ATTR_TOTAL_MAX_BYTES 256u

/*
 * Widest scope, commitment id and commitment randomness (each).  The
 * builders work on eight bit wires per byte; without a ceiling a width near
 * 2^61 wrapped that product.  membership.sk_bytes has its own ceiling,
 * VOLEITH_RS_MEMBERSHIP_BIT_SK_MAX_BYTES.
 */
#define VOLEITH_RS_BIT_FIELD_MAX_BYTES 256u

/* ================================================================
 * Config.
 * ================================================================ */

typedef struct {
    /* Baseline (V1): tree_hash, owf_hash, sk_bytes, depth_m, depth_r. */
    voleith_rs_membership_bit_config_t membership;

    /* V3: attribute predicates (NULL disables; leaf = owf(sk || attrs)). */
    const voleith_rs_bit_attr_schema_t *attr_schema;

    /* V2: linkable nullifier (scope_bytes == 0 disables).
     * T = leaf_hash(0x02 || sk || scope). */
    size_t scope_bytes;
    size_t depth_s; /* in-circuit spent-set IMT depth on T (0 = none) */

    /* V4: claimable commitment (enable_commitment == 0 disables).
     * C = leaf_hash(0x01 || id || rand). */
    int enable_commitment;
    size_t commit_id_bytes;
    size_t commit_rand_bytes;

    /*
     * V6: forward-secure epoch (depth_e == 0 disables).  The ring leaf
     * becomes owf(epoch_root || attrs || salt) instead of owf(sk || attrs);
     * the per-epoch secret sk_t, proven to sit at leaf `epoch` of the
     * identity's epoch tree (root epoch_root), keys the nullifier in place
     * of the static sk.  The epoch key schedule (GGM tree, keygen, path,
     * serialize/load) lives out of circuit in rs_epoch_bit.{c,h}.
     *
     * Requires membership.sk_bytes == 0 (there is no static sk under V6).
     * epoch_sk_bytes is the GGM seed / sk_t width (16 or 32); epoch_hash is
     * the epoch tree node hash (NULL = membership.tree_hash); it must share
     * node_bytes with tree_hash (its root heads the ring leaf preimage) and
     * its cr_bits must not be below tree_hash's.
     * leaf_salt_bytes extends the ring-leaf preimage with a secret salt
     * (0 = none).
     */
    size_t depth_e;
    size_t epoch_sk_bytes;
    const voleith_node_hash_bit_vt *epoch_hash;
    size_t leaf_salt_bytes;

    /*
     * V5: SHAKE-XOF designated opener (enable_opener == 0 disables).  The
     * Argus QC-MDPC opener on the FIPS-202 stack: the syndrome s = M*e^T and a
     * SHAKE-XOF one-time-pad of the member identity.  opener_set selects the
     * (lambda, n0) set; n0, block_bytes, idx_bits, t, the id width (= key_bytes
     * = lambda/8) and the ds_iv all derive from
     * voleith_rs_opener_argus_params(opener_set).  opener_pk is the public
     * matrix M, (n0-1) circulant blocks of block_bytes; opener_pk_bytes must
     * equal that length.  When the opener is on a key_bytes id field joins the
     * leaf preimage (leaf = owf(head || attrs || id || salt)) and is shared
     * with the V4 commitment id, so commit_id_bytes must equal key_bytes.
     * SHAKE128 for lambda=128, SHAKE256 otherwise.
     */
    int enable_opener;
    voleith_rs_opener_argus_set_t opener_set;
    const uint8_t *opener_pk;
    size_t opener_pk_bytes;
} voleith_rs_bit_config_t;

/* Maximum V6 epoch-tree depth (log2 of max epochs per identity); matches
 * the gf8 core's VOLEITH_RS_EPOCH_MAX_DEPTH.  Keygen is O(2^depth_e), so
 * keep the deployed depth modest. */
#define VOLEITH_RS_BIT_EPOCH_MAX_DEPTH 24u

/* Widest epoch seed (epoch_sk_bytes) and leaf salt the V6 schedule carries. */
#define VOLEITH_RS_BIT_EPOCH_SEED_MAX_BYTES 32u
#define VOLEITH_RS_BIT_EPOCH_SALT_MAX_BYTES 64u

/* ================================================================
 * Module bitmap.
 * ================================================================ */

#define VOLEITH_RS_BIT_MODULE_REVOCATION 0x01u
#define VOLEITH_RS_BIT_MODULE_NULLIFIER 0x02u
#define VOLEITH_RS_BIT_MODULE_PREDICATE 0x04u
#define VOLEITH_RS_BIT_MODULE_COMMITMENT 0x08u
#define VOLEITH_RS_BIT_MODULE_SPENT_SET 0x10u
#define VOLEITH_RS_BIT_MODULE_EPOCH 0x20u
#define VOLEITH_RS_BIT_MODULE_OPENER 0x40u

uint8_t voleith_rs_bit_module_bitmap(const voleith_rs_bit_config_t *cfg);

/* Nullifier / commitment leaf-preimage domain-separation prefix bytes. */
#define VOLEITH_RS_BIT_COMMIT_DOMAIN 0x01u
#define VOLEITH_RS_BIT_NULLIFIER_DOMAIN 0x02u

/* ================================================================
 * Validation + fingerprint.
 * ================================================================ */

int voleith_rs_bit_config_validate(const voleith_rs_bit_config_t *cfg);

#define VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES 16u
#define VOLEITH_RS_BIT_CONFIG_FINGERPRINT_DOMAIN_TAG "VOLEitH-RSc-bit\x00"

int voleith_rs_bit_config_fingerprint(
    const voleith_rs_bit_config_t *cfg,
    uint8_t out[VOLEITH_RS_BIT_CONFIG_FINGERPRINT_BYTES]);

/* ================================================================
 * Public inputs, signer path, witness / instance layout.
 * ================================================================ */

/*
 * Public per-signature inputs.  Pointers for disabled modules are
 * ignored.  All node-width buffers are cfg->membership.tree_hash
 * node_bytes wide; the nullifier T is also node_bytes wide.
 */
typedef struct {
    const uint8_t *membership_root; /* always */
    const uint8_t *revocation_root; /* depth_r > 0 */
    const uint8_t *commitment;      /* V4: C */
    const uint8_t *scope;           /* V2: scope_bytes */
    const uint8_t *nullifier;       /* V2: T (node_bytes) */
    const uint8_t *bounds;          /* V3: predicate bounds, schema order */
    const uint8_t *spent_root;      /* V2 spent-set: depth_s > 0 */
    uint64_t epoch;                 /* V6: the public epoch index t */

    /* V5 opener (enable_opener): the public syndrome s (block_bytes = ceil(p/8))
     * and the ciphertext tag_ct (key_bytes).  The low p bits of s are the
     * syndrome; the bits above p in its last byte are padding and must be
     * zero: voleith_rs_bit_sign and voleith_rs_bit_verify return -1 for an s
     * with one set, and the opener refuses it. */
    const uint8_t *opener_s;      /* block_bytes */
    const uint8_t *opener_tag_ct; /* key_bytes */
} voleith_rs_bit_public_t;

/*
 * Signer path bundle.  Embeds the V1 membership/revocation path; adds the
 * V2 scope (needed to recompute the nullifier committed states) and the
 * V2 spent-set adjacent IMT record for T.
 */
typedef struct {
    voleith_rs_membership_bit_path_t membership;

    const uint8_t *scope; /* V2: scope_bytes */

    size_t spent_adj_leaf_index;
    const uint8_t *spent_siblings;   /* depth_s * node_bytes */
    const uint8_t *spent_low_value;  /* node_bytes (T value width) */
    const uint8_t *spent_low_next;   /* node_bytes */
    const uint8_t *spent_next_index; /* VOLEITH_RSV1_BIT_REV_INDEX_BYTES */

    /* V6 epoch role (cfg->depth_e > 0).  epoch mirrors pub->epoch. */
    uint64_t epoch;
    const uint8_t *epoch_sk;       /* sk_t, epoch_sk_bytes */
    const uint8_t *epoch_siblings; /* depth_e * node_bytes, leaf level first
                                    * (witness; no key, identifies the
                                    * signer: rs_epoch_gf8.h) */
    const uint8_t *epoch_salt;     /* leaf_salt_bytes (NULL iff 0) */

    /* V5 opener (enable_opener): the SECRET support of the QC-MDPC error e, as
     * t ascending distinct global indices in [0, n).  The packer bit-packs them
     * (MSB-first per index into the support witness) and derives the DEM sponge
     * states.  s / tag_ct are public (voleith_rs_bit_public_t); the id is the
     * `id` sign/pack parameter (shared with V4). */
    const uint32_t *opener_support; /* t indices (enable_opener) */
} voleith_rs_bit_path_t;

typedef struct {
    voleith_rs_membership_bit_layout_t membership;

    /* V3 */
    size_t attr_off;
    size_t attr_bytes;
    size_t inst_bounds_off;
    size_t inst_bounds_bytes;

    /* V4 */
    size_t commit_id_off;
    size_t commit_id_bytes;
    size_t commit_rand_off;
    size_t commit_rand_bytes;
    size_t commit_invin_off;
    size_t commit_invin_bytes;
    size_t inst_commit_off;
    size_t inst_commit_bytes;

    /* V2 nullifier */
    size_t nullifier_invin_off;
    size_t nullifier_invin_bytes;
    size_t inst_scope_off;
    size_t inst_scope_bytes;
    size_t inst_t_off;
    size_t inst_t_bytes; /* = node_bytes */

    /* V2 spent-set IMT on T */
    size_t spent_low_value_off;
    size_t spent_low_value_bytes;
    size_t spent_low_next_off;
    size_t spent_low_next_bytes;
    size_t spent_next_index_off;
    size_t spent_next_index_bytes;
    size_t spent_siblings_off;
    size_t spent_siblings_bytes;
    size_t spent_dirs_off;
    size_t spent_dirs_bits;
    size_t spent_dirs_bytes;
    size_t spent_leaf_invin_off;
    size_t spent_leaf_invin_bytes;
    size_t spent_path_invin_off;
    size_t spent_path_invin_per_level;
    size_t spent_path_invin_bytes;
    size_t inst_spent_root_off;
    size_t inst_spent_root_bytes;
    size_t depth_s;

    /* V6 epoch */
    size_t epoch_sk_off; /* sk_t witness */
    size_t epoch_sk_bytes;
    size_t epoch_siblings_off; /* depth_e * node_bytes witness */
    size_t epoch_siblings_bytes;
    size_t epoch_salt_off; /* leaf-salt witness */
    size_t epoch_salt_bytes;
    size_t epoch_leaf_invin_off; /* leaf_hash(sk_t) committed states */
    size_t epoch_leaf_invin_bytes;
    size_t epoch_path_invin_off; /* epoch walk inode states */
    size_t epoch_path_invin_per_level;
    size_t epoch_path_invin_bytes;
    size_t inst_epoch_dirs_off; /* depth_e instance bits (bits of t) */
    size_t inst_epoch_dirs_bits;
    size_t inst_epoch_dirs_bytes;
    size_t depth_e;

    /* V5 opener */
    size_t opener_support_off; /* t*idx_bits support bits, byte-padded */
    size_t opener_support_bits;
    size_t opener_support_bytes;
    size_t
        opener_id_off; /* key_bytes id witness; == commit_id_off with V4 on */
    size_t opener_id_bytes;
    size_t opener_dem_invin_off; /* DEM sponge committed states */
    size_t opener_dem_invin_bytes;
    size_t inst_opener_s_off; /* p syndrome bits, byte-padded */
    size_t inst_opener_s_bits;
    size_t inst_opener_s_bytes;
    size_t inst_opener_ct_off; /* key_bytes ciphertext bits */
    size_t inst_opener_ct_bytes;
    int opener_enabled;

    size_t witness_bytes;
    size_t instance_bytes;
} voleith_rs_bit_layout_t;

/*
 * Assemble the witness bit vector.  attrs is the V3 attribute payload
 * (attr_total bytes in schema order, NULL when no schema); id / rand are
 * the V4 commitment opening (NULL when commitment off).
 */
int voleith_rs_bit_pack_witness(const voleith_rs_bit_config_t *cfg,
                                const voleith_rs_bit_layout_t *layout,
                                const uint8_t *sk, const uint8_t *attrs,
                                const voleith_rs_bit_path_t *path,
                                const uint8_t *id, const uint8_t *rand,
                                uint8_t *witness_out);

/* Fill the instance bit vector from the public inputs. */
int voleith_rs_bit_pack_instance(const voleith_rs_bit_config_t *cfg,
                                 const voleith_rs_bit_layout_t *layout,
                                 const voleith_rs_bit_public_t *pub,
                                 uint8_t *instance_out);

/* ================================================================
 * Ring building + nullifier / claim helpers.
 * ================================================================ */

/*
 * Build a balanced ring: leaf_i = owf_hash(sk_i || attrs_i), root ->
 * root_out, paths -> paths_out (siblings into siblings_storage, sized
 * n_members * depth_m * node_bytes).  attrs_or_null is n_members *
 * attr_total bytes (NULL when no schema).
 */
int voleith_rs_bit_ring_build(const voleith_rs_bit_config_t *cfg,
                              const uint8_t *sks, const uint8_t *attrs_or_null,
                              size_t n_members, uint8_t *root_out,
                              voleith_rs_bit_path_t *paths_out,
                              uint8_t *siblings_storage);

/*
 * V6 ring build: leaf_i = owf_hash(epoch_root_i || attrs_i || salt_i).
 * epoch_roots is n_members * node_bytes (one per identity, from
 * voleith_rs_epoch_bit_keygen); attrs_or_null is n_members * attr_total
 * (NULL when no schema); salts_or_null is n_members * leaf_salt_bytes
 * (NULL iff leaf_salt_bytes == 0).  Requires cfg->depth_e > 0.
 */
int voleith_rs_bit_ring_build_epoch(const voleith_rs_bit_config_t *cfg,
                                    const uint8_t *epoch_roots,
                                    const uint8_t *attrs_or_null,
                                    const uint8_t *salts_or_null,
                                    size_t n_members, uint8_t *root_out,
                                    voleith_rs_bit_path_t *paths_out,
                                    uint8_t *siblings_storage);

/*
 * V5 opener ring build: leaf_i = owf_hash(sk_i || attrs_i || id_i), the id a
 * key_bytes handle.  ids is n_members * commit_id_bytes.  Requires
 * cfg->enable_opener and cfg->depth_e == 0 (opener + epoch co-composition is a
 * follow-on).  Other arguments match voleith_rs_bit_ring_build.
 */
int voleith_rs_bit_ring_build_opener(const voleith_rs_bit_config_t *cfg,
                                     const uint8_t *sks,
                                     const uint8_t *attrs_or_null,
                                     const uint8_t *ids, size_t n_members,
                                     uint8_t *root_out,
                                     voleith_rs_bit_path_t *paths_out,
                                     uint8_t *siblings_storage);

/* Recompute the nullifier T = leaf_hash(0x02 || key || scope), where key is
 * the static sk (V6 off) or the epoch secret sk_t (V6 on).  Returns 0, or
 * -1 for a NULL argument, a configuration voleith_rs_bit_config_validate
 * refuses, or one without the nullifier module (scope_bytes 0). */
int voleith_rs_bit_nullifier(const voleith_rs_bit_config_t *cfg,
                             const uint8_t *sk, const uint8_t *scope,
                             uint8_t *t_out);

/* Recompute the claimable commitment C = leaf_hash(0x01 || id || rand).
 * Returns 0, or -1 for a NULL argument, a configuration
 * voleith_rs_bit_config_validate refuses, or one without the commitment
 * module (enable_commitment 0). */
int voleith_rs_bit_commitment(const voleith_rs_bit_config_t *cfg,
                              const uint8_t *id, const uint8_t *rand,
                              uint8_t *c_out);

/* ================================================================
 * fs_seed, sign, verify.
 * ================================================================ */

/* 64 bytes: see VOLEITH_RS_FS_SEED_BYTES in rs_gf8.h. */
#define VOLEITH_RS_BIT_FS_SEED_BYTES 64u
#define VOLEITH_RS_BIT_FS_SEED_FMT_VERSION 0x01u
#define VOLEITH_RS_BIT_DOMAIN_TAG_BYTES 16u

extern const uint8_t voleith_rs_bit_domain_tag[VOLEITH_RS_BIT_DOMAIN_TAG_BYTES];

int voleith_rs_bit_compute_fs_seed(const voleith_rs_bit_config_t *cfg,
                                   const voleith_rs_bit_public_t *pub,
                                   const uint8_t *m, size_t m_len,
                                   uint8_t out[VOLEITH_RS_BIT_FS_SEED_BYTES]);

typedef struct {
    uint8_t *data;
    size_t len;
} voleith_rs_bit_sig_t;

void voleith_rs_bit_sig_free(voleith_rs_bit_sig_t *sig);

/*
 * voleith_rs_bit_sign - produce a bit-level composable ring signature.
 *
 *   opts - threading options (voleith_threading_opts_t, proof.h).  NULL is
 *          single-threaded; &(voleith_threading_opts_t){ .nthreads = 0 } uses
 *          every physical core.  The pool threads the VOLE commit and the
 *          QuickSilver prove; the signature bytes do not depend on the
 *          worker count.
 *   seed - optional params->lambda / 8 bytes of caller randomness, passed to
 *          voleith_prove and absorbed there as rho.
 *
 * Randomness.  The library has no random source.  With seed == NULL signing
 * is deterministic in (cfg, params, sk, attrs, path, id, rand, pub, m): the
 * same inputs give the same bytes, and anyone who holds them can recompute
 * the signature and compare.  A seed makes each signature different; it must
 * come from the caller's random source and be used once.  `rand` (the V4
 * commitment blinding) and the opener error in `path` are separate
 * caller-supplied inputs.
 */
int voleith_rs_bit_sign(voleith_rs_bit_sig_t *sig_out,
                        const voleith_rs_bit_config_t *cfg,
                        const voleith_params_t *params, const uint8_t *sk,
                        const uint8_t *attrs, const voleith_rs_bit_path_t *path,
                        const uint8_t *id, const uint8_t *rand,
                        const voleith_rs_bit_public_t *pub, const uint8_t *m,
                        size_t m_len, const voleith_threading_opts_t *opts,
                        const uint8_t *seed);

/*
 * voleith_rs_bit_verify - verify a bit-level composable ring signature.
 *
 * opts is the threading options: NULL is single-threaded, otherwise the BAVC
 * reconstruct and the QuickSilver verify run across the worker pool.  The
 * verdict does not depend on the worker count.  Returns 0 if the signature
 * verifies, -1 otherwise.
 */
int voleith_rs_bit_verify(const voleith_rs_bit_sig_t *sig,
                          const voleith_rs_bit_config_t *cfg,
                          const voleith_params_t *params,
                          const voleith_rs_bit_public_t *pub, const uint8_t *m,
                          size_t m_len, const voleith_threading_opts_t *opts);

#endif /* VOLEITH_RS_BIT_H */
