/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_membership_bit.h - base-GF(2) ring-signature membership core
 * (data layer), the SHAKE / SHA-3 (FIPS 202) analogue of
 * rs_membership_gf8.h.
 *
 * The GF(2^8) ring-signature core is typed on voleith_gf8_circuit_t with
 * AES / Grostl / Hirose node hashes; this one is typed on the base-GF(2)
 * voleith_circuit_t with SHAKE / SHA-3 node hashes on the K2 Keccak
 * sponge (voleith_node_hash_bit_vt).  The two stacks do NOT compose (the
 * field hinge of ticket N2), so the FIPS-202 ring signature needs its
 * own membership layer rather than reusing rs_membership_gf8.
 *
 * This header holds only the membership cfg, layout, path struct,
 * validator, canonical-encoding absorber, and witness packer.  The
 * circuit builder (voleith_rs_membership_bit_build_circuit) lives in
 * circuits/rs_membership_bit_circuit.h; the signature wrappers
 * (voleith_rsv1_bit_*, voleith_ring_sig_bit_*) live in
 * proof/ring_sig_v1_bit.h.
 *
 * WITNESS ENCODING NOTE (the base-GF(2) difference from the gf8 core):
 * the base prover witness is a bit-packed byte vector (one bit per
 * wire, LSB-first per byte), not one byte per wire.  Every field in the
 * layout below is byte-aligned so the packer can memcpy it; the only
 * sub-byte field is the secret leaf-direction bit group, which the
 * builder pads to a byte boundary (so the committed-state regions that
 * follow stay byte-aligned) and the packer writes bit by bit.
 */

#ifndef VOLEITH_RS_MEMBERSHIP_BIT_H
#define VOLEITH_RS_MEMBERSHIP_BIT_H

#include "../circuits/node_hash_bit_vt.h"
#include "../core/hash.h" /* voleith_hash_ctx_t for the canonical absorber */

#include <stddef.h>
#include <stdint.h>

/*
 * Membership / revocation Merkle depth ceiling.  Matches the gf8 core's
 * VOLEITH_RS_MEMBERSHIP_MAX_DEPTH; a ring of depth d holds up to 2^d
 * members.
 */
#define VOLEITH_RS_MEMBERSHIP_BIT_MAX_DEPTH 64u

/*
 * Widest secret key.  The builders work on sk_bytes * 8 bit wires; without
 * a ceiling a width near 2^61 wrapped that product and a circuit for another
 * width was built.
 */
#define VOLEITH_RS_MEMBERSHIP_BIT_SK_MAX_BYTES 256u

/*
 * Byte width of the IMT next_index field used by the revocation branch,
 * matching the gf8 core's VOLEITH_RSV1_REV_INDEX_BYTES (8).
 */
#define VOLEITH_RSV1_BIT_REV_INDEX_BYTES 8u

/*
 * voleith_rs_membership_bit_config_t - parameters that fix a FIPS-202
 * ring's membership identity.  The bit-vt analogue of
 * voleith_rs_membership_config_t.
 *
 *   tree_hash  - node hash (bit vt) for the Merkle path.
 *   owf_hash   - OWF for sk -> leaf node.  NULL = same vt as tree_hash.
 *                When non-NULL, must have the same node_bytes as
 *                tree_hash and cr_bits >= tree_hash's cr_bits.
 *   sk_bytes   - sk byte length (>= 1; SHAKE / SHA-3 take any length).
 *   depth_m    - membership tree depth (1 .. MAX_DEPTH).
 *   depth_r    - revocation tree depth (0 disables; else <= MAX_DEPTH).
 */
typedef struct {
    const voleith_node_hash_bit_vt *tree_hash;
    const voleith_node_hash_bit_vt *owf_hash;
    size_t sk_bytes;
    size_t depth_m;
    size_t depth_r;
} voleith_rs_membership_bit_config_t;

/*
 * voleith_rs_membership_bit_validate - reject malformed configs.
 *
 * Checks: cfg / tree_hash non-NULL; 1 <= depth_m <= MAX_DEPTH;
 * depth_r <= MAX_DEPTH; 1 <= sk_bytes <= SK_MAX_BYTES; and when
 * owf_hash != NULL,
 * owf_hash->node_bytes == tree_hash->node_bytes and
 * owf_hash->cr_bits >= tree_hash->cr_bits.
 *
 * Returns 0 if every check passes, -1 otherwise.  Does not allocate.
 */
int voleith_rs_membership_bit_validate(
    const voleith_rs_membership_bit_config_t *cfg);

/*
 * voleith_rs_membership_bit_absorb_canonical - absorb the membership cfg
 * into a SHAKE context in canonical order (no init, no squeeze):
 *
 *   u32_le owf_name_len | owf_name_bytes
 *   u32_le tree_name_len | tree_name_bytes
 *   u64_le sk_bytes | u64_le depth_m | u64_le depth_r
 *
 * Uses vt->name (not pointer identity) so the encoding is portable, and
 * length-prefixes each name so the encoding is injective.  cfg->tree_hash,
 * the effective owf vt, and both names must be non-NULL (validate first).
 */
void voleith_rs_membership_bit_absorb_canonical(
    voleith_hash_ctx_t *ctx, const voleith_rs_membership_bit_config_t *cfg);

/*
 * voleith_rs_membership_bit_layout_t - witness / instance byte-layout
 * descriptor.  Populated by voleith_rs_membership_bit_build_circuit and
 * consumed by voleith_rs_membership_bit_pack_witness.
 *
 * Witness byte regions, in wire-declaration order:
 *   sk | siblings | dirs(+pad) | [rev externals + rev_dirs(+pad)]
 *      | owf inv_in | per-level inode inv_in
 *      | [rev leaf inv_in | per-level rev inode inv_in]
 * Instance: membership_root [iff depth_r > 0: rev_root]
 *
 * dirs_off / rev_dirs_off are byte offsets of a byte-aligned bit group;
 * dirs_bits / rev_dirs_bits hold the number of meaningful direction bits
 * (= depth_m / depth_r), the rest of the group is zero padding.
 */
typedef struct {
    /* ----- witness layout (byte offsets into the packed bit vector) --- */
    size_t sk_off;
    size_t sk_bytes;

    size_t siblings_off;
    size_t siblings_bytes; /* = depth_m * node_bytes */

    size_t dirs_off;   /* byte offset of the dir bit group */
    size_t dirs_bits;  /* = depth_m meaningful bits, LSB of each byte up */
    size_t dirs_bytes; /* = ceil(depth_m / 8), byte-aligned group size */

    size_t owf_invin_off;
    size_t owf_invin_bytes;

    size_t path_invin_off;
    size_t path_invin_per_level; /* = tree_hash->inode_invin_bytes() */
    size_t path_invin_bytes;     /* = depth_m * path_invin_per_level */

    /* ----- revocation witness slots (cfg->depth_r > 0) ------------- */
    size_t rev_low_value_off;
    size_t rev_low_value_bytes; /* = node_bytes */
    size_t rev_low_next_off;
    size_t rev_low_next_bytes; /* = node_bytes */
    size_t rev_next_index_off;
    size_t rev_next_index_bytes; /* = VOLEITH_RSV1_BIT_REV_INDEX_BYTES */

    size_t rev_siblings_off;
    size_t rev_siblings_bytes; /* = depth_r * node_bytes */

    size_t rev_dirs_off;
    size_t rev_dirs_bits;  /* = depth_r */
    size_t rev_dirs_bytes; /* = ceil(depth_r / 8) */

    size_t rev_leaf_invin_off;
    size_t rev_leaf_invin_bytes; /* = tree_hash->leaf_invin_bytes(
                                  *     2 * node_bytes + rev_index_bytes) */

    size_t rev_path_invin_off;
    size_t rev_path_invin_per_level; /* = tree_hash->inode_invin_bytes() */
    size_t rev_path_invin_bytes;     /* = depth_r * rev_path_invin_per_level */

    size_t witness_bytes; /* total witness byte count (ceil(bits / 8)) */

    /* ----- instance layout ----------------------------------------- */
    size_t inst_root_off;
    size_t inst_root_bytes; /* = node_bytes */

    size_t inst_rev_root_off;   /* valid iff depth_r > 0 */
    size_t inst_rev_root_bytes; /* = node_bytes when depth_r > 0; else 0 */

    size_t instance_bytes; /* total instance byte count */

    /* ----- sizing meta --------------------------------------------- */
    size_t depth_m;
    size_t depth_r;
    size_t node_bytes;      /* = tree_hash->node_bytes */
    size_t rev_index_bytes; /* = REV_INDEX_BYTES iff depth_r > 0 */
} voleith_rs_membership_bit_layout_t;

/*
 * voleith_rs_membership_bit_path_t - signer-side path bundle.  Mirrors
 * voleith_rs_membership_path_t; see rs_membership_gf8.h for the two-role
 * (membership / revocation) rationale.
 */
typedef struct {
    /* Membership role. */
    size_t leaf_index;
    const uint8_t *siblings;

    /* Revocation role (cfg->depth_r > 0). */
    size_t rev_adj_leaf_index;
    const uint8_t *rev_siblings;
    const uint8_t *rev_low_value;
    const uint8_t *rev_low_next;
    const uint8_t *rev_next_index;
} voleith_rs_membership_bit_path_t;

/*
 * voleith_rs_membership_bit_pack_witness - assemble the membership (and,
 * iff cfg->depth_r > 0, revocation) witness bit vector.  Writes
 * layout->witness_bytes bytes into witness_out in the wire-declaration
 * order documented above.  Direction bits are written LSB-first within
 * their byte-aligned group; every other field is a byte-aligned memcpy.
 *
 * Returns 0 on success, -1 on a NULL required arg, a leaf / adj index
 * out of range, a missing revocation bundle when depth_r > 0, a cfg that
 * fails validate, or a vt builder failure.  On failure witness_out is
 * left in an unspecified state.
 */
int voleith_rs_membership_bit_pack_witness(
    const voleith_rs_membership_bit_config_t *cfg,
    const voleith_rs_membership_bit_layout_t *layout, const uint8_t *sk,
    const voleith_rs_membership_bit_path_t *membership,
    const voleith_rs_membership_bit_path_t *revocation, uint8_t *witness_out);

#endif /* VOLEITH_RS_MEMBERSHIP_BIT_H */
