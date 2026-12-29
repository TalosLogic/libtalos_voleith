/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * node_hash_vt.h - voleith_node_hash_vt: hash-agnostic node-hash
 * interface for GF(2^8) Merkle / IMT circuits.
 *
 * The vt is consumed during circuit *construction*.  Indirect calls
 * happen at build time only; the prover/verifier hot paths see just
 * the resulting gate stream and pay no run-time vt indirection cost.
 * See docs/HASH_AGNOSTIC_MERKLE_DESIGN.md for the framework and the
 * roadmap to extend it to AES-DM, AES-CMAC, and Grøstl vts.
 *
 * Vt instances exposed via this header (each in a norm and a d7 form,
 * suffix _norm / _d7; see the declarations below):
 *   voleith_node_hash_hirose_*            - variable-leaf Hirose-AES-256 (32B, 2^128 CR)
 *   voleith_node_hash_hirose_fixed32_*    - fixed-32B-leaf Hirose-AES-256 (32B, 2^128 CR)
 *   voleith_node_hash_hirose_fixed96_*    - fixed-96B-leaf Hirose-AES-256 (32B, 2^128 CR)
 *   voleith_node_hash_aes_dm_*            - AES-128 Davies-Meyer          (16B, 2^64  CR)
 *   voleith_node_hash_grostl256_fixed_*   - Grøstl-256, one-block leaf    (32B, 2^128 CR)
 *   voleith_node_hash_grostl512_fixed_*   - Grøstl-512, one-block leaf    (64B, 2^256 CR)
 *   voleith_node_hash_grostl256_fixed128_* - Grøstl-256, two-block leaf   (32B, 2^128 CR)
 *   voleith_node_hash_grostl512_fixed256_* - Grøstl-512, two-block leaf   (64B, 2^256 CR)
 *
 * The 1.x vts with the same names and no suffix, and the four
 * Merkle-Damgård Grøstl vts, were removed in 2.0.0.
 */

#ifndef VOLEITH_NODE_HASH_VT_H
#define VOLEITH_NODE_HASH_VT_H

#include "../proof/gf8_circuit.h"
#include <stdint.h>
#include <stddef.h>

/*
 * Maximum node_bytes the generic vt-driven Merkle / IMT circuit bodies
 * can carry.  The bodies size VOLEITH_MERKLE_VT_MAX_NODE_BYTES-byte stack
 * arrays per level for `current`, `next`, and (secret-dir) `left` /
 * `right`; a vt with node_bytes > this would overflow the stack.
 *
 * Every vt declared below is checked at compile time via
 * _Static_assert in its definition .c file, and the merkle_vt entry
 * points re-check at runtime to defend against third-party vts.
 *
 * The current ceiling (64) accommodates Grøstl-512 nodes (the widest
 * in-tree vt).  Raise in lockstep with the stack-array sizes if a
 * wider hash family is added.
 */
#define VOLEITH_MERKLE_VT_MAX_NODE_BYTES 64u

typedef struct {
    /* identity */
    const char *name;  /* human-readable, for tracing */
    size_t node_bytes; /* 16, 27, 32, 59, or 64 */
    size_t cr_bits;    /* 64, 108, 128, 236, or 256 */

    /*
     * Fixed-leaf input width.  0 means the vt is variable-leaf (any
     * leaf_data_bytes >= 0 is valid).  Non-zero is the canonical V1 leaf
     * width (leaf = OWF(sk) with sk exactly this wide), enforced by
     * voleith_rs_membership_validate.
     *
     * Note: a fixed-input vt's leaf_circuit / leaf_hash accept any
     * leaf_data_bytes in [0, leaf_block_bytes] (a shorter preimage is
     * zero-padded into the single compression), which is what lets V3
     * pack sk || attributes into the leaf.  fixed_leaf_bytes remains the
     * V1 exact-width value; the composable upper bound is leaf_block_bytes
     * (see below and voleith_rs_config_validate).
     *
     * A preimage WIDER than leaf_block_bytes is rejected, not truncated:
     * leaf_hash and leaf_build_witness return -1, so a caller that would
     * overflow the single compression (e.g. an indexed-Merkle record
     * value || next_value || next_index = 2*node_bytes + index_bytes that
     * exceeds the block) fails loudly instead of silently dropping the
     * high bytes.  leaf_circuit returns void, so it reports the same
     * condition through the circuit: it clears the ok flag
     * (voleith_gf8_circuit_ok() returns 0, and prove and verify refuse the
     * circuit).  It still emits a compression over the first
     * leaf_block_bytes wires so that out_node holds valid wire ids.  The
     * config validators (voleith_rs_membership_validate*,
     * voleith_rs_config_validate) reject such a record before a circuit is
     * built.  A wide record needs a vt whose leaf_block_bytes covers it, or
     * a variable-leaf vt (leaf_block_bytes == 0).  A variable-leaf vt
     * refuses a length whose iteration count would wrap (Hirose: above
     * SIZE_MAX - 16), in the same way: leaf_invin_bytes returns 0,
     * leaf_hash and leaf_build_witness return -1, leaf_circuit clears the
     * ok flag.
     *
     * Non-zero in every fixed-input vt: 32 in the Hirose fixed32 and
     * fixed96 vts, node_bytes in the Grostl fixed vts.  The variable-leaf
     * vts get 0 via C99 designated initializers (unmentioned fields = 0).
     */
    size_t fixed_leaf_bytes;

    /*
     * Single-fixed-compression leaf-preimage capacity, in bytes.  This
     * is the message-input size of the leaf's hash structure, NOT the
     * node-output size (node_bytes):
     *
     *   grostl-256-fixed : 64  (the 2*node_bytes Grostl permutation block)
     *   grostl-512-fixed : 128
     *   hirose-fixed32   : 32  (two 16-byte iterations, no padding block)
     *
     * 0 means the vt is variable-leaf: it pads / iterates to absorb any
     * leaf_data_bytes with no single-compression cap (at a per-block
     * cost), so there is no fixed capacity to report.
     *
     * Distinct from fixed_leaf_bytes: that field is the exact width the
     * current leaf circuit consumes (used by the V1 membership validator,
     * which builds leaf = OWF(sk) and requires sk to match it exactly).
     * leaf_block_bytes is the *ceiling* the composable config validator
     * checks the full OWF preimage (sk + attribute bytes) against, since
     * a fixed-input OWF can carry attributes up to the block boundary in
     * the same single compression (the leaf circuit zero-pads any
     * shortfall; the exact preimage length is fixed by the attribute
     * schema and bound into the fingerprint).  See
     * voleith_rs_config_validate.
     */
    size_t leaf_block_bytes;

    /* witness sizing */
    size_t (*leaf_invin_bytes)(size_t leaf_data_bytes);
    size_t (*inode_invin_bytes)(void);

    /* in-circuit */
    void (*leaf_circuit)(voleith_gf8_circuit_t *c,
                         const voleith_gf8_wire_id *leaf_data,
                         size_t leaf_data_bytes,
                         voleith_gf8_wire_id *out_node); /* node_bytes wires */

    void (*inode_circuit)(
        voleith_gf8_circuit_t *c,
        const voleith_gf8_wire_id *left,  /* node_bytes wires */
        const voleith_gf8_wire_id *right, /* node_bytes wires */
        voleith_gf8_wire_id *out_node);   /* node_bytes wires */

    /*
     * Witness builders (out-of-circuit inv_in computation) and software
     * helpers (test oracle / tree construction).  Return 0 on success,
     * -1 on internal allocation failure.  Some vts (variable-length
     * AES-CMAC leaf) need a transient heap buffer sized by leaf_data_bytes;
     * fixed-size vts always succeed but share the int signature for
     * uniformity.
     */
    int (*leaf_build_witness)(const uint8_t *leaf_data, size_t leaf_data_bytes,
                              uint8_t *inv_out); /* leaf_invin_bytes() */

    int (*inode_build_witness)(const uint8_t *left,  /* node_bytes */
                               const uint8_t *right, /* node_bytes */
                               uint8_t *inv_out);    /* inode_invin_bytes() */

    int (*leaf_hash)(const uint8_t *leaf_data, size_t leaf_data_bytes,
                     uint8_t *out); /* node_bytes */

    int (*inode_hash)(const uint8_t *left,  /* node_bytes */
                      const uint8_t *right, /* node_bytes */
                      uint8_t *out);        /* node_bytes */
} voleith_node_hash_vt;

/*
 * Node-hash vts.
 *
 * Every hash below exists in two S-box forms.  Both forms give
 * byte-identical node output (same construction, same constants, same
 * collision resistance), so a tree built with one form has the same root
 * as a tree built with the other.  They differ in witness layout and
 * gate stream, and so in proof bytes; the vt name also differs, and the
 * ring-signature config fingerprints absorb it.
 *
 *   norm - FAEST paired-round S-box: each round pair commits packed
 *          4-bit subfield norms.  For the v2 parameter sets; a v3 set
 *          rejects a norm circuit.
 *   d7   - FAEST v3 degree-7 S-box.  For the v3 parameter sets; a v2
 *          set rejects a d7 circuit (it is above the v2 baseline degree).
 *
 * Any of them is a drop-in for the merkle_vt / indexed_merkle_vt
 * circuits.
 */

/*
 * Hirose-AES-256 vts.  node_bytes = 32, cr_bits = 128, 14 AES-256
 * rounds.  Within a form the three share inode_circuit /
 * inode_build_witness / inode_hash and differ in the leaf:
 *
 *   hirose           variable leaf: 10* padding, n iterations.
 *   hirose_fixed32   fixed 32-byte leaf: 2 iterations, no padding block.
 *   hirose_fixed96   fixed leaf, 96-byte leaf-preimage capacity, 6
 *                    iterations.  Min-cost 128-bit-CR leaf hash for the
 *                    65-96 byte range (Q11): a composable leaf preimage
 *                    (V6 epoch_root || V5 id || V3 attrs || salt) that
 *                    overflows the 64B single-compression fixed vts.
 *
 * Domain separation between the three is realized via distinct c_leaf
 * constants.  The AES-256 key schedule keeps the 8-bit S-box in both
 * forms; only the two inner AES-256 encryptions per iteration change.
 * inv_in per iteration: 388 bytes (norm), 276 bytes (d7).
 *
 * See docs/HIROSE_MERKLE_DESIGN.md for the construction, section 5 of
 * docs/HASH_AGNOSTIC_MERKLE_DESIGN.md for the fixed-width vt rationale,
 * and circuits/node_hash_hirose_norm_gf8.h /
 * circuits/node_hash_hirose_d7_gf8.h.
 */
extern const voleith_node_hash_vt voleith_node_hash_hirose_norm;
extern const voleith_node_hash_vt voleith_node_hash_hirose_fixed32_norm;
extern const voleith_node_hash_vt voleith_node_hash_hirose_fixed96_norm;
extern const voleith_node_hash_vt voleith_node_hash_hirose_d7;
extern const voleith_node_hash_vt voleith_node_hash_hirose_fixed32_d7;
extern const voleith_node_hash_vt voleith_node_hash_hirose_fixed96_d7;

/*
 * AES-family vt.  node_bytes = 16, cr_bits = 64.
 *
 *   aes_dm:
 *     leaf  - Merkle-Damgaard chain over AES-128 with CMAC-style 10*
 *             padding; IV = MERKLE_LEAF_DOMAIN.
 *     inode - H(L,R) = AES_L(R XOR C_inode) XOR (R XOR C_inode).
 *
 * Leaf and inode are domain-separated (distinct IV vs distinct XOR
 * constant, with an MD-vs-EMD shape).  The key schedule keeps the 8-bit
 * S-box in both forms.  inv_in per AES-128 call: 160 bytes (norm), 120
 * bytes (d7).
 *
 * The fixed-key AES-128-CMAC node hash of 1.x (aes_cmac128) is removed
 * in 2.0.0: with a public key CMAC is neither collision resistant nor
 * one-way, so it is not a tree hash (CHANGELOG 2.0.0, Security).
 *
 * See circuits/node_hash_aes_norm_gf8.h and
 * circuits/node_hash_aes_d7_gf8.h.
 */
extern const voleith_node_hash_vt voleith_node_hash_aes_dm_norm;
extern const voleith_node_hash_vt voleith_node_hash_aes_dm_d7;

/*
 * Fixed-input Grøstl vts.  Leaf vs inode are domain-separated by
 * distinct chaining values IV_leaf / IV_inode (NOT a 1-byte in-message
 * prefix); there is no Merkle-Damgård padding.
 *
 * One-block leaf: H = Omega(f(IV, block)) over exactly one block, the
 * leaf payload zero-padded to the block.
 *
 *   grostl256_fixed    : 32B node, 2^128 CR, 1920 inode S-boxes (1 compression)
 *   grostl512_fixed    : 64B node, 2^256 CR, 5376 inode S-boxes (1 compression)
 *
 * Two-block leaf: H_leaf = Omega(f(f(IV_2blk, x0), x1)) over the leaf
 * preimage zero-padded to two full blocks (4*node_bytes); the inode
 * (L || R = one block) reuses the one-block inode.  Min-cost leaf hashes
 * for the wider composable preimages (Q11).  Block-count domain
 * separation is carried by a distinct 2-block leaf IV.
 *
 *   grostl256_fixed128 : 32B node, 2^128 CR, 128B leaf capacity, 3200 leaf S-boxes
 *   grostl512_fixed256 : 64B node, 2^256 CR, 256B leaf capacity, 8960 leaf S-boxes
 *
 * Grøstl has no key schedule.  In the norm form each permutation
 * round-pair commits packed 4-bit subfield norms; in the d7 form each
 * round-pair commits only the odd-round reset state s_tilde and proves
 * both S-box layers with the FAEST v3 degree-7 evaluation, and the d7
 * witness is 2/3 of the norm one.
 *
 * See circuits/node_hash_grostl_norm_gf8.h,
 * circuits/node_hash_grostl_d7_gf8.h and docs/DESIGN.md.
 */
extern const voleith_node_hash_vt voleith_node_hash_grostl256_fixed_norm;
extern const voleith_node_hash_vt voleith_node_hash_grostl512_fixed_norm;
extern const voleith_node_hash_vt voleith_node_hash_grostl256_fixed128_norm;
extern const voleith_node_hash_vt voleith_node_hash_grostl512_fixed256_norm;
extern const voleith_node_hash_vt voleith_node_hash_grostl256_fixed_d7;
extern const voleith_node_hash_vt voleith_node_hash_grostl512_fixed_d7;
extern const voleith_node_hash_vt voleith_node_hash_grostl256_fixed128_d7;
extern const voleith_node_hash_vt voleith_node_hash_grostl512_fixed256_d7;

#endif /* VOLEITH_NODE_HASH_VT_H */
