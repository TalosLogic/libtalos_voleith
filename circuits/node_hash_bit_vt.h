/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * node_hash_bit_vt.h - base-GF(2) node-hash vtable.
 *
 * The base-GF(2) analogue of the GF(2^8) voleith_node_hash_vt
 * (node_hash_vt.h).  Where that vt is typed on voleith_gf8_circuit_t /
 * voleith_gf8_wire_id (one byte per wire) and carries the AES / Grostl / Hirose
 * node hashes, this vt is typed on voleith_circuit_t / voleith_wire_id (one bit
 * per wire) and carries the FIPS 202 SHAKE / SHA-3 node hashes built on
 * the K2 Keccak sponge circuit (keccak_sponge_circuit.h).
 *
 * Why a separate vt and not an entry alongside the gf8 ones: Keccak is a
 * bit-oriented permutation with tens of thousands of chi ANDs, and its
 * degree-16 round-match sink lives on the base GF(2) stack.  Embedding it
 * in a gf8 circuit would cost ~8x and discard that round-match, so the
 * node hash is co-located with a base-GF(2) tree.  Consequence: this vt
 * and its tree are a standalone base-GF(2) membership proof; they do NOT
 * compose into the gf8 ring signature / designated opener (whose S-box
 * primitives need gf8).  For a hash inside the gf8 ring sig, use the gf8
 * Grostl-d7 / AES-d7 node hash.  See FAEST_V3_MIGRATION_DESIGN.md
 * section 6 and ticket N2.
 *
 * Witness convention (matches the gf8 vt and the K2 sponge).  The
 * message bytes a node hash absorbs are NOT fresh witness: for an inode
 * they are the committed left/right node wires carried up from the level
 * below, and for a leaf they are the caller-supplied leaf-data wires
 * (added by the membership-proof builder, external-first).  The domain
 * suffix byte is a const.  So the only witness a node hash adds is the
 * committed Keccak permutation states (VOLEITH_KECCAK_PERM_WITNESS_BYTES per
 * permutation).  Accordingly leaf_invin_bytes / inode_invin_bytes count
 * ONLY those committed states (the sponge's external message prefix is
 * excluded), and leaf_build_witness / inode_build_witness emit ONLY those
 * state bytes.  This is the exact parallel of the gf8 vt, whose
 * *_invin_bytes count the inverse-S-box witness and not the node wires.
 */

#ifndef VOLEITH_NODE_HASH_BIT_VT_H
#define VOLEITH_NODE_HASH_BIT_VT_H

#include "../proof/circuit.h"

#include <stddef.h>
#include <stdint.h>

/*
 * Upper bound on node_bytes across every shipped bit vt, for fixed-size
 * stack wire buffers in the walk circuits.  The widest node is the
 * SHAKE256-512b node (64 bytes = 512 bits).  Bit-wire buffers are sized
 * VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES * 8.
 */
#define VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES 64u
#define VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS                                 \
    (VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES * 8u)

typedef struct {
    /* identity */
    const char *name;  /* human-readable, for tracing */
    size_t node_bytes; /* 32 or 64 */
    size_t cr_bits;    /* 128 or 256 (collision resistance) */

    /*
     * Single-permutation leaf-preimage capacity in bytes: the largest
     * leaf_data_bytes whose leaf hash (leaf_data || domain-suffix, plus
     * pad10*1) still fits one Keccak permutation at this function's rate.
     * A wider leaf is still valid (the sponge absorbs it over more
     * permutations at a per-block witness cost); this is advisory sizing,
     * not a hard cap.  0 means unknown / not reported.
     */
    size_t leaf_block_bytes;

    /*
     * Witness sizing, in committed-state bytes only (see the header
     * comment): the message prefix is excluded.  leaf_invin_bytes scales
     * with leaf_data_bytes (more absorb blocks commit more states);
     * inode_invin_bytes is constant (the inode preimage width is fixed at
     * 2 * node_bytes + 1).
     */
    size_t (*leaf_invin_bytes)(size_t leaf_data_bytes);
    size_t (*inode_invin_bytes)(void);

    /* in-circuit */
    void (*leaf_circuit)(voleith_circuit_t *c, const voleith_wire_id *leaf_data,
                         size_t leaf_data_bits,
                         voleith_wire_id *out_node); /* node_bytes * 8 wires */

    void (*inode_circuit)(
        voleith_circuit_t *c,
        const voleith_wire_id *left,  /* node_bytes * 8 wires */
        const voleith_wire_id *right, /* node_bytes * 8 wires */
        voleith_wire_id *out_node);   /* node_bytes * 8 wires */

    /*
     * Witness builders (out-of-circuit committed-state computation).
     * Emit leaf_invin_bytes() / inode_invin_bytes() bytes into inv_out.
     * Return 0 on success, -1 on internal allocation failure.
     */
    int (*leaf_build_witness)(const uint8_t *leaf_data, size_t leaf_data_bytes,
                              uint8_t *inv_out);

    int (*inode_build_witness)(const uint8_t *left,  /* node_bytes */
                               const uint8_t *right, /* node_bytes */
                               uint8_t *inv_out);

    /* software oracle (test / tree construction): node_bytes out */
    int (*leaf_hash)(const uint8_t *leaf_data, size_t leaf_data_bytes,
                     uint8_t *out);

    int (*inode_hash)(const uint8_t *left,  /* node_bytes */
                      const uint8_t *right, /* node_bytes */
                      uint8_t *out);        /* node_bytes */
} voleith_node_hash_bit_vt;

/*
 * Shipped SHAKE / SHA-3 node-hash vts (node_hash_shake_bit.c).  The full
 * FIPS 202 set, grouped by node width / collision-resistance tier (see
 * FAEST_V3_MIGRATION_DESIGN.md section 6):
 *
 *   32-byte node, 2^128:
 *     shake128_256 : SHAKE128 output 256 b.  inode preimage 65 B into the
 *                    168 B rate -> one permutation.
 *     sha3_256     : SHA3-256 (FIPS-exact).  inode 65 B into 136 B -> one
 *                    permutation.
 *   64-byte node, 2^256:
 *     shake256_512 : SHAKE256 output 512 b.  inode preimage 129 B into the
 *                    136 B rate -> one permutation (7 B pad headroom).
 *     sha3_512     : SHA3-512 (FIPS-exact).  Rate is only 72 B, so the
 *                    129 B inode preimage spans TWO permutations; a leaf
 *                    of <= 70 B is still one permutation.  Pair it as the
 *                    leaf hash under a SHAKE256-512b inode (same 64-byte
 *                    node) to keep every internal node one permutation
 *                    while the leaf stays FIPS SHA-3 (see the merkle walk's
 *                    leaf/inode hash split).
 *
 * Mixing leaf and inode hashes (merkle_bit_vt_circuit.h): the leaf hash
 * and inode hash may be different vts as long as they share node_bytes
 * (the leaf output feeds the inode input), mirroring the gf8
 * tree_hash / owf_hash split.  Valid pairings are therefore within one
 * tier: {shake128_256, sha3_256} at 32 B, {shake256_512, sha3_512} at
 * 64 B.
 */
extern const voleith_node_hash_bit_vt voleith_node_hash_bit_shake128_256;
extern const voleith_node_hash_bit_vt voleith_node_hash_bit_shake256_512;
extern const voleith_node_hash_bit_vt voleith_node_hash_bit_sha3_256;
extern const voleith_node_hash_bit_vt voleith_node_hash_bit_sha3_512;

#endif /* VOLEITH_NODE_HASH_BIT_VT_H */
