/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * node_hash_aes_gf8_internal.h - shared AES-family node-hash skeletons.
 *
 * The AES-DM node-hash construction is the same for the norm and the d7
 * data path EXCEPT at three points: the inner AES block circuit, the inner
 * AES witness builder, and the per-call inv_in size.  This header holds
 * every function body once, threading an `int norm` argument through those
 * three points.  The argument is a data-path selector (kept named `norm`
 * so the many *_norm_* primitive names in this file stay untouched; the
 * value is a variant index, not a boolean):
 *
 *   norm = 1 -> voleith_aes128_norm_gf8_circuit / voleith_aes128_norm_gf8_build_witness;
 *              per-call inv_in = 160 bytes
 *              (VOLEITH_AES128_NORM_GF8_WITNESS_BYTES - 16: 40 key-schedule
 *              S-boxes, one inverse byte each, plus 120 data-path bytes).
 *   norm = 2 -> voleith_aes128_d7_gf8_circuit / voleith_aes128_d7_gf8_build_witness;
 *              per-call inv_in = 120 bytes
 *              (VOLEITH_AES128_D7_GF8_WITNESS_BYTES - 16; degree-7 MitM data
 *              path, same key schedule).  The round-pair MitM is internal
 *              to the single AES call, so the chaining composes exactly as
 *              for norm.
 *
 * The 1.x value 0 (one inverse byte per data-path S-box, 200 bytes per
 * call) was removed in 2.0.0.
 *
 * The emitted node output is byte-for-byte identical for both values of
 * norm (same cipher), so the software helpers nh_aes_*_hash carry no norm
 * argument and are shared verbatim.
 *
 * node_hash_aes_norm_gf8.c drives these with norm = 1 (the norm vts);
 * node_hash_aes_d7_gf8.c drives them with norm = 2 (the degree-7 vts).
 *
 * NOTE ON KEYING (do not confuse with Davies-Meyer): "AES-DM" is a
 * historical label.  The single-block-length compression here is
 * MATYAS-MEYER-OSEAS, not Davies-Meyer.  Each iteration keys the AES block
 * cipher with the CHAINING VALUE and feeds forward the MESSAGE block:
 *
 *     H_i = E_{H_{i-1}}(m_i) XOR m_i          (MMO: chaining value = key)
 *
 * The inode form H(L,R) = AES_L(R XOR C) XOR (R XOR C) is the same MMO
 * keying with L as the key.  Standard Davies-Meyer keys with the MESSAGE
 * instead (H_i = E_{m_i}(H_{i-1}) XOR H_{i-1}); that is what ichor_aesdm_*
 * and the V5 opener KDF use, so those must NOT reuse this gadget's
 * compression.
 */

#ifndef VOLEITH_NODE_HASH_AES_GF8_INTERNAL_H
#define VOLEITH_NODE_HASH_AES_GF8_INTERNAL_H

#include "node_hash_vt.h"
#include "aes_norm_gf8_circuit.h"
#include "aes_d7_gf8_circuit.h"
#include "../core/aes.h"
#include "../core/util.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ================================================================
 * Domain constants.  PERMANENT: they fix the node bytes of every
 * AES-DM tree, 1.x trees included.
 * ================================================================ */

static const uint8_t NH_AES_MERKLE_LEAF_DOMAIN[16] = {
    0x56, 0x4f, 0x4c, 0x45, 0x69, 0x74, 0x48, 0x2d, /* "VOLEitH-" */
    0x4c, 0x65, 0x61, 0x66, 0x00, 0x00, 0x00, 0x00  /* "Leaf\0\0\0\0" */
};

static const uint8_t NH_AES_MERKLE_INODE_DOMAIN[16] = {
    0x56, 0x4f, 0x4c, 0x45, 0x69, 0x74, 0x48, 0x2d, /* "VOLEitH-" */
    0x4e, 0x6f, 0x64, 0x65, 0x00, 0x00, 0x00, 0x00  /* "Node\0\0\0\0" */
};

/*
 * Per-AES-call inv_in byte count: norm commits
 * VOLEITH_AES128_NORM_GF8_WITNESS_BYTES - 16 = 160, d7 commits
 * VOLEITH_AES128_D7_GF8_WITNESS_BYTES - 16 = 120 (the 16 key bytes are
 * not part of the per-call inv_in).
 */
static inline size_t
nh_aes_inv_per_call(int norm)
{
    switch (norm) {
    case 2:
        return (size_t)(VOLEITH_AES128_D7_GF8_WITNESS_BYTES - 16u); /* 120 */
    default:
        return (size_t)(VOLEITH_AES128_NORM_GF8_WITNESS_BYTES - 16u); /* 160 */
    }
}

/* ================================================================
 * Shared helpers
 * ================================================================ */

static inline void
nh_aes_add_const_block_gf8(voleith_gf8_circuit_t *c, const uint8_t bytes[16],
                           voleith_gf8_wire_id out[16])
{
    for (int k = 0; k < 16; k++)
        out[k] = voleith_gf8_add_const(c, bytes[k]);
}

static inline void
nh_aes_xor_block_gf8(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id a[16],
                     const voleith_gf8_wire_id b[16],
                     voleith_gf8_wire_id out[16])
{
    for (int k = 0; k < 16; k++)
        out[k] = voleith_gf8_add_xor(c, a[k], b[k]);
}

/* Software AES-128(key, pt) -> out.  Output-only; norm-independent. */
static inline void
nh_aes_sw_aes128(const uint8_t key[16], const uint8_t pt[16], uint8_t out[16])
{
    voleith_aes_ctx_t ctx;
    voleith_aes_key_expand(&ctx, key, 128);
    voleith_aes_encrypt(&ctx, out, pt);
    voleith_aes_ctx_clear(&ctx);
}

/*
 * One AES-128 block in-circuit, dispatching on norm.  key, in and out
 * are 16-wire blocks.
 */
static inline void
nh_aes_block_circuit(voleith_gf8_circuit_t *c,
                     const voleith_gf8_wire_id key[16],
                     const voleith_gf8_wire_id in[16],
                     voleith_gf8_wire_id out[16], int norm)
{
    switch (norm) {
    case 2:
        voleith_aes128_d7_gf8_circuit(c, key, in, out);
        break;
    default:
        voleith_aes128_norm_gf8_circuit(c, key, in, out);
        break;
    }
}

/*
 * One AES-128 block witness, dispatching on norm.  Writes the per-call
 * inv_in (nh_aes_inv_per_call(norm) bytes) to inv_out; ct_out, if
 * non-NULL, receives the 16-byte ciphertext.  The scratch buffer has
 * the norm builder's output size (176), which covers d7 (136).
 */
static inline void
nh_aes_block_witness(const uint8_t key[16], const uint8_t in[16],
                     uint8_t *inv_out, uint8_t ct_out[16], int norm)
{
    uint8_t w[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES];

    switch (norm) {
    case 2:
        voleith_aes128_d7_gf8_build_witness(key, in, w, ct_out);
        break;
    default:
        voleith_aes128_norm_gf8_build_witness(key, in, w, ct_out);
        break;
    }
    memcpy(inv_out, w + 16, nh_aes_inv_per_call(norm));
    voleith_secure_zero(w, sizeof(w));
}

/* ================================================================
 * AES-DM (Matyas-Meyer-Oseas; see the keying note in the file comment)
 * ================================================================ */

static inline size_t
nh_aes_dm_n_aes(size_t n)
{
    size_t full = n / 16;
    int needs_pad = (n == 0) || (n % 16 != 0);
    return needs_pad ? full + 1 : full;
}

static inline size_t
nh_aes_dm_leaf_invin_bytes(size_t leaf_data_bytes, int norm)
{
    return nh_aes_dm_n_aes(leaf_data_bytes) * nh_aes_inv_per_call(norm);
}

static inline size_t
nh_aes_dm_inode_invin_bytes(int norm)
{
    return nh_aes_inv_per_call(norm); /* one AES-128 call */
}

static inline void
nh_aes_dm_leaf_circuit(voleith_gf8_circuit_t *c,
                       const voleith_gf8_wire_id *leaf_data,
                       size_t leaf_data_bytes, voleith_gf8_wire_id *out_node,
                       int norm)
{
    size_t full_blocks = leaf_data_bytes / 16;
    size_t last_bytes = leaf_data_bytes % 16;
    int needs_padding = (leaf_data_bytes == 0) || (last_bytes != 0);

    voleith_gf8_wire_id state[16];
    nh_aes_add_const_block_gf8(c, NH_AES_MERKLE_LEAF_DOMAIN, state);

    size_t n_inner =
        needs_padding ? full_blocks : (full_blocks > 0 ? full_blocks - 1 : 0);
    for (size_t blk = 0; blk < n_inner; blk++) {
        const voleith_gf8_wire_id *block = leaf_data + blk * 16;
        voleith_gf8_wire_id aes_out[16];
        nh_aes_block_circuit(c, state, block, aes_out, norm);
        nh_aes_xor_block_gf8(c, aes_out, block, state);
    }

    if (!needs_padding) {
        const voleith_gf8_wire_id *block = leaf_data + (full_blocks - 1) * 16;
        voleith_gf8_wire_id aes_out[16];
        nh_aes_block_circuit(c, state, block, aes_out, norm);
        nh_aes_xor_block_gf8(c, aes_out, block, out_node);
    } else {
        voleith_gf8_wire_id padded[16];
        for (size_t b = 0; b < last_bytes; b++)
            padded[b] = leaf_data[full_blocks * 16 + b];
        padded[last_bytes] = voleith_gf8_add_const(c, 0x80);
        for (size_t b = last_bytes + 1; b < 16; b++)
            padded[b] = voleith_gf8_add_const(c, 0x00);

        voleith_gf8_wire_id aes_out[16];
        nh_aes_block_circuit(c, state, padded, aes_out, norm);
        nh_aes_xor_block_gf8(c, aes_out, padded, out_node);
    }
}

static inline void
nh_aes_dm_inode_circuit(voleith_gf8_circuit_t *c,
                        const voleith_gf8_wire_id *left,
                        const voleith_gf8_wire_id *right,
                        voleith_gf8_wire_id *out_node, int norm)
{
    voleith_gf8_wire_id c_inode[16];
    nh_aes_add_const_block_gf8(c, NH_AES_MERKLE_INODE_DOMAIN, c_inode);

    voleith_gf8_wire_id P[16];
    nh_aes_xor_block_gf8(c, right, c_inode, P);

    voleith_gf8_wire_id cipher[16];
    nh_aes_block_circuit(c, left, P, cipher, norm);

    nh_aes_xor_block_gf8(c, cipher, P, out_node);
}

static inline int
nh_aes_dm_leaf_hash(const uint8_t *leaf_data, size_t leaf_data_bytes,
                    uint8_t *out)
{
    size_t full_blocks = leaf_data_bytes / 16;
    size_t last_bytes = leaf_data_bytes % 16;
    int needs_padding = (leaf_data_bytes == 0) || (last_bytes != 0);

    uint8_t state[16];
    memcpy(state, NH_AES_MERKLE_LEAF_DOMAIN, 16);

    size_t n_inner =
        needs_padding ? full_blocks : (full_blocks > 0 ? full_blocks - 1 : 0);
    for (size_t blk = 0; blk < n_inner; blk++) {
        uint8_t aes_out[16];
        nh_aes_sw_aes128(state, leaf_data + blk * 16, aes_out);
        for (int i = 0; i < 16; i++)
            state[i] = aes_out[i] ^ leaf_data[blk * 16 + i];
        voleith_secure_zero(aes_out, sizeof(aes_out));
    }

    if (!needs_padding) {
        const uint8_t *block = leaf_data + (full_blocks - 1) * 16;
        uint8_t aes_out[16];
        nh_aes_sw_aes128(state, block, aes_out);
        for (int i = 0; i < 16; i++)
            out[i] = aes_out[i] ^ block[i];
        voleith_secure_zero(aes_out, sizeof(aes_out));
    } else {
        uint8_t padded[16];
        memset(padded, 0, 16);
        for (size_t b = 0; b < last_bytes; b++)
            padded[b] = leaf_data[full_blocks * 16 + b];
        padded[last_bytes] = 0x80;

        uint8_t aes_out[16];
        nh_aes_sw_aes128(state, padded, aes_out);
        for (int i = 0; i < 16; i++)
            out[i] = aes_out[i] ^ padded[i];

        voleith_secure_zero(aes_out, sizeof(aes_out));
        voleith_secure_zero(padded, sizeof(padded));
    }

    voleith_secure_zero(state, sizeof(state));
    return 0;
}

static inline int
nh_aes_dm_inode_hash(const uint8_t *left, const uint8_t *right, uint8_t *out)
{
    uint8_t P[16];
    for (int i = 0; i < 16; i++)
        P[i] = right[i] ^ NH_AES_MERKLE_INODE_DOMAIN[i];

    uint8_t cipher[16];
    nh_aes_sw_aes128(left, P, cipher);

    for (int i = 0; i < 16; i++)
        out[i] = cipher[i] ^ P[i];

    voleith_secure_zero(P, sizeof(P));
    voleith_secure_zero(cipher, sizeof(cipher));
    return 0;
}

/*
 * DM leaf witness builder.  Mirrors the in-circuit chain: for each AES
 * call, produce the per-call inv_in via nh_aes_block_witness and update
 * the chaining state for the next iteration.
 */
static inline int
nh_aes_dm_leaf_build_witness(const uint8_t *leaf_data, size_t leaf_data_bytes,
                             uint8_t *inv_out, int norm)
{
    size_t full_blocks = leaf_data_bytes / 16;
    size_t last_bytes = leaf_data_bytes % 16;
    int needs_padding = (leaf_data_bytes == 0) || (last_bytes != 0);

    uint8_t state[16];
    memcpy(state, NH_AES_MERKLE_LEAF_DOMAIN, 16);

    size_t n_inner =
        needs_padding ? full_blocks : (full_blocks > 0 ? full_blocks - 1 : 0);

    size_t inv_per_call = nh_aes_inv_per_call(norm);
    uint8_t aes_ct[16];
    size_t pos = 0;

    for (size_t blk = 0; blk < n_inner; blk++) {
        nh_aes_block_witness(state, leaf_data + blk * 16, inv_out + pos, aes_ct,
                             norm);
        pos += inv_per_call;
        for (int i = 0; i < 16; i++)
            state[i] = aes_ct[i] ^ leaf_data[blk * 16 + i];
    }

    if (!needs_padding) {
        const uint8_t *block = leaf_data + (full_blocks - 1) * 16;
        nh_aes_block_witness(state, block, inv_out + pos, aes_ct, norm);
    } else {
        uint8_t padded[16];
        memset(padded, 0, 16);
        for (size_t b = 0; b < last_bytes; b++)
            padded[b] = leaf_data[full_blocks * 16 + b];
        padded[last_bytes] = 0x80;

        nh_aes_block_witness(state, padded, inv_out + pos, aes_ct, norm);

        voleith_secure_zero(padded, sizeof(padded));
    }

    voleith_secure_zero(state, sizeof(state));
    voleith_secure_zero(aes_ct, sizeof(aes_ct));
    return 0;
}

static inline int
nh_aes_dm_inode_build_witness(const uint8_t *left, const uint8_t *right,
                              uint8_t *inv_out, int norm)
{
    uint8_t P[16];
    for (int i = 0; i < 16; i++)
        P[i] = right[i] ^ NH_AES_MERKLE_INODE_DOMAIN[i];

    nh_aes_block_witness(left, P, inv_out, NULL, norm);

    voleith_secure_zero(P, sizeof(P));
    return 0;
}

#endif /* VOLEITH_NODE_HASH_AES_GF8_INTERNAL_H */
