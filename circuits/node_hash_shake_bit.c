/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * node_hash_shake_bit.c - FIPS 202 SHAKE / SHA-3 base-GF(2) node hashes.
 *
 * The SHAKE / SHA-3 entries of the base-GF(2) node-hash vt
 * (node_hash_bit_vt.h), built on the K2 Keccak sponge circuit
 * (keccak_sponge_circuit.h).  Three vts, one output length each (see
 * FAEST_V3_MIGRATION_DESIGN.md section 6):
 *
 *   shake128_256 : SHAKE128, 32-byte node, 2^128 CR.  inode preimage
 *                  L || R || dom = 65 B into the 168 B rate: one
 *                  permutation, ~100 B of slack.
 *   shake256_512 : SHAKE256, 64-byte node, 2^256 CR.  inode preimage
 *                  129 B into the 136 B rate: one permutation, 7 B of
 *                  pad headroom.  The case SHA-3 cannot match in one
 *                  permutation.
 *   sha3_256     : SHA3-256 (FIPS-exact), 32-byte node, 2^128 CR.  inode
 *                  preimage 65 B into the 136 B rate: one permutation.
 *
 * Domain separation: a single byte appended to the preimage, 0x00 for a
 * leaf and 0x01 for an inode, so a leaf hash and an inode hash over the
 * same bytes differ.  This is distinct from the FIPS 202 pad byte
 * (0x1F XOF / 0x06 SHA-3), which the sponge applies internally.
 *
 * A fourth entry, sha3_512 (64-byte node, 2^256), completes the FIPS 202
 * set.  SHA3-512's 72 B rate makes the 129 B inode preimage span two
 * permutations; its leaf (<= 70 B) is one, so it pairs well as a leaf hash
 * under a SHAKE256-512b inode (same node width) via the merkle walk's
 * leaf/inode split.
 *
 * Witness: only the committed Keccak permutation states are fresh
 * witness; the preimage bytes are caller-supplied node / leaf wires and
 * the domain suffix is a const.  See node_hash_bit_vt.h.
 *
 * Software oracle: derived from our own clean-room sponge
 * (voleith_keccak_sponge_build_witness), so it covers every FIPS 202
 * function uniformly, including SHA3-512 (which ichor does not expose).
 */

#include "node_hash_bit_vt.h"
#include "keccak_sponge_circuit.h"
#include "keccak_circuit.h"
#include "circuit_fail.h"
#include "../core/util.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Domain-separation suffix bytes (appended to the preimage). */
#define NH_BIT_DOM_LEAF 0x00u
#define NH_BIT_DOM_INODE 0x01u

/* ================================================================
 * Parameterized cores (shared by every vt via the stamping macro).
 * ================================================================ */

/*
 * Committed-state witness byte count for one node hash over a `msg_bytes`
 * preimage (already including the 1-byte domain suffix).  Excludes the
 * sponge's external message prefix (see node_hash_bit_vt.h).
 */
/*
 * A leaf length for which leaf_data_bytes + 1 and its bit count do not wrap.
 * At SIZE_MAX the buffer was allocated with malloc(0) and then written.
 */
static int
nh_bit_leaf_len_ok(size_t leaf_data_bytes)
{
    return leaf_data_bytes <= SIZE_MAX / 8u - 1u;
}

static size_t
nh_bit_state_bytes(voleith_keccak_fn_t fn, size_t msg_bytes, size_t out_bits)
{
    size_t perms = voleith_keccak_sponge_perms(fn, msg_bytes * 8u, out_bits);

    return perms * (size_t)VOLEITH_KECCAK_PERM_WITNESS_BYTES;
}

/*
 * Emit a node hash into the circuit: absorb `parts` (one array for a
 * leaf, two for an inode) followed by the domain suffix, then squeeze
 * out_bits into `out`.  On allocation failure nothing is added, `out` is
 * filled with VOLEITH_WIRE_ID_INVALID and the circuit's ok flag is cleared.
 */
static void
nh_bit_node_circuit(voleith_circuit_t *c, voleith_keccak_fn_t fn,
                    const voleith_wire_id *part0, size_t part0_bits,
                    const voleith_wire_id *part1, size_t part1_bits,
                    uint8_t dom, size_t out_bits, voleith_wire_id *out)
{
    voleith_wire_id *msg;
    size_t msg_bits = 0, off, i;
    unsigned int k;

    /* The sum is tested before it is made: a wrapped count would allocate
     * a short array and the copies below would write past it. */
    msg = NULL;
    if (part0_bits <= SIZE_MAX - 8u &&
        part1_bits <= SIZE_MAX - 8u - part0_bits) {
        msg_bits = part0_bits + part1_bits + 8u;
        msg = calloc(msg_bits, sizeof(voleith_wire_id));
    }
    if (msg == NULL) {
        for (i = 0; i < out_bits; i++)
            out[i] = VOLEITH_WIRE_ID_INVALID;
        voleith_circuit_fail(c);
        return;
    }

    off = 0;
    for (i = 0; i < part0_bits; i++)
        msg[off++] = part0[i];
    for (i = 0; i < part1_bits; i++)
        msg[off++] = part1[i];
    for (k = 0; k < 8u; k++)
        msg[off++] = voleith_circuit_add_const(c, (dom >> k) & 1u);

    voleith_keccak_sponge_circuit(c, fn, msg, msg_bits, out, out_bits);
    free(msg);
}

/*
 * Fill the committed-state witness for a node hash over the clear
 * preimage `msg` (already including the domain suffix).  Returns 0 on
 * success, -1 on allocation failure.
 */
static int
nh_bit_build_states(voleith_keccak_fn_t fn, const uint8_t *msg,
                    size_t msg_bytes, size_t out_bits, uint8_t *inv_out)
{
    uint8_t *tmp;
    size_t full;
    int rc;

    full = voleith_keccak_sponge_witness_bytes(fn, msg_bytes * 8u, out_bits);
    tmp = malloc(full);
    if (tmp == NULL)
        return -1;

    rc = voleith_keccak_sponge_build_witness(fn, msg, msg_bytes * 8u, out_bits,
                                             tmp);
    /* Drop the external message prefix; keep only the committed states. */
    if (rc == 0)
        memcpy(inv_out, tmp + msg_bytes, full - msg_bytes);

    /* tmp holds the preimage and every sponge state. */
    voleith_secure_zero(tmp, full);
    free(tmp);
    return rc;
}

/*
 * Software oracle: FIPS 202 over the clear preimage `msg` (already
 * including the domain suffix).  Derived from our own clean-room sponge
 * (voleith_keccak_sponge_build_witness), not ichor, so it covers every
 * FIPS 202 function uniformly - including SHA3-512, which ichor does not
 * expose.  Returns 0 on success, -1 on an unknown function or allocation
 * failure.
 *
 * The digest is the first squeeze block, which for out_bytes <= rate (all
 * shipped node widths: 32 / 64 B vs rates 72..168 B) is the committed
 * st24 of the LAST absorb permutation.  We run the sponge witness builder
 * and read that state out of the serialized witness: committed-state byte
 * j is output byte j (both FIPS lane order), and st24 is the 4th of the
 * four committed states of its permutation.
 */
static int
nh_bit_oracle(voleith_keccak_fn_t fn, const uint8_t *msg, size_t msg_bytes,
              uint8_t *out, size_t out_bytes)
{
    uint8_t *tmp;
    size_t perms, full, off;

    perms = voleith_keccak_sponge_perms(fn, msg_bytes * 8u, out_bytes * 8u);
    if (perms == 0u)
        return -1; /* unknown function */

    full =
        voleith_keccak_sponge_witness_bytes(fn, msg_bytes * 8u, out_bytes * 8u);
    tmp = malloc(full);
    if (tmp == NULL)
        return -1;

    if (voleith_keccak_sponge_build_witness(fn, msg, msg_bytes * 8u,
                                            out_bytes * 8u, tmp) != 0) {
        free(tmp);
        return -1; /* nothing was written */
    }
    /*
     * out_bytes <= rate, so there is no extra squeeze permutation and the
     * output lives in the last absorb permutation's st24.  Offset = message
     * prefix + (perms - 1) whole permutation blocks + the first three
     * committed states (st6/st12/st18) of the last block.
     */
    off = msg_bytes + (perms - 1u) * (size_t)VOLEITH_KECCAK_PERM_WITNESS_BYTES +
          3u * (size_t)VOLEITH_KECCAK_STATE_BYTES;
    memcpy(out, tmp + off, out_bytes);

    voleith_secure_zero(tmp, full);
    free(tmp);
    return 0;
}

/* ================================================================
 * Per-vt instantiation.
 *
 * SUFFIX  - vt name suffix (shake128_256 / shake256_512 / sha3_256)
 * FN      - voleith_keccak_fn_t
 * NODEB   - node_bytes (output width)
 * CRBITS  - collision resistance in bits
 * LEAFCAP - single-permutation leaf-preimage capacity (advisory)
 * NAME    - human-readable trace string
 * ================================================================ */

#define NH_BIT_DEFINE(SUFFIX, FN, NODEB, CRBITS, LEAFCAP, NAME)                \
    _Static_assert((NODEB) <= VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES,         \
                   #SUFFIX " node_bytes exceeds the bit-vt max");              \
                                                                               \
    static void SUFFIX##_leaf_circuit(                                         \
        voleith_circuit_t *c, const voleith_wire_id *leaf_data,                \
        size_t leaf_data_bits, voleith_wire_id *out_node)                      \
    {                                                                          \
        nh_bit_node_circuit(c, (FN), leaf_data, leaf_data_bits, NULL, 0u,      \
                            NH_BIT_DOM_LEAF, (NODEB)*8u, out_node);            \
    }                                                                          \
                                                                               \
    static void SUFFIX##_inode_circuit(                                        \
        voleith_circuit_t *c, const voleith_wire_id *left,                     \
        const voleith_wire_id *right, voleith_wire_id *out_node)               \
    {                                                                          \
        nh_bit_node_circuit(c, (FN), left, (NODEB)*8u, right, (NODEB)*8u,      \
                            NH_BIT_DOM_INODE, (NODEB)*8u, out_node);           \
    }                                                                          \
                                                                               \
    static size_t SUFFIX##_leaf_invin_bytes(size_t leaf_data_bytes)            \
    {                                                                          \
        if (!nh_bit_leaf_len_ok(leaf_data_bytes))                              \
            return 0; /* the builders refuse this length */                    \
        return nh_bit_state_bytes((FN), leaf_data_bytes + 1u, (NODEB)*8u);     \
    }                                                                          \
                                                                               \
    static size_t SUFFIX##_inode_invin_bytes(void)                             \
    {                                                                          \
        return nh_bit_state_bytes((FN), 2u * (NODEB) + 1u, (NODEB)*8u);        \
    }                                                                          \
                                                                               \
    static int SUFFIX##_leaf_build_witness(                                    \
        const uint8_t *leaf_data, size_t leaf_data_bytes, uint8_t *inv_out)    \
    {                                                                          \
        uint8_t *msg;                                                          \
        int rc;                                                                \
        if (!nh_bit_leaf_len_ok(leaf_data_bytes))                              \
            return -1;                                                         \
        msg = malloc(leaf_data_bytes + 1u);                                    \
        if (msg == NULL)                                                       \
            return -1;                                                         \
        if (leaf_data_bytes != 0u)                                             \
            memcpy(msg, leaf_data, leaf_data_bytes);                           \
        msg[leaf_data_bytes] = NH_BIT_DOM_LEAF;                                \
        rc = nh_bit_build_states((FN), msg, leaf_data_bytes + 1u, (NODEB)*8u,  \
                                 inv_out);                                     \
        voleith_secure_zero(msg, leaf_data_bytes + 1u);                        \
        free(msg);                                                             \
        return rc;                                                             \
    }                                                                          \
                                                                               \
    static int SUFFIX##_inode_build_witness(                                   \
        const uint8_t *left, const uint8_t *right, uint8_t *inv_out)           \
    {                                                                          \
        uint8_t msg[2u * (NODEB) + 1u];                                        \
        int rc;                                                                \
        memcpy(msg, left, (NODEB));                                            \
        memcpy(msg + (NODEB), right, (NODEB));                                 \
        msg[2u * (NODEB)] = NH_BIT_DOM_INODE;                                  \
        rc = nh_bit_build_states((FN), msg, 2u * (NODEB) + 1u, (NODEB)*8u,     \
                                 inv_out);                                     \
        voleith_secure_zero(msg, sizeof(msg));                                 \
        return rc;                                                             \
    }                                                                          \
                                                                               \
    static int SUFFIX##_leaf_hash(const uint8_t *leaf_data,                    \
                                  size_t leaf_data_bytes, uint8_t *out)        \
    {                                                                          \
        uint8_t *msg;                                                          \
        int rc;                                                                \
        if (!nh_bit_leaf_len_ok(leaf_data_bytes))                              \
            return -1;                                                         \
        msg = malloc(leaf_data_bytes + 1u);                                    \
        if (msg == NULL)                                                       \
            return -1;                                                         \
        if (leaf_data_bytes != 0u)                                             \
            memcpy(msg, leaf_data, leaf_data_bytes);                           \
        msg[leaf_data_bytes] = NH_BIT_DOM_LEAF;                                \
        rc = nh_bit_oracle((FN), msg, leaf_data_bytes + 1u, out, (NODEB));     \
        voleith_secure_zero(msg, leaf_data_bytes + 1u);                        \
        free(msg);                                                             \
        return rc;                                                             \
    }                                                                          \
                                                                               \
    static int SUFFIX##_inode_hash(const uint8_t *left, const uint8_t *right,  \
                                   uint8_t *out)                               \
    {                                                                          \
        uint8_t msg[2u * (NODEB) + 1u];                                        \
        int rc;                                                                \
        memcpy(msg, left, (NODEB));                                            \
        memcpy(msg + (NODEB), right, (NODEB));                                 \
        msg[2u * (NODEB)] = NH_BIT_DOM_INODE;                                  \
        rc = nh_bit_oracle((FN), msg, 2u * (NODEB) + 1u, out, (NODEB));        \
        voleith_secure_zero(msg, sizeof(msg));                                 \
        return rc;                                                             \
    }                                                                          \
                                                                               \
    const voleith_node_hash_bit_vt voleith_node_hash_bit_##SUFFIX = {          \
        .name = (NAME),                                                        \
        .node_bytes = (NODEB),                                                 \
        .cr_bits = (CRBITS),                                                   \
        .leaf_block_bytes = (LEAFCAP),                                         \
        .leaf_invin_bytes = SUFFIX##_leaf_invin_bytes,                         \
        .inode_invin_bytes = SUFFIX##_inode_invin_bytes,                       \
        .leaf_circuit = SUFFIX##_leaf_circuit,                                 \
        .inode_circuit = SUFFIX##_inode_circuit,                               \
        .leaf_build_witness = SUFFIX##_leaf_build_witness,                     \
        .inode_build_witness = SUFFIX##_inode_build_witness,                   \
        .leaf_hash = SUFFIX##_leaf_hash,                                       \
        .inode_hash = SUFFIX##_inode_hash,                                     \
    }

/*
 * Single-permutation leaf capacity = rate - 1 (domain suffix) - 1 (the
 * minimum pad10*1 byte): SHAKE128 168 -> 166, SHAKE256 136 -> 134,
 * SHA3-256 136 -> 134.  Advisory; a wider leaf absorbs over more blocks.
 */
NH_BIT_DEFINE(shake128_256, VOLEITH_KECCAK_SHAKE128, 32u, 128u, 166u,
              "shake128-256b");
NH_BIT_DEFINE(shake256_512, VOLEITH_KECCAK_SHAKE256, 64u, 256u, 134u,
              "shake256-512b");
NH_BIT_DEFINE(sha3_256, VOLEITH_KECCAK_SHA3_256, 32u, 128u, 134u, "sha3-256");

/*
 * SHA3-512: rate 72 B.  The inode preimage (2*64 + 1 = 129 B) spans two
 * permutations; a leaf of <= 70 B (leaf_data + dom + one pad byte) is one.
 * Pair as a leaf hash under a SHAKE256-512b inode (same 64-byte node) to
 * keep internal nodes single-permutation.
 */
NH_BIT_DEFINE(sha3_512, VOLEITH_KECCAK_SHA3_512, 64u, 256u, 70u, "sha3-512");
