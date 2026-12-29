/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * example_indexed_merkle_gf8.c - ZK non-membership proof for indexed Merkle tree
 *                                (GF(2^8) element circuit)
 *
 * Uses the vt-driven indexed Merkle circuit
 * (voleith_merkle_vt_gf8_indexed_nonmember_circuit) with the AES-DM node
 * hash in its norm form (voleith_node_hash_aes_dm_norm), the form for the
 * v2 parameter set used here.  The tree, the witness and the circuit all
 * go through the vt's function slots, so another variable-leaf node hash
 * is a one-line change; a v3 parameter set takes the _d7 vt of the same
 * hash.
 *
 * Public (instance): target T (1 byte) || root R (16 bytes)
 * Private (witness): low_value, low_next, next_index (3 bytes) +
 *                    depth x sibling (16 bytes) +
 *                    leaf hash witness (160 bytes for the 3-byte leaf) +
 *                    depth x inode hash witness (160 bytes)
 *                    = 3 + 2*16 + 160 + 2*160 = 515 bytes
 *
 * mul gate cost: 2 comparisons x 8 bits x 3 mul/bit = 48
 * ell = 515 + 48 = 563
 *
 * Tree: depth=2, 4 sorted leaves.  Target T = 0x30.
 * Adjacent leaf: leaf[1] = (0x10, 0x50, 0x02), index=1=0b01.
 * path_dirs = [1, 0] - public uint8_t, zero mul-gate cost.
 */
#include "voleith_gf8.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define DEPTH 2
#define NODE_BYTES 16  /* AES-DM node width */
#define RECORD_BYTES 3 /* value || next_value || next_index, one byte each */

static const uint8_t FS_SEED[] = "example_indexed_merkle_gf8:T=0x30";

int
main(void)
{
    const voleith_node_hash_vt *h = &voleith_node_hash_aes_dm_norm;

    printf(
        "=== Indexed Merkle non-membership ZK proof (GF(2^8) circuit) ===\n");
    printf("Statement: 0x30 is not in {0x00, 0x10, 0x50, 0x80}\n");
    printf("Tree: 4 leaves (depth %d), node hash %s, public leaf index\n\n",
           DEPTH, h->name);

    /* ================================================================
     * Build 4-leaf depth-2 indexed Merkle tree
     * ================================================================ */
    const uint8_t leaf_records[4][RECORD_BYTES] = {{0x00, 0x10, 0x01},
                                                   {0x10, 0x50, 0x02},
                                                   {0x50, 0x80, 0x03},
                                                   {0x80, 0x00, 0x00}};

    uint8_t lh[4][NODE_BYTES];
    for (int i = 0; i < 4; i++) {
        if (h->leaf_hash(leaf_records[i], RECORD_BYTES, lh[i]) != 0) {
            fprintf(stderr, "leaf_hash failed\n");
            return 1;
        }
    }

    uint8_t L1[2][NODE_BYTES];
    for (int i = 0; i < 2; i++) {
        if (h->inode_hash(lh[2 * i], lh[2 * i + 1], L1[i]) != 0) {
            fprintf(stderr, "inode_hash failed\n");
            return 1;
        }
    }

    uint8_t root[NODE_BYTES];
    if (h->inode_hash(L1[0], L1[1], root) != 0) {
        fprintf(stderr, "inode_hash failed\n");
        return 1;
    }

    const uint8_t TARGET = 0x30;
    /* The adjacent leaf: leaf[1] = (low_value, low_next, next_index). */
    const uint8_t *adjacent = leaf_records[1];
    /* Leaf index 1 = binary 01: path_dirs[0]=1 (right), path_dirs[1]=0 (left) */
    const uint8_t path_dirs[DEPTH] = {1, 0};
    /* Siblings: lh[0] (left sibling of lh[1]), L1[1] (right sibling of L1[0]) */
    const uint8_t *siblings[DEPTH] = {lh[0], L1[1]};

    /* ================================================================
     * Build circuit
     * ================================================================ */
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    if (!c) {
        fprintf(stderr, "circuit_new failed\n");
        return 1;
    }

    /* Target T: 1 public instance wire */
    voleith_gf8_wire_id target_wire = voleith_gf8_add_instance(c);

    /* Adjacent leaf fields: 3 private witness wires */
    voleith_gf8_wire_id low_val_wire = voleith_gf8_add_witness(c);
    voleith_gf8_wire_id low_next_wire = voleith_gf8_add_witness(c);
    voleith_gf8_wire_id next_idx_wire = voleith_gf8_add_witness(c);

    /* Path node bytes: depth*16 private witness wires */
    voleith_gf8_wire_id node_wires[DEPTH * NODE_BYTES];
    for (int i = 0; i < DEPTH * NODE_BYTES; i++)
        node_wires[i] = voleith_gf8_add_witness(c);

    /* Indexed Merkle non-membership circuit
       (path_dirs are public uint8_t - zero mul-gate cost) */
    voleith_gf8_wire_id root_computed[NODE_BYTES];
    if (voleith_merkle_vt_gf8_indexed_nonmember_circuit(
            c, h, &target_wire, 1, /* target: 1 byte */
            &low_val_wire,         /* low_value */
            &low_next_wire,        /* low_next */
            &next_idx_wire, 1,     /* next_index: 1 byte */
            node_wires,            /* path nodes */
            path_dirs,             /* public direction bits */
            DEPTH, root_computed) != 0) {
        fprintf(stderr, "voleith_merkle_vt_gf8_indexed_nonmember_circuit: "
                        "leaf data exceeds stack-VLA bound\n");
        voleith_gf8_circuit_free(c);
        return 1;
    }

    /* Root: 16 public instance wires; assert equal */
    for (int i = 0; i < NODE_BYTES; i++) {
        voleith_gf8_wire_id root_inst = voleith_gf8_add_instance(c);
        voleith_gf8_assert_equal(c, root_computed[i], root_inst);
    }

    size_t ell = voleith_gf8_qs_ell(c);
    const voleith_params_t *params = &voleith_params_em_128f;
    size_t proof_bytes = voleith_gf8_proof_byte_size(params, c);

    printf("Circuit statistics:\n");
    printf("  mul gates:       %zu (2 comparisons x 8 bits x 3)\n",
           voleith_gf8_circuit_mul_count(c));
    printf("  Witness wires:   %zu\n", voleith_gf8_circuit_witness_count(c));
    printf("  Instance wires:  %zu (1 target + 16 root)\n",
           voleith_gf8_circuit_instance_count(c));
    printf("  ell:             %zu\n", ell);
    printf("  Expected proof:  %zu bytes\n\n", proof_bytes);

    /* ================================================================
     * Build witness.  Slot order: the externally-declared wires come
     * first, in declaration order, then the wires each hash call adds:
     *
     *   low_value | low_next | next_index
     *   sibling[0] = lh[0] | sibling[1] = L1[1]
     *   leaf hash witness (leaf_invin_bytes(3))
     *   inode hash witness, level 0 then level 1 (inode_invin_bytes() each)
     * ================================================================ */
    size_t leaf_invin = h->leaf_invin_bytes(RECORD_BYTES);
    size_t inode_invin = h->inode_invin_bytes();
    size_t wlen = voleith_gf8_circuit_witness_byte_len(c);
    if (wlen != RECORD_BYTES + (size_t)DEPTH * NODE_BYTES + leaf_invin +
                    (size_t)DEPTH * inode_invin) {
        fprintf(stderr, "unexpected witness length %zu\n", wlen);
        voleith_gf8_circuit_free(c);
        return 1;
    }
    uint8_t *witness = calloc(wlen, 1);
    if (!witness) {
        voleith_gf8_circuit_free(c);
        return 1;
    }
    size_t off = 0;

    /* Adjacent leaf fields */
    memcpy(witness + off, adjacent, RECORD_BYTES);
    off += RECORD_BYTES;

    /* Path siblings (node_wires declared before the circuit call) */
    for (int lvl = 0; lvl < DEPTH; lvl++) {
        memcpy(witness + off, siblings[lvl], NODE_BYTES);
        off += NODE_BYTES;
    }

    /* Leaf hash witness */
    int bad = h->leaf_build_witness(adjacent, RECORD_BYTES, witness + off);
    off += leaf_invin;

    /* Inode hash witness for each level, walking up from the leaf hash */
    uint8_t current[NODE_BYTES];
    memcpy(current, lh[1], NODE_BYTES); /* start at leaf[1] hash */

    for (int lvl = 0; lvl < DEPTH; lvl++) {
        const uint8_t *left = path_dirs[lvl] ? siblings[lvl] : current;
        const uint8_t *right = path_dirs[lvl] ? current : siblings[lvl];
        uint8_t next[NODE_BYTES];

        bad |= h->inode_build_witness(left, right, witness + off);
        off += inode_invin;
        bad |= h->inode_hash(left, right, next);
        memcpy(current, next, NODE_BYTES);
    }

    if (bad != 0 || memcmp(current, root, NODE_BYTES) != 0) {
        fprintf(stderr, "witness build: root mismatch\n");
        free(witness);
        voleith_gf8_circuit_free(c);
        return 1;
    }

    /* Instance: target (1 byte) || root (16 bytes) */
    uint8_t instance[1 + NODE_BYTES];
    instance[0] = TARGET;
    memcpy(instance + 1, root, NODE_BYTES);

    /* ================================================================
     * Prove
     * ================================================================ */
    voleith_proof_t proof = {0};
    int rc = voleith_gf8_prove(&proof, params, c, witness, wlen, instance,
                               voleith_gf8_circuit_instance_byte_len(c),
                               FS_SEED, sizeof(FS_SEED) - 1, NULL, NULL);
    if (rc != 0) {
        fprintf(stderr, "voleith_gf8_prove failed\n");
        free(witness);
        voleith_gf8_circuit_free(c);
        return 1;
    }
    printf("Proof generated: %zu bytes\n", proof.len);

    /* ================================================================
     * Verify
     * ================================================================ */
    rc = voleith_gf8_verify(&proof, params, c, instance,
                            voleith_gf8_circuit_instance_byte_len(c), FS_SEED,
                            sizeof(FS_SEED) - 1, NULL);
    printf("Verification: %s\n", (rc == 0) ? "PASS" : "FAIL");

    voleith_proof_free(&proof);
    free(witness);
    voleith_gf8_circuit_free(c);
    return (rc == 0) ? 0 : 1;
}
