/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * example_membership_bit_vt_fips202.c - size breakdown of a depth-10
 * base-GF(2) Merkle membership proof across the FIPS 202 (SHAKE / SHA-3)
 * node-hash choices a deployment would pick.
 *
 * This is the base-GF(2) counterpart to example_membership_vt_norm_d7_gf8.c.
 * Where that example proves a GF(2^8) AES / Grostl / Hirose tree, this one
 * proves a GF(2) SHAKE / SHA-3 tree built on the K2 Keccak sponge: the
 * all-FIPS-202 Merkle payoff.  A depth-10 membership circuit (prove "I know
 * a leaf whose authentication path hashes to the public root R") is built on
 * the node_hash_bit_vt layer, which lets the LEAF hash and the internal-NODE
 * hash be chosen independently (the same tree_hash / owf_hash split as the
 * gf8 stack).  Each configuration is proven under the v3 base prover at its
 * natural security level; run it to compare witness bytes, AND-gate count,
 * proof size, and prove / verify time (bench_util.h documents the timing).
 *
 * The configurations (leaf / inode), and why a deployment picks each:
 *
 *   lambda 128 (em_128f_v3), 32-byte nodes, 2^128 collision resistance:
 *     1. SHAKE128 / SHAKE128 - XOF both ways; the largest rate (168 B), so
 *        the inode preimage (65 B) has ~100 B of slack.  The cheapest FIPS
 *        202 tree at this level.
 *     2. SHA3-256 / SHA3-256 - FIPS-exact SHA-3 both ways; single
 *        permutation per node (65 B into the 136 B rate).
 *
 *   lambda 256 (em_256f_v3), 64-byte nodes, 2^256 collision resistance:
 *     3. SHAKE256 / SHAKE256 - XOF both ways; the 129 B inode preimage fits
 *        one permutation (136 B rate, 7 B pad headroom).
 *     4. SHA3-512 / SHAKE256 - MIX: a FIPS SHA-3 leaf under a SHAKE256 inode.
 *        SHA3-512's 72 B rate would make its *inode* (129 B) span two
 *        permutations; pairing it with a single-permutation SHAKE256 inode
 *        keeps every internal node one permutation while the leaf stays
 *        FIPS SHA-3 (the leaf, <= 70 B, is one permutation either way).
 *     5. SHA3-512 / SHA3-512 - pure FIPS SHA-3.  Shown for contrast: its
 *        two-permutation inode is what configuration 4 avoids, so the
 *        witness / AND-gate / proof-size jump from 4 to 5 is the cost of
 *        insisting on SHA-3 for the internal nodes too.
 *
 * The printed witness / gate / proof figures are the authoritative numbers;
 * the notes above are the design intuition.
 */

/* POSIX.1b for clock_gettime / CLOCK_MONOTONIC (via bench_util.h) */
#define _POSIX_C_SOURCE 199309L
#include "voleith.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_util.h"

#define DEPTH 10u
#define LEAF_BYTES                                                             \
    32u /* a 32-byte secret-key leaf; <= 70 so SHA3-512 is 1 perm */

/* Keccak trees are heavy to prove, so keep the iteration counts modest. */
#define BENCH_WARMUP 1
#define BENCH_PROVE_ITERS 3
#define BENCH_VERIFY_ITERS 10

static int
bench_report(const char *label, const voleith_params_t *params,
             voleith_circuit_t *c, const uint8_t *witness,
             const uint8_t *instance)
{
    double prove_ms[BENCH_PROVE_ITERS];
    double verify_ms[BENCH_VERIFY_ITERS];
    voleith_proof_t kept = {0};
    int verify_ok = 1;

    printf("    [%s]\n", label);
    printf("      witness bytes: %zu\n",
           (voleith_circuit_witness_count(c) + 7u) / 8u);
    printf("      AND gates:     %zu\n", voleith_circuit_and_gate_count(c));

    for (int w = 0; w < BENCH_WARMUP; w++) {
        voleith_proof_t p = {0};
        if (voleith_prove(&p, params, c, witness,
                          voleith_circuit_witness_byte_len(c), instance,
                          voleith_circuit_instance_byte_len(c), label,
                          strlen(label), NULL, NULL) != 0) {
            fprintf(stderr, "prove failed (warmup) [%s]\n", label);
            return 1;
        }
        voleith_verify(&p, params, c, instance,
                       voleith_circuit_instance_byte_len(c), label,
                       strlen(label), NULL);
        voleith_proof_free(&p);
    }
    for (int i = 0; i < BENCH_PROVE_ITERS; i++) {
        voleith_proof_t p = {0};
        uint64_t t0 = bench_now_ns();
        int rc = voleith_prove(&p, params, c, witness,
                               voleith_circuit_witness_byte_len(c), instance,
                               voleith_circuit_instance_byte_len(c), label,
                               strlen(label), NULL, NULL);
        uint64_t t1 = bench_now_ns();
        if (rc != 0) {
            fprintf(stderr, "prove failed [%s]\n", label);
            return 1;
        }
        prove_ms[i] = (double)(t1 - t0) / 1e6;
        if (i == BENCH_PROVE_ITERS - 1)
            kept = p;
        else
            voleith_proof_free(&p);
    }
    for (int i = 0; i < BENCH_VERIFY_ITERS; i++) {
        uint64_t t0 = bench_now_ns();
        int rc = voleith_verify(&kept, params, c, instance,
                                voleith_circuit_instance_byte_len(c), label,
                                strlen(label), NULL);
        uint64_t t1 = bench_now_ns();
        if (rc != 0)
            verify_ok = 0;
        verify_ms[i] = (double)(t1 - t0) / 1e6;
    }

    bench_stats_t ps = bench_compute(prove_ms, BENCH_PROVE_ITERS);
    bench_stats_t vs = bench_compute(verify_ms, BENCH_VERIFY_ITERS);
    printf("      proof size:    %zu bytes (verify %s)\n", kept.len,
           verify_ok ? "PASS" : "FAIL");
    bench_print("      prove", ps);
    bench_print("      verify", vs);
    printf("\n");

    voleith_proof_free(&kept);
    return verify_ok ? 0 : 1;
}

/*
 * Build a depth-DEPTH membership path in the clear for (inode_h, leaf_h),
 * then build + pack the circuit and bench it.  The leaf is hashed by leaf_h
 * and the internal nodes by inode_h (same node width).  Public direction =
 * the bits of `index`.
 */
static int
run_config(const char *label, const voleith_params_t *params,
           const voleith_node_hash_bit_vt *inode_h,
           const voleith_node_hash_bit_vt *leaf_h)
{
    size_t W = inode_h->node_bytes;
    size_t istate = inode_h->inode_invin_bytes();
    size_t lstate = leaf_h->leaf_invin_bytes(LEAF_BYTES);
    uint32_t index = 0x2A5u; /* 10-bit leaf index */
    uint8_t leaf_data[LEAF_BYTES];
    uint8_t cur[64], sib[64], left[64], right[64], root[64];
    uint8_t *path_nodes = calloc((size_t)DEPTH * W, 1);
    uint8_t *leaf_states = calloc(lstate ? lstate : 1u, 1);
    uint8_t *inode_states = calloc((size_t)DEPTH * istate, 1);
    uint8_t path_dirs[DEPTH];
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id *leaf_w =
        calloc((size_t)LEAF_BYTES * 8u, sizeof(voleith_wire_id));
    voleith_wire_id *node_w =
        calloc((size_t)DEPTH * W * 8u, sizeof(voleith_wire_id));
    voleith_wire_id rootw[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS];
    uint8_t *witness = NULL, *instance = NULL;
    size_t off, i, level;
    int rc = 1;

    if (!path_nodes || !leaf_states || !inode_states || !c || !leaf_w ||
        !node_w)
        goto done;

    for (i = 0; i < LEAF_BYTES; i++)
        leaf_data[i] = (uint8_t)(0x11u + i);
    for (i = 0; i < DEPTH; i++)
        path_dirs[i] = (uint8_t)((index >> i) & 1u);

    /* Clear tree: leaf then the authentication path up to the root. */
    leaf_h->leaf_hash(leaf_data, LEAF_BYTES, cur);
    leaf_h->leaf_build_witness(leaf_data, LEAF_BYTES, leaf_states);
    for (level = 0; level < DEPTH; level++) {
        for (i = 0; i < W; i++)
            sib[i] = (uint8_t)(0x5Au + level * 7u + i);
        memcpy(path_nodes + level * W, sib, W);
        if (path_dirs[level]) {
            memcpy(left, sib, W);
            memcpy(right, cur, W);
        } else {
            memcpy(left, cur, W);
            memcpy(right, sib, W);
        }
        inode_h->inode_build_witness(left, right,
                                     inode_states + level * istate);
        inode_h->inode_hash(left, right, cur);
    }
    memcpy(root, cur, W);

    /* Circuit: external leaf + sibling wires, then the walk, then bind root. */
    for (i = 0; i < (size_t)LEAF_BYTES * 8u; i++)
        leaf_w[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < (size_t)DEPTH * W * 8u; i++)
        node_w[i] = voleith_circuit_add_witness(c);
    if (voleith_merkle_bit_vt_path_circuit(c, inode_h, leaf_h, leaf_w,
                                           (size_t)LEAF_BYTES * 8u, node_w,
                                           path_dirs, DEPTH, rootw) != 0) {
        fprintf(stderr, "%s: path_circuit rejected\n", label);
        goto done;
    }
    for (i = 0; i < W * 8u; i++) {
        voleith_wire_id iv = voleith_circuit_add_instance(c);
        voleith_circuit_assert_equal(c, rootw[i], iv);
    }
    if (!voleith_circuit_ok(c))
        goto done;

    witness = calloc((voleith_circuit_witness_count(c) + 7u) / 8u, 1);
    instance = calloc(W, 1);
    if (!witness || !instance)
        goto done;
    off = 0;
    memcpy(witness + off, leaf_data, LEAF_BYTES);
    off += LEAF_BYTES;
    memcpy(witness + off, path_nodes, (size_t)DEPTH * W);
    off += (size_t)DEPTH * W;
    memcpy(witness + off, leaf_states, lstate);
    off += lstate;
    memcpy(witness + off, inode_states, (size_t)DEPTH * istate);
    memcpy(instance, root, W);

    rc = bench_report(label, params, c, witness, instance);

done:
    if (c != NULL)
        voleith_circuit_free(c);
    free(path_nodes);
    free(leaf_states);
    free(inode_states);
    free(leaf_w);
    free(node_w);
    free(witness);
    free(instance);
    return rc;
}

int
main(void)
{
    const voleith_params_t *v3_128 = &voleith_params_em_128f_v3;
    const voleith_params_t *v3_256 = &voleith_params_em_256f_v3;
    const voleith_node_hash_bit_vt *shake128 =
        &voleith_node_hash_bit_shake128_256;
    const voleith_node_hash_bit_vt *sha3_256 = &voleith_node_hash_bit_sha3_256;
    const voleith_node_hash_bit_vt *shake256 =
        &voleith_node_hash_bit_shake256_512;
    const voleith_node_hash_bit_vt *sha3_512 = &voleith_node_hash_bit_sha3_512;
    int rc = 0;

    printf("=== Merkle membership: FIPS 202 (SHAKE / SHA-3) node hashes, "
           "base-GF(2), depth %u ===\n",
           DEPTH);
    printf("Prove knowledge of a leaf whose path hashes to the public root.  "
           "Each config is benched under the v3 base prover at its security "
           "level.  Labels are leaf / inode.\n\n");

    printf("lambda 128 (em_128f_v3), 32-byte nodes, 2^128 CR:\n");
    rc |= run_config("shake128 / shake128 [128]", v3_128, shake128, shake128);
    rc |= run_config("sha3-256 / sha3-256 [128]", v3_128, sha3_256, sha3_256);

    printf("lambda 256 (em_256f_v3), 64-byte nodes, 2^256 CR:\n");
    rc |= run_config("shake256 / shake256 [256]", v3_256, shake256, shake256);
    rc |= run_config("sha3-512 / shake256 [256] (MIX: FIPS leaf, 1-perm inode)",
                     v3_256, shake256, sha3_512);
    rc |= run_config("sha3-512 / sha3-512 [256] (pure SHA-3, 2-perm inode)",
                     v3_256, sha3_512, sha3_512);

    return rc ? 1 : 0;
}
