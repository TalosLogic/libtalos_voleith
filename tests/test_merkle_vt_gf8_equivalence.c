/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_merkle_vt_gf8_equivalence.c - equivalence of the Merkle path entry
 * points that take a leaf node.
 *
 * voleith_merkle_vt_gf8_path_from_leaf_node_secret_dir and
 * voleith_merkle_vt_gf8_path_from_leaf_node_public_dir start the walk at a
 * leaf node the caller computed.  For each node hash below, this file
 * builds the same path two ways and compares them (the comment on each
 * test says how).
 *
 * The half of this file that compared the vt-driven path circuit with the
 * 1.x fixed-hash circuits (merkle_gf8_*, merkle_grostl_gf8_*) went with
 * those circuits in 2.0.0.
 */

#include "merkle_vt_gf8_circuit.h"
#include "node_hash_vt.h"
#include "../proof/gf8_circuit.h"
#include "../proof/gf8_circuit_fingerprint.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* Wraps a (possibly fallible) call so the function is ALWAYS evaluated,
 * even when NDEBUG elides assert().  `assert(fn(...) == 0)` would drop
 * the call entirely under -DNDEBUG (Release builds). */
#define MUST_OK(expr)                                                          \
    do {                                                                       \
        int _rc_ = (expr);                                                     \
        (void)_rc_;                                                            \
        assert(_rc_ == 0);                                                     \
    } while (0)

#define DEPTH 3
#define N_LEAVES (1u << DEPTH)
#define LEAF_DATA_BYTES 16u

static int total_tests = 0;
static int total_pass = 0;

static void
check(const char *what, int cond)
{
    total_tests++;
    if (cond) {
        total_pass++;
    } else {
        printf("    FAIL: %s\n", what);
    }
}

/* ================================================================
 * Node hashes under test.  Each accepts a LEAF_DATA_BYTES (16) byte
 * leaf: the variable-leaf hashes directly, the fixed-input Grøstl
 * hashes by zero-padding.  Node widths 16, 32 and 64.
 *
 * Witness layout of every circuit below (the wire-declaration order):
 *   leaf_data | path_nodes | [dirs] | leaf_inv_in | inode_inv_in[0..D-1]
 * ================================================================ */

typedef struct {
    const char *name;
    const voleith_node_hash_vt *vt;
} equiv_case_t;

static const equiv_case_t CASES[] = {
    {"aes-dm-norm", &voleith_node_hash_aes_dm_norm},
    {"aes-dm-d7", &voleith_node_hash_aes_dm_d7},
    {"hirose-norm", &voleith_node_hash_hirose_norm},
    {"hirose-d7", &voleith_node_hash_hirose_d7},
    {"grostl256-fixed-norm", &voleith_node_hash_grostl256_fixed_norm},
    {"grostl512-fixed-norm", &voleith_node_hash_grostl512_fixed_norm},
    {"grostl512-fixed-d7", &voleith_node_hash_grostl512_fixed_d7},
};
#define N_CASES (sizeof(CASES) / sizeof(CASES[0]))

/* ================================================================
 * Software helpers (drive the vt's own leaf_hash / inode_hash).
 * ================================================================ */

/*
 * Build a depth-D Merkle tree over N_LEAVES leaves using the vt's
 * software helpers; emit the root, the chosen leaf's path siblings,
 * and the chosen leaf's direction bits.
 */
static void
build_software_tree(const voleith_node_hash_vt *h, size_t depth,
                    size_t n_leaves, size_t target_leaf,
                    const uint8_t leaves[][LEAF_DATA_BYTES], uint8_t *root_out,
                    uint8_t *siblings_out, /* depth * node_bytes */
                    uint8_t *dirs_out /* depth */)
{
    size_t W = h->node_bytes;

    /* layer[0]: leaf hashes; layer[k+1]: parent of layer[k]. */
    uint8_t *layer[16];
    for (size_t k = 0; k <= depth; k++)
        layer[k] = calloc((n_leaves >> k) > 0 ? (n_leaves >> k) : 1, W);

    for (size_t i = 0; i < n_leaves; i++)
        MUST_OK(h->leaf_hash(leaves[i], LEAF_DATA_BYTES, layer[0] + i * W));

    for (size_t k = 0; k < depth; k++) {
        size_t n_parents = n_leaves >> (k + 1);
        for (size_t j = 0; j < n_parents; j++)
            MUST_OK(h->inode_hash(layer[k] + (2 * j) * W,
                                  layer[k] + (2 * j + 1) * W,
                                  layer[k + 1] + j * W));
    }

    memcpy(root_out, layer[depth], W);

    for (size_t k = 0; k < depth; k++) {
        size_t cur = target_leaf >> k;
        dirs_out[k] = (uint8_t)(cur & 1u);
        memcpy(siblings_out + k * W, layer[k] + (cur ^ 1u) * W, W);
    }

    for (size_t k = 0; k <= depth; k++)
        free(layer[k]);
}

/*
 * Assemble the witness vector for either circuit (the wire layout is
 * identical, so the same witness drives both).
 *
 *   leaf_data | path_nodes | [dirs] | leaf_inv_in | inode_inv_in[0..D-1]
 */
static void
build_witness(const voleith_node_hash_vt *h, const uint8_t *leaf_data,
              size_t depth, const uint8_t *siblings, const uint8_t *dirs,
              int secret_dir, uint8_t *witness)
{
    size_t W = h->node_bytes;
    uint8_t *wp = witness;

    /* 1. leaf_data */
    memcpy(wp, leaf_data, LEAF_DATA_BYTES);
    wp += LEAF_DATA_BYTES;

    /* 2. path_nodes (all siblings, concatenated) */
    memcpy(wp, siblings, depth * W);
    wp += depth * W;

    /* 3. dirs (secret-dir only) */
    if (secret_dir) {
        for (size_t k = 0; k < depth; k++)
            wp[k] = dirs[k];
        wp += depth;
    }

    /* 4. leaf inv_in */
    MUST_OK(h->leaf_build_witness(leaf_data, LEAF_DATA_BYTES, wp));
    wp += h->leaf_invin_bytes(LEAF_DATA_BYTES);

    /* 5. inode inv_in per level (walk the path) */
    uint8_t current[64];
    MUST_OK(h->leaf_hash(leaf_data, LEAF_DATA_BYTES, current));

    for (size_t k = 0; k < depth; k++) {
        const uint8_t *sib = siblings + k * W;
        uint8_t dir = dirs[k];
        const uint8_t *L = dir ? sib : current;
        const uint8_t *R = dir ? current : sib;

        MUST_OK(h->inode_build_witness(L, R, wp));
        wp += h->inode_invin_bytes();

        uint8_t next[64];
        MUST_OK(h->inode_hash(L, R, next));
        memcpy(current, next, W);
    }
}

/* ================================================================
 * T1 equivalence: voleith_merkle_vt_gf8_path_from_leaf_node_secret_dir.
 *
 * Compare two constructions of the same secret-dir Merkle path:
 *
 *   A: voleith_merkle_vt_gf8_path_circuit_secret_dir(leaf_data, ...)
 *      - leaf_circuit emitted inside the entry point.
 *   B: vt->leaf_circuit(leaf_data) -> leaf_node;
 *      voleith_merkle_vt_gf8_path_from_leaf_node_secret_dir(leaf_node, ...)
 *      - leaf_circuit emitted by the caller, then inode walk only.
 *
 * Same wire-declaration order, same witness layout, same gate stream.
 * Counts (witness, mul, assert_product, constraint) match exactly, the
 * same witness satisfies both, and the root wires agree byte-for-byte
 * with each other and the software-computed root.
 *
 * Booleanity check: flip a dir wire byte to 0x02 and assert both
 * circuits reject (each runs an assert_product(dir,dir,dir) at every
 * level via the shared static helper).
 * ================================================================ */

static void
run_case_leaf_node(const equiv_case_t *cs)
{
    size_t W = cs->vt->node_bytes;
    size_t depth = DEPTH;
    size_t target = 5;

    printf("  %-15s leaf-node-secret-dir\n", cs->name);

    uint8_t leaves[N_LEAVES][LEAF_DATA_BYTES];
    for (size_t i = 0; i < N_LEAVES; i++)
        for (size_t j = 0; j < LEAF_DATA_BYTES; j++)
            leaves[i][j] = (uint8_t)(i * 16 + j);

    uint8_t root_sw[64];
    uint8_t *siblings = calloc(depth, W);
    uint8_t dirs[16];
    build_software_tree(cs->vt, depth, N_LEAVES, target, leaves, root_sw,
                        siblings, dirs);

    voleith_gf8_circuit_t *cA = voleith_gf8_circuit_new();
    voleith_gf8_circuit_t *cB = voleith_gf8_circuit_new();

    /*
     * Declare wires in the same order across A and B so the witness
     * layout matches:
     *
     *   leaf_data | path_nodes | dirs | (leaf inv_in then per-level
     *   inode inv_in, both emitted by the circuit body / caller)
     */
    voleith_gf8_wire_id leaf_wires_A[LEAF_DATA_BYTES],
        leaf_wires_B[LEAF_DATA_BYTES];
    for (size_t i = 0; i < LEAF_DATA_BYTES; i++) {
        leaf_wires_A[i] = voleith_gf8_add_witness(cA);
        leaf_wires_B[i] = voleith_gf8_add_witness(cB);
    }

    voleith_gf8_wire_id *path_wires_A =
        calloc(depth * W, sizeof(voleith_gf8_wire_id));
    voleith_gf8_wire_id *path_wires_B =
        calloc(depth * W, sizeof(voleith_gf8_wire_id));
    for (size_t i = 0; i < depth * W; i++) {
        path_wires_A[i] = voleith_gf8_add_witness(cA);
        path_wires_B[i] = voleith_gf8_add_witness(cB);
    }

    voleith_gf8_wire_id dir_wires_A[16], dir_wires_B[16];
    for (size_t k = 0; k < depth; k++) {
        dir_wires_A[k] = voleith_gf8_add_witness(cA);
        dir_wires_B[k] = voleith_gf8_add_witness(cB);
    }

    voleith_gf8_wire_id root_wires_A[64], root_wires_B[64];

    /* A: existing entry hashes the leaf internally. */
    MUST_OK(voleith_merkle_vt_gf8_path_circuit_secret_dir(
        cA, cs->vt, leaf_wires_A, LEAF_DATA_BYTES, path_wires_A, dir_wires_A,
        depth, root_wires_A));

    /* B: caller hashes the leaf, new entry walks the inode chain only. */
    voleith_gf8_wire_id leaf_node_wires_B[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    cs->vt->leaf_circuit(cB, leaf_wires_B, LEAF_DATA_BYTES, leaf_node_wires_B);
    MUST_OK(voleith_merkle_vt_gf8_path_from_leaf_node_secret_dir(
        cB, cs->vt, leaf_node_wires_B, path_wires_B, dir_wires_B, depth,
        root_wires_B));

    /* Counts match exactly. */
    size_t wA = voleith_gf8_circuit_witness_count(cA);
    size_t wB = voleith_gf8_circuit_witness_count(cB);
    size_t mA = voleith_gf8_circuit_mul_count(cA);
    size_t mB = voleith_gf8_circuit_mul_count(cB);
    size_t aA = voleith_gf8_circuit_assert_product_count(cA);
    size_t aB = voleith_gf8_circuit_assert_product_count(cB);
    size_t kA = voleith_gf8_circuit_constraint_count(cA);
    size_t kB = voleith_gf8_circuit_constraint_count(cB);

    check("witness_count matches", wA == wB);
    check("mul_count matches", mA == mB);
    check("assert_product_count matches", aA == aB);
    check("constraint_count matches", kA == kB);

    /* Same witness, same eval, same root. */
    uint8_t *witness = calloc(wA > 0 ? wA : 1, 1);
    build_witness(cs->vt, leaves[target], depth, siblings, dirs, /*secret*/ 1,
                  witness);

    size_t nW_A = voleith_gf8_circuit_wire_count(cA);
    size_t nW_B = voleith_gf8_circuit_wire_count(cB);
    uint8_t *wireA = calloc(nW_A > 0 ? nW_A : 1, 1);
    uint8_t *wireB = calloc(nW_B > 0 ? nW_B : 1, 1);

    int okA = voleith_gf8_circuit_eval(cA, witness, NULL, wireA);
    int okB = voleith_gf8_circuit_eval(cB, witness, NULL, wireB);
    check("A satisfied", okA == 1);
    check("B satisfied", okB == 1);

    int roots_eq_AB = 1, roots_eq_sw = 1;
    for (size_t i = 0; i < W; i++) {
        if (wireA[root_wires_A[i]] != wireB[root_wires_B[i]])
            roots_eq_AB = 0;
        if (wireA[root_wires_A[i]] != root_sw[i])
            roots_eq_sw = 0;
    }
    check("roots agree A vs B", roots_eq_AB);
    check("roots match software", roots_eq_sw);

    /*
     * Booleanity: corrupt the first dir witness to a non-bit value
     * (0x02).  Both circuits must reject via assert_product(dir, dir,
     * dir).  Dir bytes live at offset LEAF_DATA_BYTES + depth*W in the
     * witness vector.
     */
    size_t dir_off = LEAF_DATA_BYTES + depth * W;
    uint8_t saved = witness[dir_off];
    witness[dir_off] = 0x02;
    int badA = voleith_gf8_circuit_eval(cA, witness, NULL, wireA);
    int badB = voleith_gf8_circuit_eval(cB, witness, NULL, wireB);
    check("non-bit dir rejected by A", badA == 0);
    check("non-bit dir rejected by B", badB == 0);
    witness[dir_off] = saved;

    free(wireA);
    free(wireB);
    free(witness);
    free(path_wires_A);
    free(path_wires_B);
    free(siblings);
    voleith_gf8_circuit_free(cA);
    voleith_gf8_circuit_free(cB);
}

/* ================================================================
 * EP.DIR equivalence: voleith_merkle_vt_gf8_path_from_leaf_node_public_dir.
 *
 * Compare the public-dir entry (directions on INSTANCE wires) against
 * the secret-dir from-leaf-node entry (directions on WITNESS wires) on
 * the SAME vt, leaf node, siblings, and direction values:
 *
 *   A: voleith_merkle_vt_gf8_path_from_leaf_node_secret_dir  (dir = witness)
 *   B: voleith_merkle_vt_gf8_path_from_leaf_node_public_dir  (dir = instance)
 *
 * The two are NOT gate-stream identical (public-dir uses slot-free
 * mux_instance and drops the per-level booleanity assert), so this
 * pins:
 *   1. Equivalence of the root wire VALUES (and vs the software root).
 *   2. Zero added slots for the swap: B's mul_count is exactly A's
 *      minus the depth*W secret-dir mux gates, and B carries neither
 *      the depth dir witnesses nor the depth booleanity asserts.
 *   3. Gate-stream (fingerprint) independence from the direction
 *      pattern: B built for two different target leaves has the same
 *      fingerprint (directions enter only as instance values).
 * ================================================================ */

static void
run_case_leaf_node_public_dir(const equiv_case_t *cs)
{
    size_t W = cs->vt->node_bytes;
    size_t depth = DEPTH;
    size_t target = 5;

    printf("  %-15s leaf-node-public-dir\n", cs->name);

    uint8_t leaves[N_LEAVES][LEAF_DATA_BYTES];
    for (size_t i = 0; i < N_LEAVES; i++)
        for (size_t j = 0; j < LEAF_DATA_BYTES; j++)
            leaves[i][j] = (uint8_t)(i * 16 + j);

    uint8_t root_sw[64];
    uint8_t *siblings = calloc(depth, W);
    uint8_t dirs[16];
    build_software_tree(cs->vt, depth, N_LEAVES, target, leaves, root_sw,
                        siblings, dirs);

    voleith_gf8_circuit_t *cA = voleith_gf8_circuit_new();
    voleith_gf8_circuit_t *cB = voleith_gf8_circuit_new();

    /*
     * A declares dir wires as WITNESS, B as INSTANCE.  Everything else
     * (leaf_data, path_nodes witnesses, then the hash inv_in wires) is
     * declared in the same order, so the witness layout matches once A's
     * extra dir witnesses are removed.
     */
    voleith_gf8_wire_id leaf_wires_A[LEAF_DATA_BYTES],
        leaf_wires_B[LEAF_DATA_BYTES];
    for (size_t i = 0; i < LEAF_DATA_BYTES; i++) {
        leaf_wires_A[i] = voleith_gf8_add_witness(cA);
        leaf_wires_B[i] = voleith_gf8_add_witness(cB);
    }

    voleith_gf8_wire_id *path_wires_A =
        calloc(depth * W, sizeof(voleith_gf8_wire_id));
    voleith_gf8_wire_id *path_wires_B =
        calloc(depth * W, sizeof(voleith_gf8_wire_id));
    for (size_t i = 0; i < depth * W; i++) {
        path_wires_A[i] = voleith_gf8_add_witness(cA);
        path_wires_B[i] = voleith_gf8_add_witness(cB);
    }

    voleith_gf8_wire_id dir_wires_A[16], dir_wires_B[16];
    for (size_t k = 0; k < depth; k++) {
        dir_wires_A[k] = voleith_gf8_add_witness(cA);  /* secret-dir */
        dir_wires_B[k] = voleith_gf8_add_instance(cB); /* public-dir */
    }

    voleith_gf8_wire_id root_wires_A[64], root_wires_B[64];

    voleith_gf8_wire_id leaf_node_A[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_wire_id leaf_node_B[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    cs->vt->leaf_circuit(cA, leaf_wires_A, LEAF_DATA_BYTES, leaf_node_A);
    cs->vt->leaf_circuit(cB, leaf_wires_B, LEAF_DATA_BYTES, leaf_node_B);

    MUST_OK(voleith_merkle_vt_gf8_path_from_leaf_node_secret_dir(
        cA, cs->vt, leaf_node_A, path_wires_A, dir_wires_A, depth,
        root_wires_A));
    MUST_OK(voleith_merkle_vt_gf8_path_from_leaf_node_public_dir(
        cB, cs->vt, leaf_node_B, path_wires_B, dir_wires_B, depth,
        root_wires_B));
    check("public-dir circuit built ok", voleith_gf8_circuit_ok(cB) == 1);

    /* Zero added slots: B drops depth*W secret muxes, depth dir
     * witnesses, and depth booleanity asserts; nothing else changes. */
    size_t wA = voleith_gf8_circuit_witness_count(cA);
    size_t wB = voleith_gf8_circuit_witness_count(cB);
    size_t mA = voleith_gf8_circuit_mul_count(cA);
    size_t mB = voleith_gf8_circuit_mul_count(cB);
    size_t aA = voleith_gf8_circuit_assert_product_count(cA);
    size_t aB = voleith_gf8_circuit_assert_product_count(cB);
    check("public-dir has no dir witnesses", wB == wA - depth);
    check("public-dir swap is slot-free (no mux muls)", mB == mA - depth * W);
    check("public-dir has no booleanity asserts", aB == aA - depth);

    /* Same witness (minus dirs) + dir instance values -> same root. */
    uint8_t *witnessA = calloc(wA > 0 ? wA : 1, 1);
    uint8_t *witnessB = calloc(wB > 0 ? wB : 1, 1);
    build_witness(cs->vt, leaves[target], depth, siblings, dirs, /*secret*/ 1,
                  witnessA);
    build_witness(cs->vt, leaves[target], depth, siblings, dirs, /*secret*/ 0,
                  witnessB);
    uint8_t dir_inst[16];
    for (size_t k = 0; k < depth; k++)
        dir_inst[k] = dirs[k];

    size_t nW_A = voleith_gf8_circuit_wire_count(cA);
    size_t nW_B = voleith_gf8_circuit_wire_count(cB);
    uint8_t *wireA = calloc(nW_A > 0 ? nW_A : 1, 1);
    uint8_t *wireB = calloc(nW_B > 0 ? nW_B : 1, 1);

    int okA = voleith_gf8_circuit_eval(cA, witnessA, NULL, wireA);
    int okB = voleith_gf8_circuit_eval(cB, witnessB, dir_inst, wireB);
    check("secret-dir A satisfied", okA == 1);
    check("public-dir B satisfied", okB == 1);

    int roots_eq_AB = 1, roots_eq_sw = 1;
    for (size_t i = 0; i < W; i++) {
        if (wireA[root_wires_A[i]] != wireB[root_wires_B[i]])
            roots_eq_AB = 0;
        if (wireB[root_wires_B[i]] != root_sw[i])
            roots_eq_sw = 0;
    }
    check("roots agree secret-dir vs public-dir", roots_eq_AB);
    check("public-dir root matches software", roots_eq_sw);

    /* A flipped public direction feeds the inode a swapped (L, R), so the
     * inv_in witnesses (built for the correct dir) no longer satisfy the
     * S-box constraints: the circuit is no longer satisfied.  The swap is
     * free and public, but it still binds. */
    uint8_t dir_inst_bad[16];
    for (size_t k = 0; k < depth; k++)
        dir_inst_bad[k] = dirs[k];
    dir_inst_bad[0] ^= 0x01u;
    int okB_bad = voleith_gf8_circuit_eval(cB, witnessB, dir_inst_bad, wireB);
    check("flipped public dir breaks satisfaction", okB_bad == 0);

    /* Fingerprint t-independence: the same public-dir construction for a
     * different target leaf (different direction pattern) yields the
     * identical gate stream, because directions are instance wires that
     * never enter circuit construction. */
    uint8_t fp_b[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    voleith_gf8_circuit_fingerprint(cB, fp_b);

    voleith_gf8_circuit_t *cC = voleith_gf8_circuit_new();
    voleith_gf8_wire_id leaf_wires_C[LEAF_DATA_BYTES];
    for (size_t i = 0; i < LEAF_DATA_BYTES; i++)
        leaf_wires_C[i] = voleith_gf8_add_witness(cC);
    voleith_gf8_wire_id *path_wires_C =
        calloc(depth * W, sizeof(voleith_gf8_wire_id));
    for (size_t i = 0; i < depth * W; i++)
        path_wires_C[i] = voleith_gf8_add_witness(cC);
    voleith_gf8_wire_id dir_wires_C[16];
    for (size_t k = 0; k < depth; k++)
        dir_wires_C[k] = voleith_gf8_add_instance(cC);
    voleith_gf8_wire_id leaf_node_C[VOLEITH_MERKLE_VT_MAX_NODE_BYTES],
        root_wires_C[64];
    cs->vt->leaf_circuit(cC, leaf_wires_C, LEAF_DATA_BYTES, leaf_node_C);
    MUST_OK(voleith_merkle_vt_gf8_path_from_leaf_node_public_dir(
        cC, cs->vt, leaf_node_C, path_wires_C, dir_wires_C, depth,
        root_wires_C));
    uint8_t fp_c[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    voleith_gf8_circuit_fingerprint(cC, fp_c);
    check("public-dir fingerprint is direction-independent",
          memcmp(fp_b, fp_c, sizeof(fp_b)) == 0);

    free(path_wires_C);
    voleith_gf8_circuit_free(cC);

    free(wireA);
    free(wireB);
    free(witnessA);
    free(witnessB);
    free(path_wires_A);
    free(path_wires_B);
    free(siblings);
    voleith_gf8_circuit_free(cA);
    voleith_gf8_circuit_free(cB);
}

int
main(void)
{
    printf("=== Merkle vt equivalence ===\n");

    printf("\n=== T1: from-leaf-node secret-dir equivalence ===\n");
    for (size_t i = 0; i < N_CASES; i++)
        run_case_leaf_node(&CASES[i]);

    printf("\n=== EP.DIR: from-leaf-node public-dir equivalence ===\n");
    for (size_t i = 0; i < N_CASES; i++)
        run_case_leaf_node_public_dir(&CASES[i]);

    printf("\n%d / %d tests passed\n", total_pass, total_tests);
    return (total_pass == total_tests) ? 0 : 1;
}
