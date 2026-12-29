/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_merkle_prove_gf8.c - GF(2^8) Merkle membership and indexed
 * non-membership, proved and verified on both provers.
 *
 * The other Merkle tests evaluate the circuits; none of them runs a prover.
 * This one does, with each node hash on the prover it is kept for:
 *
 *   v2 prover (em_128f)     - the norm twin of the node hash
 *   v3 prover (em_128f_v3)  - the d7 twin of the node hash
 *
 * Both twins compute the same hash, so the tree, the root and the sibling
 * path are the same; only the circuit and the witness differ.
 *
 * Statements (depth 3, secret leaf position, public root):
 *
 *   membership      - a secret leaf lies on a path to the public root.
 *   non-membership  - a public target value lies strictly between the two
 *                     values of one indexed leaf on a path to the public
 *                     root (variable-leaf node hashes only).
 *
 * For each statement and prover:
 *
 *   1. an honest witness proves and the proof verifies;
 *   2. verify rejects a wrong public root;
 *   3. verify rejects a tampered proof;
 *   4. verify rejects the proof under the other prover's parameter set;
 *   5. prove rejects a false statement (a leaf that is not in the tree; a
 *      target that is a member).
 *
 * And once per statement: the v3 prover refuses the norm circuit.
 *
 * The proof size of every honest proof is printed.
 */

#include "indexed_merkle_vt_gf8_circuit.h"
#include "merkle_vt_gf8_circuit.h"
#include "node_hash_vt.h"
#include "../proof/gf8_circuit.h"
#include "../proof/gf8_proof.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEPTH 3u
#define N_LEAVES (1u << DEPTH)
#define MEMBER_LEAF 5u

#define MAX_NODE_BYTES 64u
#define MAX_LEAF_BYTES 64u

/*
 * Indexed tree: leaf i is (value, next_value, next_index) =
 * (10 + 10i, 10 + 10(i + 1), i + 1), one byte each; the last leaf closes
 * the range with (.., 255, 0).  Target 35 is absent and lies in leaf 2 =
 * (30, 40, 3).  Target 40 is the value of leaf 3, a member.
 */
#define IDX_LEAF_BYTES 3u
#define IDX_ADJ_LEAF 2u
#define IDX_TARGET 35u
#define IDX_LOW_VALUE 30u
#define IDX_LOW_NEXT 40u
#define IDX_NEXT_INDEX 3u
#define IDX_MEMBER_TARGET 40u

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *label, const char *what, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL [%s]: %s\n", label, what);
}

typedef struct {
    const char *label;
    const voleith_node_hash_vt *norm; /* v2 prover */
    const voleith_node_hash_vt *d7;   /* v3 prover */
    size_t leaf_bytes;                /* membership leaf width */
    int indexed;                      /* variable-leaf: non-membership too */
} merkle_case_t;

static const merkle_case_t CASES[] = {
    {"aes-dm", &voleith_node_hash_aes_dm_norm, &voleith_node_hash_aes_dm_d7, 16,
     1},
    {"hirose", &voleith_node_hash_hirose_norm, &voleith_node_hash_hirose_d7, 16,
     1},
    {"grostl256-fixed", &voleith_node_hash_grostl256_fixed_norm,
     &voleith_node_hash_grostl256_fixed_d7, 32, 0},
};
#define N_CASES (sizeof(CASES) / sizeof(CASES[0]))

/*
 * One statement: its circuit, an honest witness and instance, and a
 * (witness, instance) pair for a false statement of the same shape.
 * The instance starts with the root (root_bytes bytes).
 */
typedef struct {
    voleith_gf8_circuit_t *c;
    uint8_t *witness;
    uint8_t *instance;
    uint8_t *bad_witness;
    uint8_t *bad_instance;
    size_t wit_len;
    size_t inst_len;
    size_t root_bytes;
} stmt_t;

static void
stmt_free(stmt_t *s)
{
    if (s->c != NULL)
        voleith_gf8_circuit_free(s->c);
    free(s->witness);
    free(s->instance);
    free(s->bad_witness);
    free(s->bad_instance);
    memset(s, 0, sizeof(*s));
}

/*
 * Software tree over N_LEAVES leaves of leaf_bytes bytes each: the root,
 * and the sibling path and direction bits of leaf `target` (leaf level
 * first).  Returns 0 on success.
 */
static int
tree_path(const voleith_node_hash_vt *h, const uint8_t *leaves,
          size_t leaf_bytes, size_t target, uint8_t *root, uint8_t *siblings,
          uint8_t *dirs)
{
    uint8_t layer[N_LEAVES * MAX_NODE_BYTES];
    uint8_t parent[MAX_NODE_BYTES];
    size_t W = h->node_bytes;
    size_t n = N_LEAVES;
    size_t cur = target;
    size_t i, k;

    if (W > MAX_NODE_BYTES)
        return -1;
    for (i = 0; i < n; i++) {
        if (h->leaf_hash(leaves + i * leaf_bytes, leaf_bytes, layer + i * W) !=
            0)
            return -1;
    }
    for (k = 0; k < DEPTH; k++) {
        dirs[k] = (uint8_t)(cur & 1u);
        memcpy(siblings + k * W, layer + (cur ^ 1u) * W, W);
        for (i = 0; i < n / 2; i++) {
            if (h->inode_hash(layer + (2 * i) * W, layer + (2 * i + 1) * W,
                              parent) != 0)
                return -1;
            memcpy(layer + i * W, parent, W);
        }
        n /= 2;
        cur >>= 1;
    }
    memcpy(root, layer, W);
    return 0;
}

/*
 * The node-hash part of a path witness: the leaf hash's committed bytes,
 * then one block per level.  Returns the number of bytes written, or 0 on
 * failure.
 */
static size_t
fill_hash_witness(const voleith_node_hash_vt *h, const uint8_t *leaf,
                  size_t leaf_bytes, const uint8_t *siblings,
                  const uint8_t *dirs, uint8_t *out)
{
    uint8_t current[MAX_NODE_BYTES], next[MAX_NODE_BYTES];
    size_t W = h->node_bytes;
    uint8_t *wp = out;
    size_t k;

    if (h->leaf_build_witness(leaf, leaf_bytes, wp) != 0)
        return 0;
    wp += h->leaf_invin_bytes(leaf_bytes);
    if (h->leaf_hash(leaf, leaf_bytes, current) != 0)
        return 0;
    for (k = 0; k < DEPTH; k++) {
        const uint8_t *sib = siblings + k * W;
        const uint8_t *L = dirs[k] ? sib : current;
        const uint8_t *R = dirs[k] ? current : sib;

        if (h->inode_build_witness(L, R, wp) != 0)
            return 0;
        wp += h->inode_invin_bytes();
        if (h->inode_hash(L, R, next) != 0)
            return 0;
        memcpy(current, next, W);
    }
    return (size_t)(wp - out);
}

/* Bytes the node hashes commit for one leaf and DEPTH levels. */
static size_t
hash_witness_bytes(const voleith_node_hash_vt *h, size_t leaf_bytes)
{
    return h->leaf_invin_bytes(leaf_bytes) + DEPTH * h->inode_invin_bytes();
}

/* Allocate the four buffers of *s once the circuit is built. */
static int
stmt_alloc(stmt_t *s)
{
    s->wit_len = voleith_gf8_circuit_witness_byte_len(s->c);
    s->inst_len = voleith_gf8_circuit_instance_byte_len(s->c);
    s->witness = calloc(s->wit_len, 1);
    s->instance = calloc(s->inst_len, 1);
    s->bad_witness = calloc(s->wit_len, 1);
    s->bad_instance = calloc(s->inst_len, 1);
    return (s->witness != NULL && s->instance != NULL &&
            s->bad_witness != NULL && s->bad_instance != NULL)
               ? 0
               : -1;
}

/*
 * Membership: witness = leaf | siblings | dirs | node-hash bytes; instance =
 * root.  The false statement flips one bit of the leaf.
 */
static int
build_membership(const voleith_node_hash_vt *h, size_t lb, stmt_t *s)
{
    uint8_t leaves[N_LEAVES * MAX_LEAF_BYTES];
    uint8_t root[MAX_NODE_BYTES], sib[DEPTH * MAX_NODE_BYTES], dirs[DEPTH];
    voleith_gf8_wire_id leaf_w[MAX_LEAF_BYTES], path_w[DEPTH * MAX_NODE_BYTES];
    voleith_gf8_wire_id dir_w[DEPTH], root_w[MAX_NODE_BYTES];
    const uint8_t *leaf = leaves + MEMBER_LEAF * lb;
    size_t W = h->node_bytes;
    size_t external = lb + DEPTH * W + DEPTH;
    size_t i, j;
    uint8_t *wp;

    memset(s, 0, sizeof(*s));
    if (lb > MAX_LEAF_BYTES || W > MAX_NODE_BYTES)
        return -1;
    for (i = 0; i < N_LEAVES; i++)
        for (j = 0; j < lb; j++)
            leaves[i * lb + j] = (uint8_t)(i * 13u + j + 1u);
    if (tree_path(h, leaves, lb, MEMBER_LEAF, root, sib, dirs) != 0)
        return -1;

    s->c = voleith_gf8_circuit_new();
    if (s->c == NULL)
        return -1;
    for (i = 0; i < lb; i++)
        leaf_w[i] = voleith_gf8_add_witness(s->c);
    for (i = 0; i < DEPTH * W; i++)
        path_w[i] = voleith_gf8_add_witness(s->c);
    for (i = 0; i < DEPTH; i++)
        dir_w[i] = voleith_gf8_add_witness(s->c);
    if (voleith_merkle_vt_gf8_path_circuit_secret_dir(
            s->c, h, leaf_w, lb, path_w, dir_w, DEPTH, root_w) != 0)
        return -1;
    for (i = 0; i < W; i++)
        voleith_gf8_assert_equal(s->c, root_w[i],
                                 voleith_gf8_add_instance(s->c));
    if (!voleith_gf8_circuit_ok(s->c) || stmt_alloc(s) != 0)
        return -1;
    s->root_bytes = W;
    if (s->wit_len != external + hash_witness_bytes(h, lb) || s->inst_len != W)
        return -1;

    wp = s->witness;
    memcpy(wp, leaf, lb);
    wp += lb;
    memcpy(wp, sib, DEPTH * W);
    wp += DEPTH * W;
    memcpy(wp, dirs, DEPTH);
    wp += DEPTH;
    if (fill_hash_witness(h, leaf, lb, sib, dirs, wp) !=
        hash_witness_bytes(h, lb))
        return -1;
    memcpy(s->instance, root, W);

    memcpy(s->bad_witness, s->witness, s->wit_len);
    s->bad_witness[0] ^= 0x01;
    memcpy(s->bad_instance, s->instance, s->inst_len);
    return 0;
}

/*
 * Indexed non-membership: witness = target | low_value | low_next |
 * next_index | siblings | dirs | node-hash bytes; instance = root | target.
 * The false statement claims that a member value is absent.
 */
static int
build_indexed(const voleith_node_hash_vt *h, stmt_t *s)
{
    uint8_t leaves[N_LEAVES * IDX_LEAF_BYTES];
    uint8_t root[MAX_NODE_BYTES], sib[DEPTH * MAX_NODE_BYTES], dirs[DEPTH];
    voleith_gf8_wire_id tgt, lv, ln, ni, path_w[DEPTH * MAX_NODE_BYTES];
    voleith_gf8_wire_id dir_w[DEPTH], root_w[MAX_NODE_BYTES];
    const uint8_t *leaf = leaves + IDX_ADJ_LEAF * IDX_LEAF_BYTES;
    size_t W = h->node_bytes;
    size_t external = 1u + IDX_LEAF_BYTES + DEPTH * W + DEPTH;
    size_t i;
    uint8_t *wp;

    memset(s, 0, sizeof(*s));
    if (W > MAX_NODE_BYTES)
        return -1;
    for (i = 0; i < N_LEAVES; i++) {
        int last = (i == N_LEAVES - 1u);

        leaves[i * IDX_LEAF_BYTES] = (uint8_t)(10u + 10u * i);
        leaves[i * IDX_LEAF_BYTES + 1] =
            last ? 255u : (uint8_t)(10u + 10u * (i + 1u));
        leaves[i * IDX_LEAF_BYTES + 2] = last ? 0u : (uint8_t)(i + 1u);
    }
    if (leaf[0] != IDX_LOW_VALUE || leaf[1] != IDX_LOW_NEXT ||
        leaf[2] != IDX_NEXT_INDEX)
        return -1;
    if (tree_path(h, leaves, IDX_LEAF_BYTES, IDX_ADJ_LEAF, root, sib, dirs) !=
        0)
        return -1;

    s->c = voleith_gf8_circuit_new();
    if (s->c == NULL)
        return -1;
    tgt = voleith_gf8_add_witness(s->c);
    lv = voleith_gf8_add_witness(s->c);
    ln = voleith_gf8_add_witness(s->c);
    ni = voleith_gf8_add_witness(s->c);
    for (i = 0; i < DEPTH * W; i++)
        path_w[i] = voleith_gf8_add_witness(s->c);
    for (i = 0; i < DEPTH; i++)
        dir_w[i] = voleith_gf8_add_witness(s->c);
    if (voleith_merkle_vt_gf8_indexed_nonmember_circuit_secret_dir(
            s->c, h, &tgt, 1, &lv, &ln, &ni, 1, path_w, dir_w, DEPTH, root_w) !=
        0)
        return -1;
    for (i = 0; i < W; i++)
        voleith_gf8_assert_equal(s->c, root_w[i],
                                 voleith_gf8_add_instance(s->c));
    voleith_gf8_assert_equal(s->c, tgt, voleith_gf8_add_instance(s->c));
    if (!voleith_gf8_circuit_ok(s->c) || stmt_alloc(s) != 0)
        return -1;
    s->root_bytes = W;
    if (s->wit_len != external + hash_witness_bytes(h, IDX_LEAF_BYTES) ||
        s->inst_len != W + 1u)
        return -1;

    wp = s->witness;
    *wp++ = IDX_TARGET;
    memcpy(wp, leaf, IDX_LEAF_BYTES);
    wp += IDX_LEAF_BYTES;
    memcpy(wp, sib, DEPTH * W);
    wp += DEPTH * W;
    memcpy(wp, dirs, DEPTH);
    wp += DEPTH;
    if (fill_hash_witness(h, leaf, IDX_LEAF_BYTES, sib, dirs, wp) !=
        hash_witness_bytes(h, IDX_LEAF_BYTES))
        return -1;
    memcpy(s->instance, root, W);
    s->instance[W] = IDX_TARGET;

    memcpy(s->bad_witness, s->witness, s->wit_len);
    s->bad_witness[0] = IDX_MEMBER_TARGET;
    memcpy(s->bad_instance, s->instance, s->inst_len);
    s->bad_instance[W] = IDX_MEMBER_TARGET;
    return 0;
}

/* Checks 1 - 5 of the file comment for one statement on one prover. */
static void
run_stmt(const char *label, const voleith_params_t *params,
         const voleith_params_t *other, const stmt_t *s)
{
    voleith_proof_t proof = {0}, bad = {0};
    uint8_t *wrong_inst;
    int prc;

    prc = voleith_gf8_prove(&proof, params, s->c, s->witness, s->wit_len,
                            s->instance, s->inst_len, (const uint8_t *)label,
                            strlen(label), NULL, NULL);
    check(label, "honest witness proves", prc == 0);
    if (prc != 0)
        return;
    printf("  %-44s %zu-byte proof, %zu committed bytes\n", label, proof.len,
           voleith_gf8_qs_ell(s->c));

    check(label, "proof verifies",
          voleith_gf8_verify(&proof, params, s->c, s->instance, s->inst_len,
                             (const uint8_t *)label, strlen(label), NULL) == 0);

    wrong_inst = malloc(s->inst_len);
    if (wrong_inst != NULL) {
        memcpy(wrong_inst, s->instance, s->inst_len);
        wrong_inst[s->root_bytes - 1u] ^= 0x01;
        check(label, "verify rejects a wrong root",
              voleith_gf8_verify(&proof, params, s->c, wrong_inst, s->inst_len,
                                 (const uint8_t *)label, strlen(label),
                                 NULL) != 0);
        free(wrong_inst);
    } else {
        check(label, "allocation", 0);
    }

    proof.data[proof.len / 2] ^= 0x01;
    check(label, "verify rejects a tampered proof",
          voleith_gf8_verify(&proof, params, s->c, s->instance, s->inst_len,
                             (const uint8_t *)label, strlen(label), NULL) != 0);
    proof.data[proof.len / 2] ^= 0x01;

    check(label, "verify rejects the other prover's parameter set",
          voleith_gf8_verify(&proof, other, s->c, s->instance, s->inst_len,
                             (const uint8_t *)label, strlen(label), NULL) != 0);

    check(label, "the untouched proof still verifies",
          voleith_gf8_verify(&proof, params, s->c, s->instance, s->inst_len,
                             (const uint8_t *)label, strlen(label), NULL) == 0);
    voleith_proof_free(&proof);

    prc = voleith_gf8_prove(&bad, params, s->c, s->bad_witness, s->wit_len,
                            s->bad_instance, s->inst_len,
                            (const uint8_t *)label, strlen(label), NULL, NULL);
    check(label, "prove rejects a false statement", prc != 0);
    if (prc == 0)
        voleith_proof_free(&bad);
}

/* One statement kind of one case: norm on v2, d7 on v3, norm refused on v3. */
static void
run_pair(const merkle_case_t *mc, int indexed)
{
    const voleith_params_t *v2 = &voleith_params_em_128f;
    const voleith_params_t *v3 = &voleith_params_em_128f_v3;
    const char *kind = indexed ? "non-membership" : "membership";
    voleith_proof_t p = {0};
    stmt_t sn, sd;
    char label[96];
    int bn, bd, rc;

    bn = indexed ? build_indexed(mc->norm, &sn)
                 : build_membership(mc->norm, mc->leaf_bytes, &sn);
    bd = indexed ? build_indexed(mc->d7, &sd)
                 : build_membership(mc->d7, mc->leaf_bytes, &sd);

    snprintf(label, sizeof(label), "%s %s", mc->label, kind);
    check(label, "norm statement builds", bn == 0);
    check(label, "d7 statement builds", bd == 0);
    if (bn != 0 || bd != 0)
        goto out;

    check(label, "norm and d7 trees have the same root",
          sn.inst_len == sd.inst_len &&
              memcmp(sn.instance, sd.instance, sn.inst_len) == 0);

    snprintf(label, sizeof(label), "%s %s, norm on v2", mc->label, kind);
    run_stmt(label, v2, v3, &sn);

    snprintf(label, sizeof(label), "%s %s, d7 on v3", mc->label, kind);
    run_stmt(label, v3, v2, &sd);

    snprintf(label, sizeof(label), "%s %s, norm on v3", mc->label, kind);
    rc = voleith_gf8_prove(&p, v3, sn.c, sn.witness, sn.wit_len, sn.instance,
                           sn.inst_len, (const uint8_t *)label, strlen(label),
                           NULL, NULL);
    check(label, "the v3 prover refuses the norm circuit", rc != 0);
    if (rc == 0)
        voleith_proof_free(&p);

out:
    stmt_free(&sn);
    stmt_free(&sd);
}

int
main(void)
{
    size_t i;

    printf("test_merkle_prove_gf8: depth %u, v2 = em_128f (norm), "
           "v3 = em_128f_v3 (d7)\n",
           DEPTH);

    for (i = 0; i < N_CASES; i++) {
        run_pair(&CASES[i], 0);
        if (CASES[i].indexed)
            run_pair(&CASES[i], 1);
    }

    printf("test_merkle_prove_gf8: %d/%d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
