/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_shipshape_all_entries_proof.c - parse, witness generation and prove /
 * verify for every registry entry and every node-hash type of format major 2.
 *
 * Standalone entries without a selector (19): each is called once.  The
 * four that declare one (the KDF) are proved in
 * test_shipshape_selectors.c.  The three helper gadgets
 * and the eight norm entries are proved on a v2 set (em_128f); the eight d7
 * entries on the v3 set of the same level (em_128f_v3).
 *
 * Hash-parametric entries (6) over the node-hash types (16): each entry is
 * called under each type, 96 calls.  A norm type is proved on em_128f, a d7
 * type on em_128f_v3.
 *   - node_hash/leaf, node_hash/inode, merkle/path_from_leaf and
 *     merkle/path_secret return their result on output wires and assert
 *     nothing about it, so any input bytes (direction bytes in {0, 1}) give
 *     a satisfied circuit.
 *   - ring_sig/v1 and indexed_merkle/nonmember_secret assert a public root,
 *     so each is run over a real depth-2 tree built with the software hash
 *     of the type.
 *
 * Each case: parse, generate the witness with the generic generator and
 * SELF_CHECK, and check that the circuit's QuickSilver degree agrees with the
 * parameter set its name selects.  SELF_CHECK evaluates every constraint of
 * the circuit on the generated witness, so a case that passes it is a
 * satisfied circuit.  A proved case then goes through prove and verify, and a
 * proof with one flipped byte must be rejected.
 *
 * Which cases are proved:
 *   - by default, every standalone entry (19 proofs), and for each node-hash
 *     type one hash-parametric entry (16 proofs, table PROVED_ENTRY): every
 *     type is proved once, and every entry is proved in the norm and in the
 *     d7 form;
 *   - with the argument `full`, all 96 hash-parametric cases as well.  This
 *     is registered as test_shipshape_all_entries_proof_full under the `slow`
 *     label.
 */

#include "gf8_proof.h"
#include "indexed_merkle_vt_gf8_helpers.h"
#include "merkle_vt_gf8_helpers.h"
#include "node_hash_vt.h"
#include "qs_degree.h"
#include "shipshape.h"
#include "shipshape_node_hash_types.h"
#include "shipshape_witness.h"
#include "util.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond) {
        pass_count++;
    } else {
        printf("  FAIL: %s\n", name);
    }
}

#define HDR                                                                    \
    ".shipshape 2\n"                                                           \
    "field GF(2^8) irreducible 0x11B\n"                                        \
    "stdlib crypto-v1\n"

#define SRC_CAP 1024u
#define DEPTH 2u
#define N_LEAVES 4u
#define MAX_NODE 64u
#define MAX_LEAF 64u

static const uint8_t FS_SEED[16] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                                    0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
                                    0xDD, 0xEE, 0xFF, 0x01};

/*
 * Prover seed.  The smallest bodies here (aes/sbox) commit fewer than lambda
 * bits, which one-shot proving accepts only with a seed (SEC-5); a fixed one
 * keeps the test reproducible.
 */
static const uint8_t PROVER_SEED[32] = "test_shipshape_all_entries.....";

/* Nonzero with the `full` argument: prove every hash-parametric case. */
static int prove_all = 0;

/* Deterministic non-trivial bytes; `seed` separates distinct buffers. */
static void
fill_pattern(uint8_t *buf, size_t len, uint8_t seed)
{
    size_t i;

    for (i = 0; i < len; i++)
        buf[i] = (uint8_t)((i * 7u + seed * 13u + 0x5Au) & 0xff);
}

static void
zfree(uint8_t *buf, size_t len)
{
    if (buf != NULL && len > 0)
        voleith_secure_zero(buf, len);
    free(buf);
}

/*
 * One case.  `d7` selects the parameter set: 0 = em_128f (v2), 1 =
 * em_128f_v3.  `degree_checked` is 1 when the body has an S-box, so its
 * degree must be above the v2 baseline exactly when it is a d7 body.
 * `do_prove` is 0 for a case that stops after witness generation.
 */
static void
roundtrip(const char *name, const char *src, const uint8_t *ext, size_t ext_len,
          const uint8_t *inst, size_t inst_len, int d7, int degree_checked,
          int do_prove)
{
    const voleith_params_t *params;
    voleith_shipshape_parsed_t p;
    voleith_proof_t proof;
    uint8_t *wit = NULL;
    size_t wit_len = 0;
    char label[192];
    int above, r;

    params = d7 ? &voleith_params_em_128f_v3 : &voleith_params_em_128f;

    r = voleith_shipshape_parse_buffer(&p, src, 0, NULL);
    snprintf(label, sizeof(label), "%s: parses", name);
    check(label, r == 0 && p.circuit != NULL);
    if (r != 0 || p.circuit == NULL) {
        voleith_shipshape_parsed_free(&p);
        return;
    }

    snprintf(label, sizeof(label), "%s: external witness length", name);
    check(label, voleith_shipshape_external_witness_len(&p) == ext_len);

    above = voleith_gf8_circuit_qs_degree(p.circuit) > VOLEITH_QS_D_V2;
    snprintf(label, sizeof(label), "%s: degree matches the parameter set",
             name);
    check(label, degree_checked ? above == d7 : !above);

    r = voleith_shipshape_witness_gen(&p, ext, ext_len, inst, inst_len,
                                      VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK, &wit,
                                      &wit_len);
    snprintf(label, sizeof(label), "%s: witness gen", name);
    check(label, r == 0 && wit != NULL);

    if (do_prove && r == 0 && wit != NULL) {
        r = voleith_gf8_prove(&proof, params, p.circuit, wit, wit_len, inst,
                              inst_len, FS_SEED, sizeof(FS_SEED), NULL,
                              PROVER_SEED);
        snprintf(label, sizeof(label), "%s: prove", name);
        check(label, r == 0);

        if (r == 0) {
            r = voleith_gf8_verify(&proof, params, p.circuit, inst, inst_len,
                                   FS_SEED, sizeof(FS_SEED), NULL);
            snprintf(label, sizeof(label), "%s: verify accepts", name);
            check(label, r == 0);

            proof.data[0] ^= 0xFF;
            r = voleith_gf8_verify(&proof, params, p.circuit, inst, inst_len,
                                   FS_SEED, sizeof(FS_SEED), NULL);
            snprintf(label, sizeof(label), "%s: tampered proof rejected", name);
            check(label, r != 0);

            voleith_proof_free(&proof);
        }
    }

    zfree(wit, wit_len);
    voleith_shipshape_parsed_free(&p);
}

/* ================================================================
 * Standalone entries.
 * ================================================================ */

/*
 * One standalone entry: its name without the stdlib/crypto/ prefix, the
 * lengths of its one or two inputs (in1 == 0: one input), and its form.  A
 * parametric message input is given a fixed length here.
 */
struct standalone {
    const char *name;
    unsigned int in0;
    unsigned int in1;
    int d7;
};

/* Message length used for the parametric entries. */
#define MSG_LEN 20u

static const struct standalone STANDALONE[] = {
    /* Helper gadgets (frozen-form S-box; baseline degree; v2 set). */
    {"aes/keyschedule_128", 16, 0, 0},
    {"aes/keyschedule_256", 32, 0, 0},
    /* Norm. */
    {"aes/encrypt_rounds_128_norm", 176, 16, 0},
    {"aes/encrypt_128_norm", 16, 16, 0},
    {"aes/encrypt_rounds_256_norm", 240, 16, 0},
    {"aes/encrypt_256_norm", 32, 16, 0},
    {"cmac/aes_128_norm", 16, MSG_LEN, 0},
    {"cmac/aes_256_norm", 32, MSG_LEN, 0},
    {"grostl/hash_256_norm", MSG_LEN, 0, 0},
    {"grostl/hash_512_norm", MSG_LEN, 0, 0},
    /* d7. */
    {"aes/encrypt_rounds_128_d7", 176, 16, 1},
    {"aes/encrypt_128_d7", 16, 16, 1},
    {"aes/encrypt_rounds_256_d7", 240, 16, 1},
    {"aes/encrypt_256_d7", 32, 16, 1},
    {"cmac/aes_128_d7", 16, MSG_LEN, 1},
    {"cmac/aes_256_d7", 32, MSG_LEN, 1},
    {"grostl/hash_256_d7", MSG_LEN, 0, 1},
    {"grostl/hash_512_d7", MSG_LEN, 0, 1},
};

static void
test_standalone(void)
{
    uint8_t ext[256];
    char src[SRC_CAP];
    size_t i;

    /* aes/sbox takes a scalar byte, not a vector. */
    ext[0] = 0x9C;
    roundtrip("aes/sbox",
              HDR "WITNESS -> %x : byte\n"
                  "stdlib/crypto/aes/sbox(%x) -> %y\n",
              ext, 1, NULL, 0, 0, 0, 1);

    for (i = 0; i < sizeof(STANDALONE) / sizeof(STANDALONE[0]); i++) {
        const struct standalone *e = &STANDALONE[i];
        size_t ext_len = (size_t)e->in0 + e->in1;

        if (e->in1 != 0)
            snprintf(src, sizeof(src),
                     HDR "WITNESS -> %%a : byte[%u]\n"
                         "WITNESS -> %%b : byte[%u]\n"
                         "stdlib/crypto/%s(%%a, %%b) -> %%out\n",
                     e->in0, e->in1, e->name);
        else
            snprintf(src, sizeof(src),
                     HDR "WITNESS -> %%a : byte[%u]\n"
                         "stdlib/crypto/%s(%%a) -> %%out\n",
                     e->in0, e->name);

        fill_pattern(ext, ext_len, (uint8_t)(i + 1));
        /* The key schedules have a frozen-form S-box in both forms of the
         * cipher; only the cipher and hash bodies carry the form's degree. */
        roundtrip(e->name, src, ext, ext_len, NULL, 0, e->d7,
                  strncmp(e->name, "aes/keyschedule", 15) != 0, 1);
    }
}

/* ================================================================
 * Hash-parametric entries, one node-hash type at a time.
 * ================================================================ */

/* Leaf data width used for a type: its fixed width, or 20 if variable. */
static size_t
leaf_width(const voleith_node_hash_vt *vt)
{
    return vt->fixed_leaf_bytes != 0 ? vt->fixed_leaf_bytes : 20u;
}

/* node_hash/leaf[T](data) -> node. */
static void
case_node_hash_leaf(const char *type, const voleith_node_hash_vt *vt, int d7,
                    int do_prove)
{
    uint8_t ext[MAX_LEAF];
    char src[SRC_CAP], name[128];
    size_t L = leaf_width(vt);

    snprintf(src, sizeof(src),
             HDR "WITNESS -> %%data : byte[%zu]\n"
                 "stdlib/crypto/node_hash/leaf[%s](%%data) -> %%n\n",
             L, type);
    snprintf(name, sizeof(name), "node_hash/leaf[%s]", type);
    fill_pattern(ext, L, 0x21);
    roundtrip(name, src, ext, L, NULL, 0, d7, 1, do_prove);
}

/* node_hash/inode[T](left, right) -> node. */
static void
case_node_hash_inode(const char *type, const voleith_node_hash_vt *vt, int d7,
                     int do_prove)
{
    uint8_t ext[2 * MAX_NODE];
    char src[SRC_CAP], name[128];
    size_t W = vt->node_bytes;

    snprintf(src, sizeof(src),
             HDR "WITNESS -> %%l : byte[%zu]\n"
                 "WITNESS -> %%r : byte[%zu]\n"
                 "stdlib/crypto/node_hash/inode[%s](%%l, %%r) -> %%n\n",
             W, W, type);
    snprintf(name, sizeof(name), "node_hash/inode[%s]", type);
    fill_pattern(ext, 2 * W, 0x22);
    roundtrip(name, src, ext, 2 * W, NULL, 0, d7, 1, do_prove);
}

/* merkle/path_from_leaf[T](leaf_node, siblings, dirs) -> root. */
static void
case_path_from_leaf(const char *type, const voleith_node_hash_vt *vt, int d7,
                    int do_prove)
{
    uint8_t ext[MAX_NODE + DEPTH * MAX_NODE + DEPTH];
    char src[SRC_CAP], name[128];
    size_t W = vt->node_bytes;
    size_t ext_len = W + DEPTH * W + DEPTH;

    snprintf(src, sizeof(src),
             HDR "WITNESS -> %%ln   : byte[%zu]\n"
                 "WITNESS -> %%sib  : byte[%zu]\n"
                 "WITNESS -> %%dirs : byte[%u]\n"
                 "stdlib/crypto/merkle/path_from_leaf[%s]"
                 "(%%ln, %%sib, %%dirs) -> %%root\n",
             W, DEPTH * W, DEPTH, type);
    snprintf(name, sizeof(name), "merkle/path_from_leaf[%s]", type);
    fill_pattern(ext, W + DEPTH * W, 0x23);
    ext[W + DEPTH * W + 0] = 1;
    ext[W + DEPTH * W + 1] = 0;
    roundtrip(name, src, ext, ext_len, NULL, 0, d7, 1, do_prove);
}

/* merkle/path_secret[T](leaf, siblings, dirs) -> root. */
static void
case_path_secret(const char *type, const voleith_node_hash_vt *vt, int d7,
                 int do_prove)
{
    uint8_t ext[MAX_LEAF + DEPTH * MAX_NODE + DEPTH];
    char src[SRC_CAP], name[128];
    size_t W = vt->node_bytes, L = leaf_width(vt);
    size_t ext_len = L + DEPTH * W + DEPTH;

    snprintf(src, sizeof(src),
             HDR "WITNESS -> %%leaf : byte[%zu]\n"
                 "WITNESS -> %%sib  : byte[%zu]\n"
                 "WITNESS -> %%dirs : byte[%u]\n"
                 "stdlib/crypto/merkle/path_secret[%s]"
                 "(%%leaf, %%sib, %%dirs) -> %%root\n",
             L, DEPTH * W, DEPTH, type);
    snprintf(name, sizeof(name), "merkle/path_secret[%s]", type);
    fill_pattern(ext, L + DEPTH * W, 0x24);
    ext[L + DEPTH * W + 0] = 0;
    ext[L + DEPTH * W + 1] = 1;
    roundtrip(name, src, ext, ext_len, NULL, 0, d7, 1, do_prove);
}

/*
 * ring_sig/v1[T](sk, dirs, siblings, root): a 4-member ring, signer at
 * index 1.  Each leaf node is leaf_hash(sk_i); the root is the instance.
 * ext = sk | dirs | siblings.
 */
static void
case_ring_sig(const char *type, const voleith_node_hash_vt *vt, int d7,
              int do_prove)
{
    uint8_t sk[N_LEAVES][MAX_LEAF];
    uint8_t leaf_nodes[N_LEAVES * MAX_NODE];
    uint8_t ext[MAX_LEAF + DEPTH + DEPTH * MAX_NODE];
    uint8_t root[MAX_NODE];
    char src[SRC_CAP], name[128], label[160];
    size_t W = vt->node_bytes;
    size_t skb = vt->fixed_leaf_bytes != 0 ? vt->fixed_leaf_bytes : 16u;
    size_t signer = 1, i;
    int ok = 1;

    snprintf(name, sizeof(name), "ring_sig/v1[%s]", type);

    for (i = 0; i < N_LEAVES; i++) {
        fill_pattern(sk[i], skb, (uint8_t)(0x30 + i));
        if (vt->leaf_hash(sk[i], skb, leaf_nodes + i * W) != 0)
            ok = 0;
    }
    memcpy(ext, sk[signer], skb);
    for (i = 0; i < DEPTH; i++)
        ext[skb + i] = (uint8_t)((signer >> i) & 1u);
    if (ok && voleith_merkle_vt_compute_path(vt, leaf_nodes, N_LEAVES, signer,
                                             ext + skb + DEPTH) != 0)
        ok = 0;
    if (ok && voleith_merkle_vt_build(vt, leaf_nodes, N_LEAVES, root) != 0)
        ok = 0;
    snprintf(label, sizeof(label), "%s: tree built", name);
    check(label, ok);
    if (!ok)
        return;

    snprintf(src, sizeof(src),
             HDR "WITNESS  -> %%sk   : byte[%zu]\n"
                 "WITNESS  -> %%dirs : byte[%u]\n"
                 "WITNESS  -> %%sib  : byte[%zu]\n"
                 "INSTANCE -> %%root : byte[%zu]\n"
                 "stdlib/crypto/ring_sig/v1[%s](%%sk, %%dirs, %%sib, %%root)\n",
             skb, DEPTH, DEPTH * W, W, type);
    roundtrip(name, src, ext, skb + DEPTH + DEPTH * W, root, W, d7, 1,
              do_prove);
    voleith_secure_zero(sk, sizeof(sk));
    voleith_secure_zero(ext, sizeof(ext));
}

/* Indexed-tree field widths: the record is 2*IMT_TB + IMT_IB = 16 bytes,
 * which is within the leaf capacity of every type. */
#define IMT_TB 4u
#define IMT_IB 8u

/*
 * indexed_merkle/nonmember_secret[T](target, low, hi, next_index, siblings,
 * dirs, root): a 4-record indexed tree split at one value,
 *   rec[0] = [00.., split), rec[1] = [split, FF..), rec[2..3] = sentinels,
 * and a target above the split, so the adjacent record is rec[1].  Values
 * compare little-endian (byte 0 is the least significant).
 * ext = target | low | hi | next_index | siblings | dirs.
 */
static void
case_indexed_nonmember(const char *type, const voleith_node_hash_vt *vt, int d7,
                       int do_prove)
{
    static const uint8_t split[IMT_TB] = {0x10, 0x00, 0x00, 0x00};
    static const uint8_t target[IMT_TB] = {0x11, 0x22, 0x33, 0x44};
    uint8_t value[N_LEAVES][IMT_TB], next_value[N_LEAVES][IMT_TB];
    uint8_t next_index[N_LEAVES][IMT_IB];
    voleith_imt_record_t recs[N_LEAVES];
    uint8_t ext[3 * IMT_TB + IMT_IB + DEPTH * MAX_NODE + DEPTH];
    uint8_t sib[DEPTH * MAX_NODE], root[MAX_NODE];
    char src[SRC_CAP], name[128], label[176];
    size_t W = vt->node_bytes;
    size_t adj = 0, off, i;
    int ok = 1;

    snprintf(name, sizeof(name), "indexed_merkle/nonmember_secret[%s]", type);

    memset(next_index, 0, sizeof(next_index));
    memset(value[0], 0x00, IMT_TB);
    memcpy(next_value[0], split, IMT_TB);
    next_index[0][0] = 1;
    memcpy(value[1], split, IMT_TB);
    memset(next_value[1], 0xFF, IMT_TB);
    for (i = 2; i < N_LEAVES; i++) {
        memset(value[i], 0xFF, IMT_TB);
        memset(next_value[i], 0xFF, IMT_TB);
    }
    for (i = 0; i < N_LEAVES; i++) {
        recs[i].value = value[i];
        recs[i].next_value = next_value[i];
        recs[i].next_index = next_index[i];
    }

    if (voleith_imt_vt_build(vt, recs, N_LEAVES, IMT_TB, IMT_IB, root) != 0)
        ok = 0;
    if (ok && voleith_imt_vt_lookup_nonmember(vt, recs, N_LEAVES, IMT_TB,
                                              IMT_IB, target, &adj, sib) != 0)
        ok = 0;
    snprintf(label, sizeof(label), "%s: tree built, adjacent record is 1",
             name);
    check(label, ok && adj == 1);
    if (!ok)
        return;

    off = 0;
    memcpy(ext + off, target, IMT_TB);
    off += IMT_TB;
    memcpy(ext + off, value[adj], IMT_TB);
    off += IMT_TB;
    memcpy(ext + off, next_value[adj], IMT_TB);
    off += IMT_TB;
    memcpy(ext + off, next_index[adj], IMT_IB);
    off += IMT_IB;
    memcpy(ext + off, sib, DEPTH * W);
    off += DEPTH * W;
    for (i = 0; i < DEPTH; i++)
        ext[off + i] = (uint8_t)((adj >> i) & 1u);
    off += DEPTH;

    snprintf(src, sizeof(src),
             HDR "WITNESS  -> %%target : byte[%u]\n"
                 "WITNESS  -> %%low    : byte[%u]\n"
                 "WITNESS  -> %%hi     : byte[%u]\n"
                 "WITNESS  -> %%nidx   : byte[%u]\n"
                 "WITNESS  -> %%sib    : byte[%zu]\n"
                 "WITNESS  -> %%dirs   : byte[%u]\n"
                 "INSTANCE -> %%root   : byte[%zu]\n"
                 "stdlib/crypto/indexed_merkle/nonmember_secret[%s]"
                 "(%%target, %%low, %%hi, %%nidx, %%sib, %%dirs, %%root)\n",
             IMT_TB, IMT_TB, IMT_TB, IMT_IB, DEPTH * W, DEPTH, W, type);
    roundtrip(name, src, ext, off, root, W, d7, 1, do_prove);
}

/* The six hash-parametric entries, in the order test_hash_parametric runs. */
enum {
    E_LEAF,
    E_INODE,
    E_PATH_FROM_LEAF,
    E_PATH_SECRET,
    E_RING_SIG,
    E_INDEXED,
    E_COUNT
};

/*
 * The entry proved by default for each hash, indexed by type_id / 2 (a hash
 * has an even id for its norm type and the next odd id for its d7 type; the
 * order is pinned by test_shipshape_node_hash_types.c).  Each entry appears
 * at least once, so each is proved in both forms; the larger entries are
 * given to the hashes with the smaller circuits.
 */
static const int PROVED_ENTRY[VOLEITH_SHIPSHAPE_NHT_COUNT / 2] = {
    E_INDEXED,        /* aes_dm */
    E_RING_SIG,       /* hirose */
    E_PATH_SECRET,    /* hirose_fixed_32 */
    E_PATH_FROM_LEAF, /* hirose_fixed_96 */
    E_INODE,          /* grostl_256_fixed */
    E_LEAF,           /* grostl_512_fixed */
    E_PATH_FROM_LEAF, /* grostl_256_fixed_128 */
    E_INODE,          /* grostl_512_fixed_256 */
};

static void
test_hash_parametric(void)
{
    size_t n_types = voleith_shipshape_node_hash_types_count;
    size_t ti;
    int seen[E_COUNT] = {0};
    int e, all_seen = 1;

    for (ti = 0; ti < sizeof(PROVED_ENTRY) / sizeof(PROVED_ENTRY[0]); ti++)
        seen[PROVED_ENTRY[ti]] = 1;
    for (e = 0; e < E_COUNT; e++)
        if (!seen[e])
            all_seen = 0;
    check("every hash-parametric entry is proved by default", all_seen);

    check("sixteen node-hash types", n_types == VOLEITH_SHIPSHAPE_NHT_COUNT);

    for (ti = 0; ti < n_types; ti++) {
        const voleith_shipshape_node_hash_type_t *t =
            &voleith_shipshape_node_hash_types[ti];
        /* Even id = norm (v2 set), odd id = d7 (v3 set). */
        int d7 = (t->type_id & 1u) != 0;
        int pe;

        if (t->vt->node_bytes > MAX_NODE || leaf_width(t->vt) > MAX_LEAF) {
            check("node-hash type fits the test buffers", 0);
            continue;
        }
        if (t->type_id / 2u >= sizeof(PROVED_ENTRY) / sizeof(PROVED_ENTRY[0])) {
            check("node-hash type has a proved entry", 0);
            continue;
        }
        pe = PROVED_ENTRY[t->type_id / 2u];

        case_node_hash_leaf(t->name, t->vt, d7, prove_all || pe == E_LEAF);
        case_node_hash_inode(t->name, t->vt, d7, prove_all || pe == E_INODE);
        case_path_from_leaf(t->name, t->vt, d7,
                            prove_all || pe == E_PATH_FROM_LEAF);
        case_path_secret(t->name, t->vt, d7, prove_all || pe == E_PATH_SECRET);
        case_ring_sig(t->name, t->vt, d7, prove_all || pe == E_RING_SIG);
        case_indexed_nonmember(t->name, t->vt, d7,
                               prove_all || pe == E_INDEXED);
    }
}

int
main(int argc, char **argv)
{
    prove_all = argc > 1 && strcmp(argv[1], "full") == 0;

    printf("test_shipshape_all_entries_proof: starting (%s)\n",
           prove_all ? "every case proved" : "default set proved");
    test_standalone();
    test_hash_parametric();
    printf("test_shipshape_all_entries_proof: %d/%d passed\n", pass_count,
           test_count);
    return (pass_count == test_count) ? 0 : 1;
}
