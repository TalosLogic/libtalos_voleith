/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_shipshape_examples.c - the example `.ship` corpus parses, and the
 * composed public-direction Merkle path proves and verifies.
 *
 * Loads each shipped example from tests/data/shipshape/ through the public
 * file entry point and asserts it parses to a circuit (return 0).  This is
 * the build-time guard that the hand-written corpus stays valid as the
 * grammar evolves.
 *
 * merkle_path_public.ship composes its path from node_hash/leaf and
 * node_hash/inode.  It is run end to end over a real 4-leaf tree built with
 * the aes_dm_norm software hash: witness generation, prove, verify, and a
 * rejection for a wrong public root.
 *
 * range_check.ship and threshold_lt.ship use the comparison opcodes.  Each
 * is run end to end on a hashed value: range_check.ship (ASSERT_IN_RANGE,
 * vector ASSERT_EQUAL, norm leaf hash) on a v2 set, threshold_lt.ship (BIT,
 * ASSERT_LT, degree-7 leaf hash) on a v3 set, each with a rejection for a
 * public bound the value does not meet.
 */

#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "merkle_vt_gf8_helpers.h"
#include "node_hash_vt.h"
#include "shipshape.h"
#include "shipshape_witness.h"
#include "util.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef VOLEITH_TEST_SOURCE_DIR
#define VOLEITH_TEST_SOURCE_DIR "."
#endif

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

static const char *const EXAMPLES[] = {
    "aes128_key_knowledge.ship",   "cmac_tag_verify.ship",
    "merkle_path_public.ship",     "merkle_path_secret.ship",
    "anon_membership_hirose.ship", "kvac_revocation_hirose.ship",
    "ring_sig_v1_hirose.ship",     "range_check.ship",
    "threshold_lt.ship",           "kdf_derive.ship",
    "raw_aes128_norm.ship",        "raw_aes128_d7.ship",
};

static void
parse_example(const char *file)
{
    voleith_shipshape_parsed_t p;
    char path[512];
    int r;

    snprintf(path, sizeof(path), "%s/tests/data/shipshape/%s",
             VOLEITH_TEST_SOURCE_DIR, file);
    r = voleith_shipshape_parse_file(&p, path, NULL);
    check(file, r == 0 && p.circuit != NULL &&
                    voleith_gf8_circuit_wire_count(p.circuit) > 0);
    voleith_shipshape_parsed_free(&p);
}

static const uint8_t FS_SEED[16] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                                    0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
                                    0xDD, 0xEE, 0xFF, 0x01};

/*
 * merkle_path_public.ship end to end.
 *
 * The file fixes the directions to {0, 1}: the leaf is the left child at
 * level 0 and the level-0 node is the right child at level 1, which is leaf
 * index 2 of a 4-leaf tree.  ext (declaration order) = leaf(16) | sib0(16) |
 * sib1(16); instance = root(16).  voleith_merkle_vt_compute_path writes the
 * siblings level 0 first, the order the file declares them in.
 */
static void
test_merkle_path_public_proof(void)
{
    const voleith_node_hash_vt *vt = &voleith_node_hash_aes_dm_norm;
    const voleith_params_t *params = &voleith_params_em_128f;
    voleith_shipshape_parsed_t p;
    voleith_proof_t proof;
    uint8_t leaves[4][16], leaf_nodes[4 * 16];
    uint8_t ext[16 + 32], root[16], wrong_root[16];
    uint8_t *wit = NULL;
    size_t wit_len = 0;
    char path[512];
    int r;

    for (size_t i = 0; i < 4; i++) {
        for (size_t j = 0; j < 16; j++)
            leaves[i][j] = (uint8_t)(0x30u + 17u * i + j);
        if (vt->leaf_hash(leaves[i], 16, leaf_nodes + 16 * i) != 0) {
            check("public path: leaf hash", 0);
            return;
        }
    }
    memcpy(ext, leaves[2], 16);
    r = voleith_merkle_vt_compute_path(vt, leaf_nodes, 4, 2, ext + 16);
    check("public path: sibling path", r == 0);
    r = voleith_merkle_vt_build(vt, leaf_nodes, 4, root);
    check("public path: root", r == 0);

    snprintf(path, sizeof(path),
             "%s/tests/data/shipshape/merkle_path_public.ship",
             VOLEITH_TEST_SOURCE_DIR);
    r = voleith_shipshape_parse_file(&p, path, NULL);
    check("public path: parses", r == 0 && p.circuit != NULL);
    if (r != 0 || p.circuit == NULL) {
        voleith_shipshape_parsed_free(&p);
        return;
    }
    check("public path: three registry regions", p.n_regions == 3);

    r = voleith_shipshape_witness_gen(&p, ext, sizeof(ext), root, sizeof(root),
                                      VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK, &wit,
                                      &wit_len);
    check("public path: witness gen", r == 0 && wit != NULL);
    if (r == 0 && wit != NULL) {
        r = voleith_gf8_prove(&proof, params, p.circuit, wit, wit_len, root,
                              sizeof(root), FS_SEED, sizeof(FS_SEED), NULL,
                              NULL);
        check("public path: prove", r == 0);
        if (r == 0) {
            r = voleith_gf8_verify(&proof, params, p.circuit, root,
                                   sizeof(root), FS_SEED, sizeof(FS_SEED),
                                   NULL);
            check("public path: verify accepts", r == 0);

            memcpy(wrong_root, root, sizeof(root));
            wrong_root[0] ^= 0x01;
            r = voleith_gf8_verify(&proof, params, p.circuit, wrong_root,
                                   sizeof(wrong_root), FS_SEED, sizeof(FS_SEED),
                                   NULL);
            check("public path: verify rejects a wrong root", r != 0);
            voleith_proof_free(&proof);
        }
    }

    if (wit != NULL)
        voleith_secure_zero(wit, wit_len);
    free(wit);
    voleith_shipshape_parsed_free(&p);
}

/*
 * Parse `file`, generate the witness from (ext, inst), prove on `params`
 * and verify; then verify the same proof against `bad_inst`, a public input
 * the secret value does not satisfy, which must be rejected.  Records named
 * checks; frees everything.
 */
static void
prove_example(const char *file, const voleith_params_t *params,
              const uint8_t *ext, size_t ext_len, const uint8_t *inst,
              const uint8_t *bad_inst, size_t inst_len, unsigned int qs_degree)
{
    voleith_shipshape_parsed_t p;
    voleith_proof_t proof;
    uint8_t *wit = NULL;
    size_t wit_len = 0;
    char path[512], label[96];
    int r;

    snprintf(path, sizeof(path), "%s/tests/data/shipshape/%s",
             VOLEITH_TEST_SOURCE_DIR, file);
    r = voleith_shipshape_parse_file(&p, path, NULL);
    snprintf(label, sizeof(label), "%s: parses", file);
    check(label, r == 0 && p.circuit != NULL);
    if (r != 0 || p.circuit == NULL) {
        voleith_shipshape_parsed_free(&p);
        return;
    }
    snprintf(label, sizeof(label), "%s: opening degree %u", file, qs_degree);
    check(label, voleith_gf8_circuit_qs_degree(p.circuit) == qs_degree);

    r = voleith_shipshape_witness_gen(&p, ext, ext_len, inst, inst_len,
                                      VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK, &wit,
                                      &wit_len);
    snprintf(label, sizeof(label), "%s: witness gen", file);
    check(label, r == 0 && wit != NULL);
    if (r == 0 && wit != NULL) {
        r = voleith_gf8_prove(&proof, params, p.circuit, wit, wit_len, inst,
                              inst_len, FS_SEED, sizeof(FS_SEED), NULL, NULL);
        snprintf(label, sizeof(label), "%s: prove", file);
        check(label, r == 0);
        if (r == 0) {
            r = voleith_gf8_verify(&proof, params, p.circuit, inst, inst_len,
                                   FS_SEED, sizeof(FS_SEED), NULL);
            snprintf(label, sizeof(label), "%s: verify accepts", file);
            check(label, r == 0);

            r = voleith_gf8_verify(&proof, params, p.circuit, bad_inst,
                                   inst_len, FS_SEED, sizeof(FS_SEED), NULL);
            snprintf(label, sizeof(label), "%s: verify rejects an unmet bound",
                     file);
            check(label, r != 0);
            voleith_proof_free(&proof);
        }
    }

    /* The generator refuses the unmet bound outright. */
    {
        uint8_t *bad_wit = NULL;
        size_t bad_len = 0;

        r = voleith_shipshape_witness_gen(&p, ext, ext_len, bad_inst, inst_len,
                                          VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK,
                                          &bad_wit, &bad_len);
        snprintf(label, sizeof(label), "%s: self-check refuses an unmet bound",
                 file);
        check(label, r != 0);
        if (r == 0 && bad_wit != NULL) {
            voleith_secure_zero(bad_wit, bad_len);
            free(bad_wit);
        }
    }

    if (wit != NULL)
        voleith_secure_zero(wit, wit_len);
    free(wit);
    voleith_shipshape_parsed_free(&p);
}

/*
 * range_check.ship.  ext (declaration order) = value(4) | salt(12);
 * instance = digest(16) | low(4) | high(4), with the three integers
 * little-endian.  value = 12345 lies in [10000, 20000] and not in
 * [12346, 20000].
 */
static void
test_range_check_proof(void)
{
    const voleith_node_hash_vt *vt = &voleith_node_hash_aes_dm_norm;
    static const uint8_t bounds[8] = {0x10, 0x27, 0x00, 0x00,  /* 10000 */
                                      0x20, 0x4E, 0x00, 0x00}; /* 20000 */
    uint8_t ext[16], inst[24], bad_inst[24];

    ext[0] = 0x39; /* 12345 = 0x00003039 */
    ext[1] = 0x30;
    ext[2] = 0x00;
    ext[3] = 0x00;
    for (size_t j = 4; j < 16; j++)
        ext[j] = (uint8_t)(0x40u + j);
    if (vt->leaf_hash(ext, sizeof(ext), inst) != 0) {
        check("range check: leaf hash", 0);
        return;
    }
    memcpy(inst + 16, bounds, sizeof(bounds));
    memcpy(bad_inst, inst, sizeof(inst));
    bad_inst[16] = 0x3A; /* low = 12346 */
    bad_inst[17] = 0x30;

    prove_example("range_check.ship", &voleith_params_em_128f, ext, sizeof(ext),
                  inst, bad_inst, sizeof(inst), 2);
}

/*
 * threshold_lt.ship.  ext = attr(1) | salt(15); instance = digest(16) |
 * limit(1).  attr = 17 is below the limit 18 and not below the limit 17.
 * The less-than constraint of width 8 gives opening degree 9, above the
 * degree 7 of the hash.
 */
static void
test_threshold_lt_proof(void)
{
    const voleith_node_hash_vt *vt = &voleith_node_hash_aes_dm_d7;
    uint8_t ext[16], inst[17], bad_inst[17];

    ext[0] = 17;
    for (size_t j = 1; j < 16; j++)
        ext[j] = (uint8_t)(0x40u + j);
    if (vt->leaf_hash(ext, sizeof(ext), inst) != 0) {
        check("threshold: leaf hash", 0);
        return;
    }
    inst[16] = 18;
    memcpy(bad_inst, inst, sizeof(inst));
    bad_inst[16] = 17;

    prove_example("threshold_lt.ship", &voleith_params_em_128f_v3, ext,
                  sizeof(ext), inst, bad_inst, sizeof(inst), 9);
}

int
main(void)
{
    printf("test_shipshape_examples: starting\n");
    for (size_t i = 0; i < sizeof(EXAMPLES) / sizeof(EXAMPLES[0]); i++)
        parse_example(EXAMPLES[i]);
    test_merkle_path_public_proof();
    test_range_check_proof();
    test_threshold_lt_proof();
    printf("test_shipshape_examples: %d/%d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
