/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_rs_leaf_width_gf8.c - a fixed-width leaf hash never hashes a truncated
 * record.
 *
 * The fixed-width leaf hashes of the GF(2^8) stack take one block
 * (leaf_block_bytes).  Out of circuit, leaf_hash returns -1 for a wider
 * preimage.  The leaf circuit returns void: for a wider preimage it must
 * clear the circuit's ok flag, since a circuit over the first block alone
 * states another relation (a revocation record cut after low_value leaves
 * low_next free, which is not non-membership).  The config validators must
 * reject the ring-signature configurations whose revocation record,
 * spent-set record or commitment preimage is wider than the block of
 * tree_hash, so that such a circuit is not built at all.
 *
 * Checked for all sixteen node hashes:
 *   1. the leaf circuit at the block width leaves the circuit ok, one byte
 *      wider clears the flag (variable-leaf hashes: any width is ok);
 *   2. voleith_rs_membership_validate and voleith_rs_config_validate accept
 *      revocation, spent set and commitment exactly when the record fits,
 *      against a table written out here, and the base configuration without
 *      the module is accepted, so that a rejection is due to the module;
 *   3. the validators agree with leaf_hash on the record itself;
 *   4. voleith_rs_build_circuit follows the validator;
 *   5. the indexed non-membership circuit called directly with a narrow hash
 *      (no validator in the way) leaves the circuit not ok.
 *
 * No witness and no proof: builders and validators only.
 */

#include "rs_gf8.h"
#include "rs_gf8_circuit.h"
#include "rs_membership_gf8.h"
#include "indexed_merkle_vt_gf8_circuit.h"
#include "node_hash_aes_d7_gf8.h"
#include "node_hash_aes_norm_gf8.h"
#include "node_hash_grostl_d7_gf8.h"
#include "node_hash_grostl_norm_gf8.h"
#include "node_hash_hirose_d7_gf8.h"
#include "node_hash_hirose_norm_gf8.h"
#include "node_hash_vt.h"
#include "gf8_circuit.h"
#include "proof.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int pass_count = 0;
static int test_count = 0;

static void
check(const char *what, const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: %s: %s\n", name, what);
}

#define IDX VOLEITH_RSV1_REV_INDEX_BYTES

/*
 * One row per node hash.  block is the leaf capacity the test expects (0 =
 * variable-leaf); rev_fits and spent_fits say whether the revocation record
 * (2 * node_bytes + 8) and the spent-set record (2 * |T| + 8, |T| = 16 for a
 * 128-bit tree and 32 for a 256-bit one) fit.  Written out by hand, not
 * derived from the vt, so that a wrong leaf_block_bytes shows.
 */
typedef struct {
    const char *name;
    const voleith_node_hash_vt *vt;
    size_t block;
    int rev_fits;
    int spent_fits;
} row_t;

static const row_t rows[] = {
    {"aes-dm-norm", &voleith_node_hash_aes_dm_norm, 0, 1, 1},
    {"aes-dm-d7", &voleith_node_hash_aes_dm_d7, 0, 1, 1},
    {"hirose-norm", &voleith_node_hash_hirose_norm, 0, 1, 1},
    {"hirose-d7", &voleith_node_hash_hirose_d7, 0, 1, 1},
    {"hirose-fixed32-norm", &voleith_node_hash_hirose_fixed32_norm, 32, 0, 0},
    {"hirose-fixed32-d7", &voleith_node_hash_hirose_fixed32_d7, 32, 0, 0},
    {"hirose-fixed96-norm", &voleith_node_hash_hirose_fixed96_norm, 96, 1, 1},
    {"hirose-fixed96-d7", &voleith_node_hash_hirose_fixed96_d7, 96, 1, 1},
    {"grostl256-fixed-norm", &voleith_node_hash_grostl256_fixed_norm, 64, 0, 1},
    {"grostl256-fixed-d7", &voleith_node_hash_grostl256_fixed_d7, 64, 0, 1},
    {"grostl256-fixed128-norm", &voleith_node_hash_grostl256_fixed128_norm, 128,
     1, 1},
    {"grostl256-fixed128-d7", &voleith_node_hash_grostl256_fixed128_d7, 128, 1,
     1},
    {"grostl512-fixed-norm", &voleith_node_hash_grostl512_fixed_norm, 128, 0,
     1},
    {"grostl512-fixed-d7", &voleith_node_hash_grostl512_fixed_d7, 128, 0, 1},
    {"grostl512-fixed256-norm", &voleith_node_hash_grostl512_fixed256_norm, 256,
     1, 1},
    {"grostl512-fixed256-d7", &voleith_node_hash_grostl512_fixed256_d7, 256, 1,
     1},
};
#define N_ROWS (sizeof(rows) / sizeof(rows[0]))

#define MAX_WIRES 600u

/* The ok flag after the leaf circuit of `vt` over `n` fresh witness wires. */
static int
leaf_circuit_ok(const voleith_node_hash_vt *vt, size_t n)
{
    voleith_gf8_wire_id w[MAX_WIRES], out[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_circuit_t *c;
    int ok;

    c = voleith_gf8_circuit_new();
    if (c == NULL || n > MAX_WIRES)
        return -1;
    for (size_t i = 0; i < n; i++)
        w[i] = voleith_gf8_add_witness(c);
    vt->leaf_circuit(c, w, n, out);
    ok = voleith_gf8_circuit_ok(c);
    voleith_gf8_circuit_free(c);
    return ok;
}

/* Base composable configuration over `vt`: membership only, sk 16 bytes. */
static voleith_rs_config_t
base_cfg(const voleith_node_hash_vt *vt)
{
    voleith_rs_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = vt;
    cfg.membership.sk_bytes = 16;
    cfg.membership.depth_m = 2;
    return cfg;
}

static void
test_leaf_circuit(const row_t *r)
{
    if (r->block == 0) {
        check("leaf circuit over 200 bytes leaves the circuit ok", r->name,
              leaf_circuit_ok(r->vt, 200) == 1);
        return;
    }
    check("vt advertises the expected leaf block", r->name,
          r->vt->leaf_block_bytes == r->block);
    check("leaf circuit at the block width leaves the circuit ok", r->name,
          leaf_circuit_ok(r->vt, r->block) == 1);
    check("leaf circuit one byte short leaves the circuit ok", r->name,
          leaf_circuit_ok(r->vt, r->block - 1) == 1);
    check("leaf circuit one byte over the block clears the ok flag", r->name,
          leaf_circuit_ok(r->vt, r->block + 1) == 0);
    check("leaf circuit at twice the block clears the ok flag", r->name,
          leaf_circuit_ok(r->vt, 2 * r->block) == 0);
}

static void
test_validators(const row_t *r)
{
    const voleith_node_hash_vt *vt = r->vt;
    const size_t W = vt->node_bytes;
    const voleith_params_t *params =
        W > 32 ? &voleith_params_em_256f_v3 : &voleith_params_em_128f_v3;
    voleith_rs_membership_config_t m;
    voleith_rs_config_t cfg;
    voleith_rs_layout_t L;
    voleith_gf8_circuit_t *c;
    uint8_t rec[2 * VOLEITH_MERKLE_VT_MAX_NODE_BYTES + IDX + 512];
    uint8_t node[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    size_t rec_r, rec_s, wide;
    int v, b;

    memset(rec, 0x5a, sizeof(rec));

    /* ---- V1 membership validator, revocation ---- */
    memset(&m, 0, sizeof(m));
    m.tree_hash = vt;
    m.sk_bytes = vt->fixed_leaf_bytes ? vt->fixed_leaf_bytes : 16;
    m.depth_m = 2;
    check("V1 config without revocation accepted", r->name,
          voleith_rs_membership_validate(&m) == 0);
    m.depth_r = 2;
    check(r->rev_fits ? "V1 revocation accepted" : "V1 revocation rejected",
          r->name, (voleith_rs_membership_validate(&m) == 0) == r->rev_fits);
    check("V1 structural validator agrees", r->name,
          (voleith_rs_membership_validate_structural(&m) == 0) == r->rev_fits);

    /* ---- composable validator ---- */
    cfg = base_cfg(vt);
    check("base config accepted", r->name,
          voleith_rs_config_validate(&cfg) == 0);

    /* revocation */
    cfg = base_cfg(vt);
    cfg.membership.depth_r = 2;
    rec_r = 2 * W + IDX;
    v = voleith_rs_config_validate(&cfg);
    check(r->rev_fits ? "revocation accepted" : "revocation rejected", r->name,
          (v == 0) == r->rev_fits);
    check("revocation: validator agrees with leaf_hash on the record", r->name,
          (v == 0) == (vt->leaf_hash(rec, rec_r, node) == 0));
    c = voleith_gf8_circuit_new();
    b = c != NULL ? voleith_rs_build_circuit(c, &cfg, params, &L) : -1;
    check("revocation: build_circuit follows the validator", r->name,
          c != NULL && (b == 0 && voleith_gf8_circuit_ok(c)) == r->rev_fits);
    voleith_gf8_circuit_free(c);

    /* spent set */
    cfg = base_cfg(vt);
    cfg.scope_bytes = 8;
    check("nullifier alone accepted", r->name,
          voleith_rs_config_validate(&cfg) == 0);
    cfg.depth_s = 2;
    rec_s = 2 * voleith_rs_nullifier_bytes(&cfg) + IDX;
    v = voleith_rs_config_validate(&cfg);
    check(r->spent_fits ? "spent set accepted" : "spent set rejected", r->name,
          (v == 0) == r->spent_fits);
    check("spent set: validator agrees with leaf_hash on the record", r->name,
          (v == 0) == (vt->leaf_hash(rec, rec_s, node) == 0));
    c = voleith_gf8_circuit_new();
    b = c != NULL ? voleith_rs_build_circuit(c, &cfg, params, &L) : -1;
    check("spent set: build_circuit follows the validator", r->name,
          c != NULL && (b == 0 && voleith_gf8_circuit_ok(c)) == r->spent_fits);
    voleith_gf8_circuit_free(c);

    /* commitment: 16 + 16 fits every hash */
    cfg = base_cfg(vt);
    cfg.enable_commitment = 1;
    cfg.commit_id_bytes = 16;
    cfg.commit_rand_bytes = 16;
    check("commitment of 32 bytes accepted", r->name,
          voleith_rs_config_validate(&cfg) == 0);
    if (r->block != 0) {
        /* id || rand filling the block: accepted; one byte more: rejected */
        cfg.commit_rand_bytes = r->block - 16;
        check("commitment filling the block accepted", r->name,
              voleith_rs_config_validate(&cfg) == 0);
        cfg.commit_rand_bytes = r->block - 15;
        wide = cfg.commit_id_bytes + cfg.commit_rand_bytes;
        check("commitment one byte over the block rejected", r->name,
              voleith_rs_config_validate(&cfg) != 0);
        check("commitment: leaf_hash refuses that preimage", r->name,
              vt->leaf_hash(rec, wide, node) != 0);
        c = voleith_gf8_circuit_new();
        check("commitment over the block: build_circuit fails", r->name,
              c != NULL && voleith_rs_build_circuit(c, &cfg, params, &L) != 0);
        voleith_gf8_circuit_free(c);
    } else {
        cfg.commit_rand_bytes = 200;
        check("commitment of 216 bytes accepted (variable leaf)", r->name,
              voleith_rs_config_validate(&cfg) == 0);
    }
}

/*
 * The indexed non-membership circuit called directly, with no validator in
 * the way: over a hash whose block does not hold the record the circuit must
 * come out not ok; over one that holds it, ok.
 */
static void
test_direct_builder(const row_t *r)
{
    const voleith_node_hash_vt *vt = r->vt;
    const size_t W = vt->node_bytes;
    voleith_gf8_wire_id target[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_wire_id low[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_wire_id next[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_wire_id sib[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_wire_id root[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_wire_id idx[IDX], dir[1];
    voleith_gf8_circuit_t *c;
    int rc, ok;

    c = voleith_gf8_circuit_new();
    if (c == NULL) {
        check("circuit_new", r->name, 0);
        return;
    }
    for (size_t i = 0; i < W; i++) {
        target[i] = voleith_gf8_add_witness(c);
        low[i] = voleith_gf8_add_witness(c);
        next[i] = voleith_gf8_add_witness(c);
        sib[i] = voleith_gf8_add_witness(c);
    }
    for (size_t i = 0; i < IDX; i++)
        idx[i] = voleith_gf8_add_witness(c);
    dir[0] = voleith_gf8_add_witness(c);
    rc = voleith_merkle_vt_gf8_indexed_nonmember_circuit_secret_dir(
        c, vt, target, W, low, next, idx, IDX, sib, dir, 1, root);
    ok = rc == 0 && voleith_gf8_circuit_ok(c);
    check(r->rev_fits ? "direct non-membership circuit is ok"
                      : "direct non-membership circuit is not ok",
          r->name, ok == r->rev_fits);
    voleith_gf8_circuit_free(c);
}

int
main(void)
{
    printf("=== fixed-width leaf hashes: no truncated record ===\n");
    for (size_t i = 0; i < N_ROWS; i++) {
        test_leaf_circuit(&rows[i]);
        test_validators(&rows[i]);
        test_direct_builder(&rows[i]);
    }
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
