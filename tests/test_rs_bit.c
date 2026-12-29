/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_rs_bit.c - composable base-GF(2) (FIPS 202) ring signature
 * (V1/V2/V3/V4): membership, attribute predicates, claimable
 * commitment, linkable nullifier (+ spent-set), and a combined config
 * with revocation.  SHAKE128-256 under the v3 base prover.
 */

#include "rs_bit.h"
#include "node_hash_bit_vt.h"
#include "proof.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

static void
check(const char *name, int ok)
{
    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        failures++;
}

static const voleith_node_hash_bit_vt *const H =
    &voleith_node_hash_bit_shake128_256;
#define W 32u
static const voleith_params_t *const P = &voleith_params_em_128f_v3;

static void
u32le(uint8_t *b, uint32_t v)
{
    b[0] = (uint8_t)v;
    b[1] = (uint8_t)(v >> 8);
    b[2] = (uint8_t)(v >> 16);
    b[3] = (uint8_t)(v >> 24);
}

/* Build an IMT branch root from a record (low||next||idx) with
 * deterministic siblings; returns root + sibling path. */
static void
build_imt(const uint8_t *low, const uint8_t *next, const uint8_t *idx,
          size_t depth, size_t index, uint8_t *sib_out, uint8_t *root_out)
{
    uint8_t pre[2u * W + VOLEITH_RSV1_BIT_REV_INDEX_BYTES];
    uint8_t cur[W], sib[W], l[W], r[W];
    size_t level, i;

    memcpy(pre, low, W);
    memcpy(pre + W, next, W);
    memcpy(pre + 2u * W, idx, VOLEITH_RSV1_BIT_REV_INDEX_BYTES);
    H->leaf_hash(pre, sizeof(pre), cur);

    for (level = 0; level < depth; level++) {
        for (i = 0; i < W; i++)
            sib[i] = (uint8_t)(0x90u + level * 13u + i);
        memcpy(sib_out + level * W, sib, W);
        if ((index >> level) & 1u) {
            memcpy(l, sib, W);
            memcpy(r, cur, W);
        } else {
            memcpy(l, cur, W);
            memcpy(r, sib, W);
        }
        H->inode_hash(l, r, cur);
    }
    memcpy(root_out, cur, W);
}

static void
test_membership(void)
{
    voleith_rs_bit_config_t cfg;
    uint8_t sks[3u * 16u], root[W], sib[3u * 2u * W];
    voleith_rs_bit_path_t paths[3];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    const uint8_t msg[] = "v1 base";
    size_t i;

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = H;
    cfg.membership.sk_bytes = 16u;
    cfg.membership.depth_m = 2u;
    for (i = 0; i < sizeof(sks); i++)
        sks[i] = (uint8_t)(i + 1u);

    check("v1 ring_build", voleith_rs_bit_ring_build(&cfg, sks, NULL, 3u, root,
                                                     paths, sib) == 0);
    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;

    check("v1 sign",
          voleith_rs_bit_sign(&sig, &cfg, P, sks + 16u, NULL, &paths[1], NULL,
                              NULL, &pub, msg, sizeof(msg), NULL, NULL) == 0);
    check("v1 verify", voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg,
                                             sizeof(msg), NULL) == 0);
    check("v1 wrong msg", voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg,
                                                sizeof(msg) - 1, NULL) != 0);

    /* A caller seed changes the signature and is reproducible; the worker
     * count changes neither the bytes nor the verdict. */
    {
        uint8_t seed[32];
        voleith_threading_opts_t two = {2, NULL};
        voleith_rs_bit_sig_t s1 = {0}, s1b = {0}, s1t = {0};
        int ok;

        for (i = 0; i < sizeof(seed); i++)
            seed[i] = (uint8_t)(0xa5u ^ (i * 7u));
        ok =
            voleith_rs_bit_sign(&s1, &cfg, P, sks + 16u, NULL, &paths[1], NULL,
                                NULL, &pub, msg, sizeof(msg), NULL,
                                seed) == 0 &&
            voleith_rs_bit_sign(&s1b, &cfg, P, sks + 16u, NULL, &paths[1], NULL,
                                NULL, &pub, msg, sizeof(msg), NULL,
                                seed) == 0 &&
            voleith_rs_bit_sign(&s1t, &cfg, P, sks + 16u, NULL, &paths[1], NULL,
                                NULL, &pub, msg, sizeof(msg), &two, seed) == 0;
        check("v1 sign with a seed", ok);
        check("v1 seeded signature verifies, one worker and two",
              ok &&
                  voleith_rs_bit_verify(&s1, &cfg, P, &pub, msg, sizeof(msg),
                                        NULL) == 0 &&
                  voleith_rs_bit_verify(&s1, &cfg, P, &pub, msg, sizeof(msg),
                                        &two) == 0);
        check("v1 seed changes the signature",
              ok && s1.len == sig.len &&
                  memcmp(s1.data, sig.data, sig.len) != 0);
        check("v1 same seed, same signature",
              ok && s1.len == s1b.len &&
                  memcmp(s1.data, s1b.data, s1.len) == 0);
        check("v1 worker count does not change the signature",
              ok && s1.len == s1t.len &&
                  memcmp(s1.data, s1t.data, s1.len) == 0);
        voleith_rs_bit_sig_free(&s1);
        voleith_rs_bit_sig_free(&s1b);
        voleith_rs_bit_sig_free(&s1t);
    }
    voleith_rs_bit_sig_free(&sig);
}

static void
test_attributes(void)
{
    voleith_rs_bit_attr_field_t fields[2] = {
        {4u, VOLEITH_RS_BIT_ATTR_PRED_EQ},
        {4u, VOLEITH_RS_BIT_ATTR_PRED_RANGE},
    };
    voleith_rs_bit_attr_schema_t schema = {2u, fields};
    voleith_rs_bit_config_t cfg;
    uint8_t sks[2u * 16u], attrs[2u * 8u], root[W], sib[2u * 2u * W];
    uint8_t bounds[12];
    voleith_rs_bit_path_t paths[2];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    const uint8_t msg[] = "v3 attr";
    size_t i;

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = H;
    cfg.membership.sk_bytes = 16u;
    cfg.membership.depth_m = 1u;
    cfg.attr_schema = &schema;

    for (i = 0; i < sizeof(sks); i++)
        sks[i] = (uint8_t)(0x20u + i);
    /* member 0 attrs: field0 == 0x11223344, field1 = 500 in [100,1000]. */
    for (i = 0; i < 2; i++) {
        u32le(attrs + i * 8u, 0x11223344u);
        u32le(attrs + i * 8u + 4u, 500u);
    }
    u32le(bounds, 0x11223344u); /* EQ target */
    u32le(bounds + 4u, 100u);   /* RANGE low */
    u32le(bounds + 8u, 1000u);  /* RANGE high */

    check("v3 ring_build", voleith_rs_bit_ring_build(&cfg, sks, attrs, 2u, root,
                                                     paths, sib) == 0);
    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.bounds = bounds;

    check("v3 sign",
          voleith_rs_bit_sign(&sig, &cfg, P, sks, attrs, &paths[0], NULL, NULL,
                              &pub, msg, sizeof(msg), NULL, NULL) == 0);
    check("v3 verify", voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg,
                                             sizeof(msg), NULL) == 0);

    /* Wrong EQ target -> fs_seed + instance differ -> reject. */
    {
        uint8_t bad[12];
        voleith_rs_bit_public_t pub2 = pub;
        memcpy(bad, bounds, 12);
        u32le(bad, 0x55555555u);
        pub2.bounds = bad;
        check("v3 wrong bound rejects",
              voleith_rs_bit_verify(&sig, &cfg, P, &pub2, msg, sizeof(msg),
                                    NULL) != 0);
    }
    voleith_rs_bit_sig_free(&sig);

    /* Out-of-range attr: field1 = 50 < low 100 -> circuit eval fails -> sign
     * fails. */
    {
        uint8_t bad_attrs[2u * 8u];
        voleith_rs_bit_sig_t s2 = {0};
        uint8_t root2[W], sib2[2u * 2u * W];
        voleith_rs_bit_path_t p2[2];
        voleith_rs_bit_public_t pub2;
        memcpy(bad_attrs, attrs, sizeof(bad_attrs));
        u32le(bad_attrs + 4u, 50u);
        u32le(bad_attrs + 8u + 4u, 50u);
        voleith_rs_bit_ring_build(&cfg, sks, bad_attrs, 2u, root2, p2, sib2);
        memset(&pub2, 0, sizeof(pub2));
        pub2.membership_root = root2;
        pub2.bounds = bounds;
        check("v3 out-of-range sign fails",
              voleith_rs_bit_sign(&s2, &cfg, P, sks, bad_attrs, &p2[0], NULL,
                                  NULL, &pub2, msg, sizeof(msg), NULL,
                                  NULL) != 0);
        voleith_rs_bit_sig_free(&s2);
    }
}

static void
test_commitment(void)
{
    voleith_rs_bit_config_t cfg;
    uint8_t sks[2u * 16u], root[W], sib[2u * 2u * W];
    uint8_t id[16], rand[16], C[W], Cbad[W];
    voleith_rs_bit_path_t paths[2];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    const uint8_t msg[] = "v4 claim";
    size_t i;

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = H;
    cfg.membership.sk_bytes = 16u;
    cfg.membership.depth_m = 1u;
    cfg.enable_commitment = 1;
    cfg.commit_id_bytes = 16u;
    cfg.commit_rand_bytes = 16u;
    for (i = 0; i < sizeof(sks); i++)
        sks[i] = (uint8_t)(0x30u + i);
    for (i = 0; i < 16; i++) {
        id[i] = (uint8_t)(0xA0u + i);
        rand[i] = (uint8_t)(0xB0u + i);
    }
    check("v4 commitment helper",
          voleith_rs_bit_commitment(&cfg, id, rand, C) == 0);

    voleith_rs_bit_ring_build(&cfg, sks, NULL, 2u, root, paths, sib);
    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.commitment = C;

    check("v4 sign",
          voleith_rs_bit_sign(&sig, &cfg, P, sks, NULL, &paths[0], id, rand,
                              &pub, msg, sizeof(msg), NULL, NULL) == 0);
    check("v4 verify", voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg,
                                             sizeof(msg), NULL) == 0);
    memcpy(Cbad, C, W);
    Cbad[0] ^= 1u;
    {
        voleith_rs_bit_public_t pub2 = pub;
        pub2.commitment = Cbad;
        check("v4 wrong C rejects",
              voleith_rs_bit_verify(&sig, &cfg, P, &pub2, msg, sizeof(msg),
                                    NULL) != 0);
    }
    voleith_rs_bit_sig_free(&sig);
}

static void
test_nullifier(void)
{
    voleith_rs_bit_config_t cfg;
    uint8_t sks[2u * 16u], root[W], sib[2u * 2u * W];
    uint8_t scopeA[8], scopeB[8], TA[W], TA2[W], TB[W];
    voleith_rs_bit_path_t paths[2];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    const uint8_t msg[] = "v2 link";
    size_t i;

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = H;
    cfg.membership.sk_bytes = 16u;
    cfg.membership.depth_m = 1u;
    cfg.scope_bytes = 8u;
    for (i = 0; i < sizeof(sks); i++)
        sks[i] = (uint8_t)(0x40u + i);
    memset(scopeA, 0xAA, 8);
    memset(scopeB, 0xBB, 8);

    voleith_rs_bit_ring_build(&cfg, sks, NULL, 2u, root, paths, sib);

    check("v2 nullifier helper",
          voleith_rs_bit_nullifier(&cfg, sks, scopeA, TA) == 0 &&
              voleith_rs_bit_nullifier(&cfg, sks, scopeA, TA2) == 0 &&
              memcmp(TA, TA2, W) == 0);
    voleith_rs_bit_nullifier(&cfg, sks, scopeB, TB);
    check("v2 linkability: scope changes T", memcmp(TA, TB, W) != 0);

    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.scope = scopeA;
    pub.nullifier = TA;
    paths[0].scope = scopeA;

    check("v2 sign",
          voleith_rs_bit_sign(&sig, &cfg, P, sks, NULL, &paths[0], NULL, NULL,
                              &pub, msg, sizeof(msg), NULL, NULL) == 0);
    check("v2 verify", voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg,
                                             sizeof(msg), NULL) == 0);
    {
        voleith_rs_bit_public_t pub2 = pub;
        pub2.nullifier = TB; /* wrong T for this scope */
        check("v2 wrong T rejects",
              voleith_rs_bit_verify(&sig, &cfg, P, &pub2, msg, sizeof(msg),
                                    NULL) != 0);
    }
    voleith_rs_bit_sig_free(&sig);
}

static void
test_combined_rev_spent(void)
{
    voleith_rs_bit_config_t cfg;
    uint8_t sks[2u * 16u], root[W], sib[2u * 2u * W];
    uint8_t scope[8], T[W], leaf_node[W];
    uint8_t low[W], next[W], idx[VOLEITH_RSV1_BIT_REV_INDEX_BYTES];
    uint8_t rev_root[W], rev_sib[2u * W];
    uint8_t spent_root[W], spent_sib[2u * W];
    voleith_rs_bit_path_t paths[2];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    const uint8_t msg[] = "combined";
    size_t i;

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = H;
    cfg.membership.sk_bytes = 16u;
    cfg.membership.depth_m = 1u;
    cfg.membership.depth_r = 2u;
    cfg.scope_bytes = 8u;
    cfg.depth_s = 2u;
    for (i = 0; i < sizeof(sks); i++)
        sks[i] = (uint8_t)(0x50u + i);
    memset(scope, 0xCC, 8);

    voleith_rs_bit_ring_build(&cfg, sks, NULL, 2u, root, paths, sib);
    voleith_rs_bit_nullifier(&cfg, sks, scope, T);
    H->leaf_hash(sks, 16u, leaf_node); /* owf leaf = owf_hash(sk) (no attrs) */

    memset(low, 0x00, W);
    memset(next, 0xFF, W);
    memset(idx, 0x00, sizeof(idx));

    /* Revocation IMT brackets the signer's membership leaf; spent IMT
     * brackets T.  Both use the 0 < value < 2^256-1 bracket. */
    build_imt(low, next, idx, 2u, 1u, rev_sib, rev_root);
    build_imt(low, next, idx, 2u, 1u, spent_sib, spent_root);

    paths[0].scope = scope;
    paths[0].membership.rev_adj_leaf_index = 1u;
    paths[0].membership.rev_siblings = rev_sib;
    paths[0].membership.rev_low_value = low;
    paths[0].membership.rev_low_next = next;
    paths[0].membership.rev_next_index = idx;
    paths[0].spent_adj_leaf_index = 1u;
    paths[0].spent_siblings = spent_sib;
    paths[0].spent_low_value = low;
    paths[0].spent_low_next = next;
    paths[0].spent_next_index = idx;

    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.revocation_root = rev_root;
    pub.scope = scope;
    pub.nullifier = T;
    pub.spent_root = spent_root;

    check("combined sign",
          voleith_rs_bit_sign(&sig, &cfg, P, sks, NULL, &paths[0], NULL, NULL,
                              &pub, msg, sizeof(msg), NULL, NULL) == 0);
    check("combined verify", voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg,
                                                   sizeof(msg), NULL) == 0);
    voleith_rs_bit_sig_free(&sig);
}

int
main(void)
{
    test_membership();
    test_attributes();
    test_commitment();
    test_nullifier();
    test_combined_rev_spent();
    if (failures == 0)
        printf("all rs_bit tests passed\n");
    else
        printf("%d rs_bit test(s) failed\n", failures);
    return failures == 0 ? 0 : 1;
}
