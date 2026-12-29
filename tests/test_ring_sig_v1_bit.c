/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_ring_sig_v1_bit.c - base-GF(2) (FIPS 202) RSv1 ring signature
 * (ticket N3): sign / verify round trips, message + config-fingerprint
 * binding, the "VRB1" serialization envelope, and a revocation
 * (indexed-Merkle non-membership) round trip.  All proofs run under the
 * v3 base prover (the SHAKE node hash opens at degree 16).
 */

#include "ring_sig_v1_bit.h"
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

/* SHAKE128-256: 32-byte nodes, 2^128 CR, single-permutation node hash. */
static const voleith_node_hash_bit_vt *const H =
    &voleith_node_hash_bit_shake128_256;
#define W 32u

static const voleith_params_t *const PARAMS = &voleith_params_em_128f_v3;

/*
 * Compute a revocation IMT root from an already-hashed record leaf node,
 * walking `depth` levels with deterministic sibling bytes (LSB-first
 * direction from `index`), and emit the sibling path.  Mirrors the
 * in-circuit inode walk, so the resulting root binds the record leaf.
 */
static void
build_rev_tree(const voleith_node_hash_bit_vt *h, const uint8_t *leaf_node,
               size_t depth, size_t index, uint8_t *siblings_out /* depth*W */,
               uint8_t *root_out /* W */)
{
    uint8_t cur[W], sib[W], left[W], right[W];
    size_t level, i;

    memcpy(cur, leaf_node, W);
    for (level = 0; level < depth; level++) {
        for (i = 0; i < W; i++)
            sib[i] = (uint8_t)(0xA3u + level * 11u + i);
        memcpy(siblings_out + level * W, sib, W);

        if ((index >> level) & 1u) {
            memcpy(left, sib, W);
            memcpy(right, cur, W);
        } else {
            memcpy(left, cur, W);
            memcpy(right, sib, W);
        }
        h->inode_hash(left, right, cur);
    }
    memcpy(root_out, cur, W);
}

static void
test_membership(void)
{
    voleith_rs_membership_bit_config_t cfg = {H, NULL, 16u, 2u, 0u};
    const size_t n = 3u, signer = 1u;
    uint8_t sks[3u * 16u];
    uint8_t root[W];
    uint8_t siblings[3u * 2u * W];
    voleith_rs_membership_bit_path_t paths[3];
    voleith_ring_sig_bit_t sig = {0};
    const uint8_t msg[] = "ring sig v1 bit membership";
    size_t i;
    int rc;

    for (i = 0; i < sizeof(sks); i++)
        sks[i] = (uint8_t)(0x11u + i);

    check("ring_build", voleith_rsv1_bit_ring_build(&cfg, sks, n, root, paths,
                                                    siblings) == 0);

    rc = voleith_rsv1_bit_sign(&sig, &cfg, PARAMS, sks + signer * cfg.sk_bytes,
                               root, &paths[signer], NULL, NULL, msg,
                               sizeof(msg), NULL, NULL);
    check("sign", rc == 0 && sig.data != NULL);

    check("verify valid",
          voleith_rsv1_bit_verify(&sig, &cfg, PARAMS, root, NULL, msg,
                                  sizeof(msg), NULL) == 0);

    /* Wrong message -> fs_seed differs -> reject. */
    check("verify rejects wrong message",
          voleith_rsv1_bit_verify(&sig, &cfg, PARAMS, root, NULL, msg,
                                  sizeof(msg) - 1u, NULL) != 0);

    /* Wrong root -> reject (fs_seed binding + instance). */
    {
        uint8_t bad_root[W];
        memcpy(bad_root, root, W);
        bad_root[0] ^= 0x01u;
        check("verify rejects wrong root",
              voleith_rsv1_bit_verify(&sig, &cfg, PARAMS, bad_root, NULL, msg,
                                      sizeof(msg), NULL) != 0);
    }

    /* Config mismatch (different depth_m) -> fs_seed differs -> reject.
     * (A depth-3 cfg is a different ring identity; the signature does not
     * carry over even though the instance root bytes match.) */
    {
        voleith_rs_membership_bit_config_t cfg2 = cfg;
        cfg2.depth_m = 3u;
        check("verify rejects config mismatch",
              voleith_rsv1_bit_verify(&sig, &cfg2, PARAMS, root, NULL, msg,
                                      sizeof(msg), NULL) != 0);
    }

    /* Envelope round trip. */
    {
        size_t plen = voleith_ring_sig_bit_packed_len(&sig);
        uint8_t *buf = malloc(plen);
        voleith_ring_sig_bit_t sig2 = {0};
        size_t written = 0;

        check("envelope pack",
              buf != NULL &&
                  voleith_ring_sig_bit_pack(buf, plen, &written, &sig, &cfg,
                                            PARAMS) == 0 &&
                  written == plen);
        check("envelope unpack", voleith_ring_sig_bit_unpack(
                                     &sig2, buf, plen, &cfg, PARAMS) == 0 &&
                                     sig2.len == sig.len &&
                                     memcmp(sig2.data, sig.data, sig.len) == 0);
        check("unpacked verifies",
              voleith_rsv1_bit_verify(&sig2, &cfg, PARAMS, root, NULL, msg,
                                      sizeof(msg), NULL) == 0);
        /* Unpack under a different param set rejects (params fingerprint). */
        {
            voleith_ring_sig_bit_t sig3 = {0};
            check("envelope unpack rejects param mismatch",
                  voleith_ring_sig_bit_unpack(&sig3, buf, plen, &cfg,
                                              &voleith_params_em_256f_v3) != 0);
            voleith_ring_sig_bit_free(&sig3);
        }
        /* The 1.x envelope version (1) is rejected on the version byte. */
        if (buf != NULL && plen > 4) {
            voleith_ring_sig_bit_t sig3 = {0};
            uint8_t ver = buf[4];

            check("envelope version byte is 2",
                  ver == 2u &&
                      ver == (uint8_t)VOLEITH_RING_SIG_BIT_FORMAT_VERSION);
            buf[4] = 1u;
            check("envelope unpack rejects the 1.x version",
                  voleith_ring_sig_bit_unpack(&sig3, buf, plen, &cfg, PARAMS) !=
                      0);
            voleith_ring_sig_bit_free(&sig3);
            buf[4] = ver;
        }
        voleith_ring_sig_bit_free(&sig2);
        free(buf);
    }

    /* A non-member sk cannot sign: eval fails the root binding. */
    {
        uint8_t outsider[16];
        voleith_ring_sig_bit_t bad = {0};
        for (i = 0; i < 16; i++)
            outsider[i] = 0xEEu;
        check("non-member sign fails",
              voleith_rsv1_bit_sign(&bad, &cfg, PARAMS, outsider, root,
                                    &paths[signer], NULL, NULL, msg,
                                    sizeof(msg), NULL, NULL) != 0);
        voleith_ring_sig_bit_free(&bad);
    }

    voleith_ring_sig_bit_free(&sig);
}

static void
test_revocation(void)
{
    voleith_rs_membership_bit_config_t cfg = {H, NULL, 16u, 2u, 2u};
    const size_t n = 3u, signer = 1u, rev_depth = 2u, rev_idx = 1u;
    uint8_t sks[3u * 16u];
    uint8_t root[W];
    uint8_t siblings[3u * 2u * W];
    voleith_rs_membership_bit_path_t paths[3];
    voleith_ring_sig_bit_t sig = {0};
    const uint8_t msg[] = "ring sig v1 bit revocation";
    /* Adjacent record bracketing the signer's leaf: 0 < leaf < 2^256-1. */
    uint8_t low_value[W], low_next[W];
    uint8_t next_index[VOLEITH_RSV1_BIT_REV_INDEX_BYTES];
    uint8_t leaf_node[W];
    uint8_t rec_pre[2u * W + VOLEITH_RSV1_BIT_REV_INDEX_BYTES];
    uint8_t rec_leaf[W];
    uint8_t rev_root[W];
    uint8_t rev_siblings[2u * W];
    voleith_rs_membership_bit_path_t rev = {0};
    size_t i;

    for (i = 0; i < sizeof(sks); i++)
        sks[i] = (uint8_t)(0x11u + i);

    check("rev ring_build", voleith_rsv1_bit_ring_build(&cfg, sks, n, root,
                                                        paths, siblings) == 0);

    /* Signer's membership leaf node = the IMT non-membership target. */
    H->leaf_hash(sks + signer * cfg.sk_bytes, cfg.sk_bytes, leaf_node);

    memset(low_value, 0x00, W);
    memset(low_next, 0xFF, W);
    memset(next_index, 0x00, sizeof(next_index));

    memcpy(rec_pre, low_value, W);
    memcpy(rec_pre + W, low_next, W);
    memcpy(rec_pre + 2u * W, next_index, sizeof(next_index));
    H->leaf_hash(rec_pre, sizeof(rec_pre), rec_leaf);

    build_rev_tree(H, rec_leaf, rev_depth, rev_idx, rev_siblings, rev_root);

    rev.rev_adj_leaf_index = rev_idx;
    rev.rev_siblings = rev_siblings;
    rev.rev_low_value = low_value;
    rev.rev_low_next = low_next;
    rev.rev_next_index = next_index;

    check("rev sign",
          voleith_rsv1_bit_sign(&sig, &cfg, PARAMS, sks + signer * cfg.sk_bytes,
                                root, &paths[signer], rev_root, &rev, msg,
                                sizeof(msg), NULL, NULL) == 0);
    check("rev verify valid",
          voleith_rsv1_bit_verify(&sig, &cfg, PARAMS, root, rev_root, msg,
                                  sizeof(msg), NULL) == 0);
    check("rev verify rejects wrong rev root",
          voleith_rsv1_bit_verify(&sig, &cfg, PARAMS, root, leaf_node, msg,
                                  sizeof(msg), NULL) != 0);

    voleith_ring_sig_bit_free(&sig);
}

int
main(void)
{
    test_membership();
    test_revocation();
    if (failures == 0)
        printf("all ring_sig_v1_bit tests passed\n");
    else
        printf("%d ring_sig_v1_bit test(s) failed\n", failures);
    return failures == 0 ? 0 : 1;
}
