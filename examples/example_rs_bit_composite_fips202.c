/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * example_rs_bit_composite_fips202.c - a composable base-GF(2) FIPS-202
 * ring signature with V2 (linkable nullifier), V3 (attribute predicate)
 * and V4 (claimable commitment) all enabled, under the v3 base prover.
 */

#include "rs_bit.h"
#include "node_hash_bit_vt.h"
#include "proof.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int
main(void)
{
    const voleith_node_hash_bit_vt *h = &voleith_node_hash_bit_shake128_256;
    const voleith_params_t *params = &voleith_params_em_128f_v3;
    const size_t W = h->node_bytes;
    voleith_rs_bit_attr_field_t field = {4u, VOLEITH_RS_BIT_ATTR_PRED_RANGE};
    voleith_rs_bit_attr_schema_t schema = {1u, &field};
    voleith_rs_bit_config_t cfg;
    const size_t n = 4u, signer = 2u;
    uint8_t sks[4u * 16u], attrs[4u * 4u];
    uint8_t *root = malloc(W), *sib = malloc(n * 2u * W);
    voleith_rs_bit_path_t paths[4];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    uint8_t scope[8], T[W], id[16], rand[16], C[W], bounds[8];
    const uint8_t msg[] = "composite FIPS-202 ring signature";
    size_t i;

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = h;
    cfg.membership.sk_bytes = 16u;
    cfg.membership.depth_m = 2u;
    cfg.attr_schema = &schema;
    cfg.scope_bytes = 8u;
    cfg.enable_commitment = 1;
    cfg.commit_id_bytes = 16u;
    cfg.commit_rand_bytes = 16u;

    for (i = 0; i < sizeof(sks); i++)
        sks[i] = (uint8_t)(0x10u + i);
    for (i = 0; i < n; i++) { /* each member's attribute = 2026 (in range). */
        attrs[i * 4u] = (uint8_t)2026u;
        attrs[i * 4u + 1u] = (uint8_t)(2026u >> 8);
        attrs[i * 4u + 2u] = 0;
        attrs[i * 4u + 3u] = 0;
    }
    memset(scope, 0x7E, 8);
    for (i = 0; i < 16; i++) {
        id[i] = (uint8_t)(0xC0u + i);
        rand[i] = (uint8_t)(0xD0u + i);
    }
    /* RANGE bounds: 2000 <= attr <= 2100. */
    bounds[0] = (uint8_t)2000u;
    bounds[1] = (uint8_t)(2000u >> 8);
    bounds[2] = 0;
    bounds[3] = 0;
    bounds[4] = (uint8_t)2100u;
    bounds[5] = (uint8_t)(2100u >> 8);
    bounds[6] = 0;
    bounds[7] = 0;

    if (root == NULL || sib == NULL) {
        fprintf(stderr, "alloc failed\n");
        goto fail;
    }

    printf("Composite FIPS-202 ring signature (SHAKE128-256, em_128f_v3)\n");
    printf(
        "  modules: membership + attribute(RANGE) + nullifier + commitment\n");

    if (voleith_rs_bit_ring_build(&cfg, sks, attrs, n, root, paths, sib) != 0)
        goto fail;
    if (voleith_rs_bit_nullifier(&cfg, sks + signer * 16u, scope, T) != 0)
        goto fail;
    if (voleith_rs_bit_commitment(&cfg, id, rand, C) != 0)
        goto fail;

    paths[signer].scope = scope;
    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.scope = scope;
    pub.nullifier = T;
    pub.commitment = C;
    pub.bounds = bounds; /* RANGE: low || high (EQ would add a target) */

    if (voleith_rs_bit_sign(&sig, &cfg, params, sks + signer * 16u,
                            attrs + signer * 4u, &paths[signer], id, rand, &pub,
                            msg, sizeof(msg)) != 0) {
        fprintf(stderr, "sign failed\n");
        goto fail;
    }
    printf("  signed as member %zu (index hidden); proof %zu bytes\n", signer,
           sig.len);

    if (voleith_rs_bit_verify(&sig, &cfg, params, &pub, msg, sizeof(msg)) !=
        0) {
        fprintf(stderr, "verify failed\n");
        goto fail;
    }
    printf("  verify: OK (nullifier published for linkability)\n");

    voleith_rs_bit_sig_free(&sig);
    free(root);
    free(sib);
    return 0;

fail:
    voleith_rs_bit_sig_free(&sig);
    free(root);
    free(sib);
    return 1;
}
