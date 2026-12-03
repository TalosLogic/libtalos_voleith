/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * example_ring_sig_v1_bit_fips202.c - a base-GF(2) (FIPS 202) RSv1 ring
 * signature end to end (ticket N3): build a small ring with a SHAKE
 * node hash, sign a message anonymously as one member, verify, and pack
 * the "VRB1" envelope.  Parallel to example_ring_sig_v1_gf8, but with an
 * all-FIPS-202 Merkle tree under the v3 base prover.
 */

#include "ring_sig_v1_bit.h"
#include "node_hash_bit_vt.h"
#include "proof.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int
main(void)
{
    const voleith_node_hash_bit_vt *h = &voleith_node_hash_bit_shake256_512;
    const voleith_params_t *params = &voleith_params_em_256f_v3;
    voleith_rs_membership_bit_config_t cfg = {h, NULL, 32u, 2u, 0u};
    const size_t W = h->node_bytes;
    const size_t n = 3u, signer = 1u;
    uint8_t sks[3u * 32u];
    uint8_t *root = malloc(W);
    uint8_t *siblings = malloc(n * cfg.depth_m * W);
    voleith_rs_membership_bit_path_t paths[3];
    voleith_ring_sig_bit_t sig = {0};
    const uint8_t msg[] = "anonymous member says hello";
    size_t i, plen;
    uint8_t *env = NULL;

    if (root == NULL || siblings == NULL) {
        fprintf(stderr, "alloc failed\n");
        goto fail;
    }
    for (i = 0; i < sizeof(sks); i++)
        sks[i] = (uint8_t)(0x40u + i);

    printf("FIPS-202 ring signature (SHAKE256-512 tree, em_256f_v3)\n");
    printf("  ring: %zu members, depth %zu, %zu-byte nodes\n", n, cfg.depth_m,
           W);

    if (voleith_rsv1_bit_ring_build(&cfg, sks, n, root, paths, siblings) != 0) {
        fprintf(stderr, "ring_build failed\n");
        goto fail;
    }

    if (voleith_rsv1_bit_sign(&sig, &cfg, params, sks + signer * cfg.sk_bytes,
                              root, &paths[signer], NULL, NULL, msg,
                              sizeof(msg)) != 0) {
        fprintf(stderr, "sign failed\n");
        goto fail;
    }
    printf("  signed as member %zu (index hidden); proof %zu bytes\n", signer,
           sig.len);

    if (voleith_rsv1_bit_verify(&sig, &cfg, params, root, NULL, msg,
                                sizeof(msg)) != 0) {
        fprintf(stderr, "verify failed\n");
        goto fail;
    }
    printf("  verify: OK\n");

    plen = voleith_ring_sig_bit_packed_len(&sig);
    env = malloc(plen);
    if (env == NULL ||
        voleith_ring_sig_bit_pack(env, plen, NULL, &sig, &cfg, params) != 0) {
        fprintf(stderr, "pack failed\n");
        goto fail;
    }
    printf("  VRB1 envelope: %zu bytes (%zu header + %zu proof)\n", plen,
           plen - sig.len, sig.len);

    voleith_ring_sig_bit_free(&sig);
    free(env);
    free(root);
    free(siblings);
    return 0;

fail:
    voleith_ring_sig_bit_free(&sig);
    free(env);
    free(root);
    free(siblings);
    return 1;
}
