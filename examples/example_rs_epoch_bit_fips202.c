/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * example_rs_epoch_bit_fips202.c - a forward-secure (V6) base-GF(2)
 * FIPS-202 ring signature.  Each member owns an epoch tree; the signer
 * proves membership of the ring and that the per-epoch secret sk_t sits at
 * the public epoch index, without revealing which member.  After signing,
 * the state is advanced so earlier epochs can no longer be signed for.
 * SHAKE128-256 under the v3 base prover.
 */

#include "rs_bit.h"
#include "rs_epoch_bit.h"
#include "node_hash_bit_vt.h"
#include "proof.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define W 32u
#define DEPTH_E 4u /* 16 epochs */
#define DEPTH_M 2u /* up to 4 members */
#define NMEM 3u

int
main(void)
{
    const voleith_node_hash_bit_vt *h = &voleith_node_hash_bit_shake128_256;
    const voleith_params_t *params = &voleith_params_em_128f_v3;
    voleith_rs_bit_config_t cfg;
    voleith_rs_epoch_bit_state_t states[NMEM];
    voleith_rs_bit_path_t paths[NMEM];
    uint8_t roots[NMEM * W], root[W], sib[NMEM * DEPTH_M * W], master[16];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    const uint8_t msg[] = "forward-secure FIPS-202 ring signature";
    const size_t signer = 1u;
    const uint64_t t = 7u;
    size_t i, j;
    int built = 0;

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = h;
    cfg.membership.sk_bytes = 0; /* V6: no static sk */
    cfg.membership.depth_m = DEPTH_M;
    cfg.depth_e = DEPTH_E;
    cfg.epoch_sk_bytes = 16u;

    printf("Forward-secure FIPS-202 ring signature (SHAKE128-256, "
           "em_128f_v3)\n");
    printf("  %u members, %u epochs each\n", (unsigned)NMEM,
           (unsigned)(1u << DEPTH_E));

    for (i = 0; i < NMEM; i++) {
        for (j = 0; j < 16; j++)
            master[j] = (uint8_t)(0x30u + i * 16u + j);
        if (voleith_rs_epoch_bit_keygen(&cfg, master, NULL, &states[i],
                                        roots + i * W) != 0) {
            fprintf(stderr, "keygen failed\n");
            goto fail;
        }
    }
    built = 1;

    if (voleith_rs_bit_ring_build_epoch(&cfg, roots, NULL, NULL, NMEM, root,
                                        paths, sib) != 0) {
        fprintf(stderr, "ring build failed\n");
        goto fail;
    }

    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.epoch = t;

    if (voleith_rs_epoch_bit_sign(&sig, &states[signer], &cfg, params, NULL,
                                  &paths[signer], NULL, NULL, &pub, msg,
                                  sizeof(msg)) != 0) {
        fprintf(stderr, "sign failed\n");
        goto fail;
    }
    printf("  signed at epoch %llu as member %zu (both hidden); proof %zu "
           "bytes\n",
           (unsigned long long)t, signer, sig.len);

    if (voleith_rs_bit_verify(&sig, &cfg, params, &pub, msg, sizeof(msg)) !=
        0) {
        fprintf(stderr, "verify failed\n");
        goto fail;
    }
    printf("  verify: OK\n");

    /* Forward security: retire every epoch up to t, then show the old
     * epoch key can no longer be derived. */
    if (voleith_rs_epoch_bit_state_advance(&states[signer], t) == 0) {
        uint8_t sk_old[16];
        int gone = voleith_rs_epoch_bit_derive_sk(&states[signer], t - 1u,
                                                  sk_old) != 0;
        printf("  after advance to epoch %llu: epoch %llu key %s\n",
               (unsigned long long)t, (unsigned long long)(t - 1u),
               gone ? "erased (forward secure)" : "STILL PRESENT");
    }

    voleith_rs_bit_sig_free(&sig);
    for (i = 0; i < NMEM; i++)
        voleith_rs_epoch_bit_state_clear(&states[i]);
    return 0;

fail:
    voleith_rs_bit_sig_free(&sig);
    if (built)
        for (i = 0; i < NMEM; i++)
            voleith_rs_epoch_bit_state_clear(&states[i]);
    return 1;
}
