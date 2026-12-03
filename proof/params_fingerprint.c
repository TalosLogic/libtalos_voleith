/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * params_fingerprint.c - Compute the 16-byte SHAKE-128 params fingerprint.
 *
 * See params_fingerprint.h for the canonical serialization spec.
 */

#include "params_fingerprint.h"

#include "../core/hash.h"
#include "../core/util.h"
#include "proof_header.h" /* voleith_fs_kind_t, voleith_bavc_kind_t */

#include <string.h>

int
voleith_params_fingerprint(const voleith_params_t *params,
                           uint8_t out[VOLEITH_PARAMS_FINGERPRINT_BYTES])
{
    voleith_hash_ctx_t ctx;
    static const uint8_t domain_tag[] =
        VOLEITH_PARAMS_FINGERPRINT_DOMAIN_TAG "\x00";
    /*
     * The 6-byte trailing block after fs_kind||bavc_kind carries the vole_kind
     * discriminator in byte 0 (FAEST_V3_MIGRATION_DESIGN.md §9.1); bytes 1..5
     * stay zero.  v2 (vole_kind 0) leaves the absorbed stream unchanged, so the
     * v2 params fingerprint is byte-identical.  This is load-bearing: the three
     * small (`s`) v3 sets are numerically identical to v2, so this byte is the
     * only thing distinguishing their fingerprints.
     */
    uint8_t vole_pad[6] = {0};
    uint8_t fs_bavc[2];
    int rc = 0;

    if (params == NULL || out == NULL)
        return -1;

    voleith_shake128_init(&ctx);

    /* Subtract 1 to drop the compiler's implicit '\0' terminator on
     * the string literal; only the explicit 0x00 we glued on belongs
     * in the absorbed bytes. */
    rc |= voleith_shake128_absorb(&ctx, domain_tag, sizeof(domain_tag) - 1);

    rc |= voleith_shake128_absorb_u32_le(&ctx, (uint32_t)params->lambda);
    rc |= voleith_shake128_absorb_u32_le(&ctx, (uint32_t)params->tau);
    rc |= voleith_shake128_absorb_u32_le(&ctx, (uint32_t)params->w_grind);
    rc |= voleith_shake128_absorb_u32_le(&ctx, (uint32_t)params->n_leafcom);
    rc |= voleith_shake128_absorb_u32_le(&ctx, (uint32_t)params->T_open);

    fs_bavc[0] = (uint8_t)params->fs_kind;
    fs_bavc[1] = (uint8_t)params->bavc_kind;
    rc |= voleith_shake128_absorb(&ctx, fs_bavc, sizeof(fs_bavc));

    vole_pad[0] = (uint8_t)params->vole_kind;
    rc |= voleith_shake128_absorb(&ctx, vole_pad, sizeof(vole_pad));

    /* rc accumulates the absorb returns: nonzero only on absorb-after-squeeze,
     * unreachable here (single squeeze below) but propagated defensively. */
    if (rc != 0) {
        voleith_hash_ctx_clear(&ctx);
        return -1;
    }

    voleith_shake128_squeeze(&ctx, out, VOLEITH_PARAMS_FINGERPRINT_BYTES);
    voleith_hash_ctx_clear(&ctx);

    return 0;
}
