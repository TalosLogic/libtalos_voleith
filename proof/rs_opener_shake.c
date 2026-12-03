/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_opener_shake.c - base-GF(2) SHAKE-XOF designated-opener DEM (out-of-circuit
 * oracle).  See rs_opener_shake.h for the contract.
 */

#include "rs_opener_shake.h"

#include "../core/hash.h" /* voleith_shake128_* / voleith_shake256_*        */
#include "../core/util.h" /* voleith_const_memcmp, voleith_secure_zero       */

#include <ichor/util.h> /* ichor_bitpack_le32 (LSB-first support packing)    */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define RS_OPENER_SHAKE_MAX_ID_BYTES 96u /* 3 * lambda256 / 8 */

uint8_t
voleith_rs_opener_shake_prim_id(const voleith_rs_opener_argus_params_t *params)
{
    if (params == NULL)
        return 0u;
    return (params->lambda == 128u)
               ? (uint8_t)VOLEITH_RS_OPENER_ARGUS_PRIM_SHAKE128
               : (uint8_t)VOLEITH_RS_OPENER_ARGUS_PRIM_SHAKE256;
}

void
voleith_rs_opener_shake_ds_iv(const voleith_rs_opener_argus_params_t *params,
                              uint8_t *ds_iv_out)
{
    if (params == NULL || ds_iv_out == NULL)
        return;
    memcpy(ds_iv_out, params->ds_iv, VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES);
    ds_iv_out[VOLEITH_RS_OPENER_ARGUS_DS_IV_PRIM_OFF] =
        voleith_rs_opener_shake_prim_id(params);
}

int
voleith_rs_opener_shake_keystream(
    const voleith_rs_opener_argus_params_t *params, uint8_t *pad_out,
    size_t pad_len, const uint32_t *indices)
{
    uint8_t ds_iv[VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES];
    uint8_t *msg;
    size_t msg_len;
    ichor_hash_ctx_t ctx;

    if (params == NULL || pad_out == NULL || indices == NULL)
        return VOLEITH_RS_OPENER_EARGS;
    if (pad_len == 0 || pad_len > params->id_max)
        return VOLEITH_RS_OPENER_EARGS;

    /* Preimage = ds_iv (16 B, SHAKE prim_id) || bitpack_le(support). */
    voleith_rs_opener_shake_ds_iv(params, ds_iv);
    msg_len = (size_t)VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES + params->msg_bytes;
    msg = calloc(msg_len, 1);
    if (msg == NULL)
        return VOLEITH_RS_OPENER_ENOMEM;

    memcpy(msg, ds_iv, VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES);
    if (ichor_bitpack_le32(msg + VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES,
                           params->msg_bytes, indices, params->t,
                           params->idx_bits) != 0) {
        voleith_secure_zero(msg, msg_len);
        free(msg);
        return VOLEITH_RS_OPENER_EARGS;
    }

    if (params->lambda == 128u) {
        voleith_shake128_init(&ctx);
        voleith_shake128_absorb(&ctx, msg, msg_len);
        voleith_shake128_squeeze(&ctx, pad_out, pad_len);
    } else {
        voleith_shake256_init(&ctx);
        voleith_shake256_absorb(&ctx, msg, msg_len);
        voleith_shake256_squeeze(&ctx, pad_out, pad_len);
    }

    voleith_secure_zero(&ctx, sizeof(ctx));
    voleith_secure_zero(msg, msg_len);
    free(msg);
    return VOLEITH_RS_OPENER_OK;
}

int
voleith_rs_opener_shake_verify(const voleith_rs_opener_argus_params_t *params,
                               const uint8_t *M, const uint8_t *s,
                               const uint8_t *tag_ct, const uint32_t *indices,
                               const uint8_t *id, size_t id_len)
{
    uint8_t *sprime;
    uint8_t pad[RS_OPENER_SHAKE_MAX_ID_BYTES];
    uint8_t recovered[RS_OPENER_SHAKE_MAX_ID_BYTES];
    size_t i;
    int rc, ret;

    if (params == NULL || M == NULL || s == NULL || tag_ct == NULL ||
        indices == NULL || id == NULL)
        return VOLEITH_RS_OPENER_EARGS;
    if (id_len == 0 || id_len > params->id_max)
        return VOLEITH_RS_OPENER_EARGS;
    if (params->id_max > sizeof(pad))
        return VOLEITH_RS_OPENER_EARGS;

    sprime = calloc(params->block_bytes, 1);
    if (sprime == NULL)
        return VOLEITH_RS_OPENER_ENOMEM;

    /* 1. syndrome relation: recompute s' = M*e^T and require s' == s. */
    rc = voleith_rs_opener_argus_syndrome(params, sprime, M, indices);
    if (rc != VOLEITH_RS_OPENER_OK) {
        ret = rc;
        goto done;
    }
    if (voleith_const_memcmp(sprime, s, params->block_bytes) != 0) {
        ret = VOLEITH_RS_OPENER_ESYNDROME;
        goto done;
    }

    /* 2. DEM: require id == tag_ct XOR keystream(e). */
    rc = voleith_rs_opener_shake_keystream(params, pad, id_len, indices);
    if (rc != VOLEITH_RS_OPENER_OK) {
        ret = rc;
        goto done;
    }
    for (i = 0; i < id_len; i++)
        recovered[i] = (uint8_t)(tag_ct[i] ^ pad[i]);
    ret = (voleith_const_memcmp(recovered, id, id_len) == 0)
              ? VOLEITH_RS_OPENER_OK
              : VOLEITH_RS_OPENER_EIDENTITY;

done:
    voleith_secure_zero(pad, sizeof(pad));
    voleith_secure_zero(recovered, sizeof(recovered));
    if (sprime != NULL) {
        voleith_secure_zero(sprime, params->block_bytes);
        free(sprime);
    }
    return ret;
}
