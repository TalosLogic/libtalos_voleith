/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_opener_shake.c - base-GF(2) SHAKE-XOF designated-opener DEM (out-of-circuit
 * oracle).  See rs_opener_shake.h for the contract.
 */

#include "rs_opener_shake.h"

#include "../core/ct_mask.h"
#include "../core/hash.h" /* voleith_shake128_* / voleith_shake256_*        */
#include "../core/stack_scrub.h"
#include "../core/util.h" /* voleith_const_memcmp, voleith_secure_zero       */

#include <ichor/util.h> /* ichor_bitpack_le32 (LSB-first support packing)    */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define RS_OPENER_SHAKE_MAX_ID_BYTES 96u /* 3 * lambda256 / 8 */

/* 1 when `params` is the library's own row for its set (see
 * rs_opener_argus_gf8.c): a struct built or copied by the caller is refused. */
static int
shake_params_named(const voleith_rs_opener_argus_params_t *params)
{
    return params != NULL &&
           params == voleith_rs_opener_argus_params(params->set);
}

uint8_t
voleith_rs_opener_shake_prim_id(const voleith_rs_opener_argus_params_t *params)
{
    if (!shake_params_named(params))
        return 0u;
    return (params->lambda == 128u)
               ? (uint8_t)VOLEITH_RS_OPENER_ARGUS_PRIM_SHAKE128
               : (uint8_t)VOLEITH_RS_OPENER_ARGUS_PRIM_SHAKE256;
}

void
voleith_rs_opener_shake_ds_iv(const voleith_rs_opener_argus_params_t *params,
                              uint8_t *ds_iv_out)
{
    if (!shake_params_named(params) || ds_iv_out == NULL)
        return;
    memcpy(ds_iv_out, params->ds_iv, VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES);
    ds_iv_out[VOLEITH_RS_OPENER_ARGUS_DS_IV_PRIM_OFF] =
        voleith_rs_opener_shake_prim_id(params);
}

VOLEITH_SECRET_BODY static int
voleith_rs_opener_shake_keystream_body(
    const voleith_rs_opener_argus_params_t *params, uint8_t *pad_out,
    size_t pad_len, const uint32_t *indices)
{
    voleith_builder_enter();
    uint8_t ds_iv[VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES];
    uint8_t *msg;
    size_t msg_len;
    ichor_hash_ctx_t ctx;

    if (params == NULL || pad_out == NULL || indices == NULL)
        return VOLEITH_RS_OPENER_EARGS;
    if (!shake_params_named(params))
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

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
int
voleith_rs_opener_shake_keystream(
    const voleith_rs_opener_argus_params_t *params, uint8_t *pad_out,
    size_t pad_len, const uint32_t *indices)
{
    int rc;

    rc = voleith_rs_opener_shake_keystream_body(params, pad_out, pad_len,
                                                indices);
    voleith_builder_leave();
    return rc;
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
    unsigned int syn_bad, id_bad;
    size_t i;
    int rc, ret;

    if (params == NULL || M == NULL || s == NULL || tag_ct == NULL ||
        indices == NULL || id == NULL)
        return VOLEITH_RS_OPENER_EARGS;
    if (!shake_params_named(params))
        return VOLEITH_RS_OPENER_EARGS;
    if (id_len == 0 || id_len > params->id_max)
        return VOLEITH_RS_OPENER_EARGS;
    if (params->id_max > sizeof(pad))
        return VOLEITH_RS_OPENER_EARGS;
    /* The canonical (strictly ascending) order only: another order of the
     * same support gives the same syndrome and another keystream, and so
     * another identity.  No early exit over the support. */
    {
        uint32_t bad = 0, k;

        for (k = 1; k < params->t; k++)
            bad |= (uint32_t)(indices[k - 1u] >= indices[k]);
        if (bad != 0u)
            return VOLEITH_RS_OPENER_EARGS;
    }

    sprime = calloc(params->block_bytes, 1);
    if (sprime == NULL)
        return VOLEITH_RS_OPENER_ENOMEM;

    /*
     * Both stages always run, and the status is chosen at the end: a
     * syndrome that does not match does not end the call before the
     * keystream, so the time of the call does not say which of the two
     * checks failed (rs_opener_gf8.h: the status is not an openability
     * oracle).  The exits that remain are on a callee's own refusal.
     */

    /* 1. syndrome relation: recompute s' = M*e^T and require s' == s. */
    rc = voleith_rs_opener_argus_syndrome(params, sprime, M, indices);
    if (rc != VOLEITH_RS_OPENER_OK) {
        ret = rc;
        goto done;
    }
    syn_bad = voleith_ct_nonzero_int(
        voleith_const_memcmp(sprime, s, params->block_bytes));

    /* 2. DEM: require id == tag_ct XOR keystream(e). */
    rc = voleith_rs_opener_shake_keystream(params, pad, id_len, indices);
    if (rc != VOLEITH_RS_OPENER_OK) {
        ret = rc;
        goto done;
    }
    for (i = 0; i < id_len; i++)
        recovered[i] = (uint8_t)(tag_ct[i] ^ pad[i]);
    id_bad =
        voleith_ct_nonzero_int(voleith_const_memcmp(recovered, id, id_len));
    ret = voleith_ct_select_int(
        syn_bad, VOLEITH_RS_OPENER_ESYNDROME,
        voleith_ct_select_int(id_bad, VOLEITH_RS_OPENER_EIDENTITY,
                              VOLEITH_RS_OPENER_OK));

done:
    voleith_secure_zero(pad, sizeof(pad));
    voleith_secure_zero(recovered, sizeof(recovered));
    if (sprime != NULL) {
        voleith_secure_zero(sprime, params->block_bytes);
        free(sprime);
    }
    return ret;
}
