/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * crt_params.c - proof-layer bridge to the CRT paramVOLE data.
 */

#include "crt_params.h"

vcrt_set_t
voleith_param_set_to_vcrt(voleith_param_set_id_t id)
{
    switch (id) {
    case VOLEITH_PARAM_EM_128F:
        return VCRT_SET_EM_128F;
    case VOLEITH_PARAM_EM_128S:
        return VCRT_SET_EM_128S;
    case VOLEITH_PARAM_EM_192F:
        return VCRT_SET_EM_192F;
    case VOLEITH_PARAM_EM_192S:
        return VCRT_SET_EM_192S;
    case VOLEITH_PARAM_EM_256F:
        return VCRT_SET_EM_256F;
    case VOLEITH_PARAM_EM_256S:
        return VCRT_SET_EM_256S;
    }
    return VCRT_SET_COUNT; /* out of range; vcrt_paramvole_get returns NULL */
}

const vcrt_paramvole_t *
voleith_paramvole_for_id(voleith_param_set_id_t id)
{
    return vcrt_paramvole_get(voleith_param_set_to_vcrt(id));
}

size_t
voleith_crt_max_hash_rows(unsigned int w_grind)
{
    /*
     * Largest ell' with (ell' - 1)^5 < (6 * 2^(3 * w_grind) - 1) * 2^64, the
     * point up to which the first-round error of FAEST v3 Lemma 10.40 stays
     * below 2^-lambda (derivation in proof.h and docs/SECURITY_FINDINGS.md,
     * N4).  A table, not a computation: the fifth power does not fit 64 bits,
     * and a w_grind with no entry must be rejected rather than extrapolated.
     */
    switch (w_grind) {
    case 6:
        return VOLEITH_V3_MAX_HASH_ROWS_W6;
    case 7:
        return VOLEITH_V3_MAX_HASH_ROWS_W7;
    case 8:
        return VOLEITH_V3_MAX_HASH_ROWS_W8;
    default:
        return 0;
    }
}

int
voleith_crt_length_check(const vcrt_paramvole_t *pv, size_t ell,
                         unsigned int elem_bits, unsigned int dzk)
{
    size_t max;

    if (pv == NULL || elem_bits == 0 || dzk == 0)
        return -1;
    max = voleith_crt_max_hash_rows(pv->tables.w_grind);
    if (max == 0)
        return -1;
    /* dzk - 1 appended mask elements; subtract first so nothing can wrap. */
    if ((size_t)(dzk - 1u) >= max)
        return -1;
    max -= (size_t)(dzk - 1u);
    if (ell > max / elem_bits)
        return -1;
    return 0;
}
