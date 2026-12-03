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
