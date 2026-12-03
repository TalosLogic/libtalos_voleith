/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_crt_params.c - the proof-layer id -> paramVOLE bridge is consistent.
 *
 * For each FAEST-EM param-set id, voleith_paramvole_for_id must return the CRT
 * tables whose (lambda, tau, w_grind) match the corresponding v3 public params
 * constant.  This pins the f/s remap in particular: a v3 proof carries the v3
 * tau (e.g. 17 for EM-128f), so the bridge must select the CRT tables built at
 * that same tau, keeping BAVC / VOLE / CRT consistent.  A swapped or identity
 * remap would mismatch tau and fail here.
 */

#include "crt_params.h"
#include "crt_paramvole.h"
#include "proof.h"

#include <stdio.h>

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: %s\n", name);
}

static void
check_id(const char *name, voleith_param_set_id_t id,
         const voleith_params_t *v3)
{
    const vcrt_paramvole_t *pv = voleith_paramvole_for_id(id);
    char buf[96];

    snprintf(buf, sizeof(buf), "%s get", name);
    check(buf, pv != NULL);
    if (pv == NULL)
        return;

    snprintf(buf, sizeof(buf), "%s lambda/tau/w_grind", name);
    check(buf, pv->tables.lambda == v3->lambda && pv->tables.tau == v3->tau &&
                   pv->tables.w_grind == v3->w_grind);
}

int
main(void)
{
    check_id("em_128f", VOLEITH_PARAM_EM_128F, &voleith_params_em_128f_v3);
    check_id("em_128s", VOLEITH_PARAM_EM_128S, &voleith_params_em_128s_v3);
    check_id("em_192f", VOLEITH_PARAM_EM_192F, &voleith_params_em_192f_v3);
    check_id("em_192s", VOLEITH_PARAM_EM_192S, &voleith_params_em_192s_v3);
    check_id("em_256f", VOLEITH_PARAM_EM_256F, &voleith_params_em_256f_v3);
    check_id("em_256s", VOLEITH_PARAM_EM_256S, &voleith_params_em_256s_v3);

    /* Out-of-range id maps to the invalid set and yields no bundle. */
    check("bad id -> count", voleith_param_set_to_vcrt(
                                 (voleith_param_set_id_t)99) == VCRT_SET_COUNT);
    check("bad id -> NULL",
          voleith_paramvole_for_id((voleith_param_set_id_t)99) == NULL);

    printf("test_crt_params: %d/%d checks passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
