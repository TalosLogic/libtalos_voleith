/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_crt_paramvole.c - the compiled-in paramVOLE data equals the engine.
 *
 * The library's paramVOLE (crt/crt_paramvole.h, defined in the generated
 * crt_tables_data.c) is emitted offline by tools/crt_emit from the clean-room
 * engine.  This test is the guard that the emitter round-trips the engine
 * faithfully: for every FAEST-EM set it rebuilds the moduli + layout
 * (voleith_vcrt_build) and the assembled gate tables (voleith_vcrt_portfolio_build +
 * voleith_vcrt_assemble_build) and compares, field by field over the full fixed-size
 * arrays (so a bad zero-fill is caught too), against vcrt_paramvole_get(set).
 * Byte-exact table values are pinned separately by tests/test_crt_bytexact.c;
 * this test pins the compiled-in copy.
 */

#include "crt_assemble.h"
#include "crt_paramvole.h"
#include "crt_places.h"
#include "crt_tables.h"
#include "gf2x.h"

#include <stdio.h>
#include <stdlib.h>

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

static int
gatemask_eq(const vcrt_gatemask_t *x, const vcrt_gatemask_t *y)
{
    for (unsigned int i = 0; i < VCRT_GATEMASK_WORDS; i++)
        if (x->w[i] != y->w[i])
            return 0;
    return 1;
}

static void
check_set(vcrt_set_t set, const char *name, vcrt_tables_t *t,
          vcrt_portfolio_t *pf, vcrt_assembled_t *as)
{
    const vcrt_paramvole_t *pv = vcrt_paramvole_get(set);
    const vcrt_tables_t *pt;
    const vcrt_assembled_t *pa;
    char buf[96];
    int ok;

    snprintf(buf, sizeof(buf), "%s get", name);
    check(buf, pv != NULL);
    if (pv == NULL)
        return;
    pt = &pv->tables;
    pa = &pv->assembled;

    snprintf(buf, sizeof(buf), "%s build", name);
    check(buf, voleith_vcrt_build(t, set) == 0 &&
                   voleith_vcrt_portfolio_build(t, pf) == 0 &&
                   voleith_vcrt_assemble_build(t, pf, as) == 0);

    /* Tables: moduli + layout. */
    snprintf(buf, sizeof(buf), "%s scalars", name);
    check(buf, pt->lambda == t->lambda && pt->tau == t->tau &&
                   pt->w_grind == t->w_grind && pt->n_delta == t->n_delta &&
                   pt->k == t->k && pt->tau1 == t->tau1);

    ok = 1;
    for (unsigned int i = 0; i < VCRT_TAU_MAX; i++)
        if (pt->di[i] != t->di[i] || pt->start[i] != t->start[i])
            ok = 0;
    snprintf(buf, sizeof(buf), "%s di/start", name);
    check(buf, ok);

    ok = 1;
    for (unsigned int i = 0; i < VCRT_TAU_MAX; i++)
        if (!voleith_gf2x_equal(&pt->Mi[i], &t->Mi[i]))
            ok = 0;
    snprintf(buf, sizeof(buf), "%s Mi", name);
    check(buf, ok);

    snprintf(buf, sizeof(buf), "%s Mtree", name);
    check(buf, voleith_gf2x_equal(&pt->Mtree, &t->Mtree));

    ok = 1;
    for (unsigned int j = 0; j < VCRT_NDELTA_MAX; j++)
        if (!voleith_gf2x_equal(&pt->wcrt[j], &t->wcrt[j]))
            ok = 0;
    snprintf(buf, sizeof(buf), "%s wcrt", name);
    check(buf, ok);

    /* Assembled gate tables: F, G, Wtree, Wgate. */
    snprintf(buf, sizeof(buf), "%s asm scalars", name);
    check(buf, pa->lambda == as->lambda && pa->n_delta == as->n_delta &&
                   pa->N == as->N && pa->nmult == as->nmult &&
                   pa->nres == as->nres);

    ok = 1;
    for (unsigned int e = 0; e < VCRT_NMULT_MAX; e++)
        if (!voleith_gf2x_equal(&pa->F[e], &as->F[e]) ||
            !voleith_gf2x_equal(&pa->G[e], &as->G[e]))
            ok = 0;
    snprintf(buf, sizeof(buf), "%s F/G", name);
    check(buf, ok);

    ok = 1;
    for (unsigned int r = 0; r < VCRT_LAMBDA_MAX; r++)
        if (!voleith_gf2x_equal(&pa->Wtree[r], &as->Wtree[r]) ||
            !gatemask_eq(&pa->Wgate[r], &as->Wgate[r]))
            ok = 0;
    snprintf(buf, sizeof(buf), "%s Wtree/Wgate", name);
    check(buf, ok);
}

int
main(void)
{
    static const struct {
        vcrt_set_t set;
        const char *name;
    } sets[] = {
        {VCRT_SET_EM_128S, "em_128s"}, {VCRT_SET_EM_128F, "em_128f"},
        {VCRT_SET_EM_192S, "em_192s"}, {VCRT_SET_EM_192F, "em_192f"},
        {VCRT_SET_EM_256S, "em_256s"}, {VCRT_SET_EM_256F, "em_256f"},
    };
    vcrt_tables_t *t = calloc(1, sizeof(*t));
    vcrt_portfolio_t *pf = calloc(1, sizeof(*pf));
    vcrt_assembled_t *as = calloc(1, sizeof(*as));

    if (t == NULL || pf == NULL || as == NULL) {
        printf("FAIL: allocation\n");
        free(t);
        free(pf);
        free(as);
        return 1;
    }

    for (size_t s = 0; s < sizeof(sets) / sizeof(sets[0]); s++)
        check_set(sets[s].set, sets[s].name, t, pf, as);

    free(t);
    free(pf);
    free(as);
    printf("test_crt_paramvole: %d/%d checks passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
