/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_crt_portfolio.c - FAEST v3 CRT place-selection known-answer test
 * (block-1 T1.2, first milestone).
 *
 * For each FAEST-EM parameter set it builds the CRT tables and then runs
 * the Appendix B.3 multiple-choice knapsack (crt/crt_places.c).  It gates
 * the result against Table B.1 of the spec: the number of extra places
 * and the total gate count nmult.  For the two lambda=128 sets it also
 * checks the portfolio written out explicitly in Appendix B.8 (the place
 * at infinity ^3, x^5, (x + 1)^5, (x^2 + x + 1)^2, and 2/3/6/9/1
 * single-use irreducibles of degrees 3/4/5/6/8).
 *
 * The derived portfolio is printed for every set so a selection
 * regression is diagnosable at a glance.
 */

#include "crt_places.h"
#include "crt_tables.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

struct set_target {
    vcrt_set_t set;
    const char *name;
    unsigned int n_places;
    unsigned int nmult;
};

/* Spec Table B.1, for the six FAEST-EM sets voleith ships. */
static const struct set_target targets[] = {
    {VCRT_SET_EM_128S, "em_128s", 25, 312},
    {VCRT_SET_EM_128F, "em_128f", 25, 312},
    {VCRT_SET_EM_192S, "em_192s", 33, 504},
    {VCRT_SET_EM_192F, "em_192f", 33, 504},
    {VCRT_SET_EM_256S, "em_256s", 41, 696},
    {VCRT_SET_EM_256F, "em_256f", 41, 704},
};

static const char *
kind_name(vcrt_place_kind_t k)
{
    switch (k) {
    case VCRT_PLACE_INFINITY:
        return "inf";
    case VCRT_PLACE_X:
        return "x";
    case VCRT_PLACE_X_PLUS_1:
        return "x+1";
    default:
        return "q";
    }
}

static void
print_portfolio(const char *name, const vcrt_portfolio_t *pf)
{
    unsigned int by_deg[16];
    unsigned int d;

    printf("  %s: n_places=%u nmult=%u covered=%u (D=%u)\n", name, pf->n_places,
           pf->nmult, pf->covered, pf->deficit);
    printf("    specials:");
    for (unsigned int i = 0; i < pf->n_places; i++) {
        const vcrt_place_t *p = &pf->place[i];
        if (p->kind == VCRT_PLACE_IRRED && p->mult == 1)
            continue;
        printf(" %s^%u(deg%u,c%u)", kind_name(p->kind), p->mult, p->degree,
               p->cost);
    }
    printf("\n    single irreducibles by degree:");
    memset(by_deg, 0, sizeof(by_deg));
    for (unsigned int i = 0; i < pf->n_places; i++) {
        const vcrt_place_t *p = &pf->place[i];
        if (p->kind == VCRT_PLACE_IRRED && p->mult == 1 && p->qdeg < 16)
            by_deg[p->qdeg]++;
    }
    for (d = 2; d < 16; d++)
        if (by_deg[d] > 0)
            printf(" d%u:%u", d, by_deg[d]);
    printf("\n");
}

/*
 * Confirm the explicit lambda=128 portfolio of Appendix B.8.  Expected:
 * infinity^3, x^5, (x+1)^5, (x^2+x+1)^2, and single irreducibles of
 * degrees 3/4/5/6/8 in counts 2/3/6/9/1.
 */
static int
check_lambda128(const vcrt_portfolio_t *pf)
{
    unsigned int inf_m = 0, x_m = 0, xp1_m = 0, d2_m = 0;
    unsigned int cnt[16];

    memset(cnt, 0, sizeof(cnt));
    for (unsigned int i = 0; i < pf->n_places; i++) {
        const vcrt_place_t *p = &pf->place[i];
        switch (p->kind) {
        case VCRT_PLACE_INFINITY:
            inf_m = p->mult;
            break;
        case VCRT_PLACE_X:
            x_m = p->mult;
            break;
        case VCRT_PLACE_X_PLUS_1:
            xp1_m = p->mult;
            break;
        default:
            if (p->qdeg == 2)
                d2_m = p->mult;
            else if (p->mult == 1 && p->qdeg < 16)
                cnt[p->qdeg]++;
            break;
        }
    }
    return inf_m == 3 && x_m == 5 && xp1_m == 5 && d2_m == 2 && cnt[3] == 2 &&
           cnt[4] == 3 && cnt[5] == 6 && cnt[6] == 9 && cnt[7] == 0 &&
           cnt[8] == 1;
}

int
main(void)
{
    size_t ntargets = sizeof(targets) / sizeof(targets[0]);
    vcrt_tables_t *t = calloc(1, sizeof(*t));
    vcrt_portfolio_t *pf = calloc(1, sizeof(*pf));

    if (t == NULL || pf == NULL) {
        printf("FAIL: allocation\n");
        free(t);
        free(pf);
        return 1;
    }

    for (size_t i = 0; i < ntargets; i++) {
        const struct set_target *tg = &targets[i];
        char name[80];

        snprintf(name, sizeof(name), "%s build", tg->name);
        if (voleith_vcrt_build(t, tg->set) != 0 ||
            voleith_vcrt_portfolio_build(t, pf) != 0) {
            check(name, 0);
            continue;
        }
        check(name, 1);

        print_portfolio(tg->name, pf);

        snprintf(name, sizeof(name), "%s #places == %u", tg->name,
                 tg->n_places);
        check(name, pf->n_places == tg->n_places);
        snprintf(name, sizeof(name), "%s nmult == %u", tg->name, tg->nmult);
        check(name, pf->nmult == tg->nmult);
        snprintf(name, sizeof(name), "%s covers deficit", tg->name);
        check(name, pf->covered >= pf->deficit);

        if (tg->set == VCRT_SET_EM_128S || tg->set == VCRT_SET_EM_128F) {
            snprintf(name, sizeof(name), "%s explicit App.B.8 portfolio",
                     tg->name);
            check(name, check_lambda128(pf));
        }
    }

    free(t);
    free(pf);
    printf("test_crt_portfolio: %d/%d checks passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
