/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_crt_assemble.c - per-place known-answer test for the CRT table
 * assembly (block-1 T1.2, per-place stage).
 *
 * For every extra place of every FAEST-EM portfolio it builds the
 * per-place algorithm (crt/crt_assemble.c) and checks, on the full basis
 * of masks ubar = x^i (i in [0, lambda)) and residue vectors delta' = e_j
 * (j in [0, n_delta)), the per-place bilinear identity
 *
 *   (ubar . delta mod P)[c] == O[c] . ((F . ubar) AND (G . delta'))
 *
 * with delta = Wcrt . delta' (so delta = wcrt[j] when delta' = e_j, and
 * ubar . delta = x^i . wcrt[j]).  The left side is read off through the
 * place's own residue map resN applied to the product polynomial, so the
 * residue basis is whatever the place uses.  It also checks nres and the
 * gate count against the portfolio.
 *
 * This isolates the per-place lifting (residue maps, Wcrt composition,
 * output reduction) from the global interpolation that follows.
 */

#include "crt_assemble.h"
#include "crt_places.h"
#include "crt_tables.h"
#include "gf2x.h"

#include <stdint.h>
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

/* Parity of the F2 inner product <a, b>. */
static unsigned int
dot(const gf2x_t *a, const gf2x_t *b)
{
    int p = 0;

    for (unsigned int w = 0; w < GF2X_WORDS; w++)
        p ^= __builtin_popcountll(a->w[w] & b->w[w]);
    return (unsigned int)(p & 1);
}

static const vcrt_set_t sets[] = {VCRT_SET_EM_128S, VCRT_SET_EM_128F,
                                  VCRT_SET_EM_192S, VCRT_SET_EM_192F,
                                  VCRT_SET_EM_256S, VCRT_SET_EM_256F};
static const char *set_names[] = {"em_128s", "em_128f", "em_192s",
                                  "em_192f", "em_256s", "em_256f"};

/*
 * Check the per-place bilinear identity for one place.  rhs[c] is built
 * per mask bit i as XOR of G[e] over the gates e with F[e][i] and O[c][e]
 * set; it must agree, bit j, with the product residue read through resN.
 */
static int
place_identity(const vcrt_tables_t *t, const vcrt_place_algo_t *alg)
{
    gf2x_t rhs[VCRT_PLACE_DEG_MAX];

    for (unsigned int i = 0; i < t->lambda; i++) {
        for (unsigned int c = 0; c < alg->nres; c++)
            voleith_gf2x_zero(&rhs[c]);
        for (unsigned int e = 0; e < alg->ngate; e++) {
            if (!voleith_gf2x_getbit(&alg->F[e], i))
                continue;
            for (unsigned int c = 0; c < alg->nres; c++)
                if ((alg->O[c] >> e) & 1)
                    voleith_gf2x_add(&rhs[c], &rhs[c], &alg->G[e]);
        }
        for (unsigned int j = 0; j < t->n_delta; j++) {
            gf2x_t f;

            voleith_gf2x_shl(&f, &t->wcrt[j],
                             i); /* x^i . delta = x^i . wcrt[j] */
            for (unsigned int c = 0; c < alg->nres; c++) {
                unsigned int lhs = dot(&alg->resN[c], &f);
                unsigned int r = voleith_gf2x_getbit(&rhs[c], j);

                if (lhs != r)
                    return 0;
            }
        }
    }
    return 1;
}

int
main(void)
{
    vcrt_tables_t *t = calloc(1, sizeof(*t));
    vcrt_portfolio_t *pf = calloc(1, sizeof(*pf));
    vcrt_place_algo_t *alg = calloc(1, sizeof(*alg));

    if (t == NULL || pf == NULL || alg == NULL) {
        printf("FAIL: allocation\n");
        return 1;
    }

    for (size_t s = 0; s < sizeof(sets) / sizeof(sets[0]); s++) {
        char name[96];
        int all = 1, sizes = 1;

        snprintf(name, sizeof(name), "%s build", set_names[s]);
        if (voleith_vcrt_build(t, sets[s]) != 0 ||
            voleith_vcrt_portfolio_build(t, pf) != 0) {
            check(name, 0);
            continue;
        }
        check(name, 1);

        for (unsigned int p = 0; p < pf->n_places; p++) {
            const vcrt_place_t *place = &pf->place[p];

            if (voleith_vcrt_place_algo_build(t, place, alg) != 0) {
                all = 0;
                sizes = 0;
                break;
            }
            if (alg->nres != place->degree || alg->ngate != place->cost)
                sizes = 0;
            if (!place_identity(t, alg)) {
                all = 0;
                break;
            }
        }

        snprintf(name, sizeof(name), "%s per-place sizes", set_names[s]);
        check(name, sizes);
        snprintf(name, sizeof(name), "%s per-place bilinear identity",
                 set_names[s]);
        check(name, all);
    }

    free(t);
    free(pf);
    free(alg);
    printf("test_crt_assemble: %d/%d checks passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
