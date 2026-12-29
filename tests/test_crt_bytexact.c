/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_crt_bytexact.c - byte-exact comparison of the clean-room CRT table
 * engine against the faest-ref v3.0.3 reference tables (block-1 T1).
 *
 * B.6 (tests/test_crt_b6.c) proves our tables are internally correct; this
 * test proves they are the SAME bytes as the reference implementation, so
 * v3 signatures interoperate.  The oracle headers in tests/crt_ref/ are the
 * verbatim output of faest-ref's table generator
 * (tables/vole_mult_tables.cpp, --emit-c) for the six EM parameter sets
 * (EM shares tables with FAEST except at lambda=192).  We never read the
 * generator; only its emitted data.
 *
 * Encoding (from the oracle headers): each row is an F2 bit-vector packed
 * little-endian into uint64 words, bit i in word i/64 at bit i%64.  F and G
 * are nmult rows (over lambda and n_delta); W_TREE and W_GATE are lambda
 * rows (over n_delta and nmult); W_CRT is lambda rows over n_delta, the
 * transpose of our column storage wcrt[j]; TREE_MODULI and M_TREE are the
 * moduli.
 */

#include "crt_assemble.h"
#include "crt_places.h"
#include "crt_tables.h"
#include "gf2x.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* The oracle headers reference FAEST_<set>_LAMBDA / _TAU in their array
 * dimensions but do not define them (faest-ref supplies them via
 * parameters.h); provide them from our pinned params before each include. */
#define FAEST_128S_LAMBDA 128
#define FAEST_128S_TAU 11
#include "crt_ref/tables_128s.h"
#define FAEST_128F_LAMBDA 128
#define FAEST_128F_TAU 17
#include "crt_ref/tables_128f.h"
#define FAEST_EM_192S_LAMBDA 192
#define FAEST_EM_192S_TAU 16
#include "crt_ref/tables_em_192s.h"
#define FAEST_EM_192F_LAMBDA 192
#define FAEST_EM_192F_TAU 25
#include "crt_ref/tables_em_192f.h"
#define FAEST_256S_LAMBDA 256
#define FAEST_256S_TAU 22
#include "crt_ref/tables_256s.h"
#define FAEST_256F_LAMBDA 256
#define FAEST_256F_TAU 33
#include "crt_ref/tables_256f.h"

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

/* One parameter set's reference tables, flattened to uint64 strides. */
struct ref_set {
    vcrt_set_t set;
    const char *name;
    unsigned int lambda;
    unsigned int wgrind;
    unsigned int tau;
    unsigned int nmult;
    const uint64_t *F;
    const uint64_t *G;
    const uint64_t *WT;
    const uint64_t *WG;
    const uint64_t *WC;
    const uint16_t *TM;
    const uint64_t *MT;
    unsigned int fw, gw, wtw, wgw, wcw, mtw;
};

#define REFSET(PFX, SET, NAME)                                                 \
    {                                                                          \
        SET, NAME, FAEST_##PFX##_LAMBDA, FAEST_##PFX##_WGRIND,                 \
            FAEST_##PFX##_TAU, FAEST_##PFX##_NGATES,                           \
            (const uint64_t *)FAEST_##PFX##_F,                                 \
            (const uint64_t *)FAEST_##PFX##_G,                                 \
            (const uint64_t *)FAEST_##PFX##_W_TREE,                            \
            (const uint64_t *)FAEST_##PFX##_W_GATE,                            \
            (const uint64_t *)FAEST_##PFX##_W_CRT, FAEST_##PFX##_TREE_MODULI,  \
            FAEST_##PFX##_M_TREE, FAEST_##PFX##_F_WORDS,                       \
            FAEST_##PFX##_G_WORDS, FAEST_##PFX##_W_TREE_WORDS,                 \
            FAEST_##PFX##_W_GATE_WORDS, FAEST_##PFX##_W_CRT_WORDS,             \
            FAEST_##PFX##_M_TREE_WORDS                                         \
    }

static const struct ref_set sets[] = {
    REFSET(128S, VCRT_SET_EM_128S, "em_128s"),
    REFSET(128F, VCRT_SET_EM_128F, "em_128f"),
    REFSET(EM_192S, VCRT_SET_EM_192S, "em_192s"),
    REFSET(EM_192F, VCRT_SET_EM_192F, "em_192f"),
    REFSET(256S, VCRT_SET_EM_256S, "em_256s"),
    REFSET(256F, VCRT_SET_EM_256F, "em_256f"),
};

/* gf2x row equals the reference's low `words` words, with no stray high bits. */
static int
gf2x_eq(const gf2x_t *g, const uint64_t *ref, unsigned int words)
{
    for (unsigned int w = 0; w < words; w++)
        if (g->w[w] != ref[w])
            return 0;
    for (unsigned int w = words; w < GF2X_WORDS; w++)
        if (g->w[w] != 0)
            return 0;
    return 1;
}

/* Gate mask equals the reference's low `words` words, no stray high bits. */
static int
gatemask_eq(const vcrt_gatemask_t *m, const uint64_t *ref, unsigned int words)
{
    for (unsigned int w = 0; w < words; w++)
        if (m->w[w] != ref[w])
            return 0;
    for (unsigned int w = words; w < VCRT_GATEMASK_WORDS; w++)
        if (m->w[w] != 0)
            return 0;
    return 1;
}

static void
check_set(const struct ref_set *rs, vcrt_tables_t *t, vcrt_portfolio_t *pf,
          vcrt_assembled_t *a)
{
    char name[96];
    unsigned int n_delta;
    int ok;

    snprintf(name, sizeof(name), "%s build", rs->name);
    if (voleith_vcrt_build(t, rs->set) != 0 ||
        voleith_vcrt_portfolio_build(t, pf) != 0 ||
        voleith_vcrt_assemble_build(t, pf, a) != 0) {
        check(name, 0);
        return;
    }
    check(name, 1);
    n_delta = rs->lambda - rs->wgrind;

    snprintf(name, sizeof(name), "%s nmult", rs->name);
    check(name, a->nmult == rs->nmult);

    {
        int fbad = -1, gbad = -1;

        for (unsigned int e = 0; e < rs->nmult; e++)
            if (!gf2x_eq(&a->F[e], rs->F + (size_t)e * rs->fw, rs->fw)) {
                fbad = (int)e;
                break;
            }
        for (unsigned int e = 0; e < rs->nmult; e++)
            if (!gf2x_eq(&a->G[e], rs->G + (size_t)e * rs->gw, rs->gw)) {
                gbad = (int)e;
                break;
            }
        snprintf(name, sizeof(name), "%s F", rs->name);
        check(name, fbad < 0);
        snprintf(name, sizeof(name), "%s G", rs->name);
        check(name, gbad < 0);
        if (fbad >= 0 || gbad >= 0)
            printf(
                "   %s: first F mismatch gate %d, first G mismatch gate %d\n",
                rs->name, fbad, gbad);
    }

    ok = 1;
    for (unsigned int r = 0; r < rs->lambda && ok; r++)
        ok = gf2x_eq(&a->Wtree[r], rs->WT + (size_t)r * rs->wtw, rs->wtw);
    snprintf(name, sizeof(name), "%s Wtree", rs->name);
    check(name, ok);

    ok = 1;
    for (unsigned int r = 0; r < rs->lambda && ok; r++)
        ok = gatemask_eq(&a->Wgate[r], rs->WG + (size_t)r * rs->wgw, rs->wgw);
    snprintf(name, sizeof(name), "%s Wgate", rs->name);
    check(name, ok);

    /* Wcrt: reference row r, bit j equals our column wcrt[j], bit r. */
    ok = 1;
    for (unsigned int r = 0; r < rs->lambda && ok; r++) {
        const uint64_t *row = rs->WC + (size_t)r * rs->wcw;

        for (unsigned int j = 0; j < n_delta; j++) {
            unsigned int ref = (unsigned int)((row[j / 64] >> (j % 64)) & 1);

            if (ref != voleith_gf2x_getbit(&t->wcrt[j], r)) {
                ok = 0;
                break;
            }
        }
    }
    snprintf(name, sizeof(name), "%s Wcrt", rs->name);
    check(name, ok);

    ok = 1;
    for (unsigned int i = 0; i < rs->tau && ok; i++) {
        if (t->Mi[i].w[0] != (uint64_t)rs->TM[i])
            ok = 0;
        for (unsigned int w = 1; w < GF2X_WORDS && ok; w++)
            if (t->Mi[i].w[w] != 0)
                ok = 0;
    }
    snprintf(name, sizeof(name), "%s tree moduli", rs->name);
    check(name, ok);

    snprintf(name, sizeof(name), "%s Mtree", rs->name);
    check(name, gf2x_eq(&t->Mtree, rs->MT, rs->mtw));
}

int
main(void)
{
    vcrt_tables_t *t = calloc(1, sizeof(*t));
    vcrt_portfolio_t *pf = calloc(1, sizeof(*pf));
    vcrt_assembled_t *a = calloc(1, sizeof(*a));

    if (t == NULL || pf == NULL || a == NULL) {
        printf("FAIL: allocation\n");
        return 1;
    }

    for (size_t s = 0; s < sizeof(sets) / sizeof(sets[0]); s++)
        check_set(&sets[s], t, pf, a);

    free(t);
    free(pf);
    free(a);
    printf("test_crt_bytexact: %d/%d checks passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
