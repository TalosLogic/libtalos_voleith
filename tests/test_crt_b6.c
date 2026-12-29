/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_crt_b6.c - self-contained verification of the assembled CRT tables
 * (block-1 T1.2 global stage, spec Appendix B.6).
 *
 * The product identity (spec equation (3)) is bilinear in (ubar, delta'),
 * so it is fully verified by checking it on the lambda * n_delta basis
 * pairs (ubar, delta') = (x^i, e_j).  For each pair this test computes, by
 * plain F2[x] arithmetic,
 *
 *   delta   = ToField(Wcrt . e_j, lambda) = wcrt[j]
 *   LHS     = ToBits(x^i . delta mod P_lambda; lambda)
 *   res_tau = ToBits(x^i . delta mod M_tr; d_tr) over the tau tree moduli
 *
 * and the gate outputs ((F . x^i) AND (G . e_j)), then compares LHS against
 *
 *   Wtree . res_tau  XOR  Wgate . gate_outputs.
 *
 * It is the sole validator of Wtree / Wgate: faest-ref ships only the
 * generator, with no table blobs and no intermediate KAT, so correctness
 * of the interpolation rests on this identity.  (It establishes internal
 * correctness, not byte-identical gate ordering versus faest-ref, which is
 * a separate check.)  The complementary per-place identity is in
 * tests/test_crt_assemble.c; if this fails while that passes, the fault is
 * isolated to the global interpolation.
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

/* Parity of the F2 inner product <a, b> over gf2x. */
static unsigned int
gf2x_dot(const gf2x_t *a, const gf2x_t *b)
{
    int p = 0;

    for (unsigned int w = 0; w < GF2X_WORDS; w++)
        p ^= __builtin_popcountll(a->w[w] & b->w[w]);
    return (unsigned int)(p & 1);
}

/* Parity of the F2 inner product <a, b> over a global gate mask. */
static unsigned int
gmask_dot(const vcrt_gatemask_t *a, const vcrt_gatemask_t *b)
{
    int p = 0;

    for (unsigned int w = 0; w < VCRT_GATEMASK_WORDS; w++)
        p ^= __builtin_popcountll(a->w[w] & b->w[w]);
    return (unsigned int)(p & 1);
}

/* The FAEST field polynomial P_lambda (see crt/crt_assemble.c). */
static int
field_poly(unsigned int lambda, gf2x_t *p)
{
    uint32_t low;

    switch (lambda) {
    case 128:
    case 192:
        low = 0x87u;
        break;
    case 256:
        low = 0x425u;
        break;
    default:
        return -1;
    }
    voleith_gf2x_zero(p);
    voleith_gf2x_setbit(p, lambda);
    for (unsigned int b = 0; b < 32; b++)
        if ((low >> b) & 1u)
            voleith_gf2x_setbit(p, b);
    return 0;
}

static const vcrt_set_t sets[] = {VCRT_SET_EM_128S, VCRT_SET_EM_128F,
                                  VCRT_SET_EM_192S, VCRT_SET_EM_192F,
                                  VCRT_SET_EM_256S, VCRT_SET_EM_256F};
static const char *set_names[] = {"em_128s", "em_128f", "em_192s",
                                  "em_192f", "em_256s", "em_256f"};

/*
 * Per-set scratch.  gL[i] has bit e set iff F[e] selects mask bit i; gR[j]
 * has bit e set iff G[e] selects residue bit j, so the gate output for
 * (x^i, e_j) is gL[i] AND gR[j].  The tree residues of the product are
 * assembled from the precomputed residues of its factors: by the ring
 * homomorphism, (x^i . delta) mod M_tr = (x^i mod M_tr) . (delta mod M_tr)
 * mod M_tr, avoiding a full-degree division per basis pair.
 */
struct b6_ctx {
    gf2x_t pmod;                                 /* P_lambda */
    gf2x_t ximod[VCRT_TAU_MAX][VCRT_LAMBDA_MAX]; /* x^i mod M_tr */
    gf2x_t dlmod[VCRT_TAU_MAX][VCRT_NDELTA_MAX]; /* wcrt[j] mod M_tr */
    vcrt_gatemask_t gL[VCRT_LAMBDA_MAX];
    vcrt_gatemask_t gR[VCRT_NDELTA_MAX];
};

/* Verify the B.6 identity across the whole basis for one parameter set. */
static int
b6_identity(const vcrt_tables_t *t, const vcrt_assembled_t *asm_,
            struct b6_ctx *cx)
{
    for (unsigned int e = 0; e < asm_->nmult; e++) {
        for (unsigned int i = 0; i < t->lambda; i++)
            if (voleith_gf2x_getbit(&asm_->F[e], i))
                cx->gL[i].w[e / 64] |= (uint64_t)1 << (e % 64);
        for (unsigned int j = 0; j < t->n_delta; j++)
            if (voleith_gf2x_getbit(&asm_->G[e], j))
                cx->gR[j].w[e / 64] |= (uint64_t)1 << (e % 64);
    }

    /* Residues of the two factor families modulo each tree modulus. */
    for (unsigned int tr = 0; tr < t->tau; tr++) {
        gf2x_t xk;

        voleith_gf2x_zero(&xk);
        voleith_gf2x_setbit(&xk, 0);
        for (unsigned int i = 0; i < t->lambda; i++) {
            gf2x_t sh;

            voleith_gf2x_copy(&cx->ximod[tr][i], &xk);
            voleith_gf2x_shl(&sh, &xk, 1);
            voleith_gf2x_mod(&xk, &sh, &t->Mi[tr]);
        }
        for (unsigned int j = 0; j < t->n_delta; j++)
            voleith_gf2x_mod(&cx->dlmod[tr][j], &t->wcrt[j], &t->Mi[tr]);
    }

    for (unsigned int i = 0; i < t->lambda; i++) {
        for (unsigned int j = 0; j < t->n_delta; j++) {
            vcrt_gatemask_t gate;
            gf2x_t prod, lhs, rem, res_tree;

            /* LHS = ToBits(x^i . delta mod P_lambda),  delta = wcrt[j]. */
            voleith_gf2x_shl(&prod, &t->wcrt[j], i);
            voleith_gf2x_mod(&lhs, &prod, &cx->pmod);

            /* res_tau: the product's residue over each tree modulus. */
            voleith_gf2x_zero(&res_tree);
            for (unsigned int tr = 0; tr < t->tau; tr++) {
                voleith_gf2x_mulmod(&rem, &cx->ximod[tr][i], &cx->dlmod[tr][j],
                                    &t->Mi[tr]);
                for (unsigned int b = 0; b < t->di[tr]; b++)
                    if (voleith_gf2x_getbit(&rem, b))
                        voleith_gf2x_setbit(&res_tree, t->start[tr] + b);
            }

            /* gate outputs (F . x^i) AND (G . e_j). */
            for (unsigned int w = 0; w < VCRT_GATEMASK_WORDS; w++)
                gate.w[w] = cx->gL[i].w[w] & cx->gR[j].w[w];

            /* RHS = Wtree . res_tau XOR Wgate . gate, compared bit by bit. */
            for (unsigned int r = 0; r < t->lambda; r++) {
                unsigned int rhs = gf2x_dot(&asm_->Wtree[r], &res_tree) ^
                                   gmask_dot(&asm_->Wgate[r], &gate);

                if (rhs != voleith_gf2x_getbit(&lhs, r))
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
    vcrt_assembled_t *asm_ = calloc(1, sizeof(*asm_));
    struct b6_ctx *cx = calloc(1, sizeof(*cx));

    if (t == NULL || pf == NULL || asm_ == NULL || cx == NULL) {
        printf("FAIL: allocation\n");
        return 1;
    }

    for (size_t s = 0; s < sizeof(sets) / sizeof(sets[0]); s++) {
        char name[96];

        snprintf(name, sizeof(name), "%s build", set_names[s]);
        if (voleith_vcrt_build(t, sets[s]) != 0 ||
            voleith_vcrt_portfolio_build(t, pf) != 0 ||
            voleith_vcrt_assemble_build(t, pf, asm_) != 0) {
            check(name, 0);
            continue;
        }
        check(name, 1);

        snprintf(name, sizeof(name), "%s sizes (nmult, nres == N)",
                 set_names[s]);
        check(name, asm_->nmult == pf->nmult && asm_->nres == asm_->N);

        if (field_poly(t->lambda, &cx->pmod) != 0) {
            snprintf(name, sizeof(name), "%s field poly", set_names[s]);
            check(name, 0);
            continue;
        }
        for (unsigned int i = 0; i < t->lambda; i++)
            for (unsigned int w = 0; w < VCRT_GATEMASK_WORDS; w++)
                cx->gL[i].w[w] = 0;
        for (unsigned int j = 0; j < t->n_delta; j++)
            for (unsigned int w = 0; w < VCRT_GATEMASK_WORDS; w++)
                cx->gR[j].w[w] = 0;

        snprintf(name, sizeof(name), "%s B.6 identity", set_names[s]);
        check(name, b6_identity(t, asm_, cx));
    }

    free(t);
    free(pf);
    free(asm_);
    free(cx);
    printf("test_crt_b6: %d/%d checks passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
