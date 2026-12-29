/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_vole_crt_rt.c - FAEST v3 VOLECommit / VOLEReconstruct round trip.
 *
 * Commits with voleith_vole_commit_crt, opens the BAVC at chosen challenge
 * indices, reconstructs with voleith_vole_reconstruct_crt, and checks the
 * VOLE-correlation identities that Section 6 proves (the text under
 * Fig 6.1 / proof after Fig 6.3):
 *   com' == com
 *   Q[j]  == V[j]  XOR u[j] * Delta        for every witness row j
 *   q_bar == v_bar XOR u_bar * Delta       for every mask m  (F2^lambda mul)
 * This is the end-to-end validation of the commit/reconstruct pair.
 */

#include "crt_params.h"
#include "crt_paramvole.h"
#include "gf2x.h"
#include "proof.h"
#include "vc.h"
#include "vole_crt.h"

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

/* FAEST field modulus P_lambda = x^lambda + reduce(lambda). */
static void
field_mod(unsigned int lambda, gf2x_t *m)
{
    uint64_t red = (lambda == 256) ? 0x425u : 0x87u; /* 192/128 share 0x87 */
    unsigned int b;

    voleith_gf2x_zero(m);
    voleith_gf2x_setbit(m, lambda);
    for (b = 0; b < 12u; b++)
        if ((red >> b) & 1u)
            voleith_gf2x_setbit(m, b);
}

/* r = a * b mod P_lambda, on lambda/8-byte little-endian field elements. */
static void
field_mul(unsigned int lambda, const uint8_t *a, const uint8_t *b, uint8_t *r)
{
    size_t lb = lambda / 8u;
    gf2x_t ga, gb, gm, gr;

    voleith_gf2x_load_bytes(&ga, a, lb);
    voleith_gf2x_load_bytes(&gb, b, lb);
    field_mod(lambda, &gm);
    voleith_gf2x_mulmod(&gr, &ga, &gb, &gm);
    voleith_gf2x_store_bytes(&gr, r, lb);
}

static void
run(const char *name, const voleith_params_t *p, voleith_param_set_id_t id,
    size_t ell, unsigned int nmask)
{
    const vcrt_paramvole_t *pv = voleith_paramvole_for_id(id);
    unsigned int lambda = p->lambda;
    size_t lb = lambda / 8u;
    size_t ell_bytes = (ell + 7u) / 8u;
    unsigned int nmult = pv->assembled.nmult;
    size_t nmult_bytes = (nmult + 7u) / 8u;
    unsigned int tau = pv->tables.tau;
    char nm[96];

    voleith_vc_params_t vcp;
    voleith_bavc_t bavc;
    voleith_bavc_opening_t opening;
    uint8_t root[32], iv[16];
    size_t *i_delta = calloc(tau, sizeof(*i_delta));

    uint8_t *com = calloc(1, 2u * lb);
    uint8_t *c = calloc(tau ? tau - 1u : 1u, ell_bytes);
    uint8_t *cmult = calloc(nmask, nmult_bytes);
    uint8_t *u = calloc(1, ell_bytes);
    uint8_t *Vbuf = calloc(ell, lb);
    uint8_t **V = calloc(ell, sizeof(*V));
    uint8_t *ubar = calloc(nmask, lb);
    uint8_t *vbar = calloc(nmask, lb);

    uint8_t *com2 = calloc(1, 2u * lb);
    uint8_t *Qbuf = calloc(ell, lb);
    uint8_t **Q = calloc(ell, sizeof(*Q));
    uint8_t *qbar = calloc(nmask, lb);
    uint8_t *delta = calloc(1, lb);

    unsigned int i, m;
    size_t j;
    int ok;

    if (!i_delta || !com || !c || !cmult || !u || !Vbuf || !V || !ubar ||
        !vbar || !com2 || !Qbuf || !Q || !qbar || !delta) {
        check("alloc", 0);
        goto out;
    }
    for (j = 0; j < ell; j++) {
        V[j] = Vbuf + j * lb;
        Q[j] = Qbuf + j * lb;
    }
    for (i = 0; i < 16u; i++)
        iv[i] = (uint8_t)(0x11u * (i + 1u));
    for (i = 0; i < lb; i++)
        root[i] = (uint8_t)(0x37u ^ i);

    if (voleith_vc_params_init(&vcp, (int)lambda, (int)p->tau, (int)p->w_grind,
                               (int)p->n_leafcom, (int)p->T_open) != 0) {
        snprintf(nm, sizeof(nm), "%s vc_params", name);
        check(nm, 0);
        goto out;
    }

    snprintf(nm, sizeof(nm), "%s commit", name);
    check(nm,
          voleith_vole_commit_crt(&vcp, pv, lambda, root, iv, ell, nmask, &bavc,
                                  com, c, cmult, u, V, ubar, vbar) == 0);

    /* Pick challenge indices in range and open. */
    for (i = 0; i < tau; i++)
        i_delta[i] = (size_t)((i * 37u + 5u)) % voleith_vc_N(&vcp, (int)i);

    snprintf(nm, sizeof(nm), "%s open", name);
    check(nm, voleith_bavc_open(&opening, &bavc, &vcp, i_delta) == 0);

    snprintf(nm, sizeof(nm), "%s reconstruct", name);
    check(nm, voleith_vole_reconstruct_crt(&vcp, pv, lambda, &opening, i_delta,
                                           iv, ell, nmask, c, cmult, com2, Q,
                                           qbar, delta) == 0);

    snprintf(nm, sizeof(nm), "%s com matches", name);
    check(nm, memcmp(com, com2, 2u * lb) == 0);

    /* Q[j] == V[j] XOR u[j] * Delta. */
    ok = 1;
    for (j = 0; j < ell && ok; j++) {
        uint8_t exp[32];
        unsigned int ub = (u[j >> 3] >> (j & 7u)) & 1u;
        size_t b;

        for (b = 0; b < lb; b++)
            exp[b] = V[j][b] ^ (uint8_t)(ub ? delta[b] : 0u);
        if (memcmp(exp, Q[j], lb) != 0)
            ok = 0;
    }
    snprintf(nm, sizeof(nm), "%s Q = V + u*Delta", name);
    check(nm, ok);

    /* q_bar_m == v_bar_m XOR u_bar_m * Delta (field mul). */
    ok = 1;
    for (m = 0; m < nmask && ok; m++) {
        uint8_t prod[32], exp[32];
        size_t b;

        field_mul(lambda, ubar + (size_t)m * lb, delta, prod);
        for (b = 0; b < lb; b++)
            exp[b] = vbar[(size_t)m * lb + b] ^ prod[b];
        if (memcmp(exp, qbar + (size_t)m * lb, lb) != 0)
            ok = 0;
    }
    snprintf(nm, sizeof(nm), "%s qbar = vbar + ubar*Delta", name);
    check(nm, ok);

    voleith_bavc_opening_free(&opening);
    voleith_bavc_free(&bavc);

out:
    free(i_delta);
    free(com);
    free(c);
    free(cmult);
    free(u);
    free(Vbuf);
    free(V);
    free(ubar);
    free(vbar);
    free(com2);
    free(Qbuf);
    free(Q);
    free(qbar);
    free(delta);
}

int
main(void)
{
    run("em_128s", &voleith_params_em_128s_v3, VOLEITH_PARAM_EM_128S, 256, 8);
    run("em_256s", &voleith_params_em_256s_v3, VOLEITH_PARAM_EM_256S, 256, 8);
    printf("test_vole_crt_rt: %d/%d checks passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
