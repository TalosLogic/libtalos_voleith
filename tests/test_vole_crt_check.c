/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_vole_crt_check.c - FAEST v3 KOS consistency-check assembly
 * (spec Section 6, analyzed Section 10.6).
 *
 * Drives a real VOLECommit / open / VOLEReconstruct (as in
 * test_vole_crt_rt.c), then runs the committed VOLE through the four-output
 * VOLEHash assembly and checks the KOS property on real data:
 *   prover:   e~u, e~V        = voleith_vole_check_prove_crt
 *   verifier: D = e~Q + Delta*e~u = voleith_vole_check_verify_crt
 *   check:    D == e~V
 * Also checks sensitivity: a tampered e~u makes D != e~V, so the verifier's
 * downstream chall2 binding of D would diverge from the prover's e~V.
 */

#include "crt_params.h"
#include "crt_paramvole.h"
#include "proof.h"
#include "vc.h"
#include "vole_crt.h"
#include "vole_hash.h"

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
    uint8_t root[32], iv[16], sd[8u * 32u + 8u];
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

    uint8_t eu[4 * 32], eV[4 * 32], D[4 * 32];
    unsigned int i;
    size_t j;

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
    for (i = 0; i < 8u * lb + 8u; i++)
        sd[i] = (uint8_t)(0x5au + i * 7u);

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

    for (i = 0; i < tau; i++)
        i_delta[i] = (size_t)((i * 37u + 5u)) % voleith_vc_N(&vcp, (int)i);

    snprintf(nm, sizeof(nm), "%s open", name);
    check(nm, voleith_bavc_open(&opening, &bavc, &vcp, i_delta) == 0);

    snprintf(nm, sizeof(nm), "%s reconstruct", name);
    check(nm, voleith_vole_reconstruct_crt(&vcp, pv, lambda, &opening, i_delta,
                                           iv, ell, nmask, c, cmult, com2, Q,
                                           qbar, delta) == 0);

    /* Prover forms e~u, e~V; verifier forms D = e~Q + Delta*e~u. */
    snprintf(nm, sizeof(nm), "%s check_prove", name);
    check(nm,
          voleith_vole_check_prove_crt(eu, eV, sd, u, (const uint8_t *const *)V,
                                       ell, ubar, vbar, nmask, lambda) == 0);

    snprintf(nm, sizeof(nm), "%s check_verify", name);
    check(nm,
          voleith_vole_check_verify_crt(D, sd, (const uint8_t *const *)Q, ell,
                                        qbar, nmask, delta, eu, lambda) == 0);

    /* The KOS identity on real committed data. */
    snprintf(nm, sizeof(nm), "%s D = eV", name);
    check(nm, memcmp(D, eV, 4u * lb) == 0);

    /* Sensitivity: a tampered e~u breaks the identity. */
    eu[0] ^= 0x01u;
    voleith_vole_check_verify_crt(D, sd, (const uint8_t *const *)Q, ell, qbar,
                                  nmask, delta, eu, lambda);
    snprintf(nm, sizeof(nm), "%s tampered eu detected", name);
    check(nm, memcmp(D, eV, 4u * lb) != 0);
    eu[0] ^= 0x01u;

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
    printf("test_vole_crt_check: %d/%d checks passed\n", pass_count,
           test_count);
    return (pass_count == test_count) ? 0 : 1;
}
