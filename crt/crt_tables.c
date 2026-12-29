/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * crt_tables.c - FAEST v3 CRT table engine.  See crt_tables.h for the
 * derivation (spec Appendix B.4 / B.8, Section 6.2 property 1) and the
 * public-data / not-constant-time note.
 */

#include "crt_tables.h"

#include <string.h>

#include "gf2x.h"

#include <ichor/util.h> /* ichor_ct_mask64, ichor_secure_zero */

/* (lambda, tau, w_grind) for the six FAEST-EM sets (faest-ref v3.0.3). */
struct vcrt_set_desc {
    unsigned int lambda;
    unsigned int tau;
    unsigned int w_grind;
};
static const struct vcrt_set_desc vcrt_set_table[VCRT_SET_COUNT] = {
    [VCRT_SET_EM_128S] = {128, 11, 7}, [VCRT_SET_EM_128F] = {128, 17, 8},
    [VCRT_SET_EM_192S] = {192, 16, 8}, [VCRT_SET_EM_192F] = {192, 25, 8},
    [VCRT_SET_EM_256S] = {256, 22, 6}, [VCRT_SET_EM_256F] = {256, 33, 8},
};

int
voleith_vcrt_set_params(vcrt_tables_t *t, vcrt_set_t set)
{
    const struct vcrt_set_desc *d;
    unsigned int acc;

    if (t == NULL || (unsigned int)set >= VCRT_SET_COUNT)
        return -1;
    d = &vcrt_set_table[set];

    memset(t, 0, sizeof(*t));
    t->lambda = d->lambda;
    t->tau = d->tau;
    t->w_grind = d->w_grind;
    t->n_delta = d->lambda - d->w_grind;
    t->k = t->n_delta / t->tau + 1;
    t->tau1 = t->n_delta % t->tau;

    acc = 0;
    for (unsigned int i = 0; i < t->tau; i++) {
        t->di[i] = (i < t->tau1) ? t->k : t->k - 1;
        t->start[i] = acc;
        acc += t->di[i];
    }
    /* acc == n_delta by construction; guard against a bad descriptor. */
    if (acc != t->n_delta)
        return -1;
    return 0;
}

int
voleith_vcrt_build(vcrt_tables_t *t, vcrt_set_t set)
{
    gf2x_t irr_k[VCRT_TAU_MAX];
    gf2x_t irr_km1[VCRT_TAU_MAX];
    gf2x_t tmp, qi, qmod, inv, ei, shifted;
    unsigned int need_k, need_km1;

    if (voleith_vcrt_set_params(t, set) != 0)
        return -1;

    need_k = t->tau1;            /* degree-k trees */
    need_km1 = t->tau - t->tau1; /* degree-(k-1) trees */

    if (need_k > 0) {
        if (voleith_gf2x_irreducibles(t->k, irr_k, need_k, VCRT_IRRED_ORDER) !=
            need_k)
            return -1;
    }
    if (voleith_gf2x_irreducibles(t->k - 1, irr_km1, need_km1,
                                  VCRT_IRRED_ORDER) != need_km1)
        return -1;

    /* Assign moduli in tree order: degree-k trees first, then k-1. */
    for (unsigned int i = 0; i < t->tau; i++) {
        if (i < t->tau1)
            voleith_gf2x_copy(&t->Mi[i], &irr_k[i]);
        else
            voleith_gf2x_copy(&t->Mi[i], &irr_km1[i - t->tau1]);
    }

    /* Mtree = product of all M_i. */
    voleith_gf2x_zero(&t->Mtree);
    voleith_gf2x_setbit(&t->Mtree, 0); /* Mtree = 1 */
    for (unsigned int i = 0; i < t->tau; i++) {
        voleith_gf2x_mul(&tmp, &t->Mtree, &t->Mi[i]);
        voleith_gf2x_copy(&t->Mtree, &tmp);
    }

    /* Per tree: Q_i, idempotent E_i, and the Wcrt columns E_i * x^b. */
    for (unsigned int i = 0; i < t->tau; i++) {
        gf2x_t rem;

        voleith_gf2x_divmod(&qi, &rem, &t->Mtree, &t->Mi[i]);
        if (!voleith_gf2x_is_zero(&rem))
            return -1; /* M_i does not divide Mtree: impossible if coprime */

        voleith_gf2x_mod(&qmod, &qi, &t->Mi[i]);
        if (voleith_gf2x_invmod(&inv, &qmod, &t->Mi[i]) != 0)
            return -1;

        voleith_gf2x_mulmod(&ei, &qi, &inv,
                            &t->Mtree); /* E_i (degree < n_delta) */

        for (unsigned int b = 0; b < t->di[i]; b++) {
            voleith_gf2x_shl(&shifted, &ei, b);
            voleith_gf2x_mod(&t->wcrt[t->start[i] + b], &shifted, &t->Mtree);
        }
    }
    return 0;
}

int
voleith_vcrt_apply_wcrt(const vcrt_tables_t *t, const uint8_t *delta_prime,
                        uint8_t *out, size_t out_len)
{
    gf2x_t acc;

    if (t == NULL || delta_prime == NULL || out == NULL)
        return -1;
    if (out_len != t->lambda / 8)
        return -1;

    /*
     * Unlike the rest of this (offline, not-constant-time) file, this fold runs
     * on the key path: the lift gathers secret witness VOLE-row bits into
     * delta_prime.  wcrt[] is public, so accumulate every column
     * unconditionally and select it in under an ichor_ct_mask64 of the secret
     * selector bit (an XOR / AND blend, no gf2x divmod/invmod), leaving no
     * secret-dependent branch.  Output is byte-identical to the branchy form.
     */
    voleith_gf2x_zero(&acc);
    for (unsigned int j = 0; j < t->n_delta; j++) {
        uint64_t m = ichor_ct_mask64((delta_prime[j / 8] >> (j % 8)) & 1u);
        for (unsigned int w = 0; w < GF2X_WORDS; w++)
            acc.w[w] ^= t->wcrt[j].w[w] & m;
    }
    voleith_gf2x_store_bytes(&acc, out, out_len);
    /* acc is the fold of a lifted V row or of half of u_bar_m. */
    ichor_secure_zero(&acc, sizeof(acc));
    return 0;
}
