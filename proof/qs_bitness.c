/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * qs_bitness.c - FAEST v3 witness bit-ness constraint (spec Section 7.9,
 * Figs 7.18 / 7.19).  See qs_bitness.h for the construction.
 */

#include "qs_bitness.h"
#include "../core/field.h"
#include "../core/util.h"

#include <string.h>
#include <stdint.h>

/* =====================================================================
 * Internal GF(2^lambda) multiply dispatch (same field as vole_crt /
 * vole_hash: F2[x]/P_lambda, little-endian byte layout, core/field.h).
 * ===================================================================== */

static void
gf_mul(uint8_t *out, const uint8_t *a, const uint8_t *b, unsigned int lambda)
{
    if (lambda == 128) {
        voleith_gf128_t A, B, C;
        voleith_gf128_from_bytes(&A, a);
        voleith_gf128_from_bytes(&B, b);
        voleith_gf128_mul(&C, &A, &B);
        voleith_gf128_to_bytes(out, &C);
    } else if (lambda == 192) {
        voleith_gf192_t A, B, C;
        voleith_gf192_from_bytes(&A, a);
        voleith_gf192_from_bytes(&B, b);
        voleith_gf192_mul(&C, &A, &B);
        voleith_gf192_to_bytes(out, &C);
    } else {
        voleith_gf256_t A, B, C;
        voleith_gf256_from_bytes(&A, a);
        voleith_gf256_from_bytes(&B, b);
        voleith_gf256_mul(&C, &A, &B);
        voleith_gf256_to_bytes(out, &C);
    }
}

/* delta_pow = delta^e in F2^lambda (e small, not a hot path). */
static void
gf_pow(uint8_t *delta_pow, const uint8_t *delta, unsigned int e,
       unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    uint8_t acc[32], tmp[32];
    unsigned int i;

    memset(acc, 0, nb);
    acc[0] = 0x01u; /* field element 1 */
    for (i = 0; i < e; i++) {
        gf_mul(tmp, acc, delta, lambda);
        memcpy(acc, tmp, nb);
    }
    memcpy(delta_pow, acc, nb);

    voleith_secure_zero(acc, sizeof(acc));
    voleith_secure_zero(tmp, sizeof(tmp));
}

/* =====================================================================
 * Bit-ness constraint
 * ===================================================================== */

void
voleith_qs_bitness_prove(uint8_t *zc, const uint8_t *V, unsigned int d,
                         unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    uint8_t vsq[32];

    /* rho_z(X) = V^2 + V*X + w*(1+w)*X^2, DegLifted by X^(d-2).  For a bit,
     * w*(1+w) = 0, and the two lower coefficients depend only on V:
     *   z[d-2] = V^2, z[d-1] = V, z[d] = 0; all others zero. */
    memset(zc, 0, (size_t)(d + 1u) * nb);

    gf_mul(vsq, V, V, lambda);                   /* V^2 */
    memcpy(zc + (size_t)(d - 2u) * nb, vsq, nb); /* z[d-2] */
    memcpy(zc + (size_t)(d - 1u) * nb, V, nb);   /* z[d-1] */
    /* z[d] = 0 (value coefficient), already cleared. */

    voleith_secure_zero(vsq, sizeof(vsq));
}

void
voleith_qs_bitness_verify(uint8_t *gz, const uint8_t *gamma_w,
                          const uint8_t *delta, unsigned int d,
                          unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    uint8_t t[32], p[32], dp[32];
    unsigned int k;

    /* t = gamma_w + delta */
    for (k = 0; k < nb; k++)
        t[k] = gamma_w[k] ^ delta[k];

    /* p = gamma_w * (gamma_w + delta) = rho_z(Delta) before DegLift */
    gf_mul(p, gamma_w, t, lambda);

    /* DegLift: multiply by delta^(d-2). */
    gf_pow(dp, delta, d - 2u, lambda);
    gf_mul(gz, p, dp, lambda);

    voleith_secure_zero(t, sizeof(t));
    voleith_secure_zero(p, sizeof(p));
    voleith_secure_zero(dp, sizeof(dp));
}
