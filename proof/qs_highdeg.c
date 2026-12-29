/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * qs_highdeg.c - Delta-coefficient polynomial arithmetic over GF(2^lambda).
 * See qs_highdeg.h for the construction.
 */

#include "qs_highdeg.h"
#include "../core/field.h"
#include "../core/util.h" /* voleith_secure_zero */

#include <string.h>

void
voleith_qs_gf_mul(uint8_t *out, const uint8_t *a, const uint8_t *b,
                  unsigned int lambda)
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

void
voleith_qs_gf_add(uint8_t *out, const uint8_t *a, const uint8_t *b,
                  unsigned int lambda)
{
    unsigned int nb = lambda / 8u;

    for (unsigned int k = 0; k < nb; k++)
        out[k] = a[k] ^ b[k];
}

void
voleith_qs_poly_line(uint8_t out[][32], const uint8_t *V, unsigned int w,
                     unsigned int lambda)
{
    unsigned int nb = lambda / 8u;

    memcpy(out[0], V, nb);         /* X^0: the VOLE tag */
    memset(out[1], 0, nb);         /* X^1: embed(w) */
    out[1][0] = (uint8_t)(w & 1u); /* field element 0 or 1 */
}

void
voleith_qs_poly_mul(uint8_t out[][32], const uint8_t a[][32], unsigned int da,
                    const uint8_t b[][32], unsigned int db, unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    uint8_t tmp[VOLEITH_QS_NB_MAX];

    for (unsigned int i = 0; i <= da + db; i++)
        memset(out[i], 0, nb);
    for (unsigned int i = 0; i <= da; i++)
        for (unsigned int j = 0; j <= db; j++) {
            voleith_qs_gf_mul(tmp, a[i], b[j], lambda);
            for (unsigned int k = 0; k < nb; k++)
                out[i + j][k] ^= tmp[k];
        }
    /* The prover's coefficients are tags and wire values. */
    voleith_secure_zero(tmp, sizeof(tmp));
}

void
voleith_qs_poly_add(uint8_t out[][32], const uint8_t a[][32],
                    const uint8_t b[][32], unsigned int deg,
                    unsigned int lambda)
{
    unsigned int nb = lambda / 8u;

    for (unsigned int i = 0; i <= deg; i++)
        for (unsigned int k = 0; k < nb; k++)
            out[i][k] = a[i][k] ^ b[i][k];
}

void
voleith_qs_poly_eval(uint8_t *out, const uint8_t poly[][32], unsigned int deg,
                     const uint8_t *point, unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    uint8_t acc[VOLEITH_QS_NB_MAX], tmp[VOLEITH_QS_NB_MAX];

    /* Horner from the top coefficient down: acc = acc*point + poly[k]. */
    memcpy(acc, poly[deg], nb);
    for (int k = (int)deg - 1; k >= 0; k--) {
        voleith_qs_gf_mul(tmp, acc, point, lambda);
        for (unsigned int j = 0; j < nb; j++)
            acc[j] = tmp[j] ^ poly[k][j];
    }
    memcpy(out, acc, nb);
}
