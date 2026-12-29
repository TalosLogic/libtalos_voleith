/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_keccak_roundmatch.c - degree-16 forward symbolic engine.
 *
 * Validates voleith_keccak_rm_forward_poly against the already-validated
 * bit-level round.  On "pure" lines (V=0, so line L_w(X) = w*X) every wire's
 * polynomial collapses to a monomial w*X^delta at the top of its current degree,
 * so after Round^4 each output polynomial is exactly (clear bit)*X^16: its
 * coefficient 16 must equal the bit-level Round^4 output and all lower
 * coefficients must be zero.  Run for lambda in {128,192,256}.
 */

#include "keccak_roundmatch.h"
#include "keccak_circuit.h"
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

static uint64_t rng_state = 0xd1b54a32d192ed03ULL;

static uint8_t
rng_bit(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return (uint8_t)(rng_state & 1u);
}

static void
run(unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    char name[80];
    typedef uint8_t rm_poly[KECCAK_RM_COEFFS][KECCAK_RM_ROW];

    rm_poly *in_lines =
        malloc((size_t)VOLEITH_KECCAK_STATE_BITS * sizeof(rm_poly));
    rm_poly *out = malloc((size_t)VOLEITH_KECCAK_STATE_BITS * sizeof(rm_poly));
    uint8_t *bits0 = malloc(VOLEITH_KECCAK_STATE_BITS);
    uint8_t *cur = malloc(VOLEITH_KECCAK_STATE_BITS);
    uint8_t *nxt = malloc(VOLEITH_KECCAK_STATE_BITS);

    if (!in_lines || !out || !bits0 || !cur || !nxt) {
        check("alloc", 0);
        goto done;
    }

    /* Random committed bits; pure lines (V=0, w at coefficient 1). */
    for (unsigned int p = 0; p < VOLEITH_KECCAK_STATE_BITS; p++)
        bits0[p] = rng_bit();
    for (unsigned int p = 0; p < VOLEITH_KECCAK_STATE_BITS; p++) {
        memset(in_lines[p], 0, sizeof(rm_poly));
        in_lines[p][1][0] = bits0[p]; /* embed(w) at X^1, tag V = 0 */
    }

    if (voleith_keccak_rm_forward_poly(in_lines, out, lambda) != 0) {
        check("forward_poly alloc", 0);
        goto done;
    }

    /* Reference: Round^4 at the bit level. */
    memcpy(cur, bits0, VOLEITH_KECCAK_STATE_BITS);
    for (unsigned int r = 0; r < VOLEITH_KECCAK_D16_FWD; r++) {
        voleith_keccak_f1600_round_bits(cur, nxt, r);
        memcpy(cur, nxt, VOLEITH_KECCAK_STATE_BITS);
    }

    int top_ok = 1, low_ok = 1;
    for (unsigned int p = 0; p < VOLEITH_KECCAK_STATE_BITS; p++) {
        /* top coefficient (X^16) == clear bit, as a field element. */
        if (out[p][VOLEITH_KECCAK_D16_DEGREE][0] != cur[p])
            top_ok = 0;
        for (unsigned int b = 1; b < nb; b++)
            if (out[p][VOLEITH_KECCAK_D16_DEGREE][b] != 0u)
                top_ok = 0;
        /* lower coefficients vanish on pure lines. */
        for (unsigned int k = 0; k < VOLEITH_KECCAK_D16_DEGREE; k++)
            for (unsigned int b = 0; b < nb; b++)
                if (out[p][k][b] != 0u)
                    low_ok = 0;
    }
    snprintf(name, sizeof(name),
             "lambda=%u: forward Round^4 top coeff == bit round", lambda);
    check(name, top_ok);
    snprintf(name, sizeof(name), "lambda=%u: forward Round^4 lower coeffs zero",
             lambda);
    check(name, low_ok);

done:
    free(in_lines);
    free(out);
    free(bits0);
    free(cur);
    free(nxt);
}

/* Localized meet-in-the-middle check (no proof layer): on the real committed
 * states of a permutation and pure lines (V=0), the segment polynomial
 * forward ^ lifted-backward must be identically zero - forward Round^4(st_g)
 * meets backward Round^{-2}(st_{g+1}).  Exercises theta^-1, chi^-1 and the lift. */
static void
test_segment_meet(void)
{
    unsigned int lambda = 128u, nb = 16u;
    typedef uint8_t rm_poly[KECCAK_RM_COEFFS][KECCAK_RM_ROW];
    uint64_t in[25], snaps[VOLEITH_KECCAK_D16_NSNAP][25];
    rm_poly *al = malloc((size_t)VOLEITH_KECCAK_STATE_BITS * sizeof(rm_poly));
    rm_poly *bl = malloc((size_t)VOLEITH_KECCAK_STATE_BITS * sizeof(rm_poly));
    rm_poly *out = malloc((size_t)VOLEITH_KECCAK_STATE_BITS * sizeof(rm_poly));

    if (!al || !bl || !out) {
        check("alloc", 0);
        goto done;
    }
    for (unsigned int l = 0; l < 25; l++)
        in[l] = 0xc3a5c85c97cb3127ULL * (l + 1u) ^ ((uint64_t)l << 23);
    voleith_keccak_f1600_snapshots(in, snaps);

    int ok = 1;
    for (unsigned int g = 0; g < VOLEITH_KECCAK_D16_NSEG; g++) {
        for (unsigned int p = 0; p < VOLEITH_KECCAK_STATE_BITS; p++) {
            memset(al[p], 0, sizeof(rm_poly));
            memset(bl[p], 0, sizeof(rm_poly));
            al[p][1][0] = (uint8_t)((snaps[g][p >> 6] >> (p & 63u)) & 1u);
            bl[p][1][0] = (uint8_t)((snaps[g + 1u][p >> 6] >> (p & 63u)) & 1u);
        }
        if (voleith_keccak_rm_segment_poly(
                al, bl, g * VOLEITH_KECCAK_D16_SEGMENT, out, lambda) != 0) {
            ok = 0;
            break;
        }
        for (unsigned int p = 0; p < VOLEITH_KECCAK_STATE_BITS; p++)
            for (unsigned int k = 0; k <= VOLEITH_KECCAK_D16_DEGREE; k++)
                for (unsigned int b = 0; b < nb; b++)
                    if (out[p][k][b] != 0u)
                        ok = 0;
    }
    check("segment round-match is zero on valid committed states", ok);

done:
    free(al);
    free(bl);
    free(out);
}

int
main(void)
{
    printf("test_keccak_roundmatch: degree-16 forward symbolic engine\n");

    run(128);
    run(192);
    run(256);
    test_segment_meet();

    printf("  %d / %d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
