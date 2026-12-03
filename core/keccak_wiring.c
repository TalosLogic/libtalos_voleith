/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * keccak_wiring.c - FIPS 202 Keccak-f[1600] constants (see keccak_wiring.h).
 * Clean-room from FIPS 202; the values are the public standard constants.
 */

#include "keccak_wiring.h"

/* FIPS 202 round constants (Section 3.2.5, Algorithm 6). */
const uint64_t voleith_keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL,
    0x8000000080008000ULL, 0x000000000000808BULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008AULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800AULL, 0x800000008000000AULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

/* FIPS 202 rho rotation offsets (Section 3.2.2, Table 2), indexed [x + 5*y]. */
const unsigned int voleith_keccak_rho[25] = {
    0,  1,  62, 28, 27, /* y=0: x=0..4 */
    36, 44, 6,  55, 20, /* y=1: x=0..4 */
    3,  10, 43, 25, 39, /* y=2: x=0..4 */
    41, 45, 15, 21, 8,  /* y=3: x=0..4 */
    18, 2,  61, 56, 14, /* y=4: x=0..4 */
};
