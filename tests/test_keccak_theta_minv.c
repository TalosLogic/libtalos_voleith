/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_keccak_theta_minv.c - the generated theta^{-1} parity table is the
 * inverse of the Keccak theta column-parity map.
 *
 * proof/keccak_theta_minv_table.inc is a generated constant
 * (tools/keccak_theta_minv/gen.py).  The round-match engine reads it to undo
 * theta; a wrong word would make prover and verifier check another relation
 * than Keccak.  This test includes the committed file, the same one the
 * library compiles, and checks it three ways, none of which uses the
 * generator:
 *   1. it equals the inverse computed here by Gauss-Jordan elimination, word
 *      for word (320 x 5);
 *   2. M * table is the identity, by multiplication;
 *   3. on column parities taken from Keccak states, the table recovers the
 *      parities before theta from the parities after it.
 *
 * The table replaced an array built at first use, which was not safe to
 * build from two threads at once.  The library needs none of this at run
 * time and the test does not link against it.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "keccak_theta_minv_table.inc"

#define NPAR 320u
#define WORDS 5u

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("FAIL: %s\n", name);
}

static void
setbit(uint64_t row[WORDS], unsigned int bit)
{
    row[bit >> 6] |= (uint64_t)1u << (bit & 63u);
}

static unsigned int
getbit(const uint64_t row[WORDS], unsigned int bit)
{
    return (unsigned int)((row[bit >> 6] >> (bit & 63u)) & 1u);
}

/* Parity bit index for column x, z-slice z. */
static unsigned int
par_idx(unsigned int x, unsigned int z)
{
    return x * 64u + z;
}

/* M: P'[x][z] = P[x][z] ^ P[x-1][z] ^ P[x+1][z-1]. */
static void
theta_matrix(uint64_t m[NPAR][WORDS])
{
    memset(m, 0, NPAR * sizeof(m[0]));
    for (unsigned int x = 0; x < 5; x++)
        for (unsigned int z = 0; z < 64; z++) {
            unsigned int o = par_idx(x, z);

            setbit(m[o], par_idx(x, z));
            setbit(m[o], par_idx((x + 4u) % 5u, z));
            setbit(m[o], par_idx((x + 1u) % 5u, (z + 63u) % 64u));
        }
}

/* Gauss-Jordan over GF(2).  Returns 0, or -1 if m is singular. */
static int
invert(uint64_t m[NPAR][WORDS], uint64_t inv[NPAR][WORDS])
{
    memset(inv, 0, NPAR * sizeof(inv[0]));
    for (unsigned int i = 0; i < NPAR; i++)
        setbit(inv[i], i);
    for (unsigned int col = 0; col < NPAR; col++) {
        unsigned int piv = col;

        while (piv < NPAR && !getbit(m[piv], col))
            piv++;
        if (piv == NPAR)
            return -1;
        if (piv != col) {
            for (unsigned int k = 0; k < WORDS; k++) {
                uint64_t t = m[col][k];

                m[col][k] = m[piv][k];
                m[piv][k] = t;
                t = inv[col][k];
                inv[col][k] = inv[piv][k];
                inv[piv][k] = t;
            }
        }
        for (unsigned int r = 0; r < NPAR; r++) {
            if (r == col || !getbit(m[r], col))
                continue;
            for (unsigned int k = 0; k < WORDS; k++) {
                m[r][k] ^= m[col][k];
                inv[r][k] ^= inv[col][k];
            }
        }
    }
    return 0;
}

static uint64_t g_rng = 0x9E3779B97F4A7C15ull;

static uint64_t
rng(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return g_rng;
}

static uint64_t
rotl1(uint64_t v)
{
    return (v << 1) | (v >> 63);
}

int
main(void)
{
    static uint64_t m[NPAR][WORDS], work[NPAR][WORDS], inv[NPAR][WORDS];
    int same = 1, ident = 1, recovered = 1;
    unsigned int ones = 0;

    printf("=== Keccak theta^-1 parity table ===\n");

    check("table has 320 rows of 5 words",
          sizeof(voleith_keccak_theta_minv) == NPAR * WORDS * sizeof(uint64_t));

    /* 1. Equal to the inverse computed here. */
    theta_matrix(m);
    memcpy(work, m, sizeof(work));
    check("theta parity map is invertible", invert(work, inv) == 0);
    for (unsigned int i = 0; i < NPAR; i++)
        for (unsigned int k = 0; k < WORDS; k++) {
            if (inv[i][k] != voleith_keccak_theta_minv[i][k])
                same = 0;
            ones += (unsigned int)__builtin_popcountll(
                voleith_keccak_theta_minv[i][k]);
        }
    check("table equals the inverse computed by elimination (1,600 words)",
          same);
    /* Not the identity or an empty table: about half the bits are set. */
    check("table is dense (between 1/4 and 3/4 of the 102,400 bits set)",
          ones > NPAR * NPAR / 4u && ones < 3u * NPAR * NPAR / 4u);

    /* 2. M * table == I: row i of the product is the XOR of the table rows
     * j with M[i][j] set. */
    for (unsigned int i = 0; i < NPAR; i++) {
        uint64_t acc[WORDS] = {0, 0, 0, 0, 0};

        for (unsigned int j = 0; j < NPAR; j++)
            if (getbit(m[i], j))
                for (unsigned int k = 0; k < WORDS; k++)
                    acc[k] ^= voleith_keccak_theta_minv[j][k];
        for (unsigned int k = 0; k < WORDS; k++)
            if (acc[k] != ((i >> 6) == k ? (uint64_t)1u << (i & 63u) : 0u))
                ident = 0;
    }
    check("M * table is the identity", ident);

    /* 3. On states: the column parities before theta, from those after. */
    for (int t = 0; t < 64; t++) {
        uint64_t a[25], c[5], cp[5], back[5] = {0, 0, 0, 0, 0};
        uint64_t pprime[WORDS];

        for (int i = 0; i < 25; i++)
            a[i] = rng();
        for (unsigned int x = 0; x < 5; x++)
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        /* theta adds D[x] = C[x-1] ^ rot(C[x+1], 1) to all five lanes of
         * column x, so the parity of the column changes by D[x]. */
        for (unsigned int x = 0; x < 5; x++)
            cp[x] = c[x] ^ c[(x + 4u) % 5u] ^ rotl1(c[(x + 1u) % 5u]);
        for (unsigned int x = 0; x < 5; x++)
            pprime[x] = cp[x]; /* bit par_idx(x, z) is bit z of word x */
        for (unsigned int o = 0; o < NPAR; o++) {
            unsigned int bit = 0;

            for (unsigned int k = 0; k < WORDS; k++)
                bit ^= (unsigned int)__builtin_parityll(
                    voleith_keccak_theta_minv[o][k] & pprime[k]);
            back[o >> 6] |= (uint64_t)bit << (o & 63u);
        }
        for (unsigned int x = 0; x < 5; x++)
            if (back[x] != c[x])
                recovered = 0;
    }
    check("table recovers the parities before theta on 64 states", recovered);

    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
