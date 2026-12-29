/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_syndrome_eval.c - the clear-domain syndrome check of the evaluators
 * (proof/syndrome_eval.c) against the definition of the constraint.
 *
 * voleith_syndrome_eval places each index with a scan and a mask and
 * multiplies by the rows of M word by word, so that it does not branch on an
 * index.  The reference here is the definition, bit by bit:
 *
 *     s_j = XOR over the indexes g of H[j, g]
 *
 * with H[j, b * p + l] = bit (j - l) mod p of row m_b for b < n0 - 1, the
 * identity for the last block, and nothing for g >= n0 * p.  It is the loop
 * the evaluators ran before, which took a branch and a table offset from
 * each index and whose cost was p * t * idx_bits.
 *
 * Cases: block lengths around the word boundaries, one to five blocks,
 * index widths that reach fewer columns than the matrix has and more,
 * repeated indexes, the last column, zero / sparse / random / all-ones
 * matrices, the true syndrome with the unused bits of its last byte set, and
 * wrong syndromes.
 */

#include "syndrome_eval.h"

#include <stdint.h>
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

static uint64_t g_x = 88172645463325252ULL;

static uint32_t
rnd(void)
{
    g_x ^= g_x << 13;
    g_x ^= g_x >> 7;
    g_x ^= g_x << 17;
    return (uint32_t)(g_x >> 20);
}

/* The definition.  Writes the syndrome to `out` (ceil(p / 8) bytes) and
 * returns 1 iff the low p bits of s equal it. */
static int
reference(const uint32_t *idx, uint32_t t, uint32_t p, uint32_t n0,
          const uint8_t *M, const uint8_t *s, uint8_t *out)
{
    size_t bb = ((size_t)p + 7u) / 8u;
    int ok = 1;

    memset(out, 0, bb);
    for (uint32_t j = 0; j < p; j++) {
        unsigned int acc = 0;

        for (uint32_t k = 0; k < t; k++) {
            uint32_t g = idx[k], blk = g / p, local = g % p;

            if (blk >= n0)
                continue;
            if (blk == n0 - 1u) {
                acc ^= (unsigned int)(local == j);
            } else {
                uint32_t a = (j + p - local) % p;
                const uint8_t *mb = M + (size_t)blk * bb;

                acc ^= (unsigned int)((mb[a >> 3] >> (a & 7u)) & 1u);
            }
        }
        out[j >> 3] |= (uint8_t)(acc << (j & 7u));
        if (((unsigned int)(s[j >> 3] >> (j & 7u)) & 1u) != acc)
            ok = 0;
    }
    return ok;
}

#define MAX_P 1021u
#define MAX_N0 5u
#define MAX_T 9u
#define MAX_BB ((MAX_P + 7u) / 8u)

static void
test_against_reference(void)
{
    static const uint32_t ps[] = {1,   2,   3,   7,   8,   9,    31,  32,
                                  33,  63,  64,  65,  100, 127,  128, 129,
                                  191, 192, 193, 257, 500, MAX_P};
    static uint8_t M[(MAX_N0 - 1u) * MAX_BB + 1u];
    uint8_t s[MAX_BB], truth[MAX_BB], tmp[MAX_BB];
    uint32_t idx[MAX_T];
    unsigned long cases = 0, wrong_true = 0, wrong_false = 0;

    for (int it = 0; it < 20000; it++) {
        uint32_t p = it % 3 ? ps[rnd() % (sizeof(ps) / sizeof(ps[0]))]
                            : 1u + rnd() % 700u;
        uint32_t n0 = 1u + rnd() % MAX_N0;
        uint32_t idx_bits = 1u + rnd() % 14u;
        uint32_t t = 1u + rnd() % MAX_T;
        size_t bb = ((size_t)p + 7u) / 8u;
        unsigned int dens = rnd() % 4u;

        for (size_t i = 0; i < (size_t)(n0 - 1u) * bb; i++)
            M[i] = dens == 0   ? 0
                   : dens == 1 ? (uint8_t)((rnd() % 5u == 0) << (rnd() % 8u))
                   : dens == 2 ? (uint8_t)rnd()
                               : 0xff;
        for (uint32_t k = 0; k < t; k++) {
            idx[k] = rnd() & ((1u << idx_bits) - 1u);
            if (k > 0 && rnd() % 9u == 0)
                idx[k] = idx[k - 1u]; /* a repeated index cancels */
            if (rnd() % 11u == 0) /* the last column, if the width reaches */
                idx[k] = (uint32_t)(((uint64_t)n0 * p - 1u) &
                                    ((1u << idx_bits) - 1u));
        }
        memset(s, 0, bb);
        (void)reference(idx, t, p, n0, M, s, truth);

        /* The true syndrome, with the unused bits of its last byte set. */
        memcpy(s, truth, bb);
        if (p & 7u)
            s[bb - 1u] |= (uint8_t)(rnd() & ~((1u << (p & 7u)) - 1u));
        cases++;
        if (voleith_syndrome_eval(idx, t, idx_bits, p, n0, n0 > 1u ? M : NULL,
                                  s) != 1)
            wrong_true++;

        /* Wrong syndromes: one bit off (twice), and random bytes. */
        for (int f = 0; f < 3; f++) {
            uint32_t j = rnd() % p;

            memcpy(s, truth, bb);
            s[j >> 3] ^= (uint8_t)(1u << (j & 7u));
            if (f == 2)
                for (size_t i = 0; i < bb; i++)
                    s[i] = (uint8_t)rnd();
            cases++;
            if (voleith_syndrome_eval(idx, t, idx_bits, p, n0,
                                      n0 > 1u ? M : NULL,
                                      s) != reference(idx, t, p, n0, M, s, tmp))
                wrong_false++;
        }
    }
    printf("  %lu cases\n", cases);
    check("the true syndrome is accepted in every case", wrong_true == 0);
    check("a wrong syndrome gets the reference's verdict in every case",
          wrong_false == 0);
}

/*
 * The size that made the old loop slow: t = p = 65,536 at idx_bits 1 is
 * 2^32 steps of p * t there (22 s measured through the witness generator's
 * self-check).  All indexes 0 and t even: the syndrome is zero.
 */
static void
test_wide_entry(void)
{
    enum { N = 65536 };
    uint32_t *idx = calloc(N, sizeof(uint32_t));
    uint8_t *s = calloc(N / 8, 1);

    if (idx == NULL || s == NULL) {
        check("alloc", 0);
    } else {
        check("t = p = 65,536, idx_bits 1: the zero syndrome is accepted",
              voleith_syndrome_eval(idx, N, 1, N, 1, NULL, s) == 1);
        idx[7] = 1;
        check("one index moved to column 1: the zero syndrome is refused",
              voleith_syndrome_eval(idx, N, 1, N, 1, NULL, s) == 0);
        s[0] = 0x03; /* columns 0 and 1 each hold an odd count now */
        check("and the syndrome with bits 0 and 1 is accepted",
              voleith_syndrome_eval(idx, N, 1, N, 1, NULL, s) == 1);
    }
    free(idx);
    free(s);
}

int
main(void)
{
    printf("=== voleith_syndrome_eval against the definition ===\n");
    test_against_reference();
    test_wide_entry();
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
