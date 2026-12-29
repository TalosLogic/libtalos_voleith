/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_vole_hash_regions.c - VOLEHash covers the whole witness/constraint
 * region (regression for finding N1).
 *
 * voleith_vole_hash splits its input vector into a data portion x0 of
 * x0_bits bits, which it hashes, and a blinding tail x1 of lambda + B bits,
 * which it only XORs in.  For a v2 (degree-2) proof the ellhat-bit VOLE
 * vector partitions into three consecutive regions:
 *
 *   (a) witness / gate mask rows   [0, row_bits)
 *   (b) d constraint-mask blocks   [row_bits, row_bits + d*lambda)
 *   (c) VOLEHash blinding block    [row_bits + d*lambda, ellhat)
 *
 * d is the circuit's QuickSilver degree (2 for the v2 baseline).  The hashed
 * data region x0 must be exactly (a) + (b) = row_bits + d*lambda bits, where
 * row_bits is the row count in bits: ell for GF(2), 8*ell for GF(2^8) and
 * 16*ell for GF(2^16).
 *
 * Three pre-2.0.0 defects are pinned here.  N1: the GF(2^8) and GF(2^16)
 * provers passed the element count ell where a bit count was expected, so x0
 * was only ell + 2*lambda bits.  N2: the hash always treated two blocks as
 * data, so for degree d > 2 the mask blocks past the second were not covered.
 * N3: the split was computed in whole bytes, so a GF(2) witness length not a
 * multiple of 8 started the blinding block early and dropped the last rows.
 * In each case rows ended up hashed by neither x0 nor x1 - a second witness
 * leak.  These tests exercise voleith_vole_hash directly over d in
 * {2, 3, 7, 16} and over every GF(2) residue ell mod 8.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "vole_hash.h"

static int test_count = 0;
static int pass_count = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        test_count++;                                                          \
        if (cond) {                                                            \
            pass_count++;                                                      \
        } else {                                                               \
            printf("  FAIL: %s\n", msg);                                       \
        }                                                                      \
    } while (0)

/* The three fields differ only in how many VOLE bit-rows a slot spans. */
static const struct {
    const char *name;
    unsigned int mult;
} fields[] = {{"GF(2)", 1u}, {"GF(2^8)", 8u}, {"GF(2^16)", 16u}};

static const unsigned int lambdas[] = {128u, 192u, 256u};

/* QuickSilver degrees exercised: the v2 baseline (2) and the higher-degree
 * circuits (3, 7, 16).  d mask blocks are hashed as data, so the data region
 * is row_bits + d*lambda. */
static const unsigned int degrees[] = {2u, 3u, 7u, 16u};

/* Row / element count used throughout.  Large enough that the pre-2.0.0
 * element-count length under-covered GF(2^8) at every level (needs
 * ell >= ceil((3*lambda + 16) / 7), i.e. 112 at lambda = 256). */
#define E 128u

static void
fill_pattern(uint8_t *buf, size_t n, uint8_t seed)
{
    size_t i;

    for (i = 0; i < n; i++)
        buf[i] = (uint8_t)(seed + i);
}

static void
flip_bit(uint8_t *buf, size_t bit)
{
    buf[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
}

/* VOLEHash of x with x0_bits data bits, under a fixed deterministic seed. */
static void
hash_of(unsigned int lambda, const uint8_t *x, size_t x0_bits, uint8_t *out)
{
    uint8_t sd[5u * 32u + 8u];
    unsigned int nb = lambda / 8u;

    fill_pattern(sd, 5u * nb + 8u, 0x10u);
    voleith_vole_hash(out, sd, x, x0_bits, lambda);
}

/*
 * Return 1 if flipping bit `bit` of x changes VOLEHash(x), 0 if the digest is
 * unchanged.  A single input bit affects the digest exactly when the hash
 * reads it: anywhere in x0, or in the lambda + B-bit blinding tail x1.
 */
static int
hash_differs_when_flipped(unsigned int lambda, const uint8_t *x, size_t xbytes,
                          size_t x0_bits, size_t bit)
{
    uint8_t xf[1024];
    uint8_t h0[34], h1[34];
    size_t out_len = (size_t)(lambda / 8u) + VOLEITH_VOLE_HASH_B;

    memcpy(xf, x, xbytes);
    flip_bit(xf, bit);

    hash_of(lambda, x, x0_bits, h0);
    hash_of(lambda, xf, x0_bits, h1);
    return memcmp(h0, h1, out_len) != 0;
}

/*
 * Region layout: the data region, the blinding block and the witness-mask
 * region partition the ellhat-bit vector, and the data region is (a) + (b).
 */
static void
test_region_layout(void)
{
    unsigned int b_bits = 8u * VOLEITH_VOLE_HASH_B;
    size_t li, fi, di;

    printf("[region layout]\n");

    for (li = 0; li < 3; li++) {
        unsigned int lambda = lambdas[li];

        for (fi = 0; fi < 3; fi++) {
            for (di = 0; di < 4; di++) {
                unsigned int d = degrees[di];
                size_t row_bits = (size_t)fields[fi].mult * E; /* (a) */
                size_t mask_bits = (size_t)d * lambda;         /* (b) */
                size_t data_bits = row_bits + mask_bits; /* x0 = (a) + (b) */
                size_t blind_bits = (size_t)lambda + b_bits; /* (c) */
                size_t ellhat = row_bits + (size_t)(d + 1u) * lambda + b_bits;

                CHECK(row_bits <= data_bits && data_bits <= ellhat,
                      "regions a, b, c are ordered and in range");
                CHECK(data_bits + blind_bits == ellhat,
                      "data region and blinding block cover the ellhat vector");
                CHECK(data_bits == row_bits + mask_bits,
                      "data region is witness masks plus d constraint blocks");
                CHECK(blind_bits == ellhat - data_bits,
                      "blinding block is the final lambda + B bits");
                /* N1: the element-count length (ell + d*lambda) was shorter
                 * than the bit-count data region for GF(2^8) / GF(2^16). */
                if (fields[fi].mult > 1u)
                    CHECK(data_bits > E + mask_bits,
                          "bit-count data region exceeds the element count");
                /* N2: degree d > 2 hashes more than the old fixed two
                 * blocks. */
                if (d > 2u)
                    CHECK(data_bits > row_bits + 2u * (size_t)lambda,
                          "data region grows past the d = 2 baseline");
            }
        }
    }
}

/*
 * Digest sensitivity: every data bit and every blinding bit changes the
 * digest, and a witness-mask row the old element-count length skipped now
 * changes it (while the old length did not see it).
 */
static void
test_digest_sensitivity(void)
{
    uint8_t x[1024];
    unsigned int b_bits = 8u * VOLEITH_VOLE_HASH_B;
    size_t li, fi, di;

    printf("[digest sensitivity]\n");

    for (li = 0; li < 3; li++) {
        unsigned int lambda = lambdas[li];

        for (fi = 0; fi < 3; fi++) {
            for (di = 0; di < 4; di++) {
                unsigned int d = degrees[di];
                size_t row_bits = (size_t)fields[fi].mult * E;
                size_t x0 = row_bits + (size_t)d * lambda;
                size_t ellhat = row_bits + (size_t)(d + 1u) * lambda + b_bits;
                size_t ellhat_bytes = ellhat / 8u; /* byte-aligned for E=128 */

                fill_pattern(x, ellhat_bytes, 0xaau);

                /* Data-region bits: a witness row, the first and last
                 * constraint-mask block, and the last data bit. */
                CHECK(
                    hash_differs_when_flipped(lambda, x, ellhat_bytes, x0, 0u),
                    "first witness-mask bit affects the digest");
                CHECK(hash_differs_when_flipped(lambda, x, ellhat_bytes, x0,
                                                row_bits),
                      "first constraint-mask bit affects the digest");
                CHECK(hash_differs_when_flipped(lambda, x, ellhat_bytes, x0,
                                                row_bits +
                                                    (size_t)(d - 1u) * lambda),
                      "last constraint-mask block affects the digest");
                CHECK(hash_differs_when_flipped(lambda, x, ellhat_bytes, x0,
                                                x0 - 1u),
                      "last data bit affects the digest");

                /* Blinding-block bits (the final lambda + B bits). */
                CHECK(hash_differs_when_flipped(lambda, x, ellhat_bytes, x0,
                                                x0 + 1u),
                      "blinding-block bit affects the digest");
                CHECK(hash_differs_when_flipped(lambda, x, ellhat_bytes, x0,
                                                ellhat - 1u),
                      "last blinding bit affects the digest");

                /* N2: the digest depends on the degree.  Hashing the correct
                 * row_bits + d*lambda data region differs from the old fixed
                 * row_bits + 2*lambda, because the extra mask blocks are now
                 * hashed as data. */
                if (d > 2u) {
                    uint8_t ha[34], hb[34];
                    size_t out_len =
                        (size_t)(lambda / 8u) + VOLEITH_VOLE_HASH_B;

                    hash_of(lambda, x, x0, ha);
                    hash_of(lambda, x, row_bits + 2u * (size_t)lambda, hb);
                    CHECK(memcmp(ha, hb, out_len) != 0,
                          "digest depends on the degree-scaled data region");
                }

                /* N1: at the baseline degree, the element-count length left a
                 * witness row out of the vector entirely, while the bit-count
                 * length hashes it. */
                if (d == 2u && fields[fi].mult > 1u) {
                    size_t x0_elem = E + 2u * (size_t)lambda;
                    size_t p_leak = x0_elem + (size_t)lambda + b_bits;

                    CHECK(p_leak < row_bits,
                          "leaked row lies inside the witness-mask region");
                    CHECK(hash_differs_when_flipped(lambda, x, ellhat_bytes, x0,
                                                    p_leak),
                          "bit-count length hashes the skipped witness row");
                    CHECK(!hash_differs_when_flipped(lambda, x, ellhat_bytes,
                                                     x0_elem, p_leak),
                          "element-count length left that row out of the hash");
                }
            }
        }
    }
}

/*
 * Bit-exact split (N3): a GF(2) circuit has ell = witnesses + AND gates, any
 * value, so x0_bits need not be a multiple of 8.  Every data bit and both
 * ends of the blinding block must still count, and rounding x0_bits down to a
 * whole byte (the pre-2.0.0 behaviour) must change the digest exactly when
 * ell is not a multiple of 8.
 */
static void
test_bit_exact_split(void)
{
    uint8_t x[1024];
    unsigned int b_bits = 8u * VOLEITH_VOLE_HASH_B;
    size_t li;
    unsigned int r;

    printf("[bit-exact split]\n");

    for (li = 0; li < 3; li++) {
        unsigned int lambda = lambdas[li];

        for (r = 0u; r < 8u; r++) {
            size_t ell = 64u + r; /* GF(2): row_bits = ell */
            size_t x0 = ell + 2u * (size_t)lambda;
            size_t ellhat_bits = ell + 3u * (size_t)lambda + b_bits;
            size_t ellhat_bytes = (ellhat_bits + 7u) / 8u;
            size_t out_len = (size_t)(lambda / 8u) + VOLEITH_VOLE_HASH_B;
            uint8_t ha[34], hb[34];

            fill_pattern(x, ellhat_bytes, 0xaau);

            /* Coverage holds when x0 is not byte-aligned. */
            CHECK(hash_differs_when_flipped(lambda, x, ellhat_bytes, x0, 0u),
                  "first data bit affects the digest");
            CHECK(
                hash_differs_when_flipped(lambda, x, ellhat_bytes, x0, x0 - 1u),
                "last data bit affects the digest");
            CHECK(hash_differs_when_flipped(lambda, x, ellhat_bytes, x0, x0),
                  "first blinding bit affects the digest");
            CHECK(hash_differs_when_flipped(lambda, x, ellhat_bytes, x0,
                                            ellhat_bits - 1u),
                  "last blinding bit affects the digest");

            /* Rounding x0 down to a whole byte reproduces the pre-2.0.0
             * split.  The two agree exactly when ell is a multiple of 8. */
            hash_of(lambda, x, x0, ha);
            hash_of(lambda, x, 8u * (x0 / 8u), hb);
            if (r == 0u)
                CHECK(memcmp(ha, hb, out_len) == 0,
                      "ell % 8 == 0 matches the byte-rounded split");
            else
                CHECK(memcmp(ha, hb, out_len) != 0,
                      "ell % 8 != 0 differs from the byte-rounded split");
        }
    }
}

int
main(void)
{
    printf("test_vole_hash_regions: VOLEHash data-region coverage "
           "(N1, N2, N3)\n");

    test_region_layout();
    test_digest_sensitivity();
    test_bit_exact_split();

    printf("  %d / %d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
