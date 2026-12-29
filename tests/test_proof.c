/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_proof.c - End-to-end tests for the VOLEitH proof system
 *
 * Tests (Phase 8 requirements):
 *   1. Correct proof verifies
 *   2. Proof with wrong witness is rejected
 *   3. Modifying any byte of a valid proof causes rejection
 *   4. Different fs_seeds produce different (but both valid) proofs
 *   5. Empty circuit (trivial) proof round-trip
 *   6. voleith_vole_hash cross-check: hash of same input is deterministic
 *   7. voleith_proof_byte_size matches actual proof size
 */

#include "proof.h"
#include "proof_header.h"
#include "vole_hash.h"
#include "prover.h"
#include "circuit.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>

/* ================================================================
 * Test helpers
 * ================================================================ */

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            printf("  PASS: %s\n", msg);                                       \
            g_pass++;                                                          \
        } else {                                                               \
            printf("  FAIL: %s (line %d)\n", msg, __LINE__);                   \
            g_fail++;                                                          \
        }                                                                      \
    } while (0)

/*
 * S7 (SEC-5): these tests prove toy circuits whose committed-bit length is
 * far below lambda, so one-shot proving now requires a seed.  A fixed seed
 * keeps the proofs deterministic for the round-trip, tamper and thread-
 * invariance checks.  32 bytes covers every lambda; the prover reads the
 * low lambda/8.
 */
static const uint8_t SEC5_SEED[32] = {
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0xcc, 0xdd, 0xee, 0xff, 0x00, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a,
    0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
};

/* Build a small AND circuit: x0 AND x1 = x2 (witness only)
 *   witness[0] = x0, witness[1] = x1, witness[2] = x0 AND x1
 *   assert_zero(x0 AND x1 XOR x2)  → trivially satisfied if x2 = x0&x1
 *   But more simply: just assert x0 AND x1 = x2 by constraining the output.
 *
 * We build: w0 = witness_bit(0), w1 = witness_bit(1)
 *           w2 = AND(w0, w1)     ← AND gate output is w2
 *   No explicit constraint needed: the AND gate output already IS the
 *   correct value by definition of the circuit evaluation.
 *
 *   Actually for a meaningful proof we need to constrain something.
 *   Let's make a circuit that proves knowledge of (a, b) such that
 *   (a AND b) XOR c = 0 where c is an instance bit.
 *
 *   Instance: c = a & b (public target)
 *   Witness: a, b
 *   Circuit:
 *     w0 = witness(0) = a
 *     w1 = witness(1) = b
 *     w2 = AND(w0, w1) = a & b
 *     w3 = instance(0) = c
 *     w4 = XOR(w2, w3) = (a&b) XOR c
 *     assert_zero(w4)
 */
static voleith_circuit_t *
build_and_circuit(void)
{
    voleith_circuit_t *c = voleith_circuit_new();
    if (!c)
        return NULL;

    voleith_wire_id w0 = voleith_circuit_add_witness(c);     /* a */
    voleith_wire_id w1 = voleith_circuit_add_witness(c);     /* b */
    voleith_wire_id w2 = voleith_circuit_add_and(c, w0, w1); /* a & b */
    voleith_wire_id w3 = voleith_circuit_add_instance(c);    /* c (public) */
    voleith_wire_id w4 = voleith_circuit_add_xor(c, w2, w3); /* (a&b) XOR c */
    voleith_circuit_assert_zero(c, w4);

    return c;
}

/* Build a slightly larger circuit with a chain of AND gates */
static voleith_circuit_t *
build_chain_circuit(int n_and)
{
    voleith_circuit_t *c = voleith_circuit_new();
    if (!c)
        return NULL;

    /* Add 2 witness bits: a, b */
    voleith_wire_id a = voleith_circuit_add_witness(c);
    voleith_wire_id b = voleith_circuit_add_witness(c);

    /* Chain: w = a & b, w = w & a, w = w & b, ... */
    voleith_wire_id w = voleith_circuit_add_and(c, a, b);
    for (int i = 1; i < n_and; i++) {
        voleith_wire_id next = (i % 2 == 0) ? voleith_circuit_add_and(c, w, a)
                                            : voleith_circuit_add_and(c, w, b);
        w = next;
    }

    /* Assert the final result is zero (forces a=0 or b=0) */
    voleith_circuit_assert_zero(c, w);

    return c;
}

/* ================================================================
 * Test: VOLEHash known-answer vectors.
 *
 * All three parameter sets, ell=200, sd=0x00..0xNN, x=0xaa..0xMM.
 *
 * These vectors are cross-validated by two independent computations:
 *   1. The original faest-ref output (tools/faest-ref-diagnostics/
 *      diag_vole_hash.c), retained because that reference code was the
 *      NIST submission.
 *   2. A clean-room generator derived solely from FAEST v2.0 Figure 4.4
 *      (tools/gen_vole_hash_kats.py), which reproduces these exact bytes.
 * Agreement between the two anchors the test to the specification rather
 * than to faest-ref alone.
 * ================================================================ */

/*
 * Build the patterned (sd = 0x00.., x = 0xaa..) inputs shared by the
 * explicit-array blocks below and check the digest.  The additional
 * boundary-case vectors vary ell to exercise the chunk-padding edge, so
 * packing them through this helper avoids repeating the input arrays.
 * expected_len is lambda/8 + VOLEITH_VOLE_HASH_B.
 */
static void
check_vole_hash_pattern_kat(unsigned int lambda, size_t ell,
                            const uint8_t *expected, size_t expected_len,
                            const char *label)
{
    uint8_t sd[256], x[256], h[34];
    unsigned int nb = lambda / 8;
    size_t sd_len = 5u * nb + 8u;
    size_t x_len = (ell + 2u * lambda) / 8u + expected_len;
    size_t i;

    for (i = 0; i < sd_len; i++)
        sd[i] = (uint8_t)(0x00u + i);
    for (i = 0; i < x_len; i++)
        x[i] = (uint8_t)(0xaau + i);

    /* The hash takes the data length in bits; the KAT ell is the v2 d=2
     * row count, so the data region is ell + 2*lambda bits. */
    voleith_vole_hash(h, sd, x, ell + 2u * lambda, lambda);
    CHECK(memcmp(h, expected, expected_len) == 0, label);
}

static void
test_vole_hash_tvs(void)
{
    printf("\n[vole_hash known-answer vectors]\n");

    /* lambda=128, ell=200: x is ellhat_bytes = (200+384)/8+2 = 75 bytes */
    {
        static const uint8_t sd[] = {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
            0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
            0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
            0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b,
            0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
            0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41,
            0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c,
            0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        };
        static const uint8_t x[] = {
            0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4,
            0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca,
            0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5,
            0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0,
            0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb,
            0xec, 0xed, 0xee, 0xef, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4,
        };
        static const uint8_t expected_h[] = {
            0x71, 0x92, 0x98, 0x54, 0xe3, 0x84, 0xf3, 0x6a, 0xa5,
            0xdb, 0x7c, 0xd9, 0x62, 0x92, 0x62, 0x72, 0xaa, 0xa7,
        };
        uint8_t h[18];
        voleith_vole_hash(h, sd, x, 200 + 2 * 128, 128);
        CHECK(memcmp(h, expected_h, sizeof(expected_h)) == 0,
              "VOLEHash lambda=128 matches reference vectors");
    }

    /* lambda=192, ell=200 */
    {
        static const uint8_t sd[] = {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
            0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
            0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
            0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b,
            0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
            0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41,
            0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c,
            0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
            0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62,
            0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
            0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
            0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
        };
        static const uint8_t x[] = {
            0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4,
            0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca,
            0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5,
            0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0,
            0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb,
            0xec, 0xed, 0xee, 0xef, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6,
            0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff, 0x00, 0x01,
            0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        };
        static const uint8_t expected_h[] = {
            0x12, 0xab, 0x54, 0x6d, 0xc7, 0x52, 0xf3, 0x33, 0x1d,
            0x49, 0x7b, 0xd1, 0x0e, 0xc0, 0x61, 0xfc, 0x87, 0x01,
            0xfb, 0xbd, 0x76, 0x69, 0x37, 0xba, 0xc6, 0xc2,
        };
        uint8_t h[26];
        voleith_vole_hash(h, sd, x, 200 + 2 * 192, 192);
        CHECK(memcmp(h, expected_h, sizeof(expected_h)) == 0,
              "VOLEHash lambda=192 matches reference vectors");
    }

    /* lambda=256, ell=200 */
    {
        static const uint8_t sd[] = {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
            0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
            0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
            0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b,
            0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
            0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41,
            0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c,
            0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
            0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62,
            0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
            0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
            0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x82, 0x83,
            0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
            0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
            0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4,
            0xa5, 0xa6, 0xa7,
        };
        static const uint8_t x[] = {
            0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4,
            0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca,
            0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5,
            0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0,
            0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb,
            0xec, 0xed, 0xee, 0xef, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6,
            0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff, 0x00, 0x01,
            0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
            0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22,
            0x23, 0x24,
        };
        static const uint8_t expected_h[] = {
            0x5e, 0x21, 0x83, 0x6e, 0xf6, 0xc0, 0xbb, 0x9f, 0x7a,
            0xb5, 0x64, 0x4b, 0xf5, 0x33, 0xd6, 0xe8, 0x44, 0xb1,
            0x01, 0xa1, 0x74, 0xcd, 0x40, 0xb3, 0xa1, 0x49, 0xe1,
            0xa2, 0xe1, 0x9c, 0x66, 0x99, 0x9f, 0xeb,
        };
        uint8_t h[34];
        voleith_vole_hash(h, sd, x, 200 + 2 * 256, 256);
        CHECK(memcmp(h, expected_h, sizeof(expected_h)) == 0,
              "VOLEHash lambda=256 matches reference vectors");
    }

    /*
     * Additional boundary-case vectors (clean-room generator,
     * tools/gen_vole_hash_kats.py).  Vary ell to exercise the
     * chunk-padding edge: ell=8 (1-byte final chunk), ell=lambda (exact
     * multiple, zero partial bits), and ell=1000 (multi-chunk).
     */

    /* lambda=128 boundary cases */
    {
        static const uint8_t e8[] = {
            0x07, 0xae, 0x13, 0xd5, 0x4c, 0x98, 0x19, 0x7c, 0x02,
            0x68, 0x50, 0x07, 0xed, 0xa0, 0xcf, 0x62, 0xeb, 0x4c,
        };
        check_vole_hash_pattern_kat(
            128, 8, e8, sizeof(e8),
            "VOLEHash lambda=128 ell=8 (1-byte final chunk)");
    }
    {
        static const uint8_t e128[] = {
            0xc3, 0xf9, 0x8d, 0x99, 0x76, 0x39, 0x9c, 0x71, 0x5c,
            0x9b, 0x2e, 0x2b, 0xa2, 0x0d, 0x5c, 0x18, 0x99, 0xf7,
        };
        check_vole_hash_pattern_kat(
            128, 128, e128, sizeof(e128),
            "VOLEHash lambda=128 ell=128 (exact multiple, zero partial)");
    }
    {
        static const uint8_t e1000[] = {
            0xd7, 0x10, 0x23, 0x9a, 0x08, 0xbd, 0x43, 0xa4, 0x9d,
            0x88, 0x6f, 0xa0, 0x9b, 0x08, 0x94, 0xc3, 0x8f, 0x88,
        };
        check_vole_hash_pattern_kat(
            128, 1000, e1000, sizeof(e1000),
            "VOLEHash lambda=128 ell=1000 (multi-chunk)");
    }

    /* lambda=192 boundary cases */
    {
        static const uint8_t e8[] = {
            0x96, 0xf0, 0x55, 0x11, 0xa7, 0x84, 0x33, 0x9d, 0x4a,
            0xfc, 0x50, 0x38, 0x21, 0xcc, 0x7b, 0x9f, 0x0f, 0x9b,
            0x64, 0xdc, 0x55, 0xa4, 0xfe, 0xdf, 0xbe, 0xd0,
        };
        check_vole_hash_pattern_kat(
            192, 8, e8, sizeof(e8),
            "VOLEHash lambda=192 ell=8 (1-byte final chunk)");
    }
    {
        static const uint8_t e192[] = {
            0xa6, 0xa4, 0x87, 0xfa, 0xd2, 0x05, 0x2a, 0xd2, 0x4d,
            0x14, 0xa0, 0x59, 0xe6, 0xe4, 0x44, 0x5d, 0xcd, 0x39,
            0x68, 0xc0, 0xc1, 0x3c, 0x32, 0x75, 0x65, 0xac,
        };
        check_vole_hash_pattern_kat(
            192, 192, e192, sizeof(e192),
            "VOLEHash lambda=192 ell=192 (exact multiple, zero partial)");
    }
    {
        static const uint8_t e1000[] = {
            0x0f, 0x83, 0xe2, 0xbb, 0xb6, 0x24, 0xbc, 0x6f, 0x3a,
            0xda, 0xfb, 0x43, 0x7a, 0xe3, 0xfb, 0xc1, 0x71, 0xa0,
            0xe0, 0xf6, 0xf7, 0xc9, 0xff, 0x97, 0x4d, 0x99,
        };
        check_vole_hash_pattern_kat(
            192, 1000, e1000, sizeof(e1000),
            "VOLEHash lambda=192 ell=1000 (multi-chunk)");
    }

    /* lambda=256 boundary cases */
    {
        static const uint8_t e8[] = {
            0x92, 0xdf, 0x2d, 0xa1, 0xb1, 0x7a, 0x93, 0x22, 0x6b,
            0x30, 0x3c, 0x59, 0x6c, 0x7a, 0xe9, 0xae, 0xe6, 0xbc,
            0x74, 0xef, 0x7f, 0x55, 0xbd, 0xe8, 0xfd, 0xe3, 0xb4,
            0x86, 0x24, 0x35, 0x2b, 0xb8, 0x55, 0x5e,
        };
        check_vole_hash_pattern_kat(
            256, 8, e8, sizeof(e8),
            "VOLEHash lambda=256 ell=8 (1-byte final chunk)");
    }
    {
        static const uint8_t e256[] = {
            0x88, 0x2d, 0xe3, 0xae, 0x66, 0x42, 0x59, 0x91, 0x0f,
            0x21, 0xc3, 0x87, 0x80, 0x33, 0x21, 0xa3, 0x02, 0xd3,
            0x96, 0x14, 0xb2, 0x22, 0xa6, 0xba, 0xf7, 0xf9, 0x0e,
            0x0e, 0x98, 0x09, 0xa8, 0x61, 0x44, 0xc2,
        };
        check_vole_hash_pattern_kat(
            256, 256, e256, sizeof(e256),
            "VOLEHash lambda=256 ell=256 (exact multiple, zero partial)");
    }
    {
        static const uint8_t e1000[] = {
            0x43, 0xcd, 0x79, 0x5b, 0x10, 0x6a, 0xc8, 0x81, 0x80,
            0xa2, 0xa3, 0x11, 0x7e, 0x62, 0xd0, 0x3b, 0xd5, 0x44,
            0x50, 0x2c, 0xc6, 0xa8, 0x24, 0x2f, 0x3f, 0x07, 0xb8,
            0x1d, 0x62, 0xe4, 0x2e, 0x35, 0x02, 0xc6,
        };
        check_vole_hash_pattern_kat(
            256, 1000, e1000, sizeof(e1000),
            "VOLEHash lambda=256 ell=1000 (multi-chunk)");
    }
}

/* ================================================================
 * Test: proof_byte_size matches actual proof
 * ================================================================ */

static void
test_proof_size(void)
{
    printf("\n[proof_byte_size]\n");

    voleith_circuit_t *c = build_and_circuit();
    if (!c) {
        printf("  SKIP: circuit alloc failed\n");
        return;
    }

    size_t ell = voleith_qs_ell(c);
    size_t computed = voleith_proof_byte_size(&voleith_params_em_128f, c);

    /* Prove and check actual size */
    uint8_t witness[1] = {0};  /* a=0, b=0 → a&b=0, c=0 → valid */
    uint8_t instance[1] = {0}; /* c=0 */
    uint8_t fs_seed[16];
    memset(fs_seed, 0x42, sizeof(fs_seed));

    voleith_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    int ret = voleith_prove(&proof, &voleith_params_em_128f, c, witness,
                            voleith_circuit_witness_byte_len(c), instance,
                            voleith_circuit_instance_byte_len(c), fs_seed,
                            sizeof(fs_seed), NULL, SEC5_SEED);

    if (ret != 0) {
        printf("  FAIL: prove returned %d (line %d)\n", ret, __LINE__);
        g_fail++;
    } else {
        CHECK(proof.len == computed,
              "Proof size matches voleith_proof_byte_size");
        voleith_proof_free(&proof);
    }

    voleith_circuit_free(c);
}

/* ================================================================
 * Test: AND circuit prove + verify
 * ================================================================ */

static void
test_and_circuit_roundtrip(const voleith_params_t *params, const char *label)
{
    printf("\n[AND circuit roundtrip: %s]\n", label);

    voleith_circuit_t *c = build_and_circuit();
    if (!c) {
        printf("  SKIP: circuit alloc failed\n");
        return;
    }

    /* Witness: a=1, b=1 → a&b=1; instance c=1 → (a&b) XOR c = 0 ✓ */
    uint8_t witness[1] = {0x03};  /* bits: a=1, b=1 */
    uint8_t instance[1] = {0x01}; /* c=1 */
    uint8_t fs_seed[16];
    memset(fs_seed, 0xAB, sizeof(fs_seed));

    voleith_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    int pret = voleith_prove(&proof, params, c, witness,
                             voleith_circuit_witness_byte_len(c), instance,
                             voleith_circuit_instance_byte_len(c), fs_seed,
                             sizeof(fs_seed), NULL, SEC5_SEED);
    CHECK(pret == 0, "Prove succeeds");

    if (pret == 0) {
        int vret = voleith_verify(&proof, params, c, instance,
                                  voleith_circuit_instance_byte_len(c), fs_seed,
                                  sizeof(fs_seed), NULL);
        CHECK(vret == 0, "Valid proof verifies");
        voleith_proof_free(&proof);
    }

    voleith_circuit_free(c);
}

/* ================================================================
 * Test: threaded proof equals single-threaded proof (byte-identical)
 * ================================================================ */

/*
 * The public voleith_prove (the non-_ex default) runs a 1-worker pool;
 * voleith_prove with nthreads >= 2 runs a multi-worker pool.  Threading only
 * parallelizes the tau-rep VOLE commitment by public index, so the emitted
 * proof must be byte-identical regardless of worker count.  Assert that end to
 * end at the public boundary (default wrapper vs explicit _ex), and that the
 * threaded proof still verifies.
 */
static void
test_prove_thread_invariance(void)
{
    printf("\n[prove thread invariance: em_128f]\n");

    const voleith_params_t *params = &voleith_params_em_128f;
    voleith_circuit_t *c = build_and_circuit();
    if (!c) {
        printf("  SKIP: circuit alloc failed\n");
        return;
    }

    uint8_t witness[1] = {0x03};  /* a=1, b=1 */
    uint8_t instance[1] = {0x01}; /* c=1 */
    uint8_t fs_seed[16];
    memset(fs_seed, 0xCD, sizeof(fs_seed));

    voleith_proof_t base;
    memset(&base, 0, sizeof(base));
    int bret = voleith_prove(&base, params, c, witness,
                             voleith_circuit_witness_byte_len(c), instance,
                             voleith_circuit_instance_byte_len(c), fs_seed,
                             sizeof(fs_seed), NULL, SEC5_SEED);
    CHECK(bret == 0, "baseline (default 1-worker) prove succeeds");

    if (bret == 0) {
        unsigned nthreads_cases[] = {2, 4, 0}; /* 0 = physical cores */
        for (size_t t = 0; t < sizeof(nthreads_cases) / sizeof(*nthreads_cases);
             t++) {
            voleith_threading_opts_t opts = {.nthreads = nthreads_cases[t],
                                             .pool = NULL};
            voleith_proof_t mt;
            memset(&mt, 0, sizeof(mt));
            int mret = voleith_prove(
                &mt, params, c, witness, voleith_circuit_witness_byte_len(c),
                instance, voleith_circuit_instance_byte_len(c), fs_seed,
                sizeof(fs_seed), &opts, SEC5_SEED);
            char msg[96];
            snprintf(msg, sizeof(msg), "threaded(n=%u) prove succeeds",
                     nthreads_cases[t]);
            CHECK(mret == 0, msg);
            if (mret == 0) {
                snprintf(msg, sizeof(msg),
                         "threaded(n=%u) proof byte-identical to baseline",
                         nthreads_cases[t]);
                CHECK(mt.len == base.len &&
                          memcmp(mt.data, base.data, base.len) == 0,
                      msg);
                snprintf(msg, sizeof(msg), "threaded(n=%u) proof verifies",
                         nthreads_cases[t]);
                CHECK(voleith_verify(&mt, params, c, instance,
                                     voleith_circuit_instance_byte_len(c),
                                     fs_seed, sizeof(fs_seed), NULL) == 0,
                      msg);
                voleith_proof_free(&mt);
            }
        }
        voleith_proof_free(&base);
    }

    voleith_circuit_free(c);
}

/* ================================================================
 * Test: Wrong witness is rejected
 * ================================================================ */

static void
test_wrong_witness_rejected(void)
{
    printf("\n[wrong witness rejected]\n");

    const voleith_params_t *params = &voleith_params_em_128f;
    voleith_circuit_t *c = build_and_circuit();
    if (!c) {
        printf("  SKIP: circuit alloc failed\n");
        return;
    }

    /* Correct witness: a=1, b=0, c=0 → (1&0) XOR 0 = 0 ✓ */
    uint8_t witness_ok[1] = {0x01}; /* a=1, b=0 */
    uint8_t instance[1] = {0x00};   /* c=0 */
    /* Wrong witness: a=1, b=1, but c=0 → (1&1) XOR 0 = 1 ✗ */
    uint8_t witness_bad[1] = {0x03}; /* a=1, b=1 */
    uint8_t fs_seed[16];
    memset(fs_seed, 0x77, sizeof(fs_seed));

    /* X-10: the bit-level prover now rejects an invalid witness
     * up-front (matching the GF(2⁸) discipline) - voleith_prove must
     * return non-zero and must not publish a proof.  Defense-in-
     * depth: even if the prover ever regresses to publish a bad
     * proof, the verifier still rejects it.
     */
    voleith_proof_t proof;
    memset(&proof, 0, sizeof(proof));

    int pret = voleith_prove(&proof, params, c, witness_bad,
                             voleith_circuit_witness_byte_len(c), instance,
                             voleith_circuit_instance_byte_len(c), fs_seed,
                             sizeof(fs_seed), NULL, SEC5_SEED);
    CHECK(pret != 0, "X-10: prove with wrong witness is rejected upfront");
    if (pret == 0) {
        /* Should not be reached under the current contract, but if
         * the prover ever publishes a bad proof, the verifier still
         * catches it. */
        int vret = voleith_verify(&proof, params, c, instance,
                                  voleith_circuit_instance_byte_len(c), fs_seed,
                                  sizeof(fs_seed), NULL);
        CHECK(vret != 0, "verify rejects bad-witness proof (fallback)");
        voleith_proof_free(&proof);
    }

    /* Sanity: a correct witness still proves and verifies. */
    memset(&proof, 0, sizeof(proof));
    pret = voleith_prove(&proof, params, c, witness_ok,
                         voleith_circuit_witness_byte_len(c), instance,
                         voleith_circuit_instance_byte_len(c), fs_seed,
                         sizeof(fs_seed), NULL, SEC5_SEED);
    CHECK(pret == 0, "Prove with correct witness succeeds");
    if (pret == 0) {
        int vret2 = voleith_verify(&proof, params, c, instance,
                                   voleith_circuit_instance_byte_len(c),
                                   fs_seed, sizeof(fs_seed), NULL);
        CHECK(vret2 == 0, "Correct witness verifies");
        voleith_proof_free(&proof);
    }

    voleith_circuit_free(c);
}

/* ================================================================
 * Test: Modified proof is rejected
 * ================================================================ */

static void
test_tamper_detection(void)
{
    printf("\n[tamper detection]\n");

    const voleith_params_t *params = &voleith_params_em_128f;
    voleith_circuit_t *c = build_and_circuit();
    if (!c) {
        printf("  SKIP: circuit alloc failed\n");
        return;
    }

    uint8_t witness[1] = {0x03};  /* a=1, b=1 */
    uint8_t instance[1] = {0x01}; /* c=1 */
    uint8_t fs_seed[16];
    memset(fs_seed, 0x55, sizeof(fs_seed));

    voleith_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    int pret = voleith_prove(&proof, params, c, witness,
                             voleith_circuit_witness_byte_len(c), instance,
                             voleith_circuit_instance_byte_len(c), fs_seed,
                             sizeof(fs_seed), NULL, SEC5_SEED);
    if (pret != 0) {
        printf("  SKIP: prove failed\n");
        voleith_circuit_free(c);
        return;
    }

    /* Verify clean proof passes */
    CHECK(voleith_verify(&proof, params, c, instance,
                         voleith_circuit_instance_byte_len(c), fs_seed,
                         sizeof(fs_seed), NULL) == 0,
          "Clean proof verifies before tampering");

    /* Test one byte from each logical proof section to confirm the verifier
     * actually checks every component. The Fiat-Shamir hash guarantee means
     * any change in a checked section propagates to chall_3 mismatch. */
    size_t proof_len = proof.len;
    uint8_t *proof_data = proof.data;
    int all_rejected = 1;

    /* Compute section offsets matching proof_layout() in proof.c */
    unsigned int nb = params->lambda / 8;
    size_t ell = voleith_qs_ell(c);
    size_t ellhat = voleith_qs_ellhat(c, params->lambda);
    size_t ellhat_bytes = (ellhat + 7) / 8;
    size_t ell_bytes = (ell + 7) / 8;
    size_t utilde_bytes = nb + 2; /* VOLEITH_VOLE_HASH_B = 2 */
    size_t decom_size =
        params->n_leafcom * params->tau * nb + params->T_open * nb;
    size_t off_c = 0;
    size_t off_utilde = off_c + (params->tau - 1) * ellhat_bytes;
    size_t off_d = off_utilde + utilde_bytes;
    size_t off_a1 = off_d + ell_bytes;
    size_t off_a2 = off_a1 + nb;
    size_t off_decom = off_a2 + nb;
    size_t off_chall3 = off_decom + decom_size;
    size_t off_iv = off_chall3 + nb;
    size_t off_ctr = off_iv + 16;

    /* One byte per section */
    size_t positions[] = {
        off_c,      /* c[0]: VOLE correction values */
        off_utilde, /* u_tilde: compressed VOLE */
        off_d,      /* d: witness correction (only if ell_bytes > 0) */
        off_a1,     /* a1_tilde: QS degree-1 hash */
        off_a2,     /* a2_tilde: QS degree-2 hash */
        off_decom,  /* decom_i: BAVC opening */
        off_chall3, /* chall_3: grinding challenge */
        off_iv,     /* iv: PRG initialisation vector */
        off_ctr,    /* ctr: grinding counter */
    };

    for (size_t pi = 0; pi < sizeof(positions) / sizeof(positions[0]); pi++) {
        size_t p = positions[pi];
        if (p >= proof_len)
            continue; /* section absent for this circuit */

        uint8_t orig = proof_data[p];
        proof_data[p] ^= 0xFF;

        voleith_proof_t tampered = {proof_data, proof_len};
        int vret = voleith_verify(&tampered, params, c, instance,
                                  voleith_circuit_instance_byte_len(c), fs_seed,
                                  sizeof(fs_seed), NULL);
        if (vret == 0) {
            printf("  FAIL: byte at section offset %zu not rejected\n", p);
            all_rejected = 0;
        }

        proof_data[p] = orig;
    }

    CHECK(all_rejected, "Each proof section byte is rejected when tampered");

    voleith_proof_free(&proof);
    voleith_circuit_free(c);
}

/* ================================================================
 * Test: Different fs_seeds give different but valid proofs
 * ================================================================ */

static void
test_different_seeds(void)
{
    printf("\n[different fs_seeds]\n");

    const voleith_params_t *params = &voleith_params_em_128f;
    voleith_circuit_t *c = build_and_circuit();
    if (!c) {
        printf("  SKIP\n");
        return;
    }

    uint8_t witness[1] = {0x03};
    uint8_t instance[1] = {0x01};
    uint8_t seed1[16], seed2[16];
    memset(seed1, 0x11, sizeof(seed1));
    memset(seed2, 0x22, sizeof(seed2));

    voleith_proof_t p1, p2;
    memset(&p1, 0, sizeof(p1));
    memset(&p2, 0, sizeof(p2));

    int r1 = voleith_prove(&p1, params, c, witness,
                           voleith_circuit_witness_byte_len(c), instance,
                           voleith_circuit_instance_byte_len(c), seed1,
                           sizeof(seed1), NULL, SEC5_SEED);
    int r2 = voleith_prove(&p2, params, c, witness,
                           voleith_circuit_witness_byte_len(c), instance,
                           voleith_circuit_instance_byte_len(c), seed2,
                           sizeof(seed2), NULL, SEC5_SEED);

    CHECK(r1 == 0 && r2 == 0, "Both proves succeed");

    if (r1 == 0 && r2 == 0) {
        CHECK(p1.len == p2.len, "Proof sizes match");
        CHECK(memcmp(p1.data, p2.data, p1.len) != 0,
              "Different seeds → different proofs");
        CHECK(voleith_verify(&p1, params, c, instance,
                             voleith_circuit_instance_byte_len(c), seed1,
                             sizeof(seed1), NULL) == 0,
              "Proof 1 verifies with seed1");
        CHECK(voleith_verify(&p2, params, c, instance,
                             voleith_circuit_instance_byte_len(c), seed2,
                             sizeof(seed2), NULL) == 0,
              "Proof 2 verifies with seed2");
        /* Cross-verify should fail */
        CHECK(voleith_verify(&p1, params, c, instance,
                             voleith_circuit_instance_byte_len(c), seed2,
                             sizeof(seed2), NULL) != 0,
              "Proof 1 rejected with seed2");
        voleith_proof_free(&p1);
        voleith_proof_free(&p2);
    }

    voleith_circuit_free(c);
}

/* ================================================================
 * Test: Chain circuit (more AND gates)
 * ================================================================ */

static void
test_chain_circuit(void)
{
    printf("\n[chain circuit: 8 AND gates]\n");

    const voleith_params_t *params = &voleith_params_em_128f;
    /* Circuit with 8 AND gates; witness a=0, b=0 → output 0 → assert_zero passes */
    voleith_circuit_t *c = build_chain_circuit(8);
    if (!c) {
        printf("  SKIP\n");
        return;
    }

    uint8_t witness[1] = {0x00}; /* a=0, b=0 */
    uint8_t fs_seed[16];
    memset(fs_seed, 0x33, sizeof(fs_seed));

    voleith_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    int pret = voleith_prove(&proof, params, c, witness,
                             voleith_circuit_witness_byte_len(c), NULL,
                             voleith_circuit_instance_byte_len(c), fs_seed,
                             sizeof(fs_seed), NULL, SEC5_SEED);
    CHECK(pret == 0, "Chain circuit prove succeeds");

    if (pret == 0) {
        int vret = voleith_verify(&proof, params, c, NULL,
                                  voleith_circuit_instance_byte_len(c), fs_seed,
                                  sizeof(fs_seed), NULL);
        CHECK(vret == 0, "Chain circuit verifies");
        voleith_proof_free(&proof);
    }

    voleith_circuit_free(c);
}

/* ================================================================
 * Main
 * ================================================================ */

/* ================================================================
 * X-7 regression: voleith_params_validate rejects every documented
 * malformed parameter shape, accepts the predefined parameter sets.
 * ================================================================ */

static void
test_params_validate(void)
{
    CHECK(voleith_params_validate(NULL) != 0, "X-7: NULL params rejected");

    /* All predefined static parameter sets must pass. */
    CHECK(voleith_params_validate(&voleith_params_em_128s) == 0,
          "X-7: em_128s accepted");
    CHECK(voleith_params_validate(&voleith_params_em_128f) == 0,
          "X-7: em_128f accepted");
    CHECK(voleith_params_validate(&voleith_params_em_192s) == 0,
          "X-7: em_192s accepted");
    CHECK(voleith_params_validate(&voleith_params_em_192f) == 0,
          "X-7: em_192f accepted");
    CHECK(voleith_params_validate(&voleith_params_em_256s) == 0,
          "X-7: em_256s accepted");
    CHECK(voleith_params_validate(&voleith_params_em_256f) == 0,
          "X-7: em_256f accepted");

    voleith_params_t p;

    /* Bad lambda. */
    p = voleith_params_em_128f;
    p.lambda = 64;
    CHECK(voleith_params_validate(&p) != 0, "X-7: lambda=64 rejected");
    p.lambda = 129;
    CHECK(voleith_params_validate(&p) != 0, "X-7: lambda=129 rejected");
    p.lambda = 0;
    CHECK(voleith_params_validate(&p) != 0, "X-7: lambda=0 rejected");

    /* Bad tau. */
    p = voleith_params_em_128f;
    p.tau = 0;
    CHECK(voleith_params_validate(&p) != 0, "X-7: tau=0 rejected");
    p.tau = 33; /* within VOLEITH_MAX_TAU, but em_128f with tau 33 is no
                 * named set (N5 / SEC-9) */
    CHECK(voleith_params_validate(&p) != 0,
          "N5: tau=33 on em_128f rejected (not a named set)");
    p.tau = VOLEITH_MAX_TAU + 1u;
    CHECK(voleith_params_validate(&p) != 0,
          "X-7: tau > VOLEITH_MAX_TAU rejected");
    p.tau = UINT_MAX;
    CHECK(voleith_params_validate(&p) != 0, "X-7: tau=UINT_MAX rejected");

    /* Bad w_grind. */
    p = voleith_params_em_128f;
    p.w_grind = p.lambda;
    CHECK(voleith_params_validate(&p) != 0, "X-7: w_grind == lambda rejected");
    p.w_grind = p.lambda + 1;
    CHECK(voleith_params_validate(&p) != 0, "X-7: w_grind > lambda rejected");
    p.w_grind = UINT_MAX;
    CHECK(voleith_params_validate(&p) != 0, "X-7: w_grind=UINT_MAX rejected");

    /* Bad n_leafcom. */
    p = voleith_params_em_128f;
    p.n_leafcom = 0;
    CHECK(voleith_params_validate(&p) != 0, "X-7: n_leafcom=0 rejected");
    p.n_leafcom = 1;
    CHECK(voleith_params_validate(&p) != 0, "X-7: n_leafcom=1 rejected");
    p.n_leafcom = 4;
    CHECK(voleith_params_validate(&p) != 0, "X-7: n_leafcom=4 rejected");

    /* Bad T_open. */
    p = voleith_params_em_128f;
    p.T_open = 0;
    CHECK(voleith_params_validate(&p) != 0, "X-7: T_open=0 rejected");

    /* C-N1: bound k = (lambda - w_grind) / tau + 1 at VOLEITH_MAX_K.
     * Without this check, custom params with tau small relative to
     * lambda drive k past the v_ptrs[VOLEITH_MAX_K] stack array and
     * the (int)1 << k UB cliff in vole/convert.c.  All six predefined
     * em_* sets satisfy k <= 12 with margin (regression-covered by
     * the accept-checks at the top of this function). */
    p = voleith_params_em_128f;
    p.lambda = 128;
    p.w_grind = 4;
    p.tau = 4; /* k = (128 - 4) / 4 + 1 = 32 = VOLEITH_MAX_K */
    p.n_leafcom = 2;
    p.T_open = 112;
    CHECK(voleith_params_validate(&p) != 0,
          "N5: k == VOLEITH_MAX_K rejected (in range, but not a named set)");

    p = voleith_params_em_128f;
    p.lambda = 128;
    p.w_grind = 0;
    p.tau = 4; /* k = 128 / 4 + 1 = 33 > VOLEITH_MAX_K */
    p.n_leafcom = 2;
    p.T_open = 112;
    CHECK(voleith_params_validate(&p) != 0,
          "C-N1: k == VOLEITH_MAX_K + 1 rejected");

    p = voleith_params_em_128f;
    p.lambda = 256;
    p.w_grind = 0;
    p.tau = 1; /* k = 256 / 1 + 1 = 257 (the original v_ptrs[32] trigger) */
    p.n_leafcom = 2;
    p.T_open = 234;
    CHECK(voleith_params_validate(&p) != 0,
          "C-N1: k far above VOLEITH_MAX_K rejected (lambda=256 tau=1)");
}

/* X-7: confirm the public prove / verify entry points surface the
 * validation failure with a clean -1, not a deep-cascade rejection. */
static void
test_params_validate_at_api_boundary(void)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id w = voleith_circuit_add_witness(c);
    voleith_circuit_assert_zero(c, w);

    uint8_t witness[1] = {0};
    uint8_t fs_seed[16] = {0};

    voleith_params_t bad = voleith_params_em_128f;
    bad.tau = 0; /* Invalid */

    size_t blob_size = voleith_commit_blob_size(&voleith_params_em_128f, c);
    uint8_t *blob = calloc(blob_size, 1);

    voleith_prover_commit_t *ctx = NULL;
    static const uint8_t rho[32] = {0x5a};
    int rc = voleith_prove_commit(&ctx, &bad, c, witness, NULL, fs_seed,
                                  sizeof(fs_seed), blob, NULL, rho);
    CHECK(rc != 0, "X-7: voleith_prove_commit rejects invalid params");

    voleith_proof_t proof = {
        NULL, voleith_proof_byte_size(&voleith_params_em_128f, c)};
    proof.data = calloc(proof.len, 1);
    voleith_verifier_reconstruct_t *vctx = NULL;
    int rc2 = voleith_verify_reconstruct(&vctx, &proof, &bad, c, blob, NULL,
                                         NULL, 0, NULL, 0);
    CHECK(rc2 != 0, "X-7: voleith_verify_reconstruct rejects invalid params");

    free(proof.data);
    free(blob);
    voleith_circuit_free(c);
}

/* ================================================================
 * Test: voleith_proof_inspect round-trip on a freshly-minted proof.
 *
 * Confirms the public inspection helper returns a header whose
 * variant fields match the params used to mint, and whose fingerprint
 * bytes match what voleith_proof_header_check_identity expects.
 * ================================================================ */
static void
test_proof_inspect_roundtrip(void)
{
    printf("\n[proof inspect roundtrip]\n");

    const voleith_params_t *params = &voleith_params_em_128f;
    voleith_circuit_t *c = build_and_circuit();
    if (!c) {
        printf("  SKIP: circuit alloc failed\n");
        return;
    }

    uint8_t witness[1] = {0x03};
    uint8_t instance[1] = {0x01};
    uint8_t fs_seed[16];
    memset(fs_seed, 0xEE, sizeof(fs_seed));

    voleith_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    int pret = voleith_prove(&proof, params, c, witness,
                             voleith_circuit_witness_byte_len(c), instance,
                             voleith_circuit_instance_byte_len(c), fs_seed,
                             sizeof(fs_seed), NULL, SEC5_SEED);
    if (pret != 0) {
        printf("  SKIP: prove failed\n");
        voleith_circuit_free(c);
        return;
    }

    /* inspect with header_out: succeeds and populates fields. */
    voleith_proof_header_t h;
    CHECK(voleith_proof_inspect(&proof, &h) == 0,
          "inspect: real proof returns 0");
    CHECK(h.magic[0] == VOLEITH_PROOF_MAGIC_0 &&
              h.magic[1] == VOLEITH_PROOF_MAGIC_1 &&
              h.magic[2] == VOLEITH_PROOF_MAGIC_2 &&
              h.magic[3] == VOLEITH_PROOF_MAGIC_3,
          "inspect: magic bytes correct");
    CHECK(h.format_version == VOLEITH_PROOF_FORMAT_VERSION,
          "inspect: format_version == 0x02");
    CHECK(h.fs_kind == VOLEITH_FS_SHAKE, "inspect: fs_kind reads as SHAKE");
    CHECK(h.bavc_kind == VOLEITH_BAVC_STANDARD,
          "inspect: bavc_kind reads as STANDARD");
    CHECK(h.param_set_id == VOLEITH_PARAM_EM_128F,
          "inspect: param_set_id reads as EM_128F");
    CHECK(h.vole_kind == VOLEITH_VOLE_V2, "inspect: vole_kind reads as v2");

    /* NULL header_out: still succeeds. */
    CHECK(voleith_proof_inspect(&proof, NULL) == 0,
          "inspect: NULL header_out also returns 0 on real proof");

    /* The inspected header binds to the same (circuit, params) used to
     * mint - confirms the fingerprints flow through correctly. */
    CHECK(voleith_proof_header_check_identity(&h, c, params) == 0,
          "inspect: returned header matches check_identity for "
          "(mint circuit, mint params)");

    voleith_proof_free(&proof);
    voleith_circuit_free(c);
}

/* ================================================================
 * Test: M-N3 length-validated entry points (voleith_prove /
 * voleith_verify).
 *
 * Confirms the new entry points succeed on matching lengths, mint
 * proofs that voleith_verify verifies, and reject every length
 * mismatch (witness too short / too long, instance too short / too
 * long).
 * ================================================================ */
static void
test_v2_length_validation(void)
{
    printf("\n[v2 length validation (M-N3)]\n");

    const voleith_params_t *params = &voleith_params_em_128f;
    voleith_circuit_t *c = build_and_circuit();
    if (!c) {
        printf("  SKIP: circuit alloc failed\n");
        return;
    }

    /* build_and_circuit: 2 witness bits -> 1 byte; 1 instance bit -> 1 byte. */
    size_t n_witness = voleith_circuit_witness_count(c);
    size_t n_instance = voleith_circuit_instance_count(c);
    size_t expected_w_bytes = (n_witness + 7) / 8;
    size_t expected_i_bytes = (n_instance + 7) / 8;

    uint8_t witness[1] = {0x03};
    uint8_t instance[1] = {0x01};
    uint8_t fs_seed[16];
    memset(fs_seed, 0x5C, sizeof(fs_seed));

    /* Happy path: correct lengths, prove + verify both succeed. */
    voleith_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    CHECK(voleith_prove(&proof, params, c, witness, expected_w_bytes, instance,
                        expected_i_bytes, fs_seed, sizeof(fs_seed), NULL,
                        SEC5_SEED) == 0,
          "prove_v2 with correct lengths succeeds");
    CHECK(voleith_verify(&proof, params, c, instance, expected_i_bytes, fs_seed,
                         sizeof(fs_seed), NULL) == 0,
          "verify_v2 with correct length succeeds");

    /* prove_v2 rejects wrong witness_len. */
    voleith_proof_t bad_proof;
    memset(&bad_proof, 0, sizeof(bad_proof));
    CHECK(voleith_prove(&bad_proof, params, c, witness, expected_w_bytes - 1,
                        instance, expected_i_bytes, fs_seed, sizeof(fs_seed),
                        NULL, NULL) != 0,
          "prove_v2 rejects witness_len too small");
    CHECK(voleith_prove(&bad_proof, params, c, witness, expected_w_bytes + 1,
                        instance, expected_i_bytes, fs_seed, sizeof(fs_seed),
                        NULL, NULL) != 0,
          "prove_v2 rejects witness_len too large");

    /* prove_v2 rejects wrong instance_len. */
    CHECK(voleith_prove(&bad_proof, params, c, witness, expected_w_bytes,
                        instance, expected_i_bytes + 1, fs_seed,
                        sizeof(fs_seed), NULL, NULL) != 0,
          "prove_v2 rejects instance_len too large");

    /* verify_v2 rejects wrong instance_len. */
    CHECK(voleith_verify(&proof, params, c, instance, expected_i_bytes + 1,
                         fs_seed, sizeof(fs_seed), NULL) != 0,
          "verify_v2 rejects instance_len too large");
    CHECK(voleith_verify(&proof, params, c, instance, 0, fs_seed,
                         sizeof(fs_seed), NULL) != 0,
          "verify_v2 rejects instance_len = 0 when n_instance > 0");

    /* prove_v2 rejects NULL circuit. */
    CHECK(voleith_prove(&bad_proof, params, NULL, witness, 0, instance, 0,
                        fs_seed, sizeof(fs_seed), NULL, NULL) != 0,
          "prove_v2 rejects NULL circuit");
    CHECK(voleith_verify(&proof, params, NULL, instance, 0, fs_seed,
                         sizeof(fs_seed), NULL) != 0,
          "verify_v2 rejects NULL circuit");

    voleith_proof_free(&proof);
    voleith_circuit_free(c);
}

/* ================================================================
 * Test: bit-level byte-len helpers.
 *
 * Verifies the formula `ceil(wire_count / 8)` is applied correctly
 * across the bit-packing boundaries (1, 7, 8, 9 wires), zero-wire
 * edge cases, and NULL.  These helpers underpin every _v2 call site,
 * so documenting the contract directly avoids implicit regressions.
 * ================================================================ */
static void
test_byte_len_helpers(void)
{
    printf("\n[byte-len helpers (bit-level)]\n");

    /* NULL circuit returns 0 for both helpers. */
    CHECK(voleith_circuit_witness_byte_len(NULL) == 0,
          "witness_byte_len(NULL) == 0");
    CHECK(voleith_circuit_instance_byte_len(NULL) == 0,
          "instance_byte_len(NULL) == 0");

    /* Empty circuit: 0 witness, 0 instance → both helpers return 0. */
    {
        voleith_circuit_t *c = voleith_circuit_new();
        CHECK(voleith_circuit_witness_byte_len(c) == 0,
              "0 witnesses → 0 bytes");
        CHECK(voleith_circuit_instance_byte_len(c) == 0,
              "0 instances → 0 bytes");
        voleith_circuit_free(c);
    }

    /*
     * Exercise the (n+7)/8 boundary at every relevant transition:
     * 1, 7, 8, 9 wires → 1, 1, 1, 2 bytes.
     */
    {
        struct {
            int n;
            size_t expected;
        } cases[] = {{1, 1}, {7, 1}, {8, 1}, {9, 2}, {16, 2}, {17, 3}};
        for (size_t k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
            voleith_circuit_t *c = voleith_circuit_new();
            for (int i = 0; i < cases[k].n; i++)
                (void)voleith_circuit_add_witness(c);
            char msg[64];
            snprintf(msg, sizeof(msg), "%d witness wires → %zu bytes",
                     cases[k].n, cases[k].expected);
            CHECK(voleith_circuit_witness_byte_len(c) == cases[k].expected,
                  msg);
            voleith_circuit_free(c);
        }
    }

    /* Same boundary check on the instance side. */
    {
        voleith_circuit_t *c = voleith_circuit_new();
        for (int i = 0; i < 9; i++)
            (void)voleith_circuit_add_instance(c);
        CHECK(voleith_circuit_instance_byte_len(c) == 2,
              "9 instance wires → 2 bytes");
        voleith_circuit_free(c);
    }
}

/* ================================================================
 * Test: S7 (SEC-5) one-shot seed rule.
 *
 * A toy circuit commits far fewer than lambda bits, so one-shot
 * proving must reject a NULL seed, accept a supplied seed, stay
 * deterministic under a repeated seed, and produce a different proof
 * under a different seed.
 * ================================================================ */
static void
test_sec5_seed_rule(void)
{
    printf("\n[S7 (SEC-5) one-shot seed rule]\n");

    const voleith_params_t *params = &voleith_params_em_128f;
    voleith_circuit_t *c = build_and_circuit();
    if (!c) {
        printf("  SKIP: circuit alloc failed\n");
        return;
    }

    /* build_and_circuit commits far fewer than lambda = 128 bits. */
    CHECK(voleith_qs_ell(c) < (size_t)params->lambda,
          "toy circuit is below the lambda committed-bit floor");

    uint8_t witness[1] = {0x03};  /* a=1, b=1 */
    uint8_t instance[1] = {0x01}; /* c=1 */
    uint8_t fs_seed[16];
    memset(fs_seed, 0x5e, sizeof(fs_seed));

    size_t wlen = voleith_circuit_witness_byte_len(c);
    size_t ilen = voleith_circuit_instance_byte_len(c);

    /* Short witness + NULL seed is rejected. */
    voleith_proof_t pnull;
    memset(&pnull, 0, sizeof(pnull));
    CHECK(voleith_prove(&pnull, params, c, witness, wlen, instance, ilen,
                        fs_seed, sizeof(fs_seed), NULL, NULL) != 0,
          "short witness + NULL seed is rejected");

    /* Short witness + seed proves and verifies. */
    voleith_proof_t p1;
    memset(&p1, 0, sizeof(p1));
    int r1 = voleith_prove(&p1, params, c, witness, wlen, instance, ilen,
                           fs_seed, sizeof(fs_seed), NULL, SEC5_SEED);
    CHECK(r1 == 0, "short witness + seed proves");
    if (r1 == 0)
        CHECK(voleith_verify(&p1, params, c, instance, ilen, fs_seed,
                             sizeof(fs_seed), NULL) == 0,
              "short-witness seeded proof verifies");

    /* The same seed is deterministic. */
    voleith_proof_t p2;
    memset(&p2, 0, sizeof(p2));
    int r2 = voleith_prove(&p2, params, c, witness, wlen, instance, ilen,
                           fs_seed, sizeof(fs_seed), NULL, SEC5_SEED);
    CHECK(r1 == 0 && r2 == 0 && p1.len == p2.len &&
              memcmp(p1.data, p2.data, p1.len) == 0,
          "same seed gives a byte-identical proof");

    /* A different seed gives a different proof. */
    static const uint8_t other_seed[32] = {0xa5};
    voleith_proof_t p3;
    memset(&p3, 0, sizeof(p3));
    int r3 = voleith_prove(&p3, params, c, witness, wlen, instance, ilen,
                           fs_seed, sizeof(fs_seed), NULL, other_seed);
    CHECK(r1 == 0 && r3 == 0 && p3.len == p1.len &&
              memcmp(p3.data, p1.data, p1.len) != 0,
          "a different seed gives a different proof");

    if (r1 == 0)
        voleith_proof_free(&p1);
    if (r2 == 0)
        voleith_proof_free(&p2);
    if (r3 == 0)
        voleith_proof_free(&p3);
    voleith_circuit_free(c);
}

int
main(void)
{
    printf("=== test_proof ===\n");

    test_vole_hash_tvs();
    test_proof_size();
    test_and_circuit_roundtrip(&voleith_params_em_128f, "em_128f");
    test_and_circuit_roundtrip(&voleith_params_em_128s, "em_128s");
    test_prove_thread_invariance();
    test_wrong_witness_rejected();
    test_tamper_detection();
    test_different_seeds();
    test_chain_circuit();
    test_params_validate();
    test_params_validate_at_api_boundary();
    test_proof_inspect_roundtrip();
    test_v2_length_validation();
    test_byte_len_helpers();
    test_sec5_seed_rule();

    printf("\n=== Results: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail > 0) ? 1 : 0;
}
