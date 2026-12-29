/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_aes_gf8_circuit.c - Tests for the GF(2⁸) element-level AES S-box,
 * key schedule and norm circuit
 *
 * The d7 circuit has its own file, test_aes_d7_gf8_circuit.c.
 *
 * Tests:
 *   1:  S-box evaluated on all 256 inputs matches reference S-box
 *   2:  S-box VOLE slot cost: 1 witness, 0 mul gates, 2 assert_products
 *   3:  AES-128 norm structural: witness_count=176, mul_count=0, ell=176
 *   4:  AES-256 norm structural: witness_count=252, mul_count=0, ell=252
 *   5:  AES-128 FIPS 197 Appendix C.1 test vector (round-trip evaluate)
 *   6:  AES-128 FIPS 197 Appendix B test vector
 *   7:  AES-128 wrong inv_in witness fails assert_product constraints
 *   8:  AES-256 FIPS 197 Appendix C.3 test vector (round-trip evaluate)
 *   9:  AES-128 ciphertext output matches voleith_aes_encrypt (core AES)
 *  10:  AES-256 ciphertext output matches voleith_aes_encrypt (core AES)
 *  11:  AES-256 split (expand_key + norm encrypt_rk) matches the
 *       one-call circuit in witness count and ciphertext
 *  12:  AES-256 split witness builders produce byte-identical inv_in
 *       and ciphertext to voleith_aes256_norm_gf8_build_witness
 *  13:  AES-128 split (expand_key + norm encrypt_rk) matches the
 *       one-call circuit in witness count and ciphertext
 *  14:  AES-128 split witness builders produce byte-identical inv_in
 *       and ciphertext to voleith_aes128_norm_gf8_build_witness
 *  15:  AES-128 composed split equals the one-call circuit byte-for-byte
 *       (circuit fingerprints agree)
 *  16:  AES-128 expand_key round keys match FIPS 197 Appendix A.1
 *  17:  AES-128 norm encrypt_rk ciphertext from precomputed round keys
 *       matches FIPS 197 Appendix C.1
 *  then the norm circuits' output, witness size and fingerprint pins.
 */

#include "../circuits/aes_key_schedule_gf8_circuit.h"
#include "../circuits/aes_norm_gf8_circuit.h"
#include "../proof/gf8_circuit.h"
#include "../proof/gf8_circuit_fingerprint.h"
#include "../core/field.h"
#include "../core/aes.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

/*
 * Golden fingerprints of the norm S-box AES circuits.  To re-pin: run the
 * test, copy the bytes printed under the matching "... norm circuit
 * fingerprint:" line, and replace the list.  An all-zero list prints a NOTE
 * and the golden assert is skipped.
 */
#ifndef AES128_NORM_GF8_FP_GOLDEN_BYTES
#define AES128_NORM_GF8_FP_GOLDEN_BYTES                                        \
    0xa5, 0xc6, 0xde, 0x96, 0xb2, 0xa9, 0x75, 0xcf, 0x97, 0x7e, 0x0d, 0x19,    \
        0x42, 0xe0, 0x92, 0xa9
#endif
#ifndef AES256_NORM_GF8_FP_GOLDEN_BYTES
#define AES256_NORM_GF8_FP_GOLDEN_BYTES                                        \
    0xec, 0x89, 0x3b, 0x25, 0xa1, 0xc7, 0x2c, 0xf4, 0xca, 0xe8, 0x70, 0xab,    \
        0x96, 0x85, 0x46, 0x7c
#endif

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond) {
        pass_count++;
    } else {
        printf("  FAIL: %s\n", name);
    }
}

/* ================================================================
 * Reference S-box (independent implementation for cross-check)
 * ================================================================ */

static uint8_t
gf8_mul_ref(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1)
            r ^= a;
        uint8_t hi = (uint8_t)(a >> 7);
        a = (uint8_t)(a << 1);
        if (hi)
            a ^= 0x1B;
        b >>= 1;
    }
    return r;
}

static uint8_t
gf8_inv_ref(uint8_t x)
{
    if (x == 0)
        return 0;
    for (int y = 1; y < 256; y++)
        if (gf8_mul_ref(x, (uint8_t)y) == 1)
            return (uint8_t)y;
    return 0;
}

static uint8_t
sbox_ref(uint8_t x)
{
    uint8_t t = gf8_inv_ref(x);
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        uint8_t b = ((t >> i) & 1) ^ ((t >> ((i + 4) % 8)) & 1) ^
                    ((t >> ((i + 5) % 8)) & 1) ^ ((t >> ((i + 6) % 8)) & 1) ^
                    ((t >> ((i + 7) % 8)) & 1) ^ ((0x63 >> i) & 1);
        r |= (uint8_t)(b << i);
    }
    return r;
}

/* ================================================================
 * Test helpers
 * ================================================================ */

/*
 * Build and evaluate a circuit with a single voleith_aes_gf8_sbox call.
 * Returns the evaluated S-box output for input `x`.
 * Also reads out the wire_count and constraint counts.
 */
static uint8_t
eval_single_sbox(uint8_t x, size_t *out_witness_count, size_t *out_mul_count,
                 size_t *out_assert_product_count)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();

    /* Input: one witness wire for the S-box input. */
    voleith_gf8_wire_id in_wire = voleith_gf8_add_witness(c);
    voleith_gf8_wire_id out_wire = voleith_aes_gf8_sbox(c, in_wire);

    if (out_witness_count)
        *out_witness_count = voleith_gf8_circuit_witness_count(c);
    if (out_mul_count)
        *out_mul_count = voleith_gf8_circuit_mul_count(c);
    if (out_assert_product_count)
        *out_assert_product_count = voleith_gf8_circuit_assert_product_count(c);

    /* Build witness: [x, inv(x)].
     * The circuit adds inv_in as the second witness, so witness = {x, inv_in}. */
    uint8_t inv_x = 0;
    if (x != 0) {
        for (int y = 1; y < 256; y++) {
            if (voleith_gf8_mul(x, (uint8_t)y) == 1) {
                inv_x = (uint8_t)y;
                break;
            }
        }
    }
    uint8_t witness[2] = {x, inv_x};

    size_t n = voleith_gf8_circuit_wire_count(c);
    uint8_t *vals = calloc(n, 1);
    voleith_gf8_circuit_eval(c, witness, NULL, vals);

    uint8_t result = vals[out_wire];
    free(vals);
    voleith_gf8_circuit_free(c);
    return result;
}

/* ================================================================
 * Test 1: S-box correct for all 256 inputs
 * ================================================================ */
static void
test_sbox_all_inputs(void)
{
    int all_ok = 1;
    for (int x = 0; x < 256; x++) {
        uint8_t got = eval_single_sbox((uint8_t)x, NULL, NULL, NULL);
        uint8_t expected = sbox_ref((uint8_t)x);
        if (got != expected) {
            printf("  FAIL: S-box(0x%02X) = 0x%02X, expected 0x%02X\n", x, got,
                   expected);
            all_ok = 0;
            break;
        }
    }
    check("S-box correct for all 256 inputs", all_ok);
}

/* ================================================================
 * Test 2: S-box VOLE slot cost
 * ================================================================ */
static void
test_sbox_vole_cost(void)
{
    size_t wc, mc, apc;
    eval_single_sbox(0x53, &wc, &mc, &apc);

    /* witness 0 = external input (in_wire); witness 1 = inv_in (added by S-box) */
    check("S-box: witness_count = 2 (in + inv_in)", wc == 2);
    check("S-box: mul_count = 0 (no add_mul gates)", mc == 0);
    check("S-box: assert_product_count = 2", apc == 2);
}

/* ================================================================
 * Helpers for AES circuit structure tests
 * ================================================================ */

static void
build_aes128_circuit(voleith_gf8_circuit_t **c_out,
                     voleith_gf8_wire_id key_out[16],
                     voleith_gf8_wire_id pt_out[16],
                     voleith_gf8_wire_id ct_out[16])
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    for (int i = 0; i < 16; i++)
        key_out[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pt_out[i] = voleith_gf8_add_instance(c);
    voleith_aes128_norm_gf8_circuit(c, key_out, pt_out, ct_out);
    *c_out = c;
}

static void
build_aes256_circuit(voleith_gf8_circuit_t **c_out,
                     voleith_gf8_wire_id key_out[32],
                     voleith_gf8_wire_id pt_out[16],
                     voleith_gf8_wire_id ct_out[16])
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    for (int i = 0; i < 32; i++)
        key_out[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pt_out[i] = voleith_gf8_add_instance(c);
    voleith_aes256_norm_gf8_circuit(c, key_out, pt_out, ct_out);
    *c_out = c;
}

/* ================================================================
 * Test 3: AES-128 structural properties
 * ================================================================ */
static void
test_aes128_structure(void)
{
    voleith_gf8_circuit_t *c;
    voleith_gf8_wire_id key[16], pt[16], ct[16];
    build_aes128_circuit(&c, key, pt, ct);

    /* 16 key witnesses + 40 key-schedule inv_in + 120 data-path bytes */
    check("AES-128: witness_count = 176",
          voleith_gf8_circuit_witness_count(c) == 176);
    check("AES-128: mul_count = 0 (no add_mul gates)",
          voleith_gf8_circuit_mul_count(c) == 0);
    /* ell = witness_count + mul_count = 176 */
    check("AES-128: ell = 176", voleith_gf8_qs_ell(c) == 176);
    check("AES-128: instance_count = 16",
          voleith_gf8_circuit_instance_count(c) == 16);

    voleith_gf8_circuit_free(c);
}

/* ================================================================
 * Test 4: AES-256 structural properties
 * ================================================================ */
static void
test_aes256_structure(void)
{
    voleith_gf8_circuit_t *c;
    voleith_gf8_wire_id key[32], pt[16], ct[16];
    build_aes256_circuit(&c, key, pt, ct);

    /* 32 key witnesses + 52 key-schedule inv_in + 168 data-path bytes */
    check("AES-256: witness_count = 252",
          voleith_gf8_circuit_witness_count(c) == 252);
    check("AES-256: mul_count = 0", voleith_gf8_circuit_mul_count(c) == 0);
    check("AES-256: ell = 252", voleith_gf8_qs_ell(c) == 252);

    voleith_gf8_circuit_free(c);
}

/* ================================================================
 * Evaluate AES-128 circuit and return ciphertext bytes.
 * ================================================================ */
static void
eval_aes128(const uint8_t key[16], const uint8_t plaintext[16],
            uint8_t ct_out[16])
{
    voleith_gf8_circuit_t *c;
    voleith_gf8_wire_id key_wires[16], pt_wires[16], ct_wires[16];
    build_aes128_circuit(&c, key_wires, pt_wires, ct_wires);

    uint8_t witness[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES];
    voleith_aes128_norm_gf8_build_witness(key, plaintext, witness, NULL);

    size_t n = voleith_gf8_circuit_wire_count(c);
    uint8_t *vals = calloc(n, 1);
    int ok = voleith_gf8_circuit_eval(c, witness, plaintext, vals);
    (void)ok;

    for (int i = 0; i < 16; i++)
        ct_out[i] = vals[ct_wires[i]];

    free(vals);
    voleith_gf8_circuit_free(c);
}

static void
eval_aes256(const uint8_t key[32], const uint8_t plaintext[16],
            uint8_t ct_out[16])
{
    voleith_gf8_circuit_t *c;
    voleith_gf8_wire_id key_wires[32], pt_wires[16], ct_wires[16];
    build_aes256_circuit(&c, key_wires, pt_wires, ct_wires);

    uint8_t witness[VOLEITH_AES256_NORM_GF8_WITNESS_BYTES];
    voleith_aes256_norm_gf8_build_witness(key, plaintext, witness, NULL);

    size_t n = voleith_gf8_circuit_wire_count(c);
    uint8_t *vals = calloc(n, 1);
    voleith_gf8_circuit_eval(c, witness, plaintext, vals);

    for (int i = 0; i < 16; i++)
        ct_out[i] = vals[ct_wires[i]];

    free(vals);
    voleith_gf8_circuit_free(c);
}

/* ================================================================
 * Test 5: AES-128 FIPS 197 Appendix C.1
 * Key:        00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
 * Plaintext:  00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff
 * Ciphertext: 69 c4 e0 d8 6a 7b 04 30 d8 cd b7 80 70 b4 c5 5a
 * ================================================================ */
static void
test_aes128_fips197_c1(void)
{
    static const uint8_t KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
                                    0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
                                    0x0c, 0x0d, 0x0e, 0x0f};
    static const uint8_t PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                                   0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                   0xcc, 0xdd, 0xee, 0xff};
    static const uint8_t EXPECTED[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b,
                                         0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80,
                                         0x70, 0xb4, 0xc5, 0x5a};

    uint8_t ct[16];
    eval_aes128(KEY, PT, ct);
    check("AES-128 FIPS 197 C.1: ciphertext matches",
          memcmp(ct, EXPECTED, 16) == 0);

    /* Also verify build_witness returns the correct ciphertext. */
    uint8_t witness[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES], ct2[16];
    voleith_aes128_norm_gf8_build_witness(KEY, PT, witness, ct2);
    check("AES-128 build_witness returns correct ciphertext",
          memcmp(ct2, EXPECTED, 16) == 0);
}

/* ================================================================
 * Test 6: AES-128 FIPS 197 Appendix B
 * Key:        2b 7e 15 16 28 ae d2 a6 ab f7 15 88 09 cf 4f 3c
 * Plaintext:  32 43 f6 a8 88 5a 30 8d 31 31 98 a2 e0 37 07 34
 * Ciphertext: 39 25 84 1d 02 dc 09 fb dc 11 85 97 19 6a 0b 32
 * ================================================================ */
static void
test_aes128_fips197_b(void)
{
    static const uint8_t KEY[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae,
                                    0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88,
                                    0x09, 0xcf, 0x4f, 0x3c};
    static const uint8_t PT[16] = {0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a,
                                   0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2,
                                   0xe0, 0x37, 0x07, 0x34};
    static const uint8_t EXPECTED[16] = {0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc,
                                         0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97,
                                         0x19, 0x6a, 0x0b, 0x32};

    uint8_t ct[16];
    eval_aes128(KEY, PT, ct);
    check("AES-128 FIPS 197 Appendix B: ciphertext matches",
          memcmp(ct, EXPECTED, 16) == 0);
}

/* ================================================================
 * Test 7: Wrong inv_in witness fails assert_product constraints
 * ================================================================ */
static void
test_aes128_wrong_witness_fails(void)
{
    static const uint8_t KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
                                    0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
                                    0x0c, 0x0d, 0x0e, 0x0f};
    static const uint8_t PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                                   0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                   0xcc, 0xdd, 0xee, 0xff};

    voleith_gf8_circuit_t *c;
    voleith_gf8_wire_id key_wires[16], pt_wires[16], ct_wires[16];
    build_aes128_circuit(&c, key_wires, pt_wires, ct_wires);
    (void)ct_wires;

    uint8_t witness[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES];
    voleith_aes128_norm_gf8_build_witness(KEY, PT, witness, NULL);

    /* Corrupt one inv_in byte (witness[16] is first key schedule inv_in). */
    witness[16] ^= 0xFF;

    size_t n = voleith_gf8_circuit_wire_count(c);
    uint8_t *vals = calloc(n, 1);
    int ok = voleith_gf8_circuit_eval(c, witness, PT, vals);

    check("AES-128 wrong inv_in witness fails constraints", ok == 0);

    free(vals);
    voleith_gf8_circuit_free(c);
}

/* ================================================================
 * Test 8: AES-256 FIPS 197 Appendix C.3
 * Key:        00 01 02 ... 1e 1f
 * Plaintext:  00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff
 * Ciphertext: 8e a2 b7 ca 51 67 45 bf ea fc 49 90 4b 49 60 89
 * ================================================================ */
static void
test_aes256_fips197_c3(void)
{
    static const uint8_t KEY[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
        0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    static const uint8_t PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                                   0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                   0xcc, 0xdd, 0xee, 0xff};
    static const uint8_t EXPECTED[16] = {0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67,
                                         0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90,
                                         0x4b, 0x49, 0x60, 0x89};

    uint8_t ct[16];
    eval_aes256(KEY, PT, ct);
    check("AES-256 FIPS 197 C.3: ciphertext matches",
          memcmp(ct, EXPECTED, 16) == 0);

    uint8_t witness[VOLEITH_AES256_NORM_GF8_WITNESS_BYTES], ct2[16];
    voleith_aes256_norm_gf8_build_witness(KEY, PT, witness, ct2);
    check("AES-256 build_witness returns correct ciphertext",
          memcmp(ct2, EXPECTED, 16) == 0);
}

/* ================================================================
 * Test 9: AES-128 circuit output matches core AES (voleith_aes_encrypt)
 * ================================================================ */
static void
test_aes128_matches_core_aes(void)
{
    static const uint8_t KEY[16] = {0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe,
                                    0xba, 0xbe, 0x01, 0x23, 0x45, 0x67,
                                    0x89, 0xab, 0xcd, 0xef};
    static const uint8_t PT[16] = {0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x2c,
                                   0x20, 0x57, 0x6f, 0x72, 0x6c, 0x64,
                                   0x21, 0x00, 0x00, 0x00};

    /* Reference via core AES. */
    voleith_aes_ctx_t ctx;
    voleith_aes_key_expand(&ctx, KEY, 128);
    uint8_t ref_ct[16];
    voleith_aes_encrypt(&ctx, ref_ct, PT);

    /* GF(2⁸) circuit AES. */
    uint8_t circuit_ct[16];
    eval_aes128(KEY, PT, circuit_ct);

    check("AES-128 circuit matches voleith_aes_encrypt",
          memcmp(circuit_ct, ref_ct, 16) == 0);
}

/* ================================================================
 * Test 10: AES-256 circuit output matches core AES
 * ================================================================ */
static void
test_aes256_matches_core_aes(void)
{
    static const uint8_t KEY[32] = {
        0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x01, 0x23, 0x45,
        0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad,
        0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef};
    static const uint8_t PT[16] = {0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x2c,
                                   0x20, 0x57, 0x6f, 0x72, 0x6c, 0x64,
                                   0x21, 0x00, 0x00, 0x00};

    voleith_aes_ctx_t ctx;
    voleith_aes_key_expand(&ctx, KEY, 256);
    uint8_t ref_ct[16];
    voleith_aes_encrypt(&ctx, ref_ct, PT);

    uint8_t circuit_ct[16];
    eval_aes256(KEY, PT, circuit_ct);

    check("AES-256 circuit matches voleith_aes_encrypt",
          memcmp(circuit_ct, ref_ct, 16) == 0);
}

/* ================================================================
 * Test 11: AES-256 split functions (expand_key + norm encrypt_rk) give
 * the same witness count and ciphertext as the one-call circuit.
 * ================================================================ */
static void
test_aes256_split_circuit_equivalence(void)
{
    static const uint8_t KEY[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
        0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    static const uint8_t PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                                   0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                   0xcc, 0xdd, 0xee, 0xff};
    static const uint8_t EXPECTED[16] = {0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67,
                                         0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90,
                                         0x4b, 0x49, 0x60, 0x89};

    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key[32], pt[16], ct[16];
    voleith_gf8_wire_id rk[15][16];
    for (int i = 0; i < 32; i++)
        key[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pt[i] = voleith_gf8_add_instance(c);
    voleith_aes256_gf8_expand_key(c, key, rk);
    voleith_aes256_norm_gf8_encrypt_rk(c, rk, pt, ct);

    check("AES-256 split: witness_count = 252",
          voleith_gf8_circuit_witness_count(c) == 252);
    check("AES-256 split: mul_count = 0",
          voleith_gf8_circuit_mul_count(c) == 0);

    uint8_t witness[VOLEITH_AES256_NORM_GF8_WITNESS_BYTES];
    voleith_aes256_norm_gf8_build_witness(KEY, PT, witness, NULL);
    size_t n = voleith_gf8_circuit_wire_count(c);
    uint8_t *vals = calloc(n, 1);
    voleith_gf8_circuit_eval(c, witness, PT, vals);
    uint8_t got[16];
    for (int i = 0; i < 16; i++)
        got[i] = vals[ct[i]];
    check("AES-256 split: ciphertext matches FIPS 197 C.3",
          memcmp(got, EXPECTED, 16) == 0);

    free(vals);
    voleith_gf8_circuit_free(c);
}

static void
test_aes256_split_witness_equivalence(void)
{
    static const uint8_t KEY[32] = {
        0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x01, 0x23, 0x45,
        0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad,
        0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef};
    static const uint8_t PT[16] = {0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x2c,
                                   0x20, 0x57, 0x6f, 0x72, 0x6c, 0x64,
                                   0x21, 0x00, 0x00, 0x00};

    uint8_t w_mono[VOLEITH_AES256_NORM_GF8_WITNESS_BYTES], ct_mono[16];
    voleith_aes256_norm_gf8_build_witness(KEY, PT, w_mono, ct_mono);

    uint8_t inv_ks[VOLEITH_AES256_GF8_KS_INVIN_BYTES];
    uint8_t inv_enc[VOLEITH_AES256_NORM_GF8_ENC_INVIN_BYTES];
    uint8_t rk[15][16], ct_split[16];
    voleith_aes256_gf8_expand_key_witness(KEY, inv_ks, rk);
    voleith_aes256_norm_gf8_encrypt_rk_witness(rk, PT, inv_enc, ct_split);

    check("AES-256 split witness: KS inv_in matches monolithic",
          memcmp(inv_ks, w_mono + 32, VOLEITH_AES256_GF8_KS_INVIN_BYTES) == 0);
    check("AES-256 split witness: data-path inv_in matches monolithic",
          memcmp(inv_enc, w_mono + 32 + VOLEITH_AES256_GF8_KS_INVIN_BYTES,
                 VOLEITH_AES256_NORM_GF8_ENC_INVIN_BYTES) == 0);
    check("AES-256 split witness: ciphertext matches monolithic",
          memcmp(ct_split, ct_mono, 16) == 0);
}

/* ================================================================
 * Test 13: AES-128 split functions (expand_key + norm encrypt_rk) give
 * the same witness count and ciphertext as the one-call circuit.
 * ================================================================ */
static void
test_aes128_split_circuit_equivalence(void)
{
    static const uint8_t KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
                                    0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
                                    0x0c, 0x0d, 0x0e, 0x0f};
    static const uint8_t PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                                   0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                   0xcc, 0xdd, 0xee, 0xff};
    static const uint8_t EXPECTED[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b,
                                         0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80,
                                         0x70, 0xb4, 0xc5, 0x5a};

    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key[16], pt[16], ct[16];
    voleith_gf8_wire_id rk[11][16];
    for (int i = 0; i < 16; i++)
        key[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pt[i] = voleith_gf8_add_instance(c);
    voleith_aes128_gf8_expand_key(c, key, rk);
    voleith_aes128_norm_gf8_encrypt_rk(c, rk, pt, ct);

    check("AES-128 split: witness_count = 176",
          voleith_gf8_circuit_witness_count(c) == 176);
    check("AES-128 split: mul_count = 0",
          voleith_gf8_circuit_mul_count(c) == 0);

    uint8_t witness[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES];
    voleith_aes128_norm_gf8_build_witness(KEY, PT, witness, NULL);
    size_t n = voleith_gf8_circuit_wire_count(c);
    uint8_t *vals = calloc(n, 1);
    voleith_gf8_circuit_eval(c, witness, PT, vals);
    uint8_t got[16];
    for (int i = 0; i < 16; i++)
        got[i] = vals[ct[i]];
    check("AES-128 split: ciphertext matches FIPS 197 C.1",
          memcmp(got, EXPECTED, 16) == 0);

    free(vals);
    voleith_gf8_circuit_free(c);
}

/* ================================================================
 * Test 14: AES-128 split witness builders produce byte-identical
 * inv_in and ciphertext to voleith_aes128_norm_gf8_build_witness.
 * ================================================================ */
static void
test_aes128_split_witness_equivalence(void)
{
    static const uint8_t KEY[16] = {0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe,
                                    0xba, 0xbe, 0x01, 0x23, 0x45, 0x67,
                                    0x89, 0xab, 0xcd, 0xef};
    static const uint8_t PT[16] = {0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x2c,
                                   0x20, 0x57, 0x6f, 0x72, 0x6c, 0x64,
                                   0x21, 0x00, 0x00, 0x00};

    uint8_t w_mono[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES], ct_mono[16];
    voleith_aes128_norm_gf8_build_witness(KEY, PT, w_mono, ct_mono);

    uint8_t inv_ks[VOLEITH_AES128_GF8_KS_INVIN_BYTES];
    uint8_t inv_enc[VOLEITH_AES128_NORM_GF8_ENC_INVIN_BYTES];
    uint8_t rk[11][16], ct_split[16];
    voleith_aes128_gf8_expand_key_witness(KEY, inv_ks, rk);
    voleith_aes128_norm_gf8_encrypt_rk_witness(rk, PT, inv_enc, ct_split);

    check("AES-128 split witness: KS inv_in matches monolithic",
          memcmp(inv_ks, w_mono + 16, VOLEITH_AES128_GF8_KS_INVIN_BYTES) == 0);
    check("AES-128 split witness: data-path inv_in matches monolithic",
          memcmp(inv_enc, w_mono + 16 + VOLEITH_AES128_GF8_KS_INVIN_BYTES,
                 VOLEITH_AES128_NORM_GF8_ENC_INVIN_BYTES) == 0);
    check("AES-128 split witness: ciphertext matches monolithic",
          memcmp(ct_split, ct_mono, 16) == 0);
}

/* ================================================================
 * Test 15: the one-call voleith_aes128_norm_gf8_circuit emits a circuit
 * byte-for-byte identical to the manual expand_key + encrypt_rk
 * composition.  Circuit fingerprints agree iff the canonical wire and
 * constraint tables agree byte-for-byte (collision probability 2^-128).
 * ================================================================ */
static void
test_aes128_composed_equals_monolithic(void)
{
    /* Manual composition. */
    voleith_gf8_circuit_t *c_split = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key_s[16], pt_s[16], ct_s[16], rk_s[11][16];
    for (int i = 0; i < 16; i++)
        key_s[i] = voleith_gf8_add_witness(c_split);
    for (int i = 0; i < 16; i++)
        pt_s[i] = voleith_gf8_add_instance(c_split);
    voleith_aes128_gf8_expand_key(c_split, key_s, rk_s);
    voleith_aes128_norm_gf8_encrypt_rk(c_split, rk_s, pt_s, ct_s);

    /* Monolithic wrapper. */
    voleith_gf8_circuit_t *c_mono;
    voleith_gf8_wire_id key_m[16], pt_m[16], ct_m[16];
    build_aes128_circuit(&c_mono, key_m, pt_m, ct_m);

    uint8_t fp_split[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp_mono[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    int r1 = voleith_gf8_circuit_fingerprint(c_split, fp_split);
    int r2 = voleith_gf8_circuit_fingerprint(c_mono, fp_mono);

    check("AES-128 composed/monolithic: fingerprints computed",
          r1 == 0 && r2 == 0);
    check("AES-128 composed split equals monolithic byte-for-byte",
          memcmp(fp_split, fp_mono, VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES) ==
              0);

    voleith_gf8_circuit_free(c_split);
    voleith_gf8_circuit_free(c_mono);
}

/* ================================================================
 * Test 16: AES-128 expand_key round keys match FIPS 197 Appendix A.1.
 * Key:    2b 7e 15 16 28 ae d2 a6 ab f7 15 88 09 cf 4f 3c
 * w[0..3] (round key 0) = the key itself.
 * w[40..43] (round key 10) = d0 14 f9 a8 c9 ee 25 89 e1 3f 0c c8 b6 63 0c a6
 * ================================================================ */
static void
test_aes128_expand_key_fips197(void)
{
    static const uint8_t KEY[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae,
                                    0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88,
                                    0x09, 0xcf, 0x4f, 0x3c};
    static const uint8_t RK10[16] = {0xd0, 0x14, 0xf9, 0xa8, 0xc9, 0xee,
                                     0x25, 0x89, 0xe1, 0x3f, 0x0c, 0xc8,
                                     0xb6, 0x63, 0x0c, 0xa6};

    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key[16], rk[11][16];
    for (int i = 0; i < 16; i++)
        key[i] = voleith_gf8_add_witness(c);
    voleith_aes128_gf8_expand_key(c, key, rk);

    /* Key-schedule-only circuit: 16 key + 40 inv_in witnesses, no data path. */
    check("AES-128 expand_key: witness_count = 56",
          voleith_gf8_circuit_witness_count(c) == 56);
    check("AES-128 expand_key: assert_product_count = 80",
          voleith_gf8_circuit_assert_product_count(c) == 80);

    /* Witness = key bytes followed by the 40 key-schedule inv_in bytes. */
    uint8_t witness[56];
    uint8_t rk_bytes[11][16];
    memcpy(witness, KEY, 16);
    voleith_aes128_gf8_expand_key_witness(KEY, witness + 16, rk_bytes);

    size_t n = voleith_gf8_circuit_wire_count(c);
    uint8_t *vals = calloc(n, 1);
    int ok = voleith_gf8_circuit_eval(c, witness, NULL, vals);
    check("AES-128 expand_key: constraints satisfied", ok == 1);

    uint8_t got0[16], got10[16];
    for (int i = 0; i < 16; i++) {
        got0[i] = vals[rk[0][i]];
        got10[i] = vals[rk[10][i]];
    }
    check("AES-128 expand_key: round key 0 equals the key",
          memcmp(got0, KEY, 16) == 0);
    check("AES-128 expand_key: round key 10 matches FIPS 197 A.1",
          memcmp(got10, RK10, 16) == 0);

    /* The byte-level witness builder's round-key table agrees too. */
    check("AES-128 expand_key_witness: round key 10 matches FIPS 197 A.1",
          memcmp(rk_bytes[10], RK10, 16) == 0);

    free(vals);
    voleith_gf8_circuit_free(c);
}

/* ================================================================
 * Test 17: AES-128 norm encrypt_rk produces the FIPS 197 Appendix C.1
 * ciphertext when fed the precomputed round keys for the C.1 key.
 * ================================================================ */
static void
test_aes128_encrypt_rk_fips197(void)
{
    static const uint8_t KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
                                    0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
                                    0x0c, 0x0d, 0x0e, 0x0f};
    static const uint8_t PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                                   0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                   0xcc, 0xdd, 0xee, 0xff};
    static const uint8_t EXPECTED[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b,
                                         0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80,
                                         0x70, 0xb4, 0xc5, 0x5a};

    /* Round keys as plain instance wires (the schedule is not re-derived). */
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id rk[11][16], pt[16], ct[16];
    for (int r = 0; r < 11; r++)
        for (int b = 0; b < 16; b++)
            rk[r][b] = voleith_gf8_add_instance(c);
    for (int i = 0; i < 16; i++)
        pt[i] = voleith_gf8_add_instance(c);
    voleith_aes128_norm_gf8_encrypt_rk(c, rk, pt, ct);

    /* Data-path-only circuit: 120 witness bytes, no key bytes. */
    check("AES-128 encrypt_rk: witness_count = 120",
          voleith_gf8_circuit_witness_count(c) ==
              VOLEITH_AES128_NORM_GF8_ENC_INVIN_BYTES);

    /* Build the round-key table and the data-path inv_in witnesses. */
    uint8_t rk_bytes[11][16];
    uint8_t inv_ks[VOLEITH_AES128_GF8_KS_INVIN_BYTES];
    uint8_t inv_enc[VOLEITH_AES128_NORM_GF8_ENC_INVIN_BYTES];
    voleith_aes128_gf8_expand_key_witness(KEY, inv_ks, rk_bytes);
    voleith_aes128_norm_gf8_encrypt_rk_witness(rk_bytes, PT, inv_enc, NULL);

    /* Instance layout: rk[0..10] (176 bytes) then pt (16 bytes). */
    uint8_t instance[176 + 16];
    for (int r = 0; r < 11; r++)
        memcpy(instance + 16 * r, rk_bytes[r], 16);
    memcpy(instance + 176, PT, 16);

    size_t n = voleith_gf8_circuit_wire_count(c);
    uint8_t *vals = calloc(n, 1);
    int ok = voleith_gf8_circuit_eval(c, inv_enc, instance, vals);
    check("AES-128 encrypt_rk: constraints satisfied", ok == 1);

    uint8_t got[16];
    for (int i = 0; i < 16; i++)
        got[i] = vals[ct[i]];
    check("AES-128 encrypt_rk: ciphertext matches FIPS 197 C.1",
          memcmp(got, EXPECTED, 16) == 0);

    free(vals);
    voleith_gf8_circuit_free(c);
}

/* ================================================================
 * Norm S-box AES: output parity (FIPS 197), witness size, fingerprint pin.
 * ================================================================ */

static void
check_norm_fp(const char *name, voleith_gf8_circuit_t *c,
              const uint8_t golden[16])
{
    uint8_t fp[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t zero[16] = {0};
    if (voleith_gf8_circuit_fingerprint(c, fp) != 0) {
        check(name, 0);
        return;
    }
    printf("  %s:", name);
    for (int i = 0; i < 16; i++)
        printf(" %02x", fp[i]);
    printf("\n");
    if (memcmp(golden, zero, 16) == 0) {
        printf("    NOTE: golden unset; pin the bytes printed above.\n");
        return;
    }
    check(name, memcmp(fp, golden, 16) == 0);
}

static void
test_aes128_norm(void)
{
    static const uint8_t KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
                                    0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
                                    0x0c, 0x0d, 0x0e, 0x0f};
    static const uint8_t PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                                   0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                   0xcc, 0xdd, 0xee, 0xff};
    static const uint8_t EXPECTED[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b,
                                         0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80,
                                         0x70, 0xb4, 0xc5, 0x5a};
    static const uint8_t GOLDEN[16] = {AES128_NORM_GF8_FP_GOLDEN_BYTES};

    uint8_t witness[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES], ct[16];
    voleith_aes128_norm_gf8_build_witness(KEY, PT, witness, ct);
    check("AES-128 norm: build_witness ciphertext matches FIPS 197 C.1",
          memcmp(ct, EXPECTED, 16) == 0);

    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key[16], pt[16], out[16];
    for (int i = 0; i < 16; i++)
        key[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pt[i] = voleith_gf8_add_instance(c);
    voleith_aes128_norm_gf8_circuit(c, key, pt, out);
    check("AES-128 norm: builder ok", voleith_gf8_circuit_ok(c));
    check("AES-128 norm: witness size 176",
          voleith_gf8_circuit_witness_count(c) ==
              VOLEITH_AES128_NORM_GF8_WITNESS_BYTES);
    check("AES-128 norm: zero mul gates (all data-path S-boxes free)",
          voleith_gf8_circuit_mul_count(c) == 0);
    check("AES-128 norm: qs_degree == 2",
          voleith_gf8_circuit_qs_degree(c) == 2);

    size_t nwires = voleith_gf8_circuit_wire_count(c);
    uint8_t *vals = calloc(nwires, 1);
    int ok = vals && voleith_gf8_circuit_eval(c, witness, PT, vals) == 1;
    check("AES-128 norm: eval satisfied", ok);
    if (ok) {
        uint8_t got[16];
        for (int i = 0; i < 16; i++)
            got[i] = vals[out[i]];
        check("AES-128 norm: circuit output matches FIPS 197 C.1",
              memcmp(got, EXPECTED, 16) == 0);
    }
    free(vals);

    check_norm_fp("AES-128 norm circuit fingerprint", c, GOLDEN);
    voleith_gf8_circuit_free(c);
}

static void
test_aes256_norm(void)
{
    static const uint8_t KEY[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
        0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    static const uint8_t PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                                   0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                   0xcc, 0xdd, 0xee, 0xff};
    static const uint8_t EXPECTED[16] = {0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67,
                                         0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90,
                                         0x4b, 0x49, 0x60, 0x89};
    static const uint8_t GOLDEN[16] = {AES256_NORM_GF8_FP_GOLDEN_BYTES};

    uint8_t witness[VOLEITH_AES256_NORM_GF8_WITNESS_BYTES], ct[16];
    voleith_aes256_norm_gf8_build_witness(KEY, PT, witness, ct);
    check("AES-256 norm: build_witness ciphertext matches FIPS 197 C.3",
          memcmp(ct, EXPECTED, 16) == 0);

    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key[32], pt[16], out[16];
    for (int i = 0; i < 32; i++)
        key[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pt[i] = voleith_gf8_add_instance(c);
    voleith_aes256_norm_gf8_circuit(c, key, pt, out);
    check("AES-256 norm: builder ok", voleith_gf8_circuit_ok(c));
    check("AES-256 norm: witness size 252",
          voleith_gf8_circuit_witness_count(c) ==
              VOLEITH_AES256_NORM_GF8_WITNESS_BYTES);
    check("AES-256 norm: zero mul gates",
          voleith_gf8_circuit_mul_count(c) == 0);

    size_t nwires = voleith_gf8_circuit_wire_count(c);
    uint8_t *vals = calloc(nwires, 1);
    int ok = vals && voleith_gf8_circuit_eval(c, witness, PT, vals) == 1;
    check("AES-256 norm: eval satisfied", ok);
    if (ok) {
        uint8_t got[16];
        for (int i = 0; i < 16; i++)
            got[i] = vals[out[i]];
        check("AES-256 norm: circuit output matches FIPS 197 C.3",
              memcmp(got, EXPECTED, 16) == 0);
    }
    free(vals);

    check_norm_fp("AES-256 norm circuit fingerprint", c, GOLDEN);
    voleith_gf8_circuit_free(c);
}

/* ================================================================
 * main
 * ================================================================ */
int
main(void)
{
    printf("test_aes_gf8_circuit: GF(2^8) element-level AES circuit\n");

    test_sbox_all_inputs();
    test_sbox_vole_cost();
    test_aes128_structure();
    test_aes256_structure();
    test_aes128_fips197_c1();
    test_aes128_fips197_b();
    test_aes128_wrong_witness_fails();
    test_aes256_fips197_c3();
    test_aes128_matches_core_aes();
    test_aes256_matches_core_aes();
    test_aes256_split_circuit_equivalence();
    test_aes256_split_witness_equivalence();
    test_aes128_split_circuit_equivalence();
    test_aes128_split_witness_equivalence();
    test_aes128_composed_equals_monolithic();
    test_aes128_expand_key_fips197();
    test_aes128_encrypt_rk_fips197();
    test_aes128_norm();
    test_aes256_norm();

    printf("  %d / %d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
