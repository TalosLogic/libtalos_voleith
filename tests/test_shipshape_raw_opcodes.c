/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_shipshape_raw_opcodes.c - the raw-circuit statements of the Shipshape
 * spec (4.3.6, 5.10 - 5.15): NORM_EMBED and the six assertions that write
 * one entry to a constraint side table.  With them every builder of
 * proof/gf8_circuit.h has an opcode.
 *
 * Groups:
 *   A: each statement lowers to what its C builder makes (same fingerprint).
 *   B: each statement's rejections, with the error code.
 *   C: AES-128 in the norm and in the degree-7 form, written from opcodes
 *      alone (tests/data/shipshape/raw_aes128_{norm,d7}.ship), gives the C
 *      builder's fingerprint and the C builder's witness, proves and
 *      verifies.
 *   D: prove and verify for the statements group C does not reach: the
 *      degree-7 S-box, the two Grostl round pairs and the syndrome.
 */

#include "aes_d7_gf8_circuit.h"
#include "aes_norm_gf8_circuit.h"
#include "gf8_circuit.h"
#include "gf8_circuit_fingerprint.h"
#include "gf8_proof.h"
#include "grostl_d7_gf8_circuit.h"
#include "grostl_norm_gf8_circuit.h"
#include "shipshape.h"
#include "shipshape_witness.h"
#include "util.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef VOLEITH_TEST_SOURCE_DIR
#define VOLEITH_TEST_SOURCE_DIR "."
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

#define HDR                                                                    \
    ".shipshape 2\n"                                                           \
    "field GF(2^8) irreducible 0x11B\n"                                        \
    "stdlib crypto-v1\n"

#define FP_BYTES VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES

static const uint8_t FS_SEED[16] = {0x71, 0x72, 0x73, 0x74, 0x75, 0x76,
                                    0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C,
                                    0x7D, 0x7E, 0x7F, 0x80};
static const uint8_t PROVER_SEED[32] = "test_shipshape_raw_opcodes.....";

/* ShiftBytes row shifts of the four Grostl permutations. */
static const uint8_t SHIFT_P8[8] = {0, 1, 2, 3, 4, 5, 6, 7};
static const uint8_t SHIFT_Q8[8] = {1, 3, 5, 7, 0, 2, 4, 6};
static const uint8_t SHIFT_P16[8] = {0, 1, 2, 3, 4, 5, 6, 11};
static const uint8_t SHIFT_Q16[8] = {1, 3, 5, 11, 0, 2, 4, 6};

/* Parse `src` and return the parser's code (the result is freed). */
static int
parse_rc(const char *src)
{
    voleith_shipshape_parsed_t p;
    int r = voleith_shipshape_parse_buffer(&p, src, 0, NULL);

    voleith_shipshape_parsed_free(&p);
    return r;
}

/*
 * Parse `src` and compare its fingerprint with that of `ref`, which is
 * freed.  One check, named `name`.
 */
static void
same_circuit(const char *name, const char *src, voleith_gf8_circuit_t *ref)
{
    voleith_shipshape_parsed_t p;
    uint8_t fp_ship[FP_BYTES], fp_ref[FP_BYTES];
    int r = voleith_shipshape_parse_buffer(&p, src, 0, NULL);

    check(name, r == 0 && p.circuit != NULL && ref != NULL &&
                    voleith_gf8_circuit_ok(ref) &&
                    voleith_gf8_circuit_fingerprint(p.circuit, fp_ship) == 0 &&
                    voleith_gf8_circuit_fingerprint(ref, fp_ref) == 0 &&
                    memcmp(fp_ship, fp_ref, FP_BYTES) == 0);
    voleith_shipshape_parsed_free(&p);
    voleith_gf8_circuit_free(ref);
}

/* Fingerprint of the circuit `src` parses to; 0 on success. */
static int
fingerprint_of(const char *src, uint8_t fp[FP_BYTES])
{
    voleith_shipshape_parsed_t p;
    int r = voleith_shipshape_parse_buffer(&p, src, 0, NULL);

    if (r == 0)
        r = voleith_gf8_circuit_fingerprint(p.circuit, fp);
    voleith_shipshape_parsed_free(&p);
    return r;
}

static void
add_witnesses(voleith_gf8_circuit_t *c, voleith_gf8_wire_id *w, size_t n)
{
    for (size_t i = 0; i < n; i++)
        w[i] = voleith_gf8_add_witness(c);
}

static void
add_instances(voleith_gf8_circuit_t *c, voleith_gf8_wire_id *w, size_t n)
{
    for (size_t i = 0; i < n; i++)
        w[i] = voleith_gf8_add_instance(c);
}

/* The norm byte of a 4-bit norm in the basis {0x01, 0x50, 0xb0, 0x0c}. */
static uint8_t
norm_embed(uint8_t nibble)
{
    static const uint8_t BASIS[4] = {0x01, 0x50, 0xb0, 0x0c};
    uint8_t c = 0;

    for (unsigned int k = 0; k < 4; k++)
        if ((nibble >> k) & 1u)
            c ^= BASIS[k];
    return c;
}

/* Norm byte i from the packed norms a solver writes: two per byte, the
 * even S-box in the low four bits. */
static uint8_t
norm_of_packed(const uint8_t *packed, unsigned int i)
{
    return norm_embed((uint8_t)((packed[i / 2] >> (4u * (i % 2u))) & 0x0fu));
}

/* ================================================================
 * Group A: each statement lowers to what its C builder makes.
 * ================================================================ */

#define SYN_SRC                                                                \
    HDR "WITNESS -> %g : byte[2]\n"                                            \
        "INSTANCE -> %s : byte[4]\n"                                           \
        "BIT 2 %g[0] -> %b0\n"                                                 \
        "BIT 1 %g[0] -> %b1\n"                                                 \
        "BIT 0 %g[0] -> %b2\n"                                                 \
        "BIT 2 %g[1] -> %b3\n"                                                 \
        "BIT 1 %g[1] -> %b4\n"                                                 \
        "BIT 0 %g[1] -> %b5\n"

#define SYN_BITS "%b0 ++ %b1 ++ %b2 ++ %b3 ++ %b4 ++ %b5"

/* The index bits of SYN_SRC: bit 2, 1, 0 of each of the two bytes. */
static void
syn_index_bits(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id g[2],
               voleith_gf8_wire_id bits[6])
{
    for (unsigned int k = 0; k < 2; k++) {
        for (unsigned int b = 0; b < 3; b++) {
            uint8_t sel[8] = {0};

            sel[0] = (uint8_t)(1u << (2u - b));
            bits[3 * k + b] = voleith_gf8_add_linear_map(c, g[k], sel);
        }
    }
}

static void
test_lowered_form(void)
{
    voleith_gf8_circuit_t *c;
    voleith_gf8_wire_id w[4 * 128], bits[6];
    uint8_t fp0[FP_BYTES], fp1[FP_BYTES];
    static const uint8_t M1[1] = {0x0B};
    static const uint8_t M2[2] = {0x0B, 0x01};

    /* NORM_EMBED: the builder's wire, and the LINEAR_MAP of the spec. */
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 1);
    (void)voleith_gf8_add_norm_embed(c, w[0]);
    same_circuit("A: NORM_EMBED == add_norm_embed",
                 HDR "WITNESS -> %a : byte\n"
                     "NORM_EMBED %a -> %c\n",
                 c);
    check("A: NORM_EMBED == LINEAR_MAP with the matrix of the spec",
          fingerprint_of(HDR "WITNESS -> %a : byte\n"
                             "NORM_EMBED %a -> %c\n",
                         fp0) == 0 &&
              fingerprint_of(HDR "WITNESS -> %a : byte\n"
                                 "LINEAR_MAP [0x01 0x00 0x08 0x08 0x06 0x04 "
                                 "0x02 0x04] %a -> %c\n",
                             fp1) == 0 &&
              memcmp(fp0, fp1, FP_BYTES) == 0);
    check("A: NORM_EMBED of a vector element parses",
          parse_rc(HDR "WITNESS -> %v : byte[4]\n"
                       "NORM_EMBED %v[3] -> %c\n") == 0);

    /* ASSERT_D7_SBOX. */
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 4);
    add_instances(c, w + 4, 4);
    voleith_gf8_assert_d7_sbox(c, w, w + 4, 4);
    same_circuit("A: ASSERT_D7_SBOX of 4 == assert_d7_sbox",
                 HDR "WITNESS -> %in : byte[4]\n"
                     "INSTANCE -> %out : byte[4]\n"
                     "ASSERT_D7_SBOX %in %out\n",
                 c);
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 2);
    voleith_gf8_assert_d7_sbox(c, &w[0], &w[1], 1);
    same_circuit("A: ASSERT_D7_SBOX of two scalars is a batch of one",
                 HDR "WITNESS -> %x : byte\n"
                     "WITNESS -> %y : byte\n"
                     "ASSERT_D7_SBOX %x %y\n",
                 c);
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 4);
    voleith_gf8_assert_d7_sbox(c, &w[0], &w[2], 2);
    same_circuit("A: ASSERT_D7_SBOX inside a user subcircuit",
                 HDR "subcircuit user/sub2 (%i : byte[2], %o : byte[2]) {\n"
                     "    ASSERT_D7_SBOX %i %o\n"
                     "}\n"
                     "WITNESS -> %in : byte[2]\n"
                     "WITNESS -> %out : byte[2]\n"
                     "user/sub2(%in, %out)\n",
                 c);

    /* ASSERT_AES_NORM_ROUNDPAIR, both values of the flag. */
#define AES_NORM_SRC                                                           \
    HDR "WITNESS -> %st : byte[16]\n"                                          \
        "WITNESS -> %nm : byte[16]\n"                                          \
        "WITNESS -> %sx : byte[16]\n"                                          \
        "WITNESS -> %k0 : byte[16]\n"
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 64);
    voleith_gf8_assert_aes_norm_roundpair(c, w, w + 16, w + 32, w + 48, 16, 0);
    same_circuit("A: ASSERT_AES_NORM_ROUNDPAIR 0 == the builder",
                 AES_NORM_SRC "ASSERT_AES_NORM_ROUNDPAIR 0 %st %nm %sx %k0\n",
                 c);
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 64);
    voleith_gf8_assert_aes_norm_roundpair(c, w, w + 16, w + 32, w + 48, 16, 1);
    same_circuit("A: ASSERT_AES_NORM_ROUNDPAIR 1 == the builder",
                 AES_NORM_SRC "ASSERT_AES_NORM_ROUNDPAIR 1 %st %nm %sx %k0\n",
                 c);
    check("A: the last-pair flag is in the fingerprint",
          fingerprint_of(AES_NORM_SRC
                         "ASSERT_AES_NORM_ROUNDPAIR 0 %st %nm %sx %k0\n",
                         fp0) == 0 &&
              fingerprint_of(AES_NORM_SRC
                             "ASSERT_AES_NORM_ROUNDPAIR 1 %st %nm %sx %k0\n",
                             fp1) == 0 &&
              memcmp(fp0, fp1, FP_BYTES) != 0);

    /* ASSERT_AES_D7_ROUNDPAIR; a `++` chain as an operand. */
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 48);
    voleith_gf8_assert_aes_d7_roundpair(c, w, w + 16, w + 32, 16);
    same_circuit("A: ASSERT_AES_D7_ROUNDPAIR == the builder",
                 HDR "WITNESS -> %st : byte[16]\n"
                     "WITNESS -> %sx : byte[16]\n"
                     "WITNESS -> %k : byte[16]\n"
                     "ASSERT_AES_D7_ROUNDPAIR %st %sx %k\n",
                 c);
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 48);
    voleith_gf8_assert_aes_d7_roundpair(c, w, w + 16, w + 32, 16);
    same_circuit("A: ASSERT_AES_D7_ROUNDPAIR with a `++` operand",
                 HDR "WITNESS -> %st : byte[16]\n"
                     "WITNESS -> %sa : byte[12]\n"
                     "WITNESS -> %sb : byte[4]\n"
                     "WITNESS -> %k : byte[16]\n"
                     "ASSERT_AES_D7_ROUNDPAIR %st %sa ++ %sb %k\n",
                 c);

    /* The Grostl round pairs: 64 bytes with P, 128 bytes with Q. */
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 192);
    voleith_gf8_assert_grostl_norm_roundpair(c, w, w + 64, w + 128, 64, 8,
                                             SHIFT_P8, 0, 1);
    same_circuit("A: ASSERT_GROSTL_NORM_ROUNDPAIR P, 64 == the builder",
                 HDR "WITNESS -> %st : byte[64]\n"
                     "WITNESS -> %nm : byte[64]\n"
                     "WITNESS -> %sx : byte[64]\n"
                     "ASSERT_GROSTL_NORM_ROUNDPAIR 0 1 [0 1 2 3 4 5 6 7] "
                     "%st %nm %sx\n",
                 c);
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 384);
    voleith_gf8_assert_grostl_norm_roundpair(c, w, w + 128, w + 256, 128, 16,
                                             SHIFT_Q16, 1, 13);
    same_circuit("A: ASSERT_GROSTL_NORM_ROUNDPAIR Q, 128 == the builder",
                 HDR "WITNESS -> %st : byte[128]\n"
                     "WITNESS -> %nm : byte[128]\n"
                     "WITNESS -> %sx : byte[128]\n"
                     "ASSERT_GROSTL_NORM_ROUNDPAIR 1 13 [1 3 5 11 0 2 4 6] "
                     "%st %nm %sx\n",
                 c);
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 128);
    voleith_gf8_assert_grostl_d7_roundpair(c, w, w + 64, 64, 8, SHIFT_Q8, 1, 3);
    same_circuit("A: ASSERT_GROSTL_D7_ROUNDPAIR Q, 64 == the builder",
                 HDR "WITNESS -> %st : byte[64]\n"
                     "WITNESS -> %sx : byte[64]\n"
                     "ASSERT_GROSTL_D7_ROUNDPAIR 1 3 [1 3 5 7 0 2 4 6] "
                     "%st %sx\n",
                 c);
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 256);
    voleith_gf8_assert_grostl_d7_roundpair(c, w, w + 128, 128, 16, SHIFT_P16, 0,
                                           255);
    same_circuit("A: ASSERT_GROSTL_D7_ROUNDPAIR P, 128, round 255 == the "
                 "builder",
                 HDR "WITNESS -> %st : byte[128]\n"
                     "WITNESS -> %sx : byte[128]\n"
                     "ASSERT_GROSTL_D7_ROUNDPAIR 0 255 [0 1 2 3 4 5 6 11] "
                     "%st %sx\n",
                 c);
    check("A: the round number is in the fingerprint",
          fingerprint_of(HDR "WITNESS -> %st : byte[64]\n"
                             "WITNESS -> %sx : byte[64]\n"
                             "ASSERT_GROSTL_D7_ROUNDPAIR 0 1 "
                             "[0 1 2 3 4 5 6 7] %st %sx\n",
                         fp0) == 0 &&
              fingerprint_of(HDR "WITNESS -> %st : byte[64]\n"
                                 "WITNESS -> %sx : byte[64]\n"
                                 "ASSERT_GROSTL_D7_ROUNDPAIR 0 3 "
                                 "[0 1 2 3 4 5 6 7] %st %sx\n",
                             fp1) == 0 &&
              memcmp(fp0, fp1, FP_BYTES) != 0);

    /* ASSERT_SYNDROME: t = 2, idx_bits = 3, p = 4, n0 = 2. */
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 2);
    add_instances(c, w + 2, 4);
    syn_index_bits(c, w, bits);
    voleith_gf8_assert_syndrome(c, bits, w + 2, 2, 3, 4, 2, M1);
    same_circuit("A: ASSERT_SYNDROME n0 = 2 == assert_syndrome",
                 SYN_SRC "ASSERT_SYNDROME 3 2 0x0B " SYN_BITS " %s\n", c);
    /* n0 = 1: the identity block alone, no matrix. */
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 2);
    add_instances(c, w + 2, 4);
    syn_index_bits(c, w, bits);
    voleith_gf8_assert_syndrome(c, bits, w + 2, 2, 3, 4, 1, NULL);
    same_circuit("A: ASSERT_SYNDROME n0 = 1 takes no matrix",
                 SYN_SRC "ASSERT_SYNDROME 3 1 " SYN_BITS " %s\n", c);
    /* p = 9: a row is two bytes, so the matrix is a byte string. */
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 2);
    add_instances(c, w + 2, 9);
    syn_index_bits(c, w, bits);
    voleith_gf8_assert_syndrome(c, bits, w + 2, 2, 3, 9, 2, M2);
    same_circuit("A: ASSERT_SYNDROME with a two-byte row == assert_syndrome",
                 HDR "WITNESS -> %g : byte[2]\n"
                     "INSTANCE -> %s : byte[9]\n"
                     "BIT 2 %g[0] -> %b0\n"
                     "BIT 1 %g[0] -> %b1\n"
                     "BIT 0 %g[0] -> %b2\n"
                     "BIT 2 %g[1] -> %b3\n"
                     "BIT 1 %g[1] -> %b4\n"
                     "BIT 0 %g[1] -> %b5\n"
                     "ASSERT_SYNDROME 3 2 0x0B01 " SYN_BITS " %s\n",
                 c);
    check("A: the matrix is in the fingerprint",
          fingerprint_of(SYN_SRC "ASSERT_SYNDROME 3 2 0x0B " SYN_BITS " %s\n",
                         fp0) == 0 &&
              fingerprint_of(SYN_SRC "ASSERT_SYNDROME 3 2 0x0A " SYN_BITS
                                     " %s\n",
                             fp1) == 0 &&
              memcmp(fp0, fp1, FP_BYTES) != 0);
}

/* ================================================================
 * Group B: rejections.
 * ================================================================ */

#define ST16                                                                   \
    HDR "WITNESS -> %a : byte[16]\n"                                           \
        "WITNESS -> %b : byte[16]\n"                                           \
        "WITNESS -> %c : byte[16]\n"                                           \
        "WITNESS -> %d : byte[16]\n"                                           \
        "WITNESS -> %short : byte[15]\n"                                       \
        "WITNESS -> %long : byte[17]\n"

#define ST64                                                                   \
    HDR "WITNESS -> %a : byte[64]\n"                                           \
        "WITNESS -> %b : byte[64]\n"                                           \
        "WITNESS -> %c : byte[64]\n"                                           \
        "WITNESS -> %s56 : byte[56]\n"                                         \
        "WITNESS -> %s72 : byte[72]\n"                                         \
        "WITNESS -> %s128 : byte[128]\n"

#define GN "ASSERT_GROSTL_NORM_ROUNDPAIR "
#define GD "ASSERT_GROSTL_D7_ROUNDPAIR "
#define SH " [0 1 2 3 4 5 6 7] "

/*
 * A syndrome statement over `n_bits` index bits taken from a witness vector
 * (bit i is bit i mod 8 of byte i / 8) and a syndrome of `p` INSTANCE
 * bytes; `params` is the text between the opcode and the operands.
 */
static int
syndrome_rc(unsigned int n_bits, unsigned int p, const char *params)
{
    char *src = malloc(64u * (n_bits + 8u) + 512u);
    size_t off = 0, cap = 64u * (n_bits + 8u) + 512u;
    int r;

    if (src == NULL)
        return 1;
    off += (size_t)snprintf(src + off, cap - off,
                            HDR "WITNESS -> %%g : byte[%u]\n"
                                "INSTANCE -> %%s : byte[%u]\n",
                            n_bits / 8u + 1u, p);
    for (unsigned int i = 0; i < n_bits; i++)
        off += (size_t)snprintf(src + off, cap - off,
                                "BIT %u %%g[%u] -> %%b%u\n", i % 8u, i / 8u, i);
    off +=
        (size_t)snprintf(src + off, cap - off, "ASSERT_SYNDROME %s ", params);
    for (unsigned int i = 0; i < n_bits; i++)
        off += (size_t)snprintf(src + off, cap - off, "%s%%b%u",
                                i ? " ++ " : "", i);
    off += (size_t)snprintf(src + off, cap - off, " %%s\n");
    r = parse_rc(src);
    free(src);
    return r;
}

static void
test_rejections(void)
{
    /* NORM_EMBED. */
    check("B: NORM_EMBED of a whole vector => TYPE",
          parse_rc(HDR "WITNESS -> %v : byte[4]\n"
                       "NORM_EMBED %v -> %c\n") == VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: NORM_EMBED without an output => GATE",
          parse_rc(HDR "WITNESS -> %a : byte\n"
                       "NORM_EMBED %a\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: NORM_EMBED of an undefined wire => UNDEF",
          parse_rc(HDR "NORM_EMBED %a -> %c\n") == VOLEITH_SHIPSHAPE_ERR_UNDEF);
    check("B: NORM_EMBED onto a defined name => REDEF",
          parse_rc(HDR "WITNESS -> %a : byte\n"
                       "NORM_EMBED %a -> %a\n") == VOLEITH_SHIPSHAPE_ERR_REDEF);

    /* ASSERT_D7_SBOX. */
    check("B: ASSERT_D7_SBOX with unequal lengths => TYPE",
          parse_rc(ST16 "ASSERT_D7_SBOX %a %short\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: ASSERT_D7_SBOX of length 0 => TYPE",
          parse_rc(HDR "WITNESS -> %x : byte[0]\n"
                       "WITNESS -> %y : byte[0]\n"
                       "ASSERT_D7_SBOX %x %y\n") == VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: ASSERT_D7_SBOX with one operand => GATE",
          parse_rc(ST16 "ASSERT_D7_SBOX %a\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: ASSERT_D7_SBOX with three operands => GATE",
          parse_rc(ST16 "ASSERT_D7_SBOX %a %b %c\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: ASSERT_D7_SBOX of an undefined wire => UNDEF",
          parse_rc(ST16 "ASSERT_D7_SBOX %a %nope\n") ==
              VOLEITH_SHIPSHAPE_ERR_UNDEF);

    /* ASSERT_AES_NORM_ROUNDPAIR. */
    check("B: AES norm pair, flag 2 => GATE",
          parse_rc(ST16 "ASSERT_AES_NORM_ROUNDPAIR 2 %a %b %c %d\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: AES norm pair, no flag => GATE",
          parse_rc(ST16 "ASSERT_AES_NORM_ROUNDPAIR %a %b %c %d\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: AES norm pair, a byte literal as the flag => GATE",
          parse_rc(ST16 "ASSERT_AES_NORM_ROUNDPAIR 0x01 %a %b %c %d\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: AES norm pair, a 15-byte state => TYPE",
          parse_rc(ST16 "ASSERT_AES_NORM_ROUNDPAIR 0 %short %b %c %d\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: AES norm pair, a 17-byte round key => TYPE",
          parse_rc(ST16 "ASSERT_AES_NORM_ROUNDPAIR 0 %a %b %c %long\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: AES norm pair, three operands => GATE",
          parse_rc(ST16 "ASSERT_AES_NORM_ROUNDPAIR 0 %a %b %c\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: AES norm pair, five operands => GATE",
          parse_rc(ST16 "ASSERT_AES_NORM_ROUNDPAIR 0 %a %b %c %d %a\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);

    /* ASSERT_AES_D7_ROUNDPAIR. */
    check("B: AES d7 pair, a 17-byte reset state => TYPE",
          parse_rc(ST16 "ASSERT_AES_D7_ROUNDPAIR %a %long %c\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: AES d7 pair, two operands => GATE",
          parse_rc(ST16 "ASSERT_AES_D7_ROUNDPAIR %a %b\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: AES d7 pair, four operands => GATE",
          parse_rc(ST16 "ASSERT_AES_D7_ROUNDPAIR %a %b %c %d\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: AES d7 pair, a flag it does not take => GATE",
          parse_rc(ST16 "ASSERT_AES_D7_ROUNDPAIR 0 %a %b %c\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);

    /* ASSERT_GROSTL_NORM_ROUNDPAIR. */
    check("B: Grostl norm pair, q = 2 => GATE",
          parse_rc(ST64 GN "2 1" SH "%a %b %c\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: Grostl norm pair, round 256 => GATE",
          parse_rc(ST64 GN "0 256" SH "%a %b %c\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: Grostl norm pair, round 255 parses",
          parse_rc(ST64 GN "0 255" SH "%a %b %c\n") == 0);
    check("B: Grostl norm pair, a shift of 256 => GATE",
          parse_rc(ST64 GN "0 1 [0 1 2 3 4 5 6 256] %a %b %c\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: Grostl norm pair, a shift of 255 parses",
          parse_rc(ST64 GN "0 1 [0 1 2 3 4 5 6 255] %a %b %c\n") == 0);
    check("B: Grostl norm pair, seven shifts => GATE",
          parse_rc(ST64 GN "0 1 [0 1 2 3 4 5 6] %a %b %c\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: Grostl norm pair, nine shifts => GATE",
          parse_rc(ST64 GN "0 1 [0 1 2 3 4 5 6 7 8] %a %b %c\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: Grostl norm pair, a byte literal as a shift => GATE",
          parse_rc(ST64 GN "0 1 [0 1 2 3 4 5 6 0x07] %a %b %c\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: Grostl norm pair, no shift list => GATE",
          parse_rc(ST64 GN "0 1 %a %b %c\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: Grostl norm pair, an unclosed shift list => GATE",
          parse_rc(ST64 GN "0 1 [0 1 2 3 4 5 6 7 %a %b %c\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: Grostl norm pair, a 56-byte state => TYPE",
          parse_rc(ST64 GN "0 1" SH "%s56 %s56 %s56\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: Grostl norm pair, a 72-byte state => TYPE",
          parse_rc(ST64 GN "0 1" SH "%s72 %s72 %s72\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: Grostl norm pair, a norm of another length => TYPE",
          parse_rc(ST64 GN "0 1" SH "%a %s128 %c\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: Grostl norm pair, two operands => GATE",
          parse_rc(ST64 GN "0 1" SH "%a %b\n") == VOLEITH_SHIPSHAPE_ERR_GATE);

    /* ASSERT_GROSTL_D7_ROUNDPAIR. */
    check("B: Grostl d7 pair, q = 2 => GATE",
          parse_rc(ST64 GD "2 1" SH "%a %b\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: Grostl d7 pair, no round number => GATE",
          parse_rc(ST64 GD "0" SH "%a %b\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: Grostl d7 pair, a 72-byte state => TYPE",
          parse_rc(ST64 GD "0 1" SH "%s72 %s72\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: Grostl d7 pair, a reset state of another length => TYPE",
          parse_rc(ST64 GD "0 1" SH "%a %s128\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: Grostl d7 pair, three operands => GATE",
          parse_rc(ST64 GD "0 1" SH "%a %b %c\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);

    /* ASSERT_SYNDROME.  6 index bits and p = 4 unless noted. */
    check("B: syndrome, the reference case parses",
          syndrome_rc(6, 4, "3 2 0x0B") == 0);
    check("B: syndrome, idx_bits 0 => GATE",
          syndrome_rc(6, 4, "0 2 0x0B") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: syndrome, n0 0 => GATE",
          syndrome_rc(6, 4, "3 0") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: syndrome, idx_bits 31 parses", syndrome_rc(31, 4, "31 1") == 0);
    check("B: syndrome, idx_bits 32 => LIMIT",
          syndrome_rc(32, 4, "32 1") == VOLEITH_SHIPSHAPE_ERR_LIMIT);
    check("B: syndrome, index bits not a whole number of indexes => TYPE",
          syndrome_rc(7, 4, "3 2 0x0B") == VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: syndrome, an empty syndrome => TYPE",
          syndrome_rc(6, 0, "3 1") == VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: syndrome, a matrix one byte long => GATE",
          syndrome_rc(6, 4, "3 2 0x0B0B") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: syndrome, a matrix one byte short => GATE",
          syndrome_rc(6, 9, "3 2 0x0B") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: syndrome, no matrix with n0 = 2 => GATE",
          syndrome_rc(6, 4, "3 2") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: syndrome, a matrix with n0 = 1 => GATE",
          syndrome_rc(6, 4, "3 1 0x0B") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("B: syndrome, a matrix with an odd digit count => LITERAL",
          syndrome_rc(6, 4, "3 2 0x0B0") == VOLEITH_SHIPSHAPE_ERR_LITERAL);
    /* 2^21 columns is the bound: 524288 blocks of 4. */
    check("B: syndrome, n0 * p above the column bound => LIMIT",
          syndrome_rc(6, 4, "3 524289") == VOLEITH_SHIPSHAPE_ERR_LIMIT);
    check("B: syndrome, index wires typed byte => TYPE",
          parse_rc(HDR "WITNESS -> %i : byte[6]\n"
                       "INSTANCE -> %s : byte[4]\n"
                       "ASSERT_SYNDROME 3 2 0x0B %i %s\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: syndrome, one index wire typed byte => TYPE",
          parse_rc(SYN_SRC "WITNESS -> %x : byte\n"
                           "ASSERT_SYNDROME 3 2 0x0B "
                           "%b0 ++ %b1 ++ %b2 ++ %b3 ++ %b4 ++ %x %s\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("B: syndrome, bit witnesses as index wires parse",
          parse_rc(HDR "WITNESS -> %i : bit[6]\n"
                       "INSTANCE -> %s : byte[4]\n"
                       "ASSERT_SYNDROME 3 2 0x0B %i %s\n") == 0);
    check("B: syndrome, one operand => GATE",
          parse_rc(SYN_SRC "ASSERT_SYNDROME 3 2 0x0B " SYN_BITS "\n") ==
              VOLEITH_SHIPSHAPE_ERR_GATE);

    /* A byte string is still an error where one byte is required. */
    check("B: LINEAR_MAP with a byte string => LITERAL",
          parse_rc(HDR "WITNESS -> %a : byte\n"
                       "LINEAR_MAP [0x0100 0x00 0x08 0x08 0x06 0x04 0x02 "
                       "0x04] %a -> %c\n") == VOLEITH_SHIPSHAPE_ERR_LITERAL);
}

/* ================================================================
 * Shared: witness generation, prove, verify.
 * ================================================================ */

/*
 * From a parsed circuit: generate the witness from `ext`, compare it with
 * `ref_wit`, prove and verify on `params`, and check the rejections: a
 * flipped proof byte and, when there is an instance, a flipped instance
 * byte.
 */
static void
prove_parsed(const char *name, const voleith_shipshape_parsed_t *p,
             const voleith_params_t *params, const uint8_t *ext, size_t ext_len,
             uint8_t *inst, size_t inst_len, const uint8_t *ref_wit,
             size_t ref_len)
{
    voleith_proof_t proof;
    uint8_t *wit = NULL;
    size_t wit_len = 0;
    char label[200];
    int r;

    r = voleith_shipshape_witness_gen(p, ext, ext_len, inst, inst_len,
                                      VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK, &wit,
                                      &wit_len);
    snprintf(label, sizeof(label), "%s witness gen", name);
    check(label, r == 0 && wit != NULL);
    if (r != 0 || wit == NULL)
        return;

    snprintf(label, sizeof(label), "%s witness == reference", name);
    check(label, wit_len == ref_len && memcmp(wit, ref_wit, ref_len) == 0);

    r = voleith_gf8_prove(&proof, params, p->circuit, wit, wit_len, inst,
                          inst_len, FS_SEED, sizeof(FS_SEED), NULL,
                          PROVER_SEED);
    snprintf(label, sizeof(label), "%s prove", name);
    check(label, r == 0);
    if (r == 0) {
        r = voleith_gf8_verify(&proof, params, p->circuit, inst, inst_len,
                               FS_SEED, sizeof(FS_SEED), NULL);
        snprintf(label, sizeof(label), "%s verify accepts", name);
        check(label, r == 0);

        if (inst_len > 0) {
            inst[inst_len - 1] ^= 0x01;
            r = voleith_gf8_verify(&proof, params, p->circuit, inst, inst_len,
                                   FS_SEED, sizeof(FS_SEED), NULL);
            snprintf(label, sizeof(label), "%s wrong instance rejected", name);
            check(label, r != 0);
            inst[inst_len - 1] ^= 0x01;
        }

        proof.data[0] ^= 0xFF;
        r = voleith_gf8_verify(&proof, params, p->circuit, inst, inst_len,
                               FS_SEED, sizeof(FS_SEED), NULL);
        snprintf(label, sizeof(label), "%s tampered proof rejected", name);
        check(label, r != 0);
        voleith_proof_free(&proof);
    }

    if (wit_len > 0)
        voleith_secure_zero(wit, wit_len);
    free(wit);
}

/* Witness generation with the self-check; returns its code. */
static int
gen_rc(const voleith_shipshape_parsed_t *p, const uint8_t *ext, size_t ext_len,
       const uint8_t *inst, size_t inst_len)
{
    uint8_t *wit = NULL;
    size_t wit_len = 0;
    int r = voleith_shipshape_witness_gen(p, ext, ext_len, inst, inst_len,
                                          VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK,
                                          &wit, &wit_len);

    if (wit != NULL && wit_len > 0)
        voleith_secure_zero(wit, wit_len);
    free(wit);
    return r;
}

/* ================================================================
 * Group C: AES-128 from opcodes alone.
 * ================================================================ */

static const uint8_t AES_KEY[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae,
                                    0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88,
                                    0x09, 0xcf, 0x4f, 0x3c};
static const uint8_t AES_PT[16] = {0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a,
                                   0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2,
                                   0xe0, 0x37, 0x07, 0x34};
/* FIPS 197 Appendix B. */
static const uint8_t AES_CT[16] = {0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc,
                                   0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97,
                                   0x19, 0x6a, 0x0b, 0x32};

/* Key-schedule inverses of AES-128: 4 S-boxes in each of 10 rounds. */
#define AES128_KS_INVERSES 40u

/*
 * The circuit a raw AES file stands for: the key as 16 witnesses, the
 * plaintext and the ciphertext as 16 instances each, the C builder, and one
 * EQUAL constraint per output byte.
 */
static voleith_gf8_circuit_t *
aes_reference(int d7)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key[16], pt[16], ct[16], out[16];

    if (c == NULL)
        return NULL;
    add_witnesses(c, key, 16);
    add_instances(c, pt, 16);
    add_instances(c, ct, 16);
    if (d7)
        voleith_aes128_d7_gf8_circuit(c, key, pt, out);
    else
        voleith_aes128_norm_gf8_circuit(c, key, pt, out);
    for (int i = 0; i < 16; i++)
        voleith_gf8_assert_equal(c, out[i], ct[i]);
    return c;
}

static void
raw_aes_case(const char *file, int d7)
{
    const voleith_params_t *params =
        d7 ? &voleith_params_em_128f_v3 : &voleith_params_em_128f;
    size_t wit_bytes = d7 ? VOLEITH_AES128_D7_GF8_WITNESS_BYTES
                          : VOLEITH_AES128_NORM_GF8_WITNESS_BYTES;
    size_t ext_len = wit_bytes - AES128_KS_INVERSES;
    voleith_shipshape_parsed_t p;
    voleith_gf8_circuit_t *ref;
    uint8_t fp_ship[FP_BYTES], fp_ref[FP_BYTES];
    uint8_t ref_wit[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES];
    uint8_t ext[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES];
    uint8_t inst[32], ct[16];
    char path[512], label[200], name[96];
    int r;

    snprintf(path, sizeof(path), "%s/tests/data/shipshape/%s",
             VOLEITH_TEST_SOURCE_DIR, file);
    r = voleith_shipshape_parse_file(&p, path, NULL);
    snprintf(label, sizeof(label), "C: %s parses", file);
    check(label, r == 0 && p.circuit != NULL);
    if (r != 0 || p.circuit == NULL) {
        voleith_shipshape_parsed_free(&p);
        return;
    }

    ref = aes_reference(d7);
    snprintf(label, sizeof(label), "C: %s fingerprint == C builder", file);
    check(label, ref != NULL && voleith_gf8_circuit_ok(ref) &&
                     voleith_gf8_circuit_fingerprint(p.circuit, fp_ship) == 0 &&
                     voleith_gf8_circuit_fingerprint(ref, fp_ref) == 0 &&
                     memcmp(fp_ship, fp_ref, FP_BYTES) == 0);
    voleith_gf8_circuit_free(ref);

    /*
     * The C witness is key | 40 key-schedule inverses | round-pair bytes.
     * The file declares the key and the round-pair bytes, so they are its
     * external input; the inverses come from its INV statements.
     */
    if (d7)
        voleith_aes128_d7_gf8_build_witness(AES_KEY, AES_PT, ref_wit, ct);
    else
        voleith_aes128_norm_gf8_build_witness(AES_KEY, AES_PT, ref_wit, ct);
    snprintf(label, sizeof(label), "C: %s ciphertext is FIPS 197's", file);
    check(label, memcmp(ct, AES_CT, 16) == 0);
    memcpy(ext, ref_wit, 16);
    memcpy(ext + 16, ref_wit + 16 + AES128_KS_INVERSES, wit_bytes - 56);
    memcpy(inst, AES_PT, 16);
    memcpy(inst + 16, ct, 16);

    snprintf(label, sizeof(label), "C: %s external witness length", file);
    check(label, voleith_shipshape_external_witness_len(&p) == ext_len);

    snprintf(name, sizeof(name), "C: %s", file);
    prove_parsed(name, &p, params, ext, ext_len, inst, sizeof(inst), ref_wit,
                 wit_bytes);

    /*
     * The first byte after the key, wrong.  In the norm file it is a packed
     * norm byte and breaks an ASSERT_PRODUCT3.  In the degree-7 file it is a
     * reset-state byte of the first pair, which no constraint of the
     * constraint table reads: only the round-pair table sees it, so the
     * self-check must evaluate that table.
     */
    ext[16] ^= 0x01;
    snprintf(label, sizeof(label),
             "C: %s wrong round-pair byte fails the check", file);
    check(label, gen_rc(&p, ext, ext_len, inst, sizeof(inst)) ==
                     VOLEITH_SHIPSHAPE_WITGEN_CONSTRAINT);

    voleith_secure_zero(ext, sizeof(ext));
    voleith_secure_zero(ref_wit, sizeof(ref_wit));
    voleith_shipshape_parsed_free(&p);
}

/* ================================================================
 * Group D: prove and verify, the other statements.
 * ================================================================ */

/* Parse `src`, then prove_parsed.  Every witness of these files is
 * declared, so the reference witness is the external input. */
static void
prove_src(const char *name, const char *src, int v3, const uint8_t *ext,
          size_t ext_len, uint8_t *inst, size_t inst_len)
{
    voleith_shipshape_parsed_t p;
    char label[200];
    int r = voleith_shipshape_parse_buffer(&p, src, 0, NULL);

    snprintf(label, sizeof(label), "%s parses", name);
    check(label, r == 0 && p.circuit != NULL);
    if (r == 0 && p.circuit != NULL)
        prove_parsed(name, &p,
                     v3 ? &voleith_params_em_128f_v3 : &voleith_params_em_128f,
                     ext, ext_len, inst, inst_len, ext, ext_len);
    voleith_shipshape_parsed_free(&p);
}

static void
test_proofs(void)
{
    uint8_t st[64], packed[32], sx[64], ext[192];
    voleith_shipshape_parsed_t p;
    int r;

    /* The degree-7 S-box: Sbox(00, 01, 53, ff) = 63, 7c, ed, 16. */
    {
        static const uint8_t in[4] = {0x00, 0x01, 0x53, 0xff};
        uint8_t out[4] = {0x63, 0x7c, 0xed, 0x16};

        prove_src("D: ASSERT_D7_SBOX",
                  HDR "WITNESS -> %in : byte[4]\n"
                      "INSTANCE -> %out : byte[4]\n"
                      "ASSERT_D7_SBOX %in %out\n",
                  1, in, 4, out, 4);
    }

    /*
     * One Grostl norm round pair (P, odd round 1, 64 bytes).  The norm
     * bytes are given as witnesses; a full circuit derives them from packed
     * bytes with NIBBLE and NORM_EMBED and ties each to its S-box input
     * with ASSERT_PRODUCT3.
     */
    for (unsigned int i = 0; i < 64; i++)
        st[i] = (uint8_t)(i * 7u + 1u);
    voleith_grostl_norm_gf8_solve_pair(st, 64, 8, SHIFT_P8, 0, 1, packed, sx);
    memcpy(ext, st, 64);
    for (unsigned int i = 0; i < 64; i++)
        ext[64 + i] = norm_of_packed(packed, i);
    memcpy(ext + 128, sx, 64);
    prove_src("D: ASSERT_GROSTL_NORM_ROUNDPAIR",
              HDR "WITNESS -> %st : byte[64]\n"
                  "WITNESS -> %nm : byte[64]\n"
                  "WITNESS -> %sx : byte[64]\n"
                  "ASSERT_GROSTL_NORM_ROUNDPAIR 0 1 [0 1 2 3 4 5 6 7] "
                  "%st %nm %sx\n",
              0, ext, 192, NULL, 0);

    /* One Grostl degree-7 round pair (Q, odd round 3, 64 bytes). */
    voleith_grostl_d7_gf8_solve_pair(st, 64, 8, SHIFT_Q8, 1, 3, sx);
    memcpy(ext, st, 64);
    memcpy(ext + 64, sx, 64);
    prove_src("D: ASSERT_GROSTL_D7_ROUNDPAIR",
              HDR "WITNESS -> %st : byte[64]\n"
                  "WITNESS -> %sx : byte[64]\n"
                  "ASSERT_GROSTL_D7_ROUNDPAIR 1 3 [1 3 5 7 0 2 4 6] "
                  "%st %sx\n",
              1, ext, 128, NULL, 0);

    /*
     * The syndrome: t = 2, idx_bits = 3, p = 4, n0 = 2, first row 0x0B
     * (bits 0, 1, 3).  Index 1 is column 1 of the circulant block and adds
     * row bit (j - 1) mod 4 to s_j: 1, 1, 1, 0.  Index 6 is column 2 of the
     * identity block and adds 1 to s_2.  s = 1, 1, 0, 0.
     */
    {
        static const uint8_t g[2] = {1, 6};
        uint8_t s[4] = {1, 1, 0, 0};

        prove_src("D: ASSERT_SYNDROME",
                  SYN_SRC "ASSERT_SYNDROME 3 2 0x0B " SYN_BITS " %s\n", 1, g, 2,
                  s, 4);

        r = voleith_shipshape_parse_buffer(
            &p, SYN_SRC "ASSERT_SYNDROME 3 2 0x0B " SYN_BITS " %s\n", 0, NULL);
        s[0] ^= 1;
        check("D: ASSERT_SYNDROME, a wrong syndrome bit fails the self-check",
              r == 0 && gen_rc(&p, g, 2, s, 4) ==
                            VOLEITH_SHIPSHAPE_WITGEN_CONSTRAINT);
        voleith_shipshape_parsed_free(&p);
    }

    /*
     * An index at or above n0 * p selects no column.  With n0 = 1 and
     * p = 4 the index 6 adds nothing, so the syndrome it satisfies is zero;
     * the statement holds no matrix, which the evaluator must not read.
     */
    {
        static const uint8_t g[2] = {6, 2};
        uint8_t s[4] = {0, 0, 1, 0};

        prove_src("D: ASSERT_SYNDROME, an index past the last column",
                  SYN_SRC "ASSERT_SYNDROME 3 1 " SYN_BITS " %s\n", 1, g, 2, s,
                  4);
    }
}

int
main(void)
{
    printf("test_shipshape_raw_opcodes: starting\n");
    test_lowered_form();
    test_rejections();
    raw_aes_case("raw_aes128_norm.ship", 0);
    raw_aes_case("raw_aes128_d7.ship", 1);
    test_proofs();
    printf("test_shipshape_raw_opcodes: %d/%d passed\n", pass_count,
           test_count);
    return (pass_count == test_count) ? 0 : 1;
}
