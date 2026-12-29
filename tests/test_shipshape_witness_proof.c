/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_shipshape_witness_proof.c - prove / verify round-trip for parsed
 * Shipshape circuits with generated witnesses (W6.3 of
 * the implementation plan; the witness-generation design §9).
 *
 * Closes the loop: a `.ship` file is parsed (W3), its full witness is
 * generated from the external input (W6.2), and the parsed circuit plus the
 * generated witness go through voleith_gf8_prove / voleith_gf8_verify.
 * A valid witness proves and verifies; a tampered proof is rejected; a wrong
 * witness is rejected at prove time; a wrong instance is rejected at verify
 * time (the fail-closed property of ISA §1.5).
 *
 * All circuits are deliberately tiny (ell = 2) so proving stays fast.
 *
 * The seven opcodes and the vector operand forms major 2 adds go
 * through the same round trip, on a v2 set where the circuit stays at
 * opening degree 2 and on a v3 set for ASSERT_LT.  A false statement is
 * refused by the witness generator's self-check and by the prover, and a
 * circuit with an ASSERT_LT of width 2 or more is refused on a v2 set.
 * ASSERT_PRODUCT3 is the reverse case: it proves on a v2 set and the v3
 * prover refuses it (proof/gf8_proof.c), so a file that holds both it and
 * an ASSERT_LT of width 2 or more has no parameter set.
 */

#include "field.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "qs_degree.h"
#include "shipshape.h"
#include "shipshape_witness.h"
#include "util.h"

#include <stddef.h>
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

static const uint8_t FS_SEED[16] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                                    0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
                                    0xDD, 0xEE, 0xFF, 0x01};

/*
 * S7 (SEC-5): most of these shipshape gadgets (INV, S-box, a single MUL)
 * commit far fewer than lambda bits, so one-shot proving requires a seed.
 * A fixed seed keeps the proofs reproducible; the AES d7 entry is long
 * enough to prove deterministically but is seeded here too through the
 * shared roundtrip helper.  Real callers must use fresh randomness.
 */
static const uint8_t SEC5_SEED[32] = "test_shipshape_witness: SEC-5..";

/* Zero the secret witness buffer before releasing it. */
static void
zfree(uint8_t *buf, size_t len)
{
    if (buf != NULL && len > 0)
        voleith_secure_zero(buf, len);
    free(buf);
}

/*
 * Parse `src`, generate the witness from (ext, inst), prove, verify, and
 * tamper.  Records named checks; frees everything.
 */
static void
roundtrip(const char *name, const char *src, const uint8_t *ext, size_t ext_len,
          const uint8_t *inst, size_t inst_len)
{
    const voleith_params_t *params = &voleith_params_em_128f;
    voleith_shipshape_parsed_t p;
    voleith_proof_t proof;
    uint8_t *wit = NULL;
    size_t wit_len = 0;
    char label[96];
    int r;

    r = voleith_shipshape_parse_buffer(&p, src, 0, NULL);
    snprintf(label, sizeof(label), "%s: parses", name);
    check(label, r == 0 && p.circuit != NULL);
    if (r != 0 || p.circuit == NULL) {
        voleith_shipshape_parsed_free(&p);
        return;
    }

    /* A v2 set proves the baseline degree only; a circuit above it (the d7
     * registry entries) goes to the v3 set of the same level. */
    if (voleith_gf8_circuit_qs_degree(p.circuit) > VOLEITH_QS_D_V2)
        params = &voleith_params_em_128f_v3;

    r = voleith_shipshape_witness_gen(&p, ext, ext_len, inst, inst_len,
                                      VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK, &wit,
                                      &wit_len);
    snprintf(label, sizeof(label), "%s: witness gen", name);
    check(label, r == 0);

    if (r == 0) {
        r = voleith_gf8_prove(&proof, params, p.circuit, wit, wit_len, inst,
                              inst_len, FS_SEED, sizeof(FS_SEED), NULL,
                              SEC5_SEED);
        snprintf(label, sizeof(label), "%s: prove", name);
        check(label, r == 0);

        if (r == 0) {
            r = voleith_gf8_verify(&proof, params, p.circuit, inst, inst_len,
                                   FS_SEED, sizeof(FS_SEED), NULL);
            snprintf(label, sizeof(label), "%s: verify accepts", name);
            check(label, r == 0);

            /* Tamper: flipping a proof byte must make verify reject. */
            proof.data[0] ^= 0xFF;
            r = voleith_gf8_verify(&proof, params, p.circuit, inst, inst_len,
                                   FS_SEED, sizeof(FS_SEED), NULL);
            snprintf(label, sizeof(label), "%s: tampered proof rejected", name);
            check(label, r != 0);
            proof.data[0] ^= 0xFF;

            voleith_proof_free(&proof);
        }
    }

    zfree(wit, wit_len);
    voleith_shipshape_parsed_free(&p);
}

static void
test_roundtrips(void)
{
    uint8_t a = 0x53;
    uint8_t x = 0x9C;
    uint8_t wit_a = 0x07, inst_b = 0x2B;
    /* 16-byte key || 16-byte plaintext for the AES-d7 registry entry. */
    static const uint8_t keypt[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

    /* INV gadget: external %a, internal inverse filled by the generator. */
    roundtrip("inv",
              HDR "WITNESS -> %a : byte\n"
                  "INV %a -> %ai\n",
              &a, 1, NULL, 0);

    /* A registry S-box, end to end through parse + witness gen + proof. */
    roundtrip("sbox",
              HDR "WITNESS -> %x : byte\n"
                  "stdlib/crypto/aes/sbox(%x) -> %y\n",
              &x, 1, NULL, 0);

    /* The degree-7 AES registry entry end to end: the witness generator must
     * solve the meet-in-the-middle committed states (voleith_aes_d7_gf8_solve_pair) in
     * addition to the frozen key-schedule inverses. */
    roundtrip("encrypt_128_d7",
              HDR "WITNESS -> %key : byte[16]\n"
                  "WITNESS -> %pt : byte[16]\n"
                  "stdlib/crypto/aes/encrypt_128_d7(%key, %pt) -> %ct\n",
              keypt, 32, NULL, 0);

    /* A circuit with an INSTANCE wire and a product constraint binding it. */
    roundtrip("instance_product",
              HDR "WITNESS -> %a : byte\n"
                  "INSTANCE -> %b : byte\n"
                  "MUL %a %b -> %p\n"
                  "ASSERT_PRODUCT %a %b %p\n",
              &wit_a, 1, &inst_b, 1);
}

static void
test_wrong_witness_rejected_at_prove(void)
{
    const voleith_params_t *params = &voleith_params_em_128f;
    voleith_shipshape_parsed_t p;
    voleith_proof_t proof;
    uint8_t a = 0x53;
    uint8_t *wit = NULL;
    size_t wit_len = 0;
    int r;

    r = voleith_shipshape_parse_buffer(
        &p, HDR "WITNESS -> %a : byte\nINV %a -> %ai\n", 0, NULL);
    check("wrong-witness: setup parses", r == 0);
    if (r != 0) {
        voleith_shipshape_parsed_free(&p);
        return;
    }

    r = voleith_shipshape_witness_gen(&p, &a, 1, NULL, 0, 0, &wit, &wit_len);
    check("wrong-witness: gen ok", r == 0 && wit_len == 2);

    if (r == 0) {
        /* Corrupt the inverse byte so the product constraints no longer
         * hold; the prover must refuse to prove an unsatisfied circuit. */
        wit[1] ^= 0x01;
        r = voleith_gf8_prove(&proof, params, p.circuit, wit, wit_len, NULL, 0,
                              FS_SEED, sizeof(FS_SEED), NULL, SEC5_SEED);
        check("wrong-witness: prove rejects corrupted witness", r != 0);
        if (r == 0)
            voleith_proof_free(&proof);

        /* Sanity: the un-corrupted witness still proves. */
        wit[1] ^= 0x01;
        r = voleith_gf8_prove(&proof, params, p.circuit, wit, wit_len, NULL, 0,
                              FS_SEED, sizeof(FS_SEED), NULL, SEC5_SEED);
        check("wrong-witness: correct witness proves", r == 0);
        if (r == 0)
            voleith_proof_free(&proof);
    }

    zfree(wit, wit_len);
    voleith_shipshape_parsed_free(&p);
}

static void
test_wrong_instance_rejected_at_verify(void)
{
    const voleith_params_t *params = &voleith_params_em_128f;
    voleith_shipshape_parsed_t p;
    voleith_proof_t proof;
    uint8_t wit_a = 0x07, inst_b = 0x2B, wrong_b = 0x2C;
    uint8_t *wit = NULL;
    size_t wit_len = 0;
    int r;

    r = voleith_shipshape_parse_buffer(&p,
                                       HDR "WITNESS -> %a : byte\n"
                                           "INSTANCE -> %b : byte\n"
                                           "MUL %a %b -> %p\n"
                                           "ASSERT_PRODUCT %a %b %p\n",
                                       0, NULL);
    check("wrong-instance: setup parses", r == 0);
    if (r != 0) {
        voleith_shipshape_parsed_free(&p);
        return;
    }

    r = voleith_shipshape_witness_gen(&p, &wit_a, 1, &inst_b, 1, 0, &wit,
                                      &wit_len);
    check("wrong-instance: gen ok", r == 0);

    if (r == 0) {
        r = voleith_gf8_prove(&proof, params, p.circuit, wit, wit_len, &inst_b,
                              1, FS_SEED, sizeof(FS_SEED), NULL, SEC5_SEED);
        check("wrong-instance: prove", r == 0);
        if (r == 0) {
            /* Verifying against a different public input must reject: the
             * committed a*b no longer equals the claimed product. */
            r = voleith_gf8_verify(&proof, params, p.circuit, &wrong_b, 1,
                                   FS_SEED, sizeof(FS_SEED), NULL);
            check("wrong-instance: verify rejects wrong instance", r != 0);

            /* The correct instance still verifies. */
            r = voleith_gf8_verify(&proof, params, p.circuit, &inst_b, 1,
                                   FS_SEED, sizeof(FS_SEED), NULL);
            check("wrong-instance: verify accepts correct instance", r == 0);

            voleith_proof_free(&proof);
        }
    }

    zfree(wit, wit_len);
    voleith_shipshape_parsed_free(&p);
}

/* ================================================================
 * The opcodes and vector operands major 2 adds.
 * ================================================================ */

/* A secret byte below a public bound: both split into bits, most
 * significant first, and compared by one ASSERT_LT of width 8. */
#define LT8_SRC                                                                \
    HDR "WITNESS -> %x : byte\n"                                               \
        "INSTANCE -> %bound : byte\n"                                          \
        "BIT 7 %x -> %x7\n"                                                    \
        "BIT 6 %x -> %x6\n"                                                    \
        "BIT 5 %x -> %x5\n"                                                    \
        "BIT 4 %x -> %x4\n"                                                    \
        "BIT 3 %x -> %x3\n"                                                    \
        "BIT 2 %x -> %x2\n"                                                    \
        "BIT 1 %x -> %x1\n"                                                    \
        "BIT 0 %x -> %x0\n"                                                    \
        "BIT 7 %bound -> %b7\n"                                                \
        "BIT 6 %bound -> %b6\n"                                                \
        "BIT 5 %bound -> %b5\n"                                                \
        "BIT 4 %bound -> %b4\n"                                                \
        "BIT 3 %bound -> %b3\n"                                                \
        "BIT 2 %bound -> %b2\n"                                                \
        "BIT 1 %bound -> %b1\n"                                                \
        "BIT 0 %bound -> %b0\n"                                                \
        "ASSERT_LT %x7 ++ %x6 ++ %x5 ++ %x4 ++ %x3 ++ %x2 ++ %x1 ++ %x0 "      \
        "%b7 ++ %b6 ++ %b5 ++ %b4 ++ %b3 ++ %b2 ++ %b1 ++ %b0\n"

#define LT4_SRC                                                                \
    HDR "WITNESS -> %a : bit[4]\n"                                             \
        "WITNESS -> %b : bit[4]\n"                                             \
        "ASSERT_LT %a %b\n"

#define LT_BYTES_SRC                                                           \
    HDR "WITNESS -> %a : byte[2]\n"                                            \
        "INSTANCE -> %b : byte[2]\n"                                           \
        "ASSERT_LT_BYTES %a %b\n"

#define IN_RANGE_SRC                                                           \
    HDR "WITNESS -> %v : byte[2]\n"                                            \
        "INSTANCE -> %lo : byte[2]\n"                                          \
        "INSTANCE -> %hi : byte[2]\n"                                          \
        "ASSERT_IN_RANGE %v %lo %hi\n"

#define PRODUCT3_SRC                                                           \
    HDR "WITNESS -> %a : byte\n"                                               \
        "WITNESS -> %b : byte\n"                                               \
        "WITNESS -> %c : byte\n"                                               \
        "INSTANCE -> %d : byte\n"                                              \
        "ASSERT_PRODUCT3 %a %b %c %d\n"

#define MUX_INSTANCE_SRC                                                       \
    HDR "WITNESS -> %a : byte\n"                                               \
        "WITNESS -> %b : byte\n"                                               \
        "INSTANCE -> %sel : byte\n"                                            \
        "INSTANCE -> %out : byte\n"                                            \
        "MUX_INSTANCE %sel %a %b -> %c\n"                                      \
        "ASSERT_EQUAL %c %out\n"

static void
test_general_ops_roundtrips(void)
{
    static const uint8_t abc[3] = {0x53, 0x9C, 0x07};
    static const uint8_t ab[2] = {0x53, 0x9C};
    static const uint8_t sel1[2] = {0x01, 0x9C}; /* sel = 1 picks b */
    static const uint8_t sel0[2] = {0x00, 0x53}; /* sel = 0 picks a */
    static const uint8_t x = 0xC5;
    static const uint8_t hi_lo[2] = {0x0C, 0x05};
    static const uint8_t lt_x = 0x21, lt_bound = 0x80;
    /* A = 0101b = 5, B = 1100b = 12, most significant bit first. */
    static const uint8_t lt4[8] = {0, 1, 0, 1, 1, 1, 0, 0};
    /* Little-endian: a = 0x01FF, b = 0x0200. */
    static const uint8_t lt_a[2] = {0xFF, 0x01}, lt_b[2] = {0x00, 0x02};
    /* v = 0x1234 at the low end of [0x1234, 0x2000] and at the high end of
     * [0x1000, 0x1234]: both ends are included. */
    static const uint8_t v[2] = {0x34, 0x12};
    static const uint8_t at_low[4] = {0x34, 0x12, 0x00, 0x20};
    static const uint8_t at_high[4] = {0x00, 0x10, 0x34, 0x12};
    static const uint8_t vec_ab[8] = {0x01, 0x02, 0x03, 0x04,
                                      0x10, 0x20, 0x30, 0x40};
    static const uint8_t vec_s[4] = {0x11, 0x22, 0x33, 0x44};
    uint8_t d;

    d = voleith_gf8_mul(voleith_gf8_mul(abc[0], abc[1]), abc[2]);
    roundtrip("product3", PRODUCT3_SRC, abc, 3, &d, 1);

    roundtrip("mux_instance sel=1", MUX_INSTANCE_SRC, ab, 2, sel1, 2);
    roundtrip("mux_instance sel=0", MUX_INSTANCE_SRC, ab, 2, sel0, 2);

    /* 0xC5 = 1100 0101b: high nibble 0xC, low nibble 0x5, bit 6 set. */
    roundtrip("nibble and bit",
              HDR "WITNESS -> %x : byte\n"
                  "INSTANCE -> %hi : byte\n"
                  "INSTANCE -> %lo : byte\n"
                  "NIBBLE 1 %x -> %h\n"
                  "NIBBLE 0 %x -> %l\n"
                  "ASSERT_EQUAL %h %hi\n"
                  "ASSERT_EQUAL %l %lo\n"
                  "BIT 6 %x -> %b6\n"
                  "ASSERT_CONST %b6 0x01\n",
              &x, 1, hi_lo, 2);

    /* Opening degree 9 and 5: the helper moves these to the v3 set. */
    roundtrip("assert_lt width 8", LT8_SRC, &lt_x, 1, &lt_bound, 1);
    roundtrip("assert_lt width 4", LT4_SRC, lt4, 8, NULL, 0);

    /* Built from gates: opening degree 2, proved on the v2 set. */
    roundtrip("assert_lt_bytes", LT_BYTES_SRC, lt_a, 2, lt_b, 2);
    roundtrip("assert_in_range at low", IN_RANGE_SRC, v, 2, at_low, 4);
    roundtrip("assert_in_range at high", IN_RANGE_SRC, v, 2, at_high, 4);

    /* c = a + b equals the public s, so c + s is zero. */
    roundtrip("vector add, equal, zero",
              HDR "WITNESS -> %a : byte[4]\n"
                  "WITNESS -> %b : byte[4]\n"
                  "INSTANCE -> %s : byte[4]\n"
                  "ADD %a %b -> %c\n"
                  "ASSERT_EQUAL %c %s\n"
                  "ADD %c %s -> %z\n"
                  "ASSERT_ZERO %z\n",
              vec_ab, 8, vec_s, 4);
}

/*
 * A false statement: the generator's self-check refuses it, the generator
 * without the self-check still returns a witness (it does not judge the
 * statement), and the prover refuses that witness.
 */
static void
unsatisfied(const char *name, const char *src, const uint8_t *ext,
            size_t ext_len, const uint8_t *inst, size_t inst_len)
{
    const voleith_params_t *params = &voleith_params_em_128f;
    voleith_shipshape_parsed_t p;
    voleith_proof_t proof;
    uint8_t *wit = NULL;
    size_t wit_len = 0;
    char label[96];
    int r;

    r = voleith_shipshape_parse_buffer(&p, src, 0, NULL);
    snprintf(label, sizeof(label), "%s: parses", name);
    check(label, r == 0 && p.circuit != NULL);
    if (r != 0 || p.circuit == NULL) {
        voleith_shipshape_parsed_free(&p);
        return;
    }
    if (voleith_gf8_circuit_qs_degree(p.circuit) > VOLEITH_QS_D_V2)
        params = &voleith_params_em_128f_v3;

    r = voleith_shipshape_witness_gen(&p, ext, ext_len, inst, inst_len,
                                      VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK, &wit,
                                      &wit_len);
    snprintf(label, sizeof(label), "%s: self-check refuses", name);
    check(label, r != 0);
    if (r == 0)
        zfree(wit, wit_len);
    wit = NULL;
    wit_len = 0;

    r = voleith_shipshape_witness_gen(&p, ext, ext_len, inst, inst_len, 0, &wit,
                                      &wit_len);
    snprintf(label, sizeof(label), "%s: witness gen without self-check", name);
    check(label, r == 0);
    if (r == 0) {
        r = voleith_gf8_prove(&proof, params, p.circuit, wit, wit_len, inst,
                              inst_len, FS_SEED, sizeof(FS_SEED), NULL,
                              SEC5_SEED);
        snprintf(label, sizeof(label), "%s: prove refuses", name);
        check(label, r != 0);
        if (r == 0)
            voleith_proof_free(&proof);
        zfree(wit, wit_len);
    }
    voleith_shipshape_parsed_free(&p);
}

static void
test_general_ops_false_statements(void)
{
    static const uint8_t x = 0x21, equal = 0x21, below = 0x20;
    /* A = 1100b = 12, B = 0101b = 5. */
    static const uint8_t lt4[8] = {1, 1, 0, 0, 0, 1, 0, 1};
    static const uint8_t a[2] = {0xFF, 0x01};
    static const uint8_t v[2] = {0x34, 0x12};
    /* [0x1235, 0x2000] and [0x1000, 0x1233]: v = 0x1234 is one outside. */
    static const uint8_t above_low[4] = {0x35, 0x12, 0x00, 0x20};
    static const uint8_t below_high[4] = {0x00, 0x10, 0x33, 0x12};
    static const uint8_t abc[3] = {0x53, 0x9C, 0x07};
    uint8_t d;

    unsatisfied("assert_lt equal", LT8_SRC, &x, 1, &equal, 1);
    unsatisfied("assert_lt greater", LT8_SRC, &x, 1, &below, 1);
    unsatisfied("assert_lt width 4 greater", LT4_SRC, lt4, 8, NULL, 0);
    unsatisfied("assert_lt_bytes equal", LT_BYTES_SRC, a, 2, a, 2);
    unsatisfied("assert_in_range below low", IN_RANGE_SRC, v, 2, above_low, 4);
    unsatisfied("assert_in_range above high", IN_RANGE_SRC, v, 2, below_high,
                4);
    d = voleith_gf8_mul(voleith_gf8_mul(abc[0], abc[1]), abc[2]) ^ 0x01;
    unsatisfied("product3 wrong product", PRODUCT3_SRC, abc, 3, &d, 1);
}

/*
 * A true ASSERT_LT statement of width 4 has opening degree 5.  A v2 set
 * proves degree 2 only, so prove refuses the circuit there; the same
 * witness proves on the v3 set (test_general_ops_roundtrips).
 */
static void
test_assert_lt_needs_v3(void)
{
    static const uint8_t lt4[8] = {0, 1, 0, 1, 1, 1, 0, 0};
    voleith_shipshape_parsed_t p;
    voleith_proof_t proof;
    uint8_t *wit = NULL;
    size_t wit_len = 0;
    int r;

    r = voleith_shipshape_parse_buffer(&p, LT4_SRC, 0, NULL);
    check("lt-v2: parses", r == 0 && p.circuit != NULL);
    if (r != 0 || p.circuit == NULL) {
        voleith_shipshape_parsed_free(&p);
        return;
    }
    check("lt-v2: opening degree is width + 1",
          voleith_gf8_circuit_qs_degree(p.circuit) == 5);

    r = voleith_shipshape_witness_gen(&p, lt4, sizeof(lt4), NULL, 0,
                                      VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK, &wit,
                                      &wit_len);
    check("lt-v2: witness gen", r == 0);
    if (r == 0) {
        r = voleith_gf8_prove(&proof, &voleith_params_em_128f, p.circuit, wit,
                              wit_len, NULL, 0, FS_SEED, sizeof(FS_SEED), NULL,
                              SEC5_SEED);
        check("lt-v2: prove on a v2 set refuses", r != 0);
        if (r == 0)
            voleith_proof_free(&proof);
        zfree(wit, wit_len);
    }
    voleith_shipshape_parsed_free(&p);
}

/*
 * ASSERT_PRODUCT3 lowers to the value-form three-factor product, which the
 * v3 opening does not carry: the v3 prover refuses a true statement that
 * the v2 prover proves (test_general_ops_roundtrips).  Adding an ASSERT_LT of
 * width 4 to the same file takes the v2 set away too.
 */
static void
test_product3_needs_v2(void)
{
    static const uint8_t abc[3] = {0x53, 0x9C, 0x07};
    /* a, b, c, then x = 0101b and y = 1100b as bits. */
    static const uint8_t both[11] = {0x53, 0x9C, 0x07, 0, 1, 0, 1, 1, 1, 0, 0};
    voleith_shipshape_parsed_t p;
    voleith_proof_t proof;
    uint8_t *wit = NULL;
    size_t wit_len = 0;
    uint8_t d;
    int r;

    d = voleith_gf8_mul(voleith_gf8_mul(abc[0], abc[1]), abc[2]);

    r = voleith_shipshape_parse_buffer(&p, PRODUCT3_SRC, 0, NULL);
    check("product3-v3: parses", r == 0 && p.circuit != NULL);
    if (r == 0 && p.circuit != NULL) {
        r = voleith_shipshape_witness_gen(&p, abc, sizeof(abc), &d, 1,
                                          VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK,
                                          &wit, &wit_len);
        check("product3-v3: witness gen", r == 0);
        if (r == 0) {
            r = voleith_gf8_prove(&proof, &voleith_params_em_128f_v3, p.circuit,
                                  wit, wit_len, &d, 1, FS_SEED, sizeof(FS_SEED),
                                  NULL, SEC5_SEED);
            check("product3-v3: prove on a v3 set refuses", r != 0);
            if (r == 0)
                voleith_proof_free(&proof);
            zfree(wit, wit_len);
        }
    }
    voleith_shipshape_parsed_free(&p);

    wit = NULL;
    wit_len = 0;
    r = voleith_shipshape_parse_buffer(&p,
                                       HDR "WITNESS -> %a : byte\n"
                                           "WITNESS -> %b : byte\n"
                                           "WITNESS -> %c : byte\n"
                                           "INSTANCE -> %d : byte\n"
                                           "WITNESS -> %x : bit[4]\n"
                                           "WITNESS -> %y : bit[4]\n"
                                           "ASSERT_PRODUCT3 %a %b %c %d\n"
                                           "ASSERT_LT %x %y\n",
                                       0, NULL);
    check("product3+lt: parses", r == 0 && p.circuit != NULL);
    if (r == 0 && p.circuit != NULL) {
        r = voleith_shipshape_witness_gen(&p, both, sizeof(both), &d, 1,
                                          VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK,
                                          &wit, &wit_len);
        check("product3+lt: witness gen (the statement is true)", r == 0);
        if (r == 0) {
            r = voleith_gf8_prove(&proof, &voleith_params_em_128f, p.circuit,
                                  wit, wit_len, &d, 1, FS_SEED, sizeof(FS_SEED),
                                  NULL, SEC5_SEED);
            check("product3+lt: prove on a v2 set refuses", r != 0);
            if (r == 0)
                voleith_proof_free(&proof);
            r = voleith_gf8_prove(&proof, &voleith_params_em_128f_v3, p.circuit,
                                  wit, wit_len, &d, 1, FS_SEED, sizeof(FS_SEED),
                                  NULL, SEC5_SEED);
            check("product3+lt: prove on a v3 set refuses", r != 0);
            if (r == 0)
                voleith_proof_free(&proof);
            zfree(wit, wit_len);
        }
    }
    voleith_shipshape_parsed_free(&p);
}

/* The public selector is part of the statement: a proof made for sel = 1
 * does not verify for sel = 0 with the same public output. */
static void
test_mux_instance_selector_bound(void)
{
    const voleith_params_t *params = &voleith_params_em_128f;
    static const uint8_t ab[2] = {0x53, 0x9C};
    static const uint8_t inst[2] = {0x01, 0x9C};
    static const uint8_t flipped[2] = {0x00, 0x9C};
    voleith_shipshape_parsed_t p;
    voleith_proof_t proof;
    uint8_t *wit = NULL;
    size_t wit_len = 0;
    int r;

    r = voleith_shipshape_parse_buffer(&p, MUX_INSTANCE_SRC, 0, NULL);
    check("mux-instance: parses", r == 0 && p.circuit != NULL);
    if (r != 0 || p.circuit == NULL) {
        voleith_shipshape_parsed_free(&p);
        return;
    }
    r = voleith_shipshape_witness_gen(&p, ab, sizeof(ab), inst, sizeof(inst),
                                      VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK, &wit,
                                      &wit_len);
    check("mux-instance: witness gen", r == 0);
    if (r == 0) {
        r = voleith_gf8_prove(&proof, params, p.circuit, wit, wit_len, inst,
                              sizeof(inst), FS_SEED, sizeof(FS_SEED), NULL,
                              SEC5_SEED);
        check("mux-instance: prove", r == 0);
        if (r == 0) {
            r = voleith_gf8_verify(&proof, params, p.circuit, flipped,
                                   sizeof(flipped), FS_SEED, sizeof(FS_SEED),
                                   NULL);
            check("mux-instance: verify rejects a flipped selector", r != 0);
            r = voleith_gf8_verify(&proof, params, p.circuit, inst,
                                   sizeof(inst), FS_SEED, sizeof(FS_SEED),
                                   NULL);
            check("mux-instance: verify accepts the selector it was made for",
                  r == 0);
            voleith_proof_free(&proof);
        }
        zfree(wit, wit_len);
    }
    voleith_shipshape_parsed_free(&p);
}

int
main(void)
{
    printf("test_shipshape_witness_proof: starting\n");
    test_roundtrips();
    test_wrong_witness_rejected_at_prove();
    test_wrong_instance_rejected_at_verify();
    test_general_ops_roundtrips();
    test_general_ops_false_statements();
    test_assert_lt_needs_v3();
    test_product3_needs_v2();
    test_mux_instance_selector_bound();
    printf("test_shipshape_witness_proof: %d/%d passed\n", pass_count,
           test_count);
    return (pass_count == test_count) ? 0 : 1;
}
