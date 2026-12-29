/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_operand_bits.c - the operands of a less-than entry and the index
 * wires of a syndrome entry are bits, and the evaluators check every
 * relation the prover checks.
 *
 * A GF(2^8) or GF(2^16) wire holds a field element.  The less-than and the
 * syndrome relation are sound only over wires that hold 0 or 1, and before
 * 2.0.0 nothing in a circuit had to say so: the builders took any wire.
 *
 *   1. The validators refuse a less-than operand wire or a syndrome index
 *      wire that is not a bit by construction.  A wire is one if it is a
 *      constant 0 or 1, a linear map with row 0 only, a wire w that carries
 *      the constraint w * w = w, or the output of an XOR, MUL or SQUARE
 *      gate over such wires (XOR with a constant 0 or 1 included).  A
 *      witness or instance wire is one only with the constraint.  Every
 *      other wire is refused, also one that carries a bit for every
 *      witness: a bit scaled or selected by an instance bit, a wire with
 *      w * w * w = w, a wire with the product constraint in other
 *      positions.  Entries of more than one index and circuits of more
 *      than one entry are checked wire by wire.
 *   2. The validators bound a less-than width: at most VOLEITH_QS_D_MAX - 1
 *      (the GF(2) validator did; width 32 validated and prove refused it).
 *   3. The GF(2^8) and GF(2^16) evaluators read bit 0 of an operand wire.
 *      A value 2 passed as the bit 0; the prover and the verifier use the
 *      whole value.  The evaluators now say such an entry does not hold.
 *      Tested on circuits without w * w = w, which the evaluators take
 *      (they do not validate), so that the entry itself is what fails.
 *   4. The GF(2) evaluator skipped two high-degree relations, the monomial
 *      and the Keccak round match: a witness that violated one evaluated
 *      to 1, and the prover then made a proof that does not verify.
 *   5. The GF(2) evaluator evaluates a high-degree entry only in the shape
 *      the validator takes (wire count and degree); an entry of another
 *      shape evaluates to 0.
 *
 * Every refusal has a control next to it: the same circuit with a valid
 * operand, or the same evaluation with a valid witness, is accepted.
 */

#include "circuit.h"
#include "circuit_highdeg.h"
#include "field16.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "keccak_circuit.h"
#include "keccak_wiring.h"
#include "proof.h"
#include "qs_degree.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int test_count = 0;
static int pass_count = 0;

static const uint8_t FS_SEED[16] = "operand-bits";
static const uint8_t SEED[32] = "test_operand_bits: seed / rho.";

static void
check(const char *group, const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: %s: %s\n", group, name);
}

/* The ways an operand wire is made.  The first OP_N_BITS are bits by
 * construction; the others are not. */
enum operand_kind {
    OP_PRODUCT,    /* witness w with w * w = w */
    OP_CONST0,     /* constant 0 */
    OP_CONST1,     /* constant 1 */
    OP_BIT_MAP,    /* linear map, row 0 only: one bit of a witness byte */
    OP_XOR,        /* XOR of two bits */
    OP_MUL,        /* product of two bits */
    OP_SQUARE,     /* square of a bit */
    OP_XOR_CONST1, /* a bit XOR the constant 1 */
    OP_INST_PROD,  /* instance wire with w * w = w */
    OP_N_BITS,
    OP_RAW = OP_N_BITS, /* witness, no constraint */
    OP_INSTANCE,        /* instance, no constraint */
    OP_CONST2,          /* constant 2 */
    OP_ROW1_MAP,        /* linear map with row 1 set */
    OP_XOR_RAW,         /* XOR of a bit and a raw witness */
    OP_MUL_RAW,         /* product of a bit and a raw witness */
    OP_SQUARE_RAW,      /* square of a raw witness */
    OP_XOR_CONST2,      /* a bit XOR the constant 2 */
    OP_PRODUCT_OTHER,   /* witness w with w * w = x, x another wire */
    OP_N
};

static const char *const operand_name[OP_N] = {
    "witness with w * w = w",
    "constant 0",
    "constant 1",
    "linear map, row 0 only",
    "XOR of two bits",
    "product of two bits",
    "square of a bit",
    "bit XOR constant 1",
    "instance with w * w = w",
    "witness without a constraint",
    "instance without a constraint",
    "constant 2",
    "linear map with row 1 set",
    "XOR of a bit and a raw witness",
    "product of a bit and a raw witness",
    "square of a raw witness",
    "bit XOR constant 2",
    "witness with w * w = x",
};

/* Syndrome entry of the tests: t = 1, 4 index bits, p = 7, n0 = 2. */
#define SYN_P 7u
#define SYN_IB 4u
static const uint8_t SYN_M[1] = {0x5a};

/* ================================================================
 * GF(2^8)
 * ================================================================ */

static voleith_gf8_wire_id
gf8_bit(voleith_gf8_circuit_t *c)
{
    voleith_gf8_wire_id w = voleith_gf8_add_witness(c);

    voleith_gf8_assert_product(c, w, w, w);
    return w;
}

static voleith_gf8_wire_id
gf8_operand(voleith_gf8_circuit_t *c, enum operand_kind kind)
{
    static const uint8_t row0[8] = {0x04, 0, 0, 0, 0, 0, 0, 0};
    static const uint8_t row1[8] = {0x04, 0x01, 0, 0, 0, 0, 0, 0};
    voleith_gf8_wire_id w, x;

    switch (kind) {
    case OP_PRODUCT:
        return gf8_bit(c);
    case OP_CONST0:
        return voleith_gf8_add_const(c, 0);
    case OP_CONST1:
        return voleith_gf8_add_const(c, 1);
    case OP_BIT_MAP:
        return voleith_gf8_add_linear_map(c, voleith_gf8_add_witness(c), row0);
    case OP_XOR:
        w = gf8_bit(c);
        return voleith_gf8_add_xor(c, w, gf8_bit(c));
    case OP_MUL:
        w = gf8_bit(c);
        return voleith_gf8_add_mul(c, w, gf8_bit(c));
    case OP_SQUARE:
        return voleith_gf8_add_square(c, gf8_bit(c));
    case OP_XOR_CONST1:
        return voleith_gf8_add_xor_const(c, gf8_bit(c), 1);
    case OP_INST_PROD:
        w = voleith_gf8_add_instance(c);
        voleith_gf8_assert_product(c, w, w, w);
        return w;
    case OP_RAW:
        return voleith_gf8_add_witness(c);
    case OP_INSTANCE:
        return voleith_gf8_add_instance(c);
    case OP_CONST2:
        return voleith_gf8_add_const(c, 2);
    case OP_ROW1_MAP:
        return voleith_gf8_add_linear_map(c, voleith_gf8_add_witness(c), row1);
    case OP_XOR_RAW:
        w = gf8_bit(c);
        return voleith_gf8_add_xor(c, w, voleith_gf8_add_witness(c));
    case OP_MUL_RAW:
        w = gf8_bit(c);
        return voleith_gf8_add_mul(c, w, voleith_gf8_add_witness(c));
    case OP_SQUARE_RAW:
        return voleith_gf8_add_square(c, voleith_gf8_add_witness(c));
    case OP_XOR_CONST2:
        return voleith_gf8_add_xor_const(c, gf8_bit(c), 2);
    case OP_PRODUCT_OTHER:
        w = voleith_gf8_add_witness(c);
        x = voleith_gf8_add_witness(c);
        voleith_gf8_assert_product(c, w, w, x);
        return w;
    default:
        return VOLEITH_GF8_WIRE_ID_INVALID;
    }
}

/* A less-than of width 2 whose first operand wire (pos 0), or last (pos 3),
 * is made the given way; the other three are witness bits. */
static voleith_gf8_circuit_t *
gf8_lt_with(enum operand_kind kind, unsigned int pos)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id w[4];

    if (c == NULL)
        return NULL;
    for (unsigned int i = 0; i < 4; i++)
        w[i] = i == pos ? gf8_operand(c, kind) : gf8_bit(c);
    voleith_gf8_assert_lt(c, w, w + 2, 2);
    return c;
}

/* The syndrome entry with one index wire made the given way. */
static voleith_gf8_circuit_t *
gf8_syn_with(enum operand_kind kind, unsigned int pos)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id idx[SYN_IB], s[SYN_P];

    if (c == NULL)
        return NULL;
    for (unsigned int i = 0; i < SYN_IB; i++)
        idx[i] = i == pos ? gf8_operand(c, kind) : gf8_bit(c);
    for (unsigned int j = 0; j < SYN_P; j++)
        s[j] = voleith_gf8_add_instance(c);
    voleith_gf8_assert_syndrome(c, idx, s, 1, SYN_IB, SYN_P, 2, SYN_M);
    return c;
}

static void
test_gf8_validator(void)
{
    char name[96];

    printf("=== GF(2^8) validator ===\n");
    for (int k = 0; k < OP_N; k++) {
        int want = k < OP_N_BITS;

        for (unsigned int pos = 0; pos < 4; pos += 3) {
            voleith_gf8_circuit_t *c = gf8_lt_with((enum operand_kind)k, pos);

            snprintf(name, sizeof(name), "less-than operand %u: %s %s", pos,
                     operand_name[k], want ? "accepted" : "refused");
            check("gf8", name,
                  c != NULL && voleith_gf8_circuit_ok(c) &&
                      (voleith_gf8_circuit_validate(c) == 0) == want);
            voleith_gf8_circuit_free(c);

            c = gf8_syn_with((enum operand_kind)k, pos);
            snprintf(name, sizeof(name), "syndrome index wire %u: %s %s", pos,
                     operand_name[k], want ? "accepted" : "refused");
            check("gf8", name,
                  c != NULL && voleith_gf8_circuit_ok(c) &&
                      (voleith_gf8_circuit_validate(c) == 0) == want);
            voleith_gf8_circuit_free(c);
        }
    }
}

/* A less-than of the given width over witness bits. */
static voleith_gf8_circuit_t *
gf8_lt_width(unsigned int width)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id w[2u * (VOLEITH_QS_D_MAX + 1u)];

    if (c == NULL || width > VOLEITH_QS_D_MAX + 1u) {
        voleith_gf8_circuit_free(c);
        return NULL;
    }
    for (unsigned int i = 0; i < 2u * width; i++)
        w[i] = gf8_bit(c);
    voleith_gf8_assert_lt(c, w, w + width, width);
    return c;
}

static void
test_gf8_width_and_proof(void)
{
    const voleith_params_t *params = &voleith_params_em_128f_v3;
    /* a = 01, b = 10, most significant bit first. */
    static const uint8_t wit[4] = {0, 1, 1, 0};
    voleith_proof_t proof = {NULL, 0};
    voleith_gf8_circuit_t *c;
    int rc;

    printf("=== GF(2^8) width, and an accepted circuit proves ===\n");
    c = gf8_lt_width(VOLEITH_QS_D_MAX - 1u);
    check("gf8", "less-than of width D_MAX - 1 accepted",
          c != NULL && voleith_gf8_circuit_ok(c) &&
              voleith_gf8_circuit_validate(c) == 0);
    voleith_gf8_circuit_free(c);
    c = gf8_lt_width(VOLEITH_QS_D_MAX);
    check("gf8", "less-than of width D_MAX refused",
          c != NULL && voleith_gf8_circuit_validate(c) != 0);
    voleith_gf8_circuit_free(c);

    c = gf8_lt_with(OP_PRODUCT, 0);
    rc = c != NULL
             ? voleith_gf8_prove(&proof, params, c, wit, sizeof(wit), NULL, 0,
                                 FS_SEED, sizeof(FS_SEED), NULL, SEED)
             : -1;
    check("gf8", "less-than over bits: prove", rc == 0);
    check("gf8", "less-than over bits: verify",
          rc == 0 && voleith_gf8_verify(&proof, params, c, NULL, 0, FS_SEED,
                                        sizeof(FS_SEED), NULL) == 0);
    voleith_proof_free(&proof);
    voleith_gf8_circuit_free(c);

    c = gf8_lt_with(OP_RAW, 0);
    memset(&proof, 0, sizeof(proof));
    check("gf8", "less-than over a raw witness: prove refuses",
          c != NULL &&
              voleith_gf8_prove(&proof, params, c, wit, sizeof(wit), NULL, 0,
                                FS_SEED, sizeof(FS_SEED), NULL, SEED) != 0 &&
              proof.data == NULL);
    voleith_proof_free(&proof);
    voleith_gf8_circuit_free(c);
}

static void
gf8_set4(uint8_t w[4], uint8_t a1, uint8_t a0, uint8_t b1, uint8_t b0)
{
    w[0] = a1;
    w[1] = a0;
    w[2] = b1;
    w[3] = b0;
}

static void
test_gf8_evaluator(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id w[4], idx[SYN_IB], s[SYN_P];
    uint8_t wit[4], inst[SYN_P], wv[64];

    printf("=== GF(2^8) evaluator ===\n");
    if (c == NULL) {
        check("gf8", "circuit", 0);
        return;
    }
    /* No w * w = w here: the less-than entry is the only constraint. */
    for (unsigned int i = 0; i < 4; i++)
        w[i] = voleith_gf8_add_witness(c);
    voleith_gf8_assert_lt(c, w, w + 2, 2);
    check("gf8", "less-than circuit built",
          voleith_gf8_circuit_ok(c) &&
              voleith_gf8_circuit_wire_count(c) <= sizeof(wv));
    gf8_set4(wit, 0, 1, 1, 0);
    check("gf8", "less-than: 01 < 10 holds",
          voleith_gf8_circuit_eval(c, wit, NULL, wv) == 1);
    gf8_set4(wit, 1, 0, 0, 1);
    check("gf8", "less-than: 10 < 01 does not hold",
          voleith_gf8_circuit_eval(c, wit, NULL, wv) == 0);
    /* Bit 0 of every value is as in the holding case. */
    gf8_set4(wit, 2, 1, 1, 0);
    check("gf8", "less-than: an operand value 2 does not hold",
          voleith_gf8_circuit_eval(c, wit, NULL, wv) == 0);
    gf8_set4(wit, 0, 1, 3, 0);
    check("gf8", "less-than: an operand value 3 does not hold",
          voleith_gf8_circuit_eval(c, wit, NULL, wv) == 0);
    gf8_set4(wit, 0, 1, 1, 0xfe);
    check("gf8", "less-than: an operand value 0xfe does not hold",
          voleith_gf8_circuit_eval(c, wit, NULL, wv) == 0);
    voleith_gf8_circuit_free(c);

    c = voleith_gf8_circuit_new();
    if (c == NULL) {
        check("gf8", "circuit", 0);
        return;
    }
    for (unsigned int i = 0; i < SYN_IB; i++)
        idx[i] = voleith_gf8_add_witness(c);
    for (unsigned int j = 0; j < SYN_P; j++)
        s[j] = voleith_gf8_add_instance(c);
    voleith_gf8_assert_syndrome(c, idx, s, 1, SYN_IB, SYN_P, 2, SYN_M);
    check("gf8", "syndrome circuit built",
          voleith_gf8_circuit_ok(c) &&
              voleith_gf8_circuit_wire_count(c) <= sizeof(wv));
    memset(wit, 1, sizeof(wit));
    memset(inst, 0, sizeof(inst));
    check("gf8", "syndrome: index bits 1111, s = 0 holds",
          voleith_gf8_circuit_eval(c, wit, inst, wv) == 1);
    wit[2] = 3;
    check("gf8", "syndrome: an index wire value 3 does not hold",
          voleith_gf8_circuit_eval(c, wit, inst, wv) == 0);
    wit[2] = 1;
    wit[0] = 0x81;
    check("gf8", "syndrome: an index wire value 0x81 does not hold",
          voleith_gf8_circuit_eval(c, wit, inst, wv) == 0);
    voleith_gf8_circuit_free(c);
}

/* ================================================================
 * GF(2^16)
 * ================================================================ */

static voleith_gf16_wire_id
gf16_bit(voleith_gf16_circuit_t *c)
{
    voleith_gf16_wire_id w = voleith_gf16_add_witness(c);

    voleith_gf16_assert_product(c, w, w, w);
    return w;
}

static voleith_gf16_wire_id
gf16_operand(voleith_gf16_circuit_t *c, enum operand_kind kind)
{
    static const uint16_t row0[16] = {0x0400};
    static const uint16_t row9[16] = {0x0400, 0, 0, 0, 0, 0, 0, 0, 0, 0x0001};
    voleith_gf16_wire_id w, x;

    switch (kind) {
    case OP_PRODUCT:
        return gf16_bit(c);
    case OP_CONST0:
        return voleith_gf16_add_const(c, 0);
    case OP_CONST1:
        return voleith_gf16_add_const(c, 1);
    case OP_BIT_MAP:
        return voleith_gf16_add_linear_map(c, voleith_gf16_add_witness(c),
                                           row0);
    case OP_XOR:
        w = gf16_bit(c);
        return voleith_gf16_add_xor(c, w, gf16_bit(c));
    case OP_MUL:
        w = gf16_bit(c);
        return voleith_gf16_add_mul(c, w, gf16_bit(c));
    case OP_SQUARE:
        return voleith_gf16_add_square(c, gf16_bit(c));
    case OP_XOR_CONST1:
        return voleith_gf16_add_xor_const(c, gf16_bit(c), 1);
    case OP_INST_PROD:
        w = voleith_gf16_add_instance(c);
        voleith_gf16_assert_product(c, w, w, w);
        return w;
    case OP_RAW:
        return voleith_gf16_add_witness(c);
    case OP_INSTANCE:
        return voleith_gf16_add_instance(c);
    case OP_CONST2:
        return voleith_gf16_add_const(c, 2);
    case OP_ROW1_MAP: /* here a row above the eighth, which GF(2^8) lacks */
        return voleith_gf16_add_linear_map(c, voleith_gf16_add_witness(c),
                                           row9);
    case OP_XOR_RAW:
        w = gf16_bit(c);
        return voleith_gf16_add_xor(c, w, voleith_gf16_add_witness(c));
    case OP_MUL_RAW:
        w = gf16_bit(c);
        return voleith_gf16_add_mul(c, w, voleith_gf16_add_witness(c));
    case OP_SQUARE_RAW:
        return voleith_gf16_add_square(c, voleith_gf16_add_witness(c));
    case OP_XOR_CONST2:
        return voleith_gf16_add_xor_const(c, gf16_bit(c), 2);
    case OP_PRODUCT_OTHER:
        w = voleith_gf16_add_witness(c);
        x = voleith_gf16_add_witness(c);
        voleith_gf16_assert_product(c, w, w, x);
        return w;
    default:
        return VOLEITH_GF16_WIRE_ID_INVALID;
    }
}

static voleith_gf16_circuit_t *
gf16_lt_with(enum operand_kind kind, unsigned int pos)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id w[4];

    if (c == NULL)
        return NULL;
    for (unsigned int i = 0; i < 4; i++)
        w[i] = i == pos ? gf16_operand(c, kind) : gf16_bit(c);
    voleith_gf16_assert_lt(c, w, w + 2, 2);
    return c;
}

static voleith_gf16_circuit_t *
gf16_syn_with(enum operand_kind kind, unsigned int pos)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id idx[SYN_IB], s[SYN_P];

    if (c == NULL)
        return NULL;
    for (unsigned int i = 0; i < SYN_IB; i++)
        idx[i] = i == pos ? gf16_operand(c, kind) : gf16_bit(c);
    for (unsigned int j = 0; j < SYN_P; j++)
        s[j] = voleith_gf16_add_instance(c);
    voleith_gf16_assert_syndrome(c, idx, s, 1, SYN_IB, SYN_P, 2, SYN_M);
    return c;
}

static void
test_gf16_validator(void)
{
    char name[96];

    printf("=== GF(2^16) validator ===\n");
    for (int k = 0; k < OP_N; k++) {
        int want = k < OP_N_BITS;

        for (unsigned int pos = 0; pos < 4; pos += 3) {
            voleith_gf16_circuit_t *c = gf16_lt_with((enum operand_kind)k, pos);

            snprintf(name, sizeof(name), "less-than operand %u: %s %s", pos,
                     operand_name[k], want ? "accepted" : "refused");
            check("gf16", name,
                  c != NULL && voleith_gf16_circuit_ok(c) &&
                      (voleith_gf16_circuit_validate(c) == 0) == want);
            voleith_gf16_circuit_free(c);

            c = gf16_syn_with((enum operand_kind)k, pos);
            snprintf(name, sizeof(name), "syndrome index wire %u: %s %s", pos,
                     operand_name[k], want ? "accepted" : "refused");
            check("gf16", name,
                  c != NULL && voleith_gf16_circuit_ok(c) &&
                      (voleith_gf16_circuit_validate(c) == 0) == want);
            voleith_gf16_circuit_free(c);
        }
    }
}

static voleith_gf16_circuit_t *
gf16_lt_width(unsigned int width)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id w[2u * (VOLEITH_QS_D_MAX + 1u)];

    if (c == NULL || width > VOLEITH_QS_D_MAX + 1u) {
        voleith_gf16_circuit_free(c);
        return NULL;
    }
    for (unsigned int i = 0; i < 2u * width; i++)
        w[i] = gf16_bit(c);
    voleith_gf16_assert_lt(c, w, w + width, width);
    return c;
}

static void
test_gf16_width_and_proof(void)
{
    const voleith_params_t *params = &voleith_params_em_128f_v3;
    static const voleith_gf16_t wit[4] = {0, 1, 1, 0};
    voleith_proof_t proof = {NULL, 0};
    voleith_gf16_circuit_t *c;
    int rc;

    printf("=== GF(2^16) width, and an accepted circuit proves ===\n");
    c = gf16_lt_width(VOLEITH_QS_D_MAX - 1u);
    check("gf16", "less-than of width D_MAX - 1 accepted",
          c != NULL && voleith_gf16_circuit_ok(c) &&
              voleith_gf16_circuit_validate(c) == 0);
    voleith_gf16_circuit_free(c);
    c = gf16_lt_width(VOLEITH_QS_D_MAX);
    check("gf16", "less-than of width D_MAX refused",
          c != NULL && voleith_gf16_circuit_validate(c) != 0);
    voleith_gf16_circuit_free(c);

    c = gf16_lt_with(OP_PRODUCT, 0);
    rc = c != NULL ? voleith_gf16_prove(&proof, params, c, wit, 4, NULL, 0,
                                        FS_SEED, sizeof(FS_SEED), NULL, SEED)
                   : -1;
    check("gf16", "less-than over bits: prove", rc == 0);
    check("gf16", "less-than over bits: verify",
          rc == 0 && voleith_gf16_verify(&proof, params, c, NULL, 0, FS_SEED,
                                         sizeof(FS_SEED), NULL) == 0);
    voleith_proof_free(&proof);
    voleith_gf16_circuit_free(c);

    c = gf16_lt_with(OP_RAW, 0);
    memset(&proof, 0, sizeof(proof));
    check("gf16", "less-than over a raw witness: prove refuses",
          c != NULL &&
              voleith_gf16_prove(&proof, params, c, wit, 4, NULL, 0, FS_SEED,
                                 sizeof(FS_SEED), NULL, SEED) != 0 &&
              proof.data == NULL);
    voleith_proof_free(&proof);
    voleith_gf16_circuit_free(c);
}

static void
gf16_set4(voleith_gf16_t w[4], voleith_gf16_t a1, voleith_gf16_t a0,
          voleith_gf16_t b1, voleith_gf16_t b0)
{
    w[0] = a1;
    w[1] = a0;
    w[2] = b1;
    w[3] = b0;
}

static void
test_gf16_evaluator(void)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id w[4], idx[SYN_IB], s[SYN_P];
    voleith_gf16_t wit[4], inst[SYN_P], wv[64];

    printf("=== GF(2^16) evaluator ===\n");
    if (c == NULL) {
        check("gf16", "circuit", 0);
        return;
    }
    for (unsigned int i = 0; i < 4; i++)
        w[i] = voleith_gf16_add_witness(c);
    voleith_gf16_assert_lt(c, w, w + 2, 2);
    check("gf16", "less-than circuit built",
          voleith_gf16_circuit_ok(c) &&
              voleith_gf16_circuit_wire_count(c) <= sizeof(wv) / sizeof(wv[0]));
    gf16_set4(wit, 0, 1, 1, 0);
    check("gf16", "less-than: 01 < 10 holds",
          voleith_gf16_circuit_eval(c, wit, NULL, wv) == 1);
    gf16_set4(wit, 1, 0, 0, 1);
    check("gf16", "less-than: 10 < 01 does not hold",
          voleith_gf16_circuit_eval(c, wit, NULL, wv) == 0);
    gf16_set4(wit, 2, 1, 1, 0);
    check("gf16", "less-than: an operand value 2 does not hold",
          voleith_gf16_circuit_eval(c, wit, NULL, wv) == 0);
    gf16_set4(wit, 0, 1, 0x0101, 0);
    check("gf16", "less-than: an operand value 0x0101 does not hold",
          voleith_gf16_circuit_eval(c, wit, NULL, wv) == 0);
    gf16_set4(wit, 0, 1, 1, 0x8000);
    check("gf16", "less-than: an operand value 0x8000 does not hold",
          voleith_gf16_circuit_eval(c, wit, NULL, wv) == 0);
    voleith_gf16_circuit_free(c);

    c = voleith_gf16_circuit_new();
    if (c == NULL) {
        check("gf16", "circuit", 0);
        return;
    }
    for (unsigned int i = 0; i < SYN_IB; i++)
        idx[i] = voleith_gf16_add_witness(c);
    for (unsigned int j = 0; j < SYN_P; j++)
        s[j] = voleith_gf16_add_instance(c);
    voleith_gf16_assert_syndrome(c, idx, s, 1, SYN_IB, SYN_P, 2, SYN_M);
    check("gf16", "syndrome circuit built",
          voleith_gf16_circuit_ok(c) &&
              voleith_gf16_circuit_wire_count(c) <= sizeof(wv) / sizeof(wv[0]));
    for (unsigned int i = 0; i < 4; i++)
        wit[i] = 1;
    memset(inst, 0, sizeof(inst));
    check("gf16", "syndrome: index bits 1111, s = 0 holds",
          voleith_gf16_circuit_eval(c, wit, inst, wv) == 1);
    wit[2] = 3;
    check("gf16", "syndrome: an index wire value 3 does not hold",
          voleith_gf16_circuit_eval(c, wit, inst, wv) == 0);
    wit[2] = 1;
    wit[0] = 0x8001;
    check("gf16", "syndrome: an index wire value 0x8001 does not hold",
          voleith_gf16_circuit_eval(c, wit, inst, wv) == 0);
    voleith_gf16_circuit_free(c);
}

/* ================================================================
 * GF(2): the two high-degree relations the evaluator skipped
 * ================================================================ */

static void
test_bit_monomial(void)
{
    const voleith_params_t *params = &voleith_params_em_128f_v3;
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_proof_t proof = {NULL, 0};
    voleith_wire_id ws[3];
    uint8_t wit[1], wv[8];

    printf("=== GF(2) evaluator: monomial ===\n");
    if (c == NULL) {
        check("bit", "circuit", 0);
        return;
    }
    for (unsigned int i = 0; i < 3; i++)
        ws[i] = voleith_circuit_add_witness(c);
    voleith_circuit_add_highdeg(c, VOLEITH_HIGHDEG_TEST_MONOMIAL, ws, 3u, 3u,
                                0u);
    check("bit", "monomial circuit built and valid",
          voleith_circuit_ok(c) && voleith_circuit_validate(c) == 0 &&
              voleith_circuit_wire_count(c) <= 8u * sizeof(wv));
    wit[0] = 0x03; /* 1 * 1 * 0 */
    check("bit", "monomial: a product of 0 holds",
          voleith_circuit_eval(c, wit, NULL, wv) == 1);
    wit[0] = 0x06;
    check("bit", "monomial: another product of 0 holds",
          voleith_circuit_eval(c, wit, NULL, wv) == 1);
    wit[0] = 0x07; /* 1 * 1 * 1 */
    check("bit", "monomial: a product of 1 does not hold",
          voleith_circuit_eval(c, wit, NULL, wv) == 0);
    /* The prover evaluates before it commits: no proof of that witness. */
    check("bit", "monomial: prove refuses the product of 1",
          voleith_prove(&proof, params, c, wit, 1, NULL, 0, FS_SEED,
                        sizeof(FS_SEED), NULL, SEED) != 0 &&
              proof.data == NULL);
    voleith_proof_free(&proof);
    memset(&proof, 0, sizeof(proof));
    wit[0] = 0x03;
    check("bit", "monomial: prove accepts the product of 0",
          voleith_prove(&proof, params, c, wit, 1, NULL, 0, FS_SEED,
                        sizeof(FS_SEED), NULL, SEED) == 0 &&
              voleith_verify(&proof, params, c, NULL, 0, FS_SEED,
                             sizeof(FS_SEED), NULL) == 0);
    voleith_proof_free(&proof);
    voleith_circuit_free(c);
}

static void
test_bit_roundmatch(void)
{
    /* Witness: the input state, then the four committed states. */
    static uint8_t
        wit[VOLEITH_KECCAK_STATE_BYTES + VOLEITH_KECCAK_PERM_WITNESS_BYTES];
    static voleith_wire_id in[VOLEITH_KECCAK_STATE_BITS];
    static voleith_wire_id out[VOLEITH_KECCAK_STATE_BITS];
    voleith_circuit_t *c = voleith_circuit_new();
    uint8_t *wv;
    char name[96];

    printf("=== GF(2) evaluator: Keccak round match ===\n");
    if (c == NULL) {
        check("bit", "circuit", 0);
        return;
    }
    for (unsigned int i = 0; i < VOLEITH_KECCAK_STATE_BITS; i++)
        in[i] = voleith_circuit_add_witness(c);
    voleith_keccak_f1600_perm_circuit(c, in, out);
    wv = calloc(voleith_circuit_wire_count(c) / 8u + 1u, 1);
    check("bit", "permutation circuit built and valid",
          wv != NULL && voleith_circuit_ok(c) &&
              voleith_circuit_validate(c) == 0 &&
              voleith_circuit_witness_byte_len(c) == sizeof(wit));
    if (wv == NULL || !voleith_circuit_ok(c)) {
        free(wv);
        voleith_circuit_free(c);
        return;
    }
    for (unsigned int i = 0; i < VOLEITH_KECCAK_STATE_BYTES; i++)
        wit[i] = (uint8_t)(i * 29u + 3u);
    voleith_keccak_f1600_perm_build_witness(wit,
                                            wit + VOLEITH_KECCAK_STATE_BYTES);
    check("bit", "round match: the states of the permutation hold",
          voleith_circuit_eval(c, wit, NULL, wv) == 1);
    /* One bit of the input, and one of each committed state: every one of
     * them is in a round-match entry, and in no other constraint. */
    for (unsigned int st = 0; st <= VOLEITH_KECCAK_PERM_COMMITTED_STATES;
         st++) {
        size_t byte = (size_t)st * VOLEITH_KECCAK_STATE_BYTES + 17u * st + 5u;

        wit[byte] ^= 0x10;
        snprintf(name, sizeof(name),
                 "round match: state %u with one bit changed does not hold",
                 6u * st);
        check("bit", name, voleith_circuit_eval(c, wit, NULL, wv) == 0);
        wit[byte] ^= 0x10;
    }
    check("bit", "round match: the unchanged states hold again",
          voleith_circuit_eval(c, wit, NULL, wv) == 1);
    free(wv);
    voleith_circuit_free(c);
}

/* ================================================================
 * More operand wires, entries of more than one index, and shapes
 * ================================================================ */

/* Ways to make a GF(2^8) operand wire that the table above does not have.
 * None is a bit by construction; the first two carry a bit for every
 * witness and are refused all the same. */
enum gf8_more_kind {
    M8_SCALE_INSTANCE, /* a bit scaled by an instance bit */
    M8_MUX_INSTANCE,   /* two bits selected by an instance bit */
    M8_NIBBLE,         /* a nibble of a witness byte */
    M8_NORM_EMBED,     /* the embedding of such a nibble */
    M8_PRODUCT3,       /* witness w with w * w * w = w */
    M8_PRODUCT_WXW,    /* witness w with w * x = w */
    M8_PRODUCT_XWW,    /* witness w with x * w = w */
    M8_PRODUCT_WXX,    /* witness w with w * x = x */
    M8_N
};

static const char *const gf8_more_name[M8_N] = {
    "bit scaled by an instance bit", "mux of bits by an instance bit",
    "nibble of a witness",           "norm embedding of a nibble",
    "witness with w * w * w = w",    "witness with w * x = w",
    "witness with x * w = w",        "witness with w * x = x",
};

static voleith_gf8_wire_id
gf8_operand_more(voleith_gf8_circuit_t *c, enum gf8_more_kind kind)
{
    voleith_gf8_wire_id w, x, sel;

    switch (kind) {
    case M8_SCALE_INSTANCE:
        w = gf8_bit(c);
        sel = voleith_gf8_add_instance(c);
        voleith_gf8_assert_product(c, sel, sel, sel);
        return voleith_gf8_add_scale_instance(c, w, sel);
    case M8_MUX_INSTANCE:
        w = gf8_bit(c);
        x = gf8_bit(c);
        sel = voleith_gf8_add_instance(c);
        voleith_gf8_assert_product(c, sel, sel, sel);
        return voleith_gf8_add_mux_instance(c, w, x, sel);
    case M8_NIBBLE:
        return voleith_gf8_add_nibble(c, voleith_gf8_add_witness(c), 0);
    case M8_NORM_EMBED:
        w = voleith_gf8_add_nibble(c, voleith_gf8_add_witness(c), 0);
        return voleith_gf8_add_norm_embed(c, w);
    case M8_PRODUCT3:
        w = voleith_gf8_add_witness(c);
        voleith_gf8_assert_product3(c, w, w, w, w);
        return w;
    case M8_PRODUCT_WXW:
        w = voleith_gf8_add_witness(c);
        x = voleith_gf8_add_witness(c);
        voleith_gf8_assert_product(c, w, x, w);
        return w;
    case M8_PRODUCT_XWW:
        w = voleith_gf8_add_witness(c);
        x = voleith_gf8_add_witness(c);
        voleith_gf8_assert_product(c, x, w, w);
        return w;
    case M8_PRODUCT_WXX:
        w = voleith_gf8_add_witness(c);
        x = voleith_gf8_add_witness(c);
        voleith_gf8_assert_product(c, w, x, x);
        return w;
    default:
        return VOLEITH_GF8_WIRE_ID_INVALID;
    }
}

/* A syndrome entry of t = 2 (eight index wires); raw_pos < 8 makes that one a
 * witness without a constraint. */
static voleith_gf8_circuit_t *
gf8_syn_t2(unsigned int raw_pos)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id idx[2u * SYN_IB], s[SYN_P];

    if (c == NULL)
        return NULL;
    for (unsigned int i = 0; i < 2u * SYN_IB; i++)
        idx[i] = i == raw_pos ? voleith_gf8_add_witness(c) : gf8_bit(c);
    for (unsigned int j = 0; j < SYN_P; j++)
        s[j] = voleith_gf8_add_instance(c);
    voleith_gf8_assert_syndrome(c, idx, s, 2, SYN_IB, SYN_P, 2, SYN_M);
    return c;
}

/* Two less-than entries of width 2; raw_pos < 8 makes that operand wire (0 to
 * 3 in the first entry, 4 to 7 in the second) a witness without a
 * constraint. */
static voleith_gf8_circuit_t *
gf8_lt_two(unsigned int raw_pos)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id w[8];

    if (c == NULL)
        return NULL;
    for (unsigned int i = 0; i < 8; i++)
        w[i] = i == raw_pos ? voleith_gf8_add_witness(c) : gf8_bit(c);
    voleith_gf8_assert_lt(c, w, w + 2, 2);
    voleith_gf8_assert_lt(c, w + 4, w + 6, 2);
    return c;
}

static int
gf8_valid(voleith_gf8_circuit_t *c, int want)
{
    int r = c != NULL && voleith_gf8_circuit_ok(c) &&
            (voleith_gf8_circuit_validate(c) == 0) == want;

    voleith_gf8_circuit_free(c);
    return r;
}

static void
test_gf8_validator_more(void)
{
    char name[96];

    printf("=== GF(2^8) validator: more operand wires and entries ===\n");
    for (int k = 0; k < M8_N; k++) {
        voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
        voleith_gf8_wire_id w[4], idx[SYN_IB], s[SYN_P];

        if (c != NULL) {
            w[0] = gf8_operand_more(c, (enum gf8_more_kind)k);
            for (unsigned int i = 1; i < 4; i++)
                w[i] = gf8_bit(c);
            voleith_gf8_assert_lt(c, w, w + 2, 2);
        }
        snprintf(name, sizeof(name), "less-than operand 0: %s refused",
                 gf8_more_name[k]);
        check("gf8", name, gf8_valid(c, 0));

        c = voleith_gf8_circuit_new();
        if (c != NULL) {
            idx[0] = gf8_operand_more(c, (enum gf8_more_kind)k);
            for (unsigned int i = 1; i < SYN_IB; i++)
                idx[i] = gf8_bit(c);
            for (unsigned int j = 0; j < SYN_P; j++)
                s[j] = voleith_gf8_add_instance(c);
            voleith_gf8_assert_syndrome(c, idx, s, 1, SYN_IB, SYN_P, 2, SYN_M);
        }
        snprintf(name, sizeof(name), "syndrome index wire 0: %s refused",
                 gf8_more_name[k]);
        check("gf8", name, gf8_valid(c, 0));
    }
    check("gf8", "syndrome of t = 2 over bits accepted",
          gf8_valid(gf8_syn_t2(8), 1));
    check("gf8", "syndrome of t = 2: a raw wire in the second index refused",
          gf8_valid(gf8_syn_t2(SYN_IB), 0));
    check("gf8", "syndrome of t = 2: a raw last index wire refused",
          gf8_valid(gf8_syn_t2(2u * SYN_IB - 1u), 0));
    check("gf8", "two less-than entries over bits accepted",
          gf8_valid(gf8_lt_two(8), 1));
    check("gf8", "two less-than entries: a raw operand in the second refused",
          gf8_valid(gf8_lt_two(7), 0));
}

/*
 * The syndrome entry with an index inside the code: index 0000 selects
 * column 0 of the first block, so the entry holds for s = SYN_M (wire j
 * carries bit j) and for no other s.  The control of test_gf8_evaluator has
 * index 1111, which is 15 >= n0 * p = 14 and selects no column.
 */
static void
test_gf8_syndrome_in_range(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id idx[SYN_IB], s[SYN_P];
    uint8_t wit[SYN_IB], inst[SYN_P], wv[64];

    printf("=== GF(2^8) evaluator: syndrome index in range ===\n");
    if (c == NULL) {
        check("gf8", "circuit", 0);
        return;
    }
    for (unsigned int i = 0; i < SYN_IB; i++)
        idx[i] = voleith_gf8_add_witness(c);
    for (unsigned int j = 0; j < SYN_P; j++)
        s[j] = voleith_gf8_add_instance(c);
    voleith_gf8_assert_syndrome(c, idx, s, 1, SYN_IB, SYN_P, 2, SYN_M);
    memset(wit, 0, sizeof(wit));
    for (unsigned int j = 0; j < SYN_P; j++)
        inst[j] = (uint8_t)((SYN_M[0] >> j) & 1u);
    check("gf8", "syndrome: index bits 0000, s = column 0 holds",
          voleith_gf8_circuit_ok(c) &&
              voleith_gf8_circuit_wire_count(c) <= sizeof(wv) &&
              voleith_gf8_circuit_eval(c, wit, inst, wv) == 1);
    wit[1] = 2; /* bit 0 as in the holding case */
    check("gf8", "syndrome: index in range, a wire value 2 does not hold",
          voleith_gf8_circuit_eval(c, wit, inst, wv) == 0);
    wit[1] = 0;
    inst[1] ^= 1u;
    check("gf8", "syndrome: index in range, another s does not hold",
          voleith_gf8_circuit_eval(c, wit, inst, wv) == 0);
    inst[1] ^= 1u;
    wit[SYN_IB - 1u] = 1;
    check("gf8", "syndrome: another index in range does not hold for that s",
          voleith_gf8_circuit_eval(c, wit, inst, wv) == 0);
    voleith_gf8_circuit_free(c);
}

/* The GF(2^16) twins: the product constraint in other positions, t = 2, two
 * entries.  (GF(2^16) has no instance-scaled, nibble or three-factor wire.) */
static voleith_gf16_circuit_t *
gf16_product_pos(unsigned int form, int syndrome)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id w[SYN_IB], s[SYN_P], x;

    if (c == NULL)
        return NULL;
    w[0] = voleith_gf16_add_witness(c);
    x = voleith_gf16_add_witness(c);
    if (form == 0)
        voleith_gf16_assert_product(c, w[0], x, w[0]);
    else if (form == 1)
        voleith_gf16_assert_product(c, x, w[0], w[0]);
    else
        voleith_gf16_assert_product(c, w[0], x, x);
    for (unsigned int i = 1; i < SYN_IB; i++)
        w[i] = gf16_bit(c);
    if (syndrome) {
        for (unsigned int j = 0; j < SYN_P; j++)
            s[j] = voleith_gf16_add_instance(c);
        voleith_gf16_assert_syndrome(c, w, s, 1, SYN_IB, SYN_P, 2, SYN_M);
    } else {
        voleith_gf16_assert_lt(c, w, w + 2, 2);
    }
    return c;
}

static voleith_gf16_circuit_t *
gf16_syn_t2(unsigned int raw_pos)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id idx[2u * SYN_IB], s[SYN_P];

    if (c == NULL)
        return NULL;
    for (unsigned int i = 0; i < 2u * SYN_IB; i++)
        idx[i] = i == raw_pos ? voleith_gf16_add_witness(c) : gf16_bit(c);
    for (unsigned int j = 0; j < SYN_P; j++)
        s[j] = voleith_gf16_add_instance(c);
    voleith_gf16_assert_syndrome(c, idx, s, 2, SYN_IB, SYN_P, 2, SYN_M);
    return c;
}

static voleith_gf16_circuit_t *
gf16_lt_two(unsigned int raw_pos)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id w[8];

    if (c == NULL)
        return NULL;
    for (unsigned int i = 0; i < 8; i++)
        w[i] = i == raw_pos ? voleith_gf16_add_witness(c) : gf16_bit(c);
    voleith_gf16_assert_lt(c, w, w + 2, 2);
    voleith_gf16_assert_lt(c, w + 4, w + 6, 2);
    return c;
}

static int
gf16_valid(voleith_gf16_circuit_t *c, int want)
{
    int r = c != NULL && voleith_gf16_circuit_ok(c) &&
            (voleith_gf16_circuit_validate(c) == 0) == want;

    voleith_gf16_circuit_free(c);
    return r;
}

static void
test_gf16_validator_more(void)
{
    static const char *const form_name[3] = {"w * x = w", "x * w = w",
                                             "w * x = x"};
    char name[96];

    printf("=== GF(2^16) validator: more operand wires and entries ===\n");
    for (unsigned int f = 0; f < 3; f++) {
        snprintf(name, sizeof(name),
                 "less-than operand 0: witness with %s refused", form_name[f]);
        check("gf16", name, gf16_valid(gf16_product_pos(f, 0), 0));
        snprintf(name, sizeof(name),
                 "syndrome index wire 0: witness with %s refused",
                 form_name[f]);
        check("gf16", name, gf16_valid(gf16_product_pos(f, 1), 0));
    }
    check("gf16", "syndrome of t = 2 over bits accepted",
          gf16_valid(gf16_syn_t2(8), 1));
    check("gf16", "syndrome of t = 2: a raw wire in the second index refused",
          gf16_valid(gf16_syn_t2(SYN_IB), 0));
    check("gf16", "syndrome of t = 2: a raw last index wire refused",
          gf16_valid(gf16_syn_t2(2u * SYN_IB - 1u), 0));
    check("gf16", "two less-than entries over bits accepted",
          gf16_valid(gf16_lt_two(8), 1));
    check("gf16", "two less-than entries: a raw operand in the second refused",
          gf16_valid(gf16_lt_two(7), 0));
}

/*
 * The GF(2^16) twin of test_gf8_syndrome_in_range.
 */
static void
test_gf16_syndrome_in_range(void)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id idx[SYN_IB], s[SYN_P];
    voleith_gf16_t wit[SYN_IB], inst[SYN_P], wv[64];

    printf("=== GF(2^16) evaluator: syndrome index in range ===\n");
    if (c == NULL) {
        check("gf16", "circuit", 0);
        return;
    }
    for (unsigned int i = 0; i < SYN_IB; i++)
        idx[i] = voleith_gf16_add_witness(c);
    for (unsigned int j = 0; j < SYN_P; j++)
        s[j] = voleith_gf16_add_instance(c);
    voleith_gf16_assert_syndrome(c, idx, s, 1, SYN_IB, SYN_P, 2, SYN_M);
    memset(wit, 0, sizeof(wit));
    for (unsigned int j = 0; j < SYN_P; j++)
        inst[j] = (voleith_gf16_t)((SYN_M[0] >> j) & 1u);
    check("gf16", "syndrome: index bits 0000, s = column 0 holds",
          voleith_gf16_circuit_ok(c) &&
              voleith_gf16_circuit_wire_count(c) <=
                  sizeof(wv) / sizeof(wv[0]) &&
              voleith_gf16_circuit_eval(c, wit, inst, wv) == 1);
    wit[1] = 2; /* bit 0 as in the holding case */
    check("gf16", "syndrome: index in range, a wire value 2 does not hold",
          voleith_gf16_circuit_eval(c, wit, inst, wv) == 0);
    wit[1] = 0;
    inst[1] ^= 1u;
    check("gf16", "syndrome: index in range, another s does not hold",
          voleith_gf16_circuit_eval(c, wit, inst, wv) == 0);
    inst[1] ^= 1u;
    wit[SYN_IB - 1u] = 1;
    check("gf16", "syndrome: another index in range does not hold for that s",
          voleith_gf16_circuit_eval(c, wit, inst, wv) == 0);
    voleith_gf16_circuit_free(c);
}

/*
 * GF(2): a high-degree entry in a shape the validator refuses evaluates to
 * 0, whatever the wire values are.  Each entry below would hold as a relation
 * on its wires (a product of 0, a < b); it is the shape that is refused.
 */
static int
bit_shape_eval(uint32_t relation, uint32_t n_wires, uint32_t degree,
               uint8_t wit, int *valid)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id ws[4];
    uint8_t w[1], wv[8];
    int rc;

    if (c == NULL)
        return -2;
    for (unsigned int i = 0; i < 4; i++)
        ws[i] = voleith_circuit_add_witness(c);
    voleith_circuit_add_highdeg(c, relation, ws, n_wires, degree, 0u);
    w[0] = wit;
    *valid = voleith_circuit_ok(c) && voleith_circuit_validate(c) == 0;
    rc = voleith_circuit_eval(c, w, NULL, wv);
    voleith_circuit_free(c);
    return rc;
}

/* As bit_shape_eval, for up to 72 witness wires and a witness of that many
 * bits. */
static int
bit_shape_eval_n(uint32_t relation, uint32_t n_wires, uint32_t degree,
                 const uint8_t *wit, int *valid)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id ws[72];
    uint8_t wv[32];
    int rc;

    if (c == NULL || n_wires > 72u) {
        voleith_circuit_free(c);
        return -2;
    }
    for (unsigned int i = 0; i < n_wires; i++)
        ws[i] = voleith_circuit_add_witness(c);
    voleith_circuit_add_highdeg(c, relation, ws, n_wires, degree, 0u);
    *valid = voleith_circuit_ok(c) && voleith_circuit_validate(c) == 0;
    rc = voleith_circuit_eval(c, wit, NULL, wv);
    voleith_circuit_free(c);
    return rc;
}

/* One round-match entry of the given degree over two witness states, the
 * first segment (aux 0): wit holds the two states. */
static int
bit_roundmatch_eval(uint32_t degree, const uint8_t *wit, int *valid)
{
    static voleith_wire_id ws[2u * VOLEITH_KECCAK_STATE_BITS];
    voleith_circuit_t *c = voleith_circuit_new();
    uint8_t *wv;
    int rc;

    if (c == NULL)
        return -2;
    for (unsigned int i = 0; i < 2u * VOLEITH_KECCAK_STATE_BITS; i++)
        ws[i] = voleith_circuit_add_witness(c);
    voleith_circuit_add_highdeg(c, VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH, ws,
                                2u * VOLEITH_KECCAK_STATE_BITS, degree, 0u);
    wv = calloc(voleith_circuit_wire_count(c) / 8u + 1u, 1);
    *valid = voleith_circuit_ok(c) && voleith_circuit_validate(c) == 0;
    rc = wv != NULL ? voleith_circuit_eval(c, wit, NULL, wv) : -2;
    free(wv);
    voleith_circuit_free(c);
    return rc;
}

/*
 * The other clauses of the evaluator's shape test: a degree above
 * VOLEITH_QS_D_MAX with the right wire count, and a round match of a degree
 * other than 16.  Each relation holds on its wires; the shape is refused.
 */
static void
test_bit_highdeg_bounds(void)
{
    /* The input state and the state after six rounds are the first two
     * states of a permutation witness. */
    static uint8_t
        wit[VOLEITH_KECCAK_STATE_BYTES + VOLEITH_KECCAK_PERM_WITNESS_BYTES];
    uint8_t zero[16] = {0}, lt_a[16] = {0}, lt_b[16] = {0};
    int valid, rc;

    printf("=== GF(2) evaluator: degree bounds of the shapes ===\n");
    rc = bit_shape_eval_n(VOLEITH_HIGHDEG_TEST_MONOMIAL, VOLEITH_QS_D_MAX,
                          VOLEITH_QS_D_MAX, zero, &valid);
    check("bit", "control: monomial of D_MAX wires, degree D_MAX, holds",
          valid && rc == 1);
    rc = bit_shape_eval_n(VOLEITH_HIGHDEG_TEST_MONOMIAL, VOLEITH_QS_D_MAX + 1u,
                          VOLEITH_QS_D_MAX + 1u, zero, &valid);
    check("bit",
          "monomial of D_MAX + 1 wires, degree D_MAX + 1, evaluates to 0",
          !valid && rc == 0);
    /* a = 0 and b = 10..0: the first bit of b is the wire after a. */
    lt_a[(VOLEITH_QS_D_MAX - 1u) / 8u] =
        (uint8_t)(1u << ((VOLEITH_QS_D_MAX - 1u) % 8u));
    rc = bit_shape_eval_n(VOLEITH_HIGHDEG_LT, 2u * (VOLEITH_QS_D_MAX - 1u),
                          VOLEITH_QS_D_MAX, lt_a, &valid);
    check("bit", "control: less-than of width D_MAX - 1, degree D_MAX, holds",
          valid && rc == 1);
    lt_b[VOLEITH_QS_D_MAX / 8u] = (uint8_t)(1u << (VOLEITH_QS_D_MAX % 8u));
    rc = bit_shape_eval_n(VOLEITH_HIGHDEG_LT, 2u * VOLEITH_QS_D_MAX,
                          VOLEITH_QS_D_MAX + 1u, lt_b, &valid);
    check("bit", "less-than of width D_MAX, degree D_MAX + 1, evaluates to 0",
          !valid && rc == 0);

    for (unsigned int i = 0; i < VOLEITH_KECCAK_STATE_BYTES; i++)
        wit[i] = (uint8_t)(i * 29u + 3u);
    voleith_keccak_f1600_perm_build_witness(wit,
                                            wit + VOLEITH_KECCAK_STATE_BYTES);
    rc = bit_roundmatch_eval(VOLEITH_KECCAK_D16_DEGREE, wit, &valid);
    check("bit",
          "control: round match of the first six rounds, degree 16, "
          "holds",
          valid && rc == 1);
    rc = bit_roundmatch_eval(VOLEITH_KECCAK_D16_DEGREE + 1u, wit, &valid);
    check("bit", "round match with degree 17 evaluates to 0",
          !valid && rc == 0);
    rc = bit_roundmatch_eval(VOLEITH_KECCAK_D16_DEGREE - 1u, wit, &valid);
    check("bit", "round match with degree 15 evaluates to 0",
          !valid && rc == 0);
}

static void
test_bit_highdeg_shapes(void)
{
    int valid, rc;

    printf("=== GF(2) evaluator: shapes the validator refuses ===\n");
    /* Witness bits, wire 0 first: 0x04 is 0, 0, 1, 0; as less-than operands
     * of width 2 that is a = 00 < b = 10. */
    rc = bit_shape_eval(VOLEITH_HIGHDEG_TEST_MONOMIAL, 3u, 3u, 0x04, &valid);
    check("bit", "control: monomial of 3 wires, degree 3, product 0 holds",
          valid && rc == 1);
    rc = bit_shape_eval(VOLEITH_HIGHDEG_LT, 4u, 3u, 0x04, &valid);
    check("bit", "control: less-than of 4 wires, degree 3, 00 < 10 holds",
          valid && rc == 1);
    rc = bit_shape_eval(VOLEITH_HIGHDEG_TEST_MONOMIAL, 3u, 5u, 0x04, &valid);
    check("bit", "monomial of 3 wires with degree 5 evaluates to 0",
          !valid && rc == 0);
    rc = bit_shape_eval(VOLEITH_HIGHDEG_TEST_MONOMIAL, 3u, 2u, 0x04, &valid);
    check("bit", "monomial of 3 wires with degree 2 evaluates to 0",
          !valid && rc == 0);
    /* One operand bit each: wire 0 = 0 < wire 1 = 1. */
    rc = bit_shape_eval(VOLEITH_HIGHDEG_LT, 3u, 2u, 0x02, &valid);
    check("bit", "less-than of 3 wires evaluates to 0", !valid && rc == 0);
    rc = bit_shape_eval(VOLEITH_HIGHDEG_LT, 4u, 7u, 0x04, &valid);
    check("bit", "less-than of 4 wires with degree 7 evaluates to 0",
          !valid && rc == 0);
    rc = bit_shape_eval(VOLEITH_HIGHDEG_LT, 4u, 2u, 0x04, &valid);
    check("bit", "less-than of 4 wires with degree 2 evaluates to 0",
          !valid && rc == 0);
}

int
main(void)
{
    printf("=== operand bits and evaluated relations ===\n");
    test_gf8_validator();
    test_gf8_width_and_proof();
    test_gf8_evaluator();
    test_gf16_validator();
    test_gf16_width_and_proof();
    test_gf16_evaluator();
    test_bit_monomial();
    test_bit_roundmatch();
    test_gf8_validator_more();
    test_gf8_syndrome_in_range();
    test_gf16_validator_more();
    test_gf16_syndrome_in_range();
    test_bit_highdeg_shapes();
    test_bit_highdeg_bounds();
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
