/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_gf8_circuit_fingerprint.c - Tests for voleith_gf8_circuit_fingerprint().
 *
 * Mirrors test_circuit_fingerprint.c for the GF(2^8) element-level circuit
 * type.
 *
 * Tests:
 *   1: Determinism - same builder sequence twice produces the same 16 bytes.
 *   2: Reordering constraints changes the fingerprint.
 *   3: Reordering wires changes the fingerprint.
 *   4: Swapping XOR operands changes the fingerprint.
 *   5: Changing a const wire's value changes the fingerprint.
 *   6: Constraint-kind change (assert_zero vs assert_equal vs assert_product).
 *   7: Linear-map matrix bytes are bound.
 *   8: NULL args rejected.
 *   9: PRODUCT3 kind distinctness and fourth-operand binding.
 *  10: Golden fingerprint of the reference circuit (pins the layout).
 *  11: A declared opening degree is bound.
 *  12: Less-than table is bound.
 *  13: Degree-7 S-box table is bound.
 *  14: AES degree-7 round-pair table is bound.
 *  15: Grostl degree-7 round-pair table is bound.
 *  16: Syndrome table is bound, the public matrix included.
 *  17: AES norm and Grostl norm round-pair tables are bound.
 *  18: The same wires in two different tables give different fingerprints.
 *
 * Tests 11 - 18 build circuits whose wire table and constraint list are equal
 * and which differ only in the named table (SEC-14).  The fingerprint reads
 * the tables as stored, so the wires need not carry a satisfying assignment.
 */

#include "gf8_circuit.h"
#include "gf8_circuit_fingerprint.h"

#include <stdint.h>
#include <stdio.h>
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

/*
 * Reference circuit: covers every wire kind that has interesting state
 * in the canonical encoding (witness, instance, const, xor, xor_const,
 * linear_map, square, mul) plus all three constraint kinds.
 */
static voleith_gf8_circuit_t *
build_reference(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    if (c == NULL)
        return NULL;

    voleith_gf8_wire_id w0 = voleith_gf8_add_witness(c);
    voleith_gf8_wire_id w1 = voleith_gf8_add_witness(c);
    voleith_gf8_wire_id inst = voleith_gf8_add_instance(c);
    voleith_gf8_wire_id k = voleith_gf8_add_const(c, 0x53);
    voleith_gf8_wire_id x = voleith_gf8_add_xor(c, w0, w1);
    voleith_gf8_wire_id xc = voleith_gf8_add_xor_const(c, x, 0xa5);
    uint8_t M[8] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80};
    voleith_gf8_wire_id lm = voleith_gf8_add_linear_map(c, w0, M);
    voleith_gf8_wire_id sq = voleith_gf8_add_square(c, w1);
    voleith_gf8_wire_id m = voleith_gf8_add_mul(c, sq, lm);

    voleith_gf8_assert_zero(c, xc);
    voleith_gf8_assert_equal(c, m, inst);
    voleith_gf8_assert_product(c, w0, w1, k);

    return c;
}

/* ================================================================
 * Test 1: Determinism.
 * ================================================================ */
static void
test_determinism(void)
{
    voleith_gf8_circuit_t *c1 = build_reference();
    voleith_gf8_circuit_t *c2 = build_reference();
    uint8_t fp1[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp2[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp3[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];

    check("determinism: build_reference returns non-NULL",
          c1 != NULL && c2 != NULL);
    if (c1 == NULL || c2 == NULL) {
        voleith_gf8_circuit_free(c1);
        voleith_gf8_circuit_free(c2);
        return;
    }

    check("determinism: fingerprint of c1 succeeds",
          voleith_gf8_circuit_fingerprint(c1, fp1) == 0);
    check("determinism: fingerprint of c2 succeeds",
          voleith_gf8_circuit_fingerprint(c2, fp2) == 0);
    check("determinism: re-fingerprint of c1 succeeds",
          voleith_gf8_circuit_fingerprint(c1, fp3) == 0);

    check("determinism: identical builds produce identical fingerprints",
          memcmp(fp1, fp2, sizeof(fp1)) == 0);
    check("determinism: repeated calls are idempotent",
          memcmp(fp1, fp3, sizeof(fp1)) == 0);

    voleith_gf8_circuit_free(c1);
    voleith_gf8_circuit_free(c2);
}

/* ================================================================
 * Test 2: Reordering constraints changes the fingerprint.
 * ================================================================ */
static void
test_constraint_reorder(void)
{
    voleith_gf8_circuit_t *c1 = voleith_gf8_circuit_new();
    voleith_gf8_circuit_t *c2 = voleith_gf8_circuit_new();
    uint8_t fp1[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp2[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];

    voleith_gf8_wire_id w0 = voleith_gf8_add_witness(c1);
    voleith_gf8_wire_id w1 = voleith_gf8_add_witness(c1);
    voleith_gf8_assert_zero(c1, w0);
    voleith_gf8_assert_zero(c1, w1);

    w0 = voleith_gf8_add_witness(c2);
    w1 = voleith_gf8_add_witness(c2);
    voleith_gf8_assert_zero(c2, w1); /* reversed order */
    voleith_gf8_assert_zero(c2, w0);

    (void)voleith_gf8_circuit_fingerprint(c1, fp1);
    (void)voleith_gf8_circuit_fingerprint(c2, fp2);
    check("reorder constraints: fingerprint differs",
          memcmp(fp1, fp2, sizeof(fp1)) != 0);

    voleith_gf8_circuit_free(c1);
    voleith_gf8_circuit_free(c2);
}

/* ================================================================
 * Test 3: Reordering wires changes the fingerprint.
 * ================================================================ */
static void
test_wire_reorder(void)
{
    voleith_gf8_circuit_t *c1 = voleith_gf8_circuit_new();
    voleith_gf8_circuit_t *c2 = voleith_gf8_circuit_new();
    uint8_t fp1[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp2[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];

    voleith_gf8_wire_id w0 = voleith_gf8_add_witness(c1);
    voleith_gf8_wire_id w1 = voleith_gf8_add_witness(c1);
    (void)voleith_gf8_add_instance(c1);
    voleith_gf8_assert_zero(c1, w0);
    voleith_gf8_assert_zero(c1, w1);

    (void)voleith_gf8_add_instance(c2); /* instance first */
    w0 = voleith_gf8_add_witness(c2);
    w1 = voleith_gf8_add_witness(c2);
    voleith_gf8_assert_zero(c2, w0);
    voleith_gf8_assert_zero(c2, w1);

    (void)voleith_gf8_circuit_fingerprint(c1, fp1);
    (void)voleith_gf8_circuit_fingerprint(c2, fp2);
    check("reorder wires: fingerprint differs",
          memcmp(fp1, fp2, sizeof(fp1)) != 0);

    voleith_gf8_circuit_free(c1);
    voleith_gf8_circuit_free(c2);
}

/* ================================================================
 * Test 4: Swapping XOR operands changes the fingerprint.
 * ================================================================ */
static void
test_operand_swap(void)
{
    voleith_gf8_circuit_t *c1 = voleith_gf8_circuit_new();
    voleith_gf8_circuit_t *c2 = voleith_gf8_circuit_new();
    uint8_t fp1[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp2[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];

    voleith_gf8_wire_id w0 = voleith_gf8_add_witness(c1);
    voleith_gf8_wire_id w1 = voleith_gf8_add_witness(c1);
    (void)voleith_gf8_add_xor(c1, w0, w1);

    w0 = voleith_gf8_add_witness(c2);
    w1 = voleith_gf8_add_witness(c2);
    (void)voleith_gf8_add_xor(c2, w1, w0); /* swapped */

    (void)voleith_gf8_circuit_fingerprint(c1, fp1);
    (void)voleith_gf8_circuit_fingerprint(c2, fp2);
    check("swap XOR operands: fingerprint differs",
          memcmp(fp1, fp2, sizeof(fp1)) != 0);

    voleith_gf8_circuit_free(c1);
    voleith_gf8_circuit_free(c2);
}

/* ================================================================
 * Test 5: Changing a const wire's value changes the fingerprint.
 * ================================================================ */
static void
test_const_val_change(void)
{
    voleith_gf8_circuit_t *c1 = voleith_gf8_circuit_new();
    voleith_gf8_circuit_t *c2 = voleith_gf8_circuit_new();
    uint8_t fp1[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp2[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];

    (void)voleith_gf8_add_const(c1, 0x53);
    (void)voleith_gf8_add_const(c2, 0x54);

    (void)voleith_gf8_circuit_fingerprint(c1, fp1);
    (void)voleith_gf8_circuit_fingerprint(c2, fp2);
    check("change const_val: fingerprint differs",
          memcmp(fp1, fp2, sizeof(fp1)) != 0);

    voleith_gf8_circuit_free(c1);
    voleith_gf8_circuit_free(c2);
}

/* ================================================================
 * Test 6: Constraint-kind change differs.
 * ================================================================ */
static void
test_constraint_kind_change(void)
{
    voleith_gf8_circuit_t *c1 = voleith_gf8_circuit_new();
    voleith_gf8_circuit_t *c2 = voleith_gf8_circuit_new();
    voleith_gf8_circuit_t *c3 = voleith_gf8_circuit_new();
    uint8_t fp1[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp2[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp3[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];

    voleith_gf8_wire_id w0 = voleith_gf8_add_witness(c1);
    (void)voleith_gf8_add_witness(c1);
    voleith_gf8_assert_zero(c1, w0);

    w0 = voleith_gf8_add_witness(c2);
    voleith_gf8_wire_id w1 = voleith_gf8_add_witness(c2);
    voleith_gf8_assert_equal(c2, w0, w1);

    w0 = voleith_gf8_add_witness(c3);
    w1 = voleith_gf8_add_witness(c3);
    voleith_gf8_wire_id w2 = voleith_gf8_add_witness(c3);
    voleith_gf8_assert_product(c3, w0, w1, w2);

    (void)voleith_gf8_circuit_fingerprint(c1, fp1);
    (void)voleith_gf8_circuit_fingerprint(c2, fp2);
    (void)voleith_gf8_circuit_fingerprint(c3, fp3);
    check("constraint kind: zero != equal", memcmp(fp1, fp2, sizeof(fp1)) != 0);
    check("constraint kind: equal != product",
          memcmp(fp2, fp3, sizeof(fp1)) != 0);
    check("constraint kind: zero != product",
          memcmp(fp1, fp3, sizeof(fp1)) != 0);

    voleith_gf8_circuit_free(c1);
    voleith_gf8_circuit_free(c2);
    voleith_gf8_circuit_free(c3);
}

/* ================================================================
 * Test 7: LINEAR_MAP matrix bytes are bound.
 * ================================================================ */
static void
test_linear_map_matrix_bound(void)
{
    voleith_gf8_circuit_t *c1 = voleith_gf8_circuit_new();
    voleith_gf8_circuit_t *c2 = voleith_gf8_circuit_new();
    uint8_t fp1[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp2[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t M_a[8] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80};
    uint8_t M_b[8] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x81};

    voleith_gf8_wire_id w0 = voleith_gf8_add_witness(c1);
    (void)voleith_gf8_add_linear_map(c1, w0, M_a);

    w0 = voleith_gf8_add_witness(c2);
    (void)voleith_gf8_add_linear_map(c2, w0, M_b);

    (void)voleith_gf8_circuit_fingerprint(c1, fp1);
    (void)voleith_gf8_circuit_fingerprint(c2, fp2);
    check("linear_map: matrix byte change differs",
          memcmp(fp1, fp2, sizeof(fp1)) != 0);

    voleith_gf8_circuit_free(c1);
    voleith_gf8_circuit_free(c2);
}

/* ================================================================
 * Test 8: NULL args rejected.
 * ================================================================ */
static void
test_null_args(void)
{
    voleith_gf8_circuit_t *c = build_reference();
    uint8_t fp[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];

    check("null: circuit == NULL rejected",
          voleith_gf8_circuit_fingerprint(NULL, fp) != 0);
    check("null: out == NULL rejected",
          voleith_gf8_circuit_fingerprint(c, NULL) != 0);
    voleith_gf8_circuit_free(c);
}

/* ================================================================
 * Test 9: PRODUCT3 kind distinctness and fourth-operand binding.
 *
 * The fourth operand d is serialized ONLY for PRODUCT3 (appended after c).
 * Here we verify the kind is distinct from PRODUCT and that its d operand is
 * bound.
 * ================================================================ */
static void
test_product3_operand_binding(void)
{
    uint8_t fp_p[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp_p3[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp_p3b[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    voleith_gf8_wire_id a, b, cw, dw;

    /* PRODUCT a·b==c; a fourth wire is added so the wire tables match c3. */
    voleith_gf8_circuit_t *cp = voleith_gf8_circuit_new();
    a = voleith_gf8_add_witness(cp);
    b = voleith_gf8_add_witness(cp);
    cw = voleith_gf8_add_witness(cp);
    (void)voleith_gf8_add_witness(cp);
    voleith_gf8_assert_product(cp, a, b, cw);

    /* PRODUCT3 a·b·c==d, target d = wire 3. */
    voleith_gf8_circuit_t *c3 = voleith_gf8_circuit_new();
    a = voleith_gf8_add_witness(c3);
    b = voleith_gf8_add_witness(c3);
    cw = voleith_gf8_add_witness(c3);
    dw = voleith_gf8_add_witness(c3);
    voleith_gf8_assert_product3(c3, a, b, cw, dw);

    /* PRODUCT3 identical except target d = wire 2 (different 4th operand). */
    voleith_gf8_circuit_t *c3b = voleith_gf8_circuit_new();
    a = voleith_gf8_add_witness(c3b);
    b = voleith_gf8_add_witness(c3b);
    cw = voleith_gf8_add_witness(c3b);
    (void)voleith_gf8_add_witness(c3b);
    voleith_gf8_assert_product3(c3b, a, b, cw, cw);

    (void)voleith_gf8_circuit_fingerprint(cp, fp_p);
    (void)voleith_gf8_circuit_fingerprint(c3, fp_p3);
    (void)voleith_gf8_circuit_fingerprint(c3b, fp_p3b);

    check("product3: PRODUCT3 differs from PRODUCT",
          memcmp(fp_p, fp_p3, sizeof(fp_p)) != 0);
    check("product3: fourth operand d is bound",
          memcmp(fp_p3, fp_p3b, sizeof(fp_p3)) != 0);

    voleith_gf8_circuit_free(cp);
    voleith_gf8_circuit_free(c3);
    voleith_gf8_circuit_free(c3b);
}

/* ================================================================
 * Test 10: golden fingerprint of the reference circuit.
 *
 * build_reference() uses the wire kinds WITNESS, INSTANCE, CONST, XOR,
 * XOR_CONST, LINEAR_MAP, SQUARE and MUL and the constraint kinds ZERO, EQUAL
 * and PRODUCT, and has no entry in any table, so this golden pins the header,
 * the wire and constraint encodings and the seven empty sections of the
 * "-v2" layout (gf8_circuit_fingerprint.h).  A mismatch means the
 * serialization changed: a change to the layout needs a new domain tag.
 *
 * The value was computed from the layout in the header by a serialization
 * written apart from this library, and re-pinned for 2.0.0 (SEC-14).  The
 * same serialization reproduces the "-v1" golden this test held before
 * (0c ed 67 b9 67 87 6c 33 28 c7 04 fb 1f 0a 1a 74).
 * ================================================================ */
#ifndef FROZEN_FP_GOLDEN_BYTES
#define FROZEN_FP_GOLDEN_BYTES                                                 \
    0xe7, 0xb5, 0x4b, 0xb0, 0xc2, 0xc2, 0x70, 0xbb, 0xc2, 0xf3, 0xa6, 0xc6,    \
        0x99, 0x6d, 0xfc, 0x9a
#endif

static void
test_frozen_constraint_fingerprint_golden(void)
{
    static const uint8_t golden[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES] = {
        FROZEN_FP_GOLDEN_BYTES};
    uint8_t fp[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t zero[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES] = {0};

    voleith_gf8_circuit_t *c = build_reference();
    check("frozen golden: build_reference returns non-NULL", c != NULL);
    if (c == NULL)
        return;

    check("frozen golden: fingerprint computed",
          voleith_gf8_circuit_fingerprint(c, fp) == 0);

    printf("  frozen-constraint circuit fingerprint:");
    for (int i = 0; i < VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES; i++)
        printf(" %02x", fp[i]);
    printf("\n");

    if (memcmp(golden, zero, sizeof(golden)) == 0)
        printf("  NOTE: FROZEN_FP_GOLDEN_BYTES is unset; pin the bytes "
               "printed above.\n");

    check("frozen golden: fingerprint matches pin (\"-v2\" layout)",
          memcmp(fp, golden, sizeof(fp)) == 0);

    voleith_gf8_circuit_free(c);
}

/* ================================================================
 * Helpers for tests 11 - 18.
 * ================================================================ */

/* Enough wires for the largest entry below (Grostl norm: 3 * 64). */
#define TABLE_WIRES 192

/* A circuit of n witness wires and nothing else; w[i] receives wire id i. */
static voleith_gf8_circuit_t *
new_witness_circuit(voleith_gf8_wire_id *w, size_t n)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    size_t i;

    if (c == NULL)
        return NULL;
    for (i = 0; i < n; i++)
        w[i] = voleith_gf8_add_witness(c);
    return c;
}

/*
 * 1 if both circuits built without error and their fingerprints differ.  A
 * builder that refused its arguments reads as "not different", so a test
 * cannot pass on a circuit whose table entry was never added.
 */
static int
fp_differs(const voleith_gf8_circuit_t *a, const voleith_gf8_circuit_t *b)
{
    uint8_t fa[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fb[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];

    if (a == NULL || b == NULL)
        return 0;
    if (!voleith_gf8_circuit_ok(a) || !voleith_gf8_circuit_ok(b))
        return 0;
    if (voleith_gf8_circuit_fingerprint(a, fa) != 0 ||
        voleith_gf8_circuit_fingerprint(b, fb) != 0)
        return 0;
    return memcmp(fa, fb, sizeof(fa)) != 0;
}

/* ================================================================
 * Test 11: a declared opening degree is bound.
 * ================================================================ */
static void
test_qs_degree_bound(void)
{
    voleith_gf8_wire_id w[2];
    voleith_gf8_circuit_t *c1 = new_witness_circuit(w, 2);
    voleith_gf8_circuit_t *c2 = new_witness_circuit(w, 2);

    if (c2 != NULL)
        voleith_gf8_circuit_set_max_qs_degree(c2, 7);
    check("qs_degree: a declared degree changes the fingerprint",
          fp_differs(c1, c2));

    voleith_gf8_circuit_free(c1);
    voleith_gf8_circuit_free(c2);
}

/* ================================================================
 * Test 12: less-than table.
 * ================================================================ */
static void
test_lt_table_bound(void)
{
    voleith_gf8_wire_id w[4], swapped[2];
    voleith_gf8_circuit_t *c1 = new_witness_circuit(w, 4);
    voleith_gf8_circuit_t *c2 = new_witness_circuit(w, 4);
    voleith_gf8_circuit_t *c3 = new_witness_circuit(w, 4);
    voleith_gf8_circuit_t *c4 = new_witness_circuit(w, 4);

    if (c1 == NULL || c2 == NULL || c3 == NULL || c4 == NULL) {
        check("lt: circuits allocate", 0);
        goto out;
    }

    /* c1: (w0 w1) < (w2 w3). */
    voleith_gf8_assert_lt(c1, &w[0], &w[2], 2);
    /* c2: (w2 w3) < (w0 w1), the opposite statement over the same wires. */
    voleith_gf8_assert_lt(c2, &w[2], &w[0], 2);
    /* c3: (w1 w0) < (w2 w3), one operand's bit order reversed. */
    swapped[0] = w[1];
    swapped[1] = w[0];
    voleith_gf8_assert_lt(c3, swapped, &w[2], 2);
    /* c4: no entry, but the same opening degree as c1 (width + 1). */
    voleith_gf8_circuit_set_max_qs_degree(c4, 3);

    check("lt: swapping the two operands changes the fingerprint",
          fp_differs(c1, c2));
    check("lt: reordering the bits of an operand changes the fingerprint",
          fp_differs(c1, c3));
    check("lt: an entry differs from no entry at the same degree",
          fp_differs(c1, c4));

out:
    voleith_gf8_circuit_free(c1);
    voleith_gf8_circuit_free(c2);
    voleith_gf8_circuit_free(c3);
    voleith_gf8_circuit_free(c4);
}

/* ================================================================
 * Test 13: degree-7 S-box table.
 * ================================================================ */
static void
test_d7_sbox_table_bound(void)
{
    voleith_gf8_wire_id w[4];
    voleith_gf8_circuit_t *c1 = new_witness_circuit(w, 4);
    voleith_gf8_circuit_t *c2 = new_witness_circuit(w, 4);
    voleith_gf8_circuit_t *c3 = new_witness_circuit(w, 4);
    voleith_gf8_circuit_t *c4 = new_witness_circuit(w, 4);

    if (c1 == NULL || c2 == NULL || c3 == NULL || c4 == NULL) {
        check("d7 sbox: circuits allocate", 0);
        goto out;
    }

    /* c1: out (w2 w3) = Sbox(in (w0 w1)). */
    voleith_gf8_assert_d7_sbox(c1, &w[0], &w[2], 2);
    /* c2: in and out exchanged. */
    voleith_gf8_assert_d7_sbox(c2, &w[2], &w[0], 2);
    /* c3: the same four wires as two entries of one S-box each. */
    voleith_gf8_assert_d7_sbox(c3, &w[0], &w[2], 1);
    voleith_gf8_assert_d7_sbox(c3, &w[1], &w[3], 1);
    /* c4: no entry, but the same opening degree. */
    voleith_gf8_circuit_set_max_qs_degree(c4, 7);

    check("d7 sbox: exchanging in and out changes the fingerprint",
          fp_differs(c1, c2));
    check("d7 sbox: one entry of two differs from two entries of one",
          fp_differs(c1, c3));
    check("d7 sbox: an entry differs from no entry at the same degree",
          fp_differs(c1, c4));

out:
    voleith_gf8_circuit_free(c1);
    voleith_gf8_circuit_free(c2);
    voleith_gf8_circuit_free(c3);
    voleith_gf8_circuit_free(c4);
}

/* ================================================================
 * Test 14: AES degree-7 round-pair table.
 * ================================================================ */
static void
test_aes_d7_table_bound(void)
{
    voleith_gf8_wire_id w[48];
    voleith_gf8_circuit_t *c1 = new_witness_circuit(w, 48);
    voleith_gf8_circuit_t *c2 = new_witness_circuit(w, 48);
    voleith_gf8_circuit_t *c3 = new_witness_circuit(w, 48);

    if (c1 == NULL || c2 == NULL || c3 == NULL) {
        check("aes d7: circuits allocate", 0);
        goto out;
    }

    /* c1: state_in, s_tilde, k_odd in wire order. */
    voleith_gf8_assert_aes_d7_roundpair(c1, &w[0], &w[16], &w[32], 16);
    /* c2: s_tilde and k_odd exchanged. */
    voleith_gf8_assert_aes_d7_roundpair(c2, &w[0], &w[32], &w[16], 16);
    /* c3: no entry, but the same opening degree. */
    voleith_gf8_circuit_set_max_qs_degree(c3, 7);

    check("aes d7: exchanging s_tilde and k_odd changes the fingerprint",
          fp_differs(c1, c2));
    check("aes d7: an entry differs from no entry at the same degree",
          fp_differs(c1, c3));

out:
    voleith_gf8_circuit_free(c1);
    voleith_gf8_circuit_free(c2);
    voleith_gf8_circuit_free(c3);
}

/* ================================================================
 * Test 15: Grostl degree-7 round-pair table.
 * ================================================================ */
static void
test_grostl_d7_table_bound(void)
{
    static const uint8_t shift_p[8] = {0, 1, 2, 3, 4, 5, 6, 7};
    static const uint8_t shift_q[8] = {1, 3, 5, 7, 0, 2, 4, 6};
    voleith_gf8_wire_id w[128];
    voleith_gf8_circuit_t *c[6];
    size_t i;

    for (i = 0; i < 6; i++)
        c[i] = new_witness_circuit(w, 128);
    for (i = 0; i < 6; i++) {
        if (c[i] == NULL) {
            check("grostl d7: circuits allocate", 0);
            goto out;
        }
    }

    /* c[0]: the base entry (P permutation, odd round 1). */
    voleith_gf8_assert_grostl_d7_roundpair(c[0], &w[0], &w[64], 64, 8, shift_p,
                                           0, 1);
    /* c[1]: state_in and s_tilde exchanged. */
    voleith_gf8_assert_grostl_d7_roundpair(c[1], &w[64], &w[0], 64, 8, shift_p,
                                           0, 1);
    /* c[2]: Q permutation round constant. */
    voleith_gf8_assert_grostl_d7_roundpair(c[2], &w[0], &w[64], 64, 8, shift_p,
                                           1, 1);
    /* c[3]: another odd round. */
    voleith_gf8_assert_grostl_d7_roundpair(c[3], &w[0], &w[64], 64, 8, shift_p,
                                           0, 3);
    /* c[4]: other ShiftBytes row shifts. */
    voleith_gf8_assert_grostl_d7_roundpair(c[4], &w[0], &w[64], 64, 8, shift_q,
                                           0, 1);
    /* c[5]: no entry, but the same opening degree. */
    voleith_gf8_circuit_set_max_qs_degree(c[5], 7);

    check("grostl d7: exchanging state_in and s_tilde changes the fingerprint",
          fp_differs(c[0], c[1]));
    check("grostl d7: is_q is bound", fp_differs(c[0], c[2]));
    check("grostl d7: odd_round is bound", fp_differs(c[0], c[3]));
    check("grostl d7: the row shifts are bound", fp_differs(c[0], c[4]));
    check("grostl d7: an entry differs from no entry at the same degree",
          fp_differs(c[0], c[5]));

out:
    for (i = 0; i < 6; i++)
        voleith_gf8_circuit_free(c[i]);
}

/* ================================================================
 * Test 16: syndrome table, the public matrix included.
 *
 * t = 2 support indices of idx_bits = 3 bits each (wires 0 .. 5), p = 4
 * syndrome bits (wires 6 .. 9), n0 = 2 blocks, so M is one byte.
 * ================================================================ */
static void
test_syndrome_table_bound(void)
{
    static const uint8_t m_a[1] = {0x0b};
    static const uint8_t m_b[1] = {0x0a};
    voleith_gf8_wire_id w[10], idx_swapped[6], s_swapped[4];
    voleith_gf8_circuit_t *c[5];
    size_t i;

    for (i = 0; i < 5; i++)
        c[i] = new_witness_circuit(w, 10);
    for (i = 0; i < 5; i++) {
        if (c[i] == NULL) {
            check("syndrome: circuits allocate", 0);
            goto out;
        }
    }

    /* The two support indices exchanged: bits 3 .. 5 first, then 0 .. 2. */
    for (i = 0; i < 3; i++) {
        idx_swapped[i] = w[3 + i];
        idx_swapped[3 + i] = w[i];
    }
    /* Syndrome bits 0 and 1 exchanged. */
    s_swapped[0] = w[7];
    s_swapped[1] = w[6];
    s_swapped[2] = w[8];
    s_swapped[3] = w[9];

    /* c[0]: the base entry. */
    voleith_gf8_assert_syndrome(c[0], &w[0], &w[6], 2, 3, 4, 2, m_a);
    /* c[1]: one bit of the public matrix differs. */
    voleith_gf8_assert_syndrome(c[1], &w[0], &w[6], 2, 3, 4, 2, m_b);
    /* c[2]: the index bit wires in another order. */
    voleith_gf8_assert_syndrome(c[2], idx_swapped, &w[6], 2, 3, 4, 2, m_a);
    /* c[3]: the syndrome bit wires in another order. */
    voleith_gf8_assert_syndrome(c[3], &w[0], s_swapped, 2, 3, 4, 2, m_a);
    /* c[4]: no entry, but the same opening degree (idx_bits). */
    voleith_gf8_circuit_set_max_qs_degree(c[4], 3);

    check("syndrome: the public matrix is bound", fp_differs(c[0], c[1]));
    check("syndrome: the index bit wires are bound", fp_differs(c[0], c[2]));
    check("syndrome: the syndrome bit wires are bound", fp_differs(c[0], c[3]));
    check("syndrome: an entry differs from no entry at the same degree",
          fp_differs(c[0], c[4]));

out:
    for (i = 0; i < 5; i++)
        voleith_gf8_circuit_free(c[i]);
}

/* ================================================================
 * Test 17: AES norm and Grostl norm round-pair tables.
 *
 * The "-v1" layout absorbed these two tables already.  They are sections of
 * the "-v2" layout like the others, so they are checked the same way.
 * ================================================================ */
static void
test_norm_tables_bound(void)
{
    static const uint8_t shift_p[8] = {0, 1, 2, 3, 4, 5, 6, 7};
    voleith_gf8_wire_id w[TABLE_WIRES];
    voleith_gf8_circuit_t *a[4];
    voleith_gf8_circuit_t *g[4];
    size_t i;

    for (i = 0; i < 4; i++) {
        a[i] = new_witness_circuit(w, 64);
        g[i] = new_witness_circuit(w, TABLE_WIRES);
    }
    for (i = 0; i < 4; i++) {
        if (a[i] == NULL || g[i] == NULL) {
            check("norm: circuits allocate", 0);
            goto out;
        }
    }

    /* AES norm: base; s_tilde and k0 exchanged; last pair; no entry. */
    voleith_gf8_assert_aes_norm_roundpair(a[0], &w[0], &w[16], &w[32], &w[48],
                                          16, 0);
    voleith_gf8_assert_aes_norm_roundpair(a[1], &w[0], &w[16], &w[48], &w[32],
                                          16, 0);
    voleith_gf8_assert_aes_norm_roundpair(a[2], &w[0], &w[16], &w[32], &w[48],
                                          16, 1);

    check("aes norm: exchanging s_tilde and k0 changes the fingerprint",
          fp_differs(a[0], a[1]));
    check("aes norm: last_pair is bound", fp_differs(a[0], a[2]));
    check("aes norm: an entry differs from no entry", fp_differs(a[0], a[3]));

    /* Grostl norm: base; norm and s_tilde exchanged; Q constant; no entry. */
    voleith_gf8_assert_grostl_norm_roundpair(g[0], &w[0], &w[64], &w[128], 64,
                                             8, shift_p, 0, 1);
    voleith_gf8_assert_grostl_norm_roundpair(g[1], &w[0], &w[128], &w[64], 64,
                                             8, shift_p, 0, 1);
    voleith_gf8_assert_grostl_norm_roundpair(g[2], &w[0], &w[64], &w[128], 64,
                                             8, shift_p, 1, 1);

    check("grostl norm: exchanging norm and s_tilde changes the fingerprint",
          fp_differs(g[0], g[1]));
    check("grostl norm: is_q is bound", fp_differs(g[0], g[2]));
    check("grostl norm: an entry differs from no entry",
          fp_differs(g[0], g[3]));

out:
    for (i = 0; i < 4; i++) {
        voleith_gf8_circuit_free(a[i]);
        voleith_gf8_circuit_free(g[i]);
    }
}

/* ================================================================
 * Test 18: the same wires in two different tables.
 *
 * All four circuits open at degree 7.  c1 and c2 register wires 0 .. 47 in
 * the same order: as one degree-7 S-box entry of 24 S-boxes, or as one AES
 * degree-7 round-pair of 16 state bytes.  c3 and c4 register wires 0 .. 127 in
 * the same order and with the same nst: as one Grostl degree-7 round-pair, or
 * as one degree-7 S-box entry of 64 S-boxes.
 * ================================================================ */
static void
test_tables_are_separated(void)
{
    static const uint8_t shift_p[8] = {0, 1, 2, 3, 4, 5, 6, 7};
    voleith_gf8_wire_id w[128];
    voleith_gf8_circuit_t *c1 = new_witness_circuit(w, 48);
    voleith_gf8_circuit_t *c2 = new_witness_circuit(w, 48);
    voleith_gf8_circuit_t *c3 = new_witness_circuit(w, 128);
    voleith_gf8_circuit_t *c4 = new_witness_circuit(w, 128);

    if (c1 == NULL || c2 == NULL || c3 == NULL || c4 == NULL) {
        check("separation: circuits allocate", 0);
        goto out;
    }

    voleith_gf8_assert_d7_sbox(c1, &w[0], &w[24], 24);
    voleith_gf8_assert_aes_d7_roundpair(c2, &w[0], &w[16], &w[32], 16);
    check("separation: d7 S-box entry differs from AES d7 round-pair",
          fp_differs(c1, c2));

    voleith_gf8_assert_grostl_d7_roundpair(c3, &w[0], &w[64], 64, 8, shift_p, 0,
                                           1);
    voleith_gf8_assert_d7_sbox(c4, &w[0], &w[64], 64);
    check("separation: Grostl d7 round-pair differs from d7 S-box entry",
          fp_differs(c3, c4));

out:
    voleith_gf8_circuit_free(c1);
    voleith_gf8_circuit_free(c2);
    voleith_gf8_circuit_free(c3);
    voleith_gf8_circuit_free(c4);
}

int
main(void)
{
    printf("test_gf8_circuit_fingerprint: starting\n");
    test_determinism();
    test_constraint_reorder();
    test_wire_reorder();
    test_operand_swap();
    test_const_val_change();
    test_constraint_kind_change();
    test_linear_map_matrix_bound();
    test_null_args();
    test_product3_operand_binding();
    test_frozen_constraint_fingerprint_golden();
    test_qs_degree_bound();
    test_lt_table_bound();
    test_d7_sbox_table_bound();
    test_aes_d7_table_bound();
    test_grostl_d7_table_bound();
    test_syndrome_table_bound();
    test_norm_tables_bound();
    test_tables_are_separated();
    printf("test_gf8_circuit_fingerprint: %d/%d passed\n", pass_count,
           test_count);
    return (pass_count == test_count) ? 0 : 1;
}
