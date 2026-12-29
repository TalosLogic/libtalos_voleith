/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_circuit_fingerprint.c - Tests for voleith_circuit_fingerprint().
 *
 * Exercises the canonical circuit serialization indirectly: by
 * constructing pairs of circuits that the spec says should fingerprint
 * the same (deterministic build) or differently (reordered
 * wires/constraints, swapped operands, modified constants), and
 * confirming the fingerprint behaves accordingly.
 *
 * Tests:
 *   1: Determinism - same builder sequence twice produces the same 16 bytes.
 *   2: Reordering constraints changes the fingerprint.
 *   3: Reordering wires changes the fingerprint.
 *   4: Swapping XOR operands changes the fingerprint (a XOR b vs b XOR a).
 *   5: Changing a const-wire bit changes the fingerprint.
 *   6: Constraint-kind change (assert_zero vs assert_equal) changes output.
 *   7: NULL args rejected.
 *   8: A declared opening degree is bound.
 *   9: High-degree table is bound.
 *  10: Syndrome table is bound, the public matrix included.
 *
 * Tests 8 - 10 build circuits whose wire table and constraint list are equal
 * and which differ only in the named table (SEC-14).  The fingerprint reads
 * the tables as stored, so the wires need not carry a satisfying assignment.
 */

#include "circuit.h"
#include "circuit_fingerprint.h"
#include "circuit_highdeg.h"
#include "circuit_syndrome.h"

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
 * Build a small reference circuit:
 *   w0 = witness, w1 = witness, w2 = instance, w3 = const(1)
 *   a  = w0 AND w1
 *   x  = a XOR w2
 *   n  = NOT x
 *   constraint: assert n == w3
 *
 * Mixes every wire kind plus one constraint so the fingerprint
 * exercises every branch of the canonical serializer.
 */
static voleith_circuit_t *
build_reference(void)
{
    voleith_circuit_t *c;
    voleith_wire_id w0, w1, w2, w3, a, x, n;

    c = voleith_circuit_new();
    if (c == NULL)
        return NULL;

    w0 = voleith_circuit_add_witness(c);
    w1 = voleith_circuit_add_witness(c);
    w2 = voleith_circuit_add_instance(c);
    w3 = voleith_circuit_add_const(c, 1);
    a = voleith_circuit_add_and(c, w0, w1);
    x = voleith_circuit_add_xor(c, a, w2);
    n = voleith_circuit_add_not(c, x);
    voleith_circuit_assert_equal(c, n, w3);

    return c;
}

/* ================================================================
 * Test 1: Determinism.
 * ================================================================ */
static void
test_determinism(void)
{
    voleith_circuit_t *c1, *c2;
    uint8_t fp1[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp2[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp3[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];

    c1 = build_reference();
    c2 = build_reference();

    check("determinism: build_reference returns non-NULL",
          c1 != NULL && c2 != NULL);

    if (c1 == NULL || c2 == NULL) {
        voleith_circuit_free(c1);
        voleith_circuit_free(c2);
        return;
    }

    check("determinism: fingerprint of c1 succeeds",
          voleith_circuit_fingerprint(c1, fp1) == 0);
    check("determinism: fingerprint of c2 succeeds",
          voleith_circuit_fingerprint(c2, fp2) == 0);
    /* Recompute over c1 to confirm the call has no hidden state. */
    check("determinism: re-fingerprint of c1 succeeds",
          voleith_circuit_fingerprint(c1, fp3) == 0);

    check("determinism: identical builds produce identical fingerprints",
          memcmp(fp1, fp2, sizeof(fp1)) == 0);
    check("determinism: repeated calls are idempotent",
          memcmp(fp1, fp3, sizeof(fp1)) == 0);

    voleith_circuit_free(c1);
    voleith_circuit_free(c2);
}

/* ================================================================
 * Test 2: Reordering constraints changes the fingerprint.
 * ================================================================ */
static void
test_constraint_reorder(void)
{
    voleith_circuit_t *c1, *c2;
    voleith_wire_id w0, w1, x, y;
    uint8_t fp1[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp2[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];

    /* c1: assert(x == 0); assert(y == 0) */
    c1 = voleith_circuit_new();
    w0 = voleith_circuit_add_witness(c1);
    w1 = voleith_circuit_add_witness(c1);
    x = voleith_circuit_add_and(c1, w0, w1);
    y = voleith_circuit_add_xor(c1, w0, w1);
    voleith_circuit_assert_zero(c1, x);
    voleith_circuit_assert_zero(c1, y);

    /* c2: identical wires, but constraints in reverse order. */
    c2 = voleith_circuit_new();
    w0 = voleith_circuit_add_witness(c2);
    w1 = voleith_circuit_add_witness(c2);
    x = voleith_circuit_add_and(c2, w0, w1);
    y = voleith_circuit_add_xor(c2, w0, w1);
    voleith_circuit_assert_zero(c2, y);
    voleith_circuit_assert_zero(c2, x);

    (void)voleith_circuit_fingerprint(c1, fp1);
    (void)voleith_circuit_fingerprint(c2, fp2);

    check("reorder constraints: fingerprint differs",
          memcmp(fp1, fp2, sizeof(fp1)) != 0);

    voleith_circuit_free(c1);
    voleith_circuit_free(c2);
}

/* ================================================================
 * Test 3: Reordering wires changes the fingerprint.
 *
 * The two circuits compute the same function but in a different order
 * of declaration.  Canonical serialization is wire-order-sensitive, so
 * they MUST produce different fingerprints - identity binding depends
 * on it.
 * ================================================================ */
static void
test_wire_reorder(void)
{
    voleith_circuit_t *c1, *c2;
    voleith_wire_id w0, w1, w2;
    uint8_t fp1[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp2[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];

    /* c1: witness, witness, instance. */
    c1 = voleith_circuit_new();
    w0 = voleith_circuit_add_witness(c1);
    w1 = voleith_circuit_add_witness(c1);
    w2 = voleith_circuit_add_instance(c1);
    (void)voleith_circuit_add_xor(c1, w0, w1);
    voleith_circuit_assert_zero(c1, w2);

    /* c2: instance, witness, witness - flipped order. */
    c2 = voleith_circuit_new();
    w2 = voleith_circuit_add_instance(c2);
    w0 = voleith_circuit_add_witness(c2);
    w1 = voleith_circuit_add_witness(c2);
    (void)voleith_circuit_add_xor(c2, w0, w1);
    voleith_circuit_assert_zero(c2, w2);

    (void)voleith_circuit_fingerprint(c1, fp1);
    (void)voleith_circuit_fingerprint(c2, fp2);

    check("reorder wires: fingerprint differs",
          memcmp(fp1, fp2, sizeof(fp1)) != 0);

    voleith_circuit_free(c1);
    voleith_circuit_free(c2);
}

/* ================================================================
 * Test 4: Swapping XOR operands changes the fingerprint.
 *
 * (a XOR b) and (b XOR a) compute the same value but the canonical
 * encoding records the operand order verbatim, so they fingerprint
 * differently.  This is desirable: identity binding must reflect the
 * exact circuit structure, not its semantic equivalence class.
 * ================================================================ */
static void
test_operand_swap(void)
{
    voleith_circuit_t *c1, *c2;
    voleith_wire_id w0, w1;
    uint8_t fp1[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp2[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];

    c1 = voleith_circuit_new();
    w0 = voleith_circuit_add_witness(c1);
    w1 = voleith_circuit_add_witness(c1);
    (void)voleith_circuit_add_xor(c1, w0, w1);

    c2 = voleith_circuit_new();
    w0 = voleith_circuit_add_witness(c2);
    w1 = voleith_circuit_add_witness(c2);
    (void)voleith_circuit_add_xor(c2, w1, w0); /* operands swapped */

    (void)voleith_circuit_fingerprint(c1, fp1);
    (void)voleith_circuit_fingerprint(c2, fp2);

    check("swap XOR operands: fingerprint differs",
          memcmp(fp1, fp2, sizeof(fp1)) != 0);

    voleith_circuit_free(c1);
    voleith_circuit_free(c2);
}

/* ================================================================
 * Test 5: Changing a const-wire's bit value changes the fingerprint.
 * ================================================================ */
static void
test_const_bit_change(void)
{
    voleith_circuit_t *c1, *c2;
    uint8_t fp1[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp2[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];

    c1 = voleith_circuit_new();
    (void)voleith_circuit_add_const(c1, 0);

    c2 = voleith_circuit_new();
    (void)voleith_circuit_add_const(c2, 1);

    (void)voleith_circuit_fingerprint(c1, fp1);
    (void)voleith_circuit_fingerprint(c2, fp2);

    check("change const bit: fingerprint differs",
          memcmp(fp1, fp2, sizeof(fp1)) != 0);

    voleith_circuit_free(c1);
    voleith_circuit_free(c2);
}

/* ================================================================
 * Test 6: Constraint kind change (assert_zero vs assert_equal) differs.
 * ================================================================ */
static void
test_constraint_kind_change(void)
{
    voleith_circuit_t *c1, *c2;
    voleith_wire_id w0, w1;
    uint8_t fp1[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp2[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];

    c1 = voleith_circuit_new();
    w0 = voleith_circuit_add_witness(c1);
    (void)voleith_circuit_add_witness(c1);
    voleith_circuit_assert_zero(c1, w0);

    c2 = voleith_circuit_new();
    w0 = voleith_circuit_add_witness(c2);
    w1 = voleith_circuit_add_witness(c2);
    voleith_circuit_assert_equal(c2, w0, w1);

    (void)voleith_circuit_fingerprint(c1, fp1);
    (void)voleith_circuit_fingerprint(c2, fp2);

    check("constraint kind change: fingerprint differs",
          memcmp(fp1, fp2, sizeof(fp1)) != 0);

    voleith_circuit_free(c1);
    voleith_circuit_free(c2);
}

/* ================================================================
 * Test 7: NULL args rejected.
 * ================================================================ */
static void
test_null_args(void)
{
    voleith_circuit_t *c;
    uint8_t fp[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];

    c = build_reference();
    check("null: circuit == NULL rejected",
          voleith_circuit_fingerprint(NULL, fp) != 0);
    check("null: out == NULL rejected",
          voleith_circuit_fingerprint(c, NULL) != 0);
    voleith_circuit_free(c);
}

/* ================================================================
 * Helpers for tests 8 - 10.
 * ================================================================ */

/* A circuit of n witness wires and nothing else; w[i] receives wire id i. */
static voleith_circuit_t *
new_witness_circuit(voleith_wire_id *w, size_t n)
{
    voleith_circuit_t *c = voleith_circuit_new();
    size_t i;

    if (c == NULL)
        return NULL;
    for (i = 0; i < n; i++)
        w[i] = voleith_circuit_add_witness(c);
    return c;
}

/*
 * 1 if both circuits built without error and their fingerprints differ.  A
 * builder that refused its arguments reads as "not different", so a test
 * cannot pass on a circuit whose table entry was never added.
 */
static int
fp_differs(const voleith_circuit_t *a, const voleith_circuit_t *b)
{
    uint8_t fa[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fb[VOLEITH_CIRCUIT_FINGERPRINT_BYTES];

    if (a == NULL || b == NULL)
        return 0;
    if (!voleith_circuit_ok(a) || !voleith_circuit_ok(b))
        return 0;
    if (voleith_circuit_fingerprint(a, fa) != 0 ||
        voleith_circuit_fingerprint(b, fb) != 0)
        return 0;
    return memcmp(fa, fb, sizeof(fa)) != 0;
}

/* ================================================================
 * Test 8: a declared opening degree is bound.
 * ================================================================ */
static void
test_qs_degree_bound(void)
{
    voleith_wire_id w[2];
    voleith_circuit_t *c1 = new_witness_circuit(w, 2);
    voleith_circuit_t *c2 = new_witness_circuit(w, 2);

    if (c2 != NULL)
        voleith_circuit_set_max_qs_degree(c2, 7);
    check("qs_degree: a declared degree changes the fingerprint",
          fp_differs(c1, c2));

    voleith_circuit_free(c1);
    voleith_circuit_free(c2);
}

/* ================================================================
 * Test 9: high-degree table.
 * ================================================================ */
static void
test_highdeg_table_bound(void)
{
    voleith_wire_id w[4], swapped[4];
    voleith_circuit_t *c[6];
    size_t i;

    for (i = 0; i < 6; i++)
        c[i] = new_witness_circuit(w, 4);
    for (i = 0; i < 6; i++) {
        if (c[i] == NULL) {
            check("highdeg: circuits allocate", 0);
            goto out;
        }
    }
    swapped[0] = w[1];
    swapped[1] = w[0];
    swapped[2] = w[2];
    swapped[3] = w[3];

    /* c[0]: the base entry. */
    voleith_circuit_add_highdeg(c[0], VOLEITH_HIGHDEG_TEST_MONOMIAL, w, 4, 4,
                                0);
    /* c[1]: two wires exchanged. */
    voleith_circuit_add_highdeg(c[1], VOLEITH_HIGHDEG_TEST_MONOMIAL, swapped, 4,
                                4, 0);
    /* c[2]: another relation. */
    voleith_circuit_add_highdeg(c[2], VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH, w, 4,
                                4, 0);
    /* c[3]: another aux value. */
    voleith_circuit_add_highdeg(c[3], VOLEITH_HIGHDEG_TEST_MONOMIAL, w, 4, 4,
                                1);
    /* c[4]: the same four wires as two entries of two. */
    voleith_circuit_add_highdeg(c[4], VOLEITH_HIGHDEG_TEST_MONOMIAL, &w[0], 2,
                                4, 0);
    voleith_circuit_add_highdeg(c[4], VOLEITH_HIGHDEG_TEST_MONOMIAL, &w[2], 2,
                                4, 0);
    /* c[5]: no entry, but the same opening degree. */
    voleith_circuit_set_max_qs_degree(c[5], 4);

    check("highdeg: the wire order is bound", fp_differs(c[0], c[1]));
    check("highdeg: the relation is bound", fp_differs(c[0], c[2]));
    check("highdeg: aux is bound", fp_differs(c[0], c[3]));
    check("highdeg: one entry of four differs from two entries of two",
          fp_differs(c[0], c[4]));
    check("highdeg: an entry differs from no entry at the same degree",
          fp_differs(c[0], c[5]));

out:
    for (i = 0; i < 6; i++)
        voleith_circuit_free(c[i]);
}

/* ================================================================
 * Test 10: syndrome table, the public matrix included.
 *
 * t = 2 support indices of idx_bits = 3 bits each (wires 0 .. 5), p = 4
 * syndrome bits (wires 6 .. 9), n0 = 2 blocks, so M is one byte.
 * ================================================================ */
static void
test_syndrome_table_bound(void)
{
    static const uint8_t m_a[1] = {0x0b};
    static const uint8_t m_b[1] = {0x0a};
    voleith_wire_id w[10], idx_swapped[6], s_swapped[4];
    voleith_circuit_t *c[5];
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
    voleith_assert_syndrome_bit(c[0], &w[0], &w[6], 2, 3, 4, 2, m_a);
    /* c[1]: one bit of the public matrix differs. */
    voleith_assert_syndrome_bit(c[1], &w[0], &w[6], 2, 3, 4, 2, m_b);
    /* c[2]: the index bit wires in another order. */
    voleith_assert_syndrome_bit(c[2], idx_swapped, &w[6], 2, 3, 4, 2, m_a);
    /* c[3]: the syndrome bit wires in another order. */
    voleith_assert_syndrome_bit(c[3], &w[0], s_swapped, 2, 3, 4, 2, m_a);
    /* c[4]: no entry, but the same opening degree (idx_bits). */
    voleith_circuit_set_max_qs_degree(c[4], 3);

    check("syndrome: the public matrix is bound", fp_differs(c[0], c[1]));
    check("syndrome: the index bit wires are bound", fp_differs(c[0], c[2]));
    check("syndrome: the syndrome bit wires are bound", fp_differs(c[0], c[3]));
    check("syndrome: an entry differs from no entry at the same degree",
          fp_differs(c[0], c[4]));

out:
    for (i = 0; i < 5; i++)
        voleith_circuit_free(c[i]);
}

int
main(void)
{
    printf("test_circuit_fingerprint: starting\n");
    test_determinism();
    test_constraint_reorder();
    test_wire_reorder();
    test_operand_swap();
    test_const_bit_change();
    test_constraint_kind_change();
    test_null_args();
    test_qs_degree_bound();
    test_highdeg_table_bound();
    test_syndrome_table_bound();
    printf("test_circuit_fingerprint: %d/%d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
