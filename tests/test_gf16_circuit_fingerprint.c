/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_gf16_circuit_fingerprint.c - Tests for
 *                                   voleith_gf16_circuit_fingerprint().
 *
 * Tests:
 *   1: Determinism, and NULL args rejected.
 *   2: A wire change and a constraint change are bound.
 *   3: A declared opening degree is bound.
 *   4: Less-than table is bound.
 *   5: Syndrome table is bound, the public matrix included.
 *
 * Tests 3 - 5 build circuits whose wire table and constraint list are equal
 * and which differ only in the named table (SEC-14).  The fingerprint reads
 * the tables as stored, so the wires need not carry a satisfying assignment.
 */

#include "gf16_circuit.h"
#include "gf16_circuit_fingerprint.h"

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

/* A circuit of n witness wires and nothing else; w[i] receives wire id i. */
static voleith_gf16_circuit_t *
new_witness_circuit(voleith_gf16_wire_id *w, size_t n)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    size_t i;

    if (c == NULL)
        return NULL;
    for (i = 0; i < n; i++)
        w[i] = voleith_gf16_add_witness(c);
    return c;
}

/*
 * 1 if both circuits built without error and their fingerprints differ.  A
 * builder that refused its arguments reads as "not different", so a test
 * cannot pass on a circuit whose table entry was never added.
 */
static int
fp_differs(const voleith_gf16_circuit_t *a, const voleith_gf16_circuit_t *b)
{
    uint8_t fa[VOLEITH_GF16_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fb[VOLEITH_GF16_CIRCUIT_FINGERPRINT_BYTES];

    if (a == NULL || b == NULL)
        return 0;
    if (!voleith_gf16_circuit_ok(a) || !voleith_gf16_circuit_ok(b))
        return 0;
    if (voleith_gf16_circuit_fingerprint(a, fa) != 0 ||
        voleith_gf16_circuit_fingerprint(b, fb) != 0)
        return 0;
    return memcmp(fa, fb, sizeof(fa)) != 0;
}

/* ================================================================
 * Test 1: determinism, and NULL args rejected.
 * ================================================================ */
static void
test_determinism_and_null(void)
{
    voleith_gf16_wire_id w[3];
    voleith_gf16_circuit_t *c1 = new_witness_circuit(w, 3);
    voleith_gf16_circuit_t *c2 = new_witness_circuit(w, 3);
    uint8_t fp1[VOLEITH_GF16_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fp2[VOLEITH_GF16_CIRCUIT_FINGERPRINT_BYTES];

    if (c1 == NULL || c2 == NULL) {
        check("determinism: circuits allocate", 0);
        goto out;
    }
    voleith_gf16_assert_product(c1, w[0], w[1], w[2]);
    voleith_gf16_assert_product(c2, w[0], w[1], w[2]);

    check("determinism: fingerprint of c1 succeeds",
          voleith_gf16_circuit_fingerprint(c1, fp1) == 0);
    check("determinism: fingerprint of c2 succeeds",
          voleith_gf16_circuit_fingerprint(c2, fp2) == 0);
    check("determinism: identical builds produce identical fingerprints",
          memcmp(fp1, fp2, sizeof(fp1)) == 0);
    check("null: circuit == NULL rejected",
          voleith_gf16_circuit_fingerprint(NULL, fp1) != 0);
    check("null: out == NULL rejected",
          voleith_gf16_circuit_fingerprint(c1, NULL) != 0);

out:
    voleith_gf16_circuit_free(c1);
    voleith_gf16_circuit_free(c2);
}

/* ================================================================
 * Test 2: a wire change and a constraint change are bound.
 * ================================================================ */
static void
test_wires_and_constraints_bound(void)
{
    voleith_gf16_wire_id w[3];
    voleith_gf16_circuit_t *c1 = new_witness_circuit(w, 3);
    voleith_gf16_circuit_t *c2 = new_witness_circuit(w, 3);
    voleith_gf16_circuit_t *c3 = new_witness_circuit(w, 3);
    voleith_gf16_circuit_t *c4 = new_witness_circuit(w, 3);

    if (c1 == NULL || c2 == NULL || c3 == NULL || c4 == NULL) {
        check("wires: circuits allocate", 0);
        goto out;
    }
    (void)voleith_gf16_add_const(c1, 0x1234);
    voleith_gf16_assert_product(c1, w[0], w[1], w[2]);
    /* c2: another constant. */
    (void)voleith_gf16_add_const(c2, 0x1235);
    voleith_gf16_assert_product(c2, w[0], w[1], w[2]);
    /* c3: another product target. */
    (void)voleith_gf16_add_const(c3, 0x1234);
    voleith_gf16_assert_product(c3, w[0], w[1], w[1]);
    /* c4: another constraint kind. */
    (void)voleith_gf16_add_const(c4, 0x1234);
    voleith_gf16_assert_equal(c4, w[0], w[1]);

    check("wires: a constant value is bound", fp_differs(c1, c2));
    check("constraints: a product operand is bound", fp_differs(c1, c3));
    check("constraints: the kind is bound", fp_differs(c1, c4));

out:
    voleith_gf16_circuit_free(c1);
    voleith_gf16_circuit_free(c2);
    voleith_gf16_circuit_free(c3);
    voleith_gf16_circuit_free(c4);
}

/* ================================================================
 * Test 3: a declared opening degree is bound.
 * ================================================================ */
static void
test_qs_degree_bound(void)
{
    voleith_gf16_wire_id w[2];
    voleith_gf16_circuit_t *c1 = new_witness_circuit(w, 2);
    voleith_gf16_circuit_t *c2 = new_witness_circuit(w, 2);

    if (c2 != NULL)
        voleith_gf16_circuit_set_max_qs_degree(c2, 7);
    check("qs_degree: a declared degree changes the fingerprint",
          fp_differs(c1, c2));

    voleith_gf16_circuit_free(c1);
    voleith_gf16_circuit_free(c2);
}

/* ================================================================
 * Test 4: less-than table.
 * ================================================================ */
static void
test_lt_table_bound(void)
{
    voleith_gf16_wire_id w[4], swapped[2];
    voleith_gf16_circuit_t *c1 = new_witness_circuit(w, 4);
    voleith_gf16_circuit_t *c2 = new_witness_circuit(w, 4);
    voleith_gf16_circuit_t *c3 = new_witness_circuit(w, 4);
    voleith_gf16_circuit_t *c4 = new_witness_circuit(w, 4);

    if (c1 == NULL || c2 == NULL || c3 == NULL || c4 == NULL) {
        check("lt: circuits allocate", 0);
        goto out;
    }

    /* c1: (w0 w1) < (w2 w3). */
    voleith_gf16_assert_lt(c1, &w[0], &w[2], 2);
    /* c2: (w2 w3) < (w0 w1), the opposite statement over the same wires. */
    voleith_gf16_assert_lt(c2, &w[2], &w[0], 2);
    /* c3: (w1 w0) < (w2 w3), one operand's bit order reversed. */
    swapped[0] = w[1];
    swapped[1] = w[0];
    voleith_gf16_assert_lt(c3, swapped, &w[2], 2);
    /* c4: no entry, but the same opening degree as c1 (width + 1). */
    voleith_gf16_circuit_set_max_qs_degree(c4, 3);

    check("lt: swapping the two operands changes the fingerprint",
          fp_differs(c1, c2));
    check("lt: reordering the bits of an operand changes the fingerprint",
          fp_differs(c1, c3));
    check("lt: an entry differs from no entry at the same degree",
          fp_differs(c1, c4));

out:
    voleith_gf16_circuit_free(c1);
    voleith_gf16_circuit_free(c2);
    voleith_gf16_circuit_free(c3);
    voleith_gf16_circuit_free(c4);
}

/* ================================================================
 * Test 5: syndrome table, the public matrix included.
 *
 * t = 2 support indices of idx_bits = 3 bits each (wires 0 .. 5), p = 4
 * syndrome bits (wires 6 .. 9), n0 = 2 blocks, so M is one byte.
 * ================================================================ */
static void
test_syndrome_table_bound(void)
{
    static const uint8_t m_a[1] = {0x0b};
    static const uint8_t m_b[1] = {0x0a};
    voleith_gf16_wire_id w[10], idx_swapped[6], s_swapped[4];
    voleith_gf16_circuit_t *c[5];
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
    voleith_gf16_assert_syndrome(c[0], &w[0], &w[6], 2, 3, 4, 2, m_a);
    /* c[1]: one bit of the public matrix differs. */
    voleith_gf16_assert_syndrome(c[1], &w[0], &w[6], 2, 3, 4, 2, m_b);
    /* c[2]: the index bit wires in another order. */
    voleith_gf16_assert_syndrome(c[2], idx_swapped, &w[6], 2, 3, 4, 2, m_a);
    /* c[3]: the syndrome bit wires in another order. */
    voleith_gf16_assert_syndrome(c[3], &w[0], s_swapped, 2, 3, 4, 2, m_a);
    /* c[4]: no entry, but the same opening degree (idx_bits). */
    voleith_gf16_circuit_set_max_qs_degree(c[4], 3);

    check("syndrome: the public matrix is bound", fp_differs(c[0], c[1]));
    check("syndrome: the index bit wires are bound", fp_differs(c[0], c[2]));
    check("syndrome: the syndrome bit wires are bound", fp_differs(c[0], c[3]));
    check("syndrome: an entry differs from no entry at the same degree",
          fp_differs(c[0], c[4]));

out:
    for (i = 0; i < 5; i++)
        voleith_gf16_circuit_free(c[i]);
}

int
main(void)
{
    printf("test_gf16_circuit_fingerprint: starting\n");
    test_determinism_and_null();
    test_wires_and_constraints_bound();
    test_qs_degree_bound();
    test_lt_table_bound();
    test_syndrome_table_bound();
    printf("test_gf16_circuit_fingerprint: %d/%d passed\n", pass_count,
           test_count);
    return (pass_count == test_count) ? 0 : 1;
}
