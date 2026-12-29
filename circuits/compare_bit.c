/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * compare_bit.c - width-generic unsigned comparators over base-GF(2)
 * wires.  See compare_bit.h.
 */

#include "compare_bit.h"
#include "../proof/circuit_fail.h"

/*
 * Build (without asserting) the "a < b" bit for unsigned n_bits-wide
 * integers (wire[k] = bit k, LSB-first).  Processes MSB first so higher
 * bits take priority; 3 AND gates per bit.  Same construction as the
 * static assert_lt in indexed_merkle_bit_vt_circuit.c.
 */
static voleith_wire_id
lt_wire(voleith_circuit_t *c, const voleith_wire_id *a,
        const voleith_wire_id *b, size_t n_bits)
{
    voleith_wire_id lt = voleith_circuit_add_const(c, 0);
    voleith_wire_id eq_mask = voleith_circuit_add_const(c, 1);
    size_t i;

    for (i = n_bits; i-- > 0;) {
        /* hi_i = NOT(a[i]) AND b[i]: a[i]=0, b[i]=1 at this bit. */
        voleith_wire_id not_a_i = voleith_circuit_add_not(c, a[i]);
        voleith_wire_id hi_i = voleith_circuit_add_and(c, not_a_i, b[i]);

        /* Contribute only while all higher bits matched. */
        voleith_wire_id update_lt = voleith_circuit_add_and(c, eq_mask, hi_i);
        lt = voleith_circuit_add_xor(c, lt, update_lt);

        /* Clear the equal-prefix mask once the bits diverge. */
        voleith_wire_id diff_i = voleith_circuit_add_xor(c, a[i], b[i]);
        voleith_wire_id eq_i = voleith_circuit_add_not(c, diff_i);
        eq_mask = voleith_circuit_add_and(c, eq_mask, eq_i);
    }

    return lt;
}

void
voleith_assert_lt_bit(voleith_circuit_t *c, const voleith_wire_id *a,
                      const voleith_wire_id *b, size_t n_bits)
{
    /* Fail unless a < b: assert NOT(a < b) == 0. */
    voleith_circuit_assert_zero(
        c, voleith_circuit_add_not(c, lt_wire(c, a, b, n_bits)));
}

void
voleith_assert_in_range_bit(voleith_circuit_t *c, const voleith_wire_id *x,
                            const voleith_wire_id *low,
                            const voleith_wire_id *high, size_t n_bits)
{
    if (c == NULL)
        return;
    /* A width of 0 would assert two constants and no relation. */
    if (x == NULL || low == NULL || high == NULL || n_bits == 0) {
        voleith_circuit_fail(c);
        return;
    }

    /* low <= x  <=>  NOT(x < low): assert (x < low) == 0. */
    voleith_circuit_assert_zero(c, lt_wire(c, x, low, n_bits));
    /* x <= high <=>  NOT(high < x): assert (high < x) == 0. */
    voleith_circuit_assert_zero(c, lt_wire(c, high, x, n_bits));
}
