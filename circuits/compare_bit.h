/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * compare_bit.h - width-generic unsigned integer comparators over
 * base-GF(2) wires (wire[k] = bit k, LSB-first).
 *
 * The public form of the strict-less-than chain that
 * indexed_merkle_bit_vt_circuit.c / indexed_merkle_circuit.c carry as a
 * static helper, plus an inclusive range assert built on it.  Used by the
 * composable base-GF(2) ring signature's V3 attribute predicates
 * (rs_bit_circuit.c); the shipped indexed circuits keep their own private
 * copy untouched.
 */

#ifndef VOLEITH_COMPARE_BIT_H
#define VOLEITH_COMPARE_BIT_H

#include "../proof/circuit.h"

#include <stddef.h>

/*
 * Assert a < b for unsigned n_bits-wide integers (strict).  Fails the
 * proof unless a < b.
 */
void voleith_assert_lt_bit(voleith_circuit_t *c, const wire_id *a,
                           const wire_id *b, size_t n_bits);

/*
 * Assert low <= x <= high (inclusive) for unsigned n_bits-wide integers.
 * Fails the proof unless both bounds hold.
 */
void voleith_assert_in_range_bit(voleith_circuit_t *c, const wire_id *x,
                                 const wire_id *low, const wire_id *high,
                                 size_t n_bits);

#endif /* VOLEITH_COMPARE_BIT_H */
