/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * circuit_fail.h - mark a circuit as failed from a circuit builder (internal).
 *
 * NOT part of the public circuit API.  A builder that returns void has one way
 * to report that it did not add its relation: the circuit's ok flag, which
 * prove and verify check before they use the circuit.  The add_* and assert_*
 * functions clear that flag themselves when an append fails.  A builder that
 * stops for a reason of its own (a scratch allocation failed, an argument is
 * invalid) must clear it too, or the caller is left with a circuit that reports
 * ok and lacks the relation.  These functions clear the flag.  The flag stays
 * cleared for the life of the circuit.
 *
 * The GF(2^8) variant serves the leaf circuits of the fixed-width node hashes,
 * which return void and cannot hash a preimage wider than their block.
 */

#ifndef VOLEITH_CIRCUIT_FAIL_H
#define VOLEITH_CIRCUIT_FAIL_H

#include "circuit.h"
#include "gf16_circuit.h"
#include "gf8_circuit.h"

/* Clear the ok flag of `c`: voleith_circuit_ok() returns 0 from now on.
 * No-op when c is NULL. */
void voleith_circuit_fail(voleith_circuit_t *c);

/* Clear the ok flag of `c`: voleith_gf16_circuit_ok() returns 0 from now on.
 * No-op when c is NULL. */
void voleith_gf16_circuit_fail(voleith_gf16_circuit_t *c);

/* Clear the ok flag of `c`: voleith_gf8_circuit_ok() returns 0 from now on.
 * No-op when c is NULL. */
void voleith_gf8_circuit_fail(voleith_gf8_circuit_t *c);

#endif /* VOLEITH_CIRCUIT_FAIL_H */
