/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * circuit_highdeg.h - base GF(2) stack high-degree constraint sink (internal).
 *
 * NOT part of the public circuit API (circuit.h).  This is the internal seam a
 * high-degree GF(2) circuit uses to register a constraint that opens above the
 * degree-2 AND/assert baseline: it records the committed wires a relation reads
 * and the relation's QuickSilver opening degree, and raises the circuit's
 * qs_degree accordingly (via voleith_circuit_set_max_qs_degree).  The prover and
 * verifier iterate these entries after the AND/assert groups and dispatch on the
 * relation tag to the coefficient builder / evaluator (see qs_highdeg.h for the
 * underlying Delta-coefficient arithmetic).
 *
 * The relation handlers live in prover.c / verifier.c.  Keccak's degree-16
 * round-match is the first shipped relation; VOLEITH_HIGHDEG_TEST_MONOMIAL is a
 * scaffold relation (product of the listed committed wires == 0) used only to
 * exercise the plumbing end to end, not a public primitive.
 */

#ifndef VOLEITH_CIRCUIT_HIGHDEG_H
#define VOLEITH_CIRCUIT_HIGHDEG_H

#include "circuit.h"
#include <stdint.h>
#include <stddef.h>

/* Relation tags.  0 is reserved for "unset". */
enum {
    VOLEITH_HIGHDEG_TEST_MONOMIAL = 1u, /* scaffold: product of wires == 0 */
    VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH =
        2u, /* Round^4(st_i) == Round^{-2}(st_{i+6}) */
};

/* One high-degree constraint: a relation over `n_wires` committed wires found at
 * `wires_off` in the circuit's high-degree wire pool, opening at `degree`. */
typedef struct {
    uint32_t relation;
    size_t wires_off;
    uint32_t n_wires;
    uint32_t degree;
    uint32_t
        aux; /* relation-specific (KECCAK_ROUNDMATCH: segment base round) */
} voleith_highdeg_entry_t;

/*
 * Append a high-degree constraint referencing the `n_wires` committed wires in
 * `wires` (witness or AND-gate-output wire ids), opening at `degree`.  Raises
 * the circuit's qs_degree to `degree`.  On allocation failure the circuit's
 * alloc_ok flag is cleared (callers check voleith_circuit_ok()).
 */
void voleith_circuit_add_highdeg(voleith_circuit_t *c, uint32_t relation,
                                 const wire_id *wires, uint32_t n_wires,
                                 uint32_t degree, uint32_t aux);

/* Number of high-degree constraints. */
size_t voleith_circuit_highdeg_count(const voleith_circuit_t *c);

/* The high-degree constraint table (voleith_circuit_highdeg_count() entries). */
const voleith_highdeg_entry_t *
voleith_circuit_highdeg_entries(const voleith_circuit_t *c);

/* The shared wire-id pool each entry's wires_off indexes into. */
const wire_id *voleith_circuit_highdeg_wires(const voleith_circuit_t *c);

#endif /* VOLEITH_CIRCUIT_HIGHDEG_H */
