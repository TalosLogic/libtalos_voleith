/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * circuit_fingerprint.h - 16-byte SHAKE-128 fingerprint over a circuit.
 *
 * Used by the proof metadata header (proof_header.h) to bind a proof to
 * a specific circuit identity.  Verifiers re-compute the fingerprint
 * over their caller-supplied circuit and compare it to the value
 * carried in the header; mismatch is rejected before any crypto runs.
 *
 * Canonical serialization (input to SHAKE-128):
 *
 *   domain_tag   = "voleith-circuit-cf-v2" || 0x00   (22 bytes)
 *   u32_le n_wires
 *   u32_le n_witness
 *   u32_le n_instance
 *   u32_le n_and
 *   u32_le n_constraints
 *   u32_le qs_degree    (voleith_circuit_qs_degree; 2 or more)
 *   for each wire in declaration order:
 *       u8     kind         (matches voleith_wire_kind_t: WITNESS=0, INSTANCE=1,
 *                            CONST=2, XOR=3, AND=4, NOT=5)
 *       u32_le a            (0 if the kind has no first input)
 *       u32_le b            (0 if the kind has no second input)
 *       u8     const_bit    (0 unless kind == CONST)
 *   for each constraint in declaration order:
 *       u8     kind         (VOLEITH_CONSTRAINT_ZERO=0, VOLEITH_CONSTRAINT_EQUAL=1)
 *       u32_le a
 *       u32_le b            (0 if the kind has no second operand)
 *   then two sections, one per constraint table, in the order below.  Both
 *   are present; an empty table is absorbed with n_entries = 0.  The section
 *   tags are shared with the GF(2^8) and GF(2^16) fingerprints.
 *       u8     section tag
 *       u32_le n_entries
 *       the entries in declaration order
 *
 *   0x07 syndrome (voleith_syndrome_entry_bit_t, circuit_syndrome.h), per entry:
 *       u32_le t
 *       u32_le idx_bits
 *       u32_le p
 *       u32_le n0
 *       u64_le m_bytes
 *       u8     M[m_bytes]      (the public matrix)
 *       u32_le wire[t*idx_bits] (index bits, MSB first per index)
 *       u32_le wire[p]         (syndrome bits)
 *   0x08 high-degree (voleith_highdeg_entry_t, circuit_highdeg.h), per entry:
 *       u32_le relation
 *       u32_le degree
 *       u32_le aux
 *       u32_le n_wires
 *       u32_le wire[n_wires]
 *
 * VOLEITH_WIRE_ID_INVALID (= UINT32_MAX) in an unused operand position of a
 * wire or of a constraint is normalized to 0, so the fingerprint is stable
 * regardless of which sentinel a producer uses internally.  The wire ids of
 * a section are absorbed as stored.  The pool offsets of an entry (idx_off,
 * s_off, wires_off) are storage positions and are not absorbed.
 *
 * qs_degree is in the header because a degree declared through
 * voleith_circuit_set_max_qs_degree is recorded in no table.
 *
 * The "-v2" suffix in the domain tag pins this layout.  The "-v1" layout
 * (releases before 2.0.0) did not absorb qs_degree or either table.  Any
 * change to this encoding MUST come with a new tag, so cross-version proofs
 * fail loudly rather than silently binding to the wrong bytes.
 */

#ifndef VOLEITH_CIRCUIT_FINGERPRINT_H
#define VOLEITH_CIRCUIT_FINGERPRINT_H

#include <stddef.h>
#include <stdint.h>

#include "circuit.h"

#define VOLEITH_CIRCUIT_FINGERPRINT_BYTES 16
#define VOLEITH_CIRCUIT_FINGERPRINT_DOMAIN_TAG "voleith-circuit-cf-v2"

/*
 * Compute SHAKE-128 of the canonical serialization of *circuit, truncated
 * to VOLEITH_CIRCUIT_FINGERPRINT_BYTES bytes, and write the result to out.
 *
 * Deterministic: given two circuits with identical wire-by-wire and
 * constraint-by-constraint encodings, the function returns the same 16
 * bytes.  Reordering wires or constraints, changing any operand, or
 * changing the domain tag changes the output.
 *
 * Returns 0 on success, -1 if circuit or out is NULL.  Does not modify
 * out on failure.
 */
int voleith_circuit_fingerprint(const voleith_circuit_t *circuit,
                                uint8_t out[VOLEITH_CIRCUIT_FINGERPRINT_BYTES]);

#endif /* VOLEITH_CIRCUIT_FINGERPRINT_H */
