/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * gf8_circuit_fingerprint.h - 16-byte SHAKE-128 fingerprint over a GF(2^8)
 *                             element-level circuit.
 *
 * Parallel to circuit_fingerprint.h for the GF(2^8) circuit type.  Used by
 * the proof metadata header (proof_header.h) to bind a GF(2^8) proof to a
 * specific circuit identity.
 *
 * Canonical serialization (input to SHAKE-128):
 *
 *   domain_tag   = "voleith-gf8-circuit-cf-v2" || 0x00   (26 bytes)
 *   u32_le n_wires
 *   u32_le n_witness
 *   u32_le n_instance
 *   u32_le n_mul
 *   u32_le n_constraints
 *   u32_le qs_degree    (voleith_gf8_circuit_qs_degree; 2 or more)
 *   for each wire in declaration order:
 *       u8     kind         (matches voleith_gf8_wire_kind_t: WITNESS=0, INSTANCE=1,
 *                            CONST=2, XOR=3, XOR_CONST=4, LINEAR_MAP=5,
 *                            SQUARE=6, MUL=7, SCALE_INSTANCE=8)
 *       u32_le a            (0 if the kind has no first input)
 *       u32_le b            (0 if the kind has no second input)
 *       u8     const_val    (0 unless kind == CONST or XOR_CONST)
 *       u8[8]  matrix       (zero-filled unless kind == LINEAR_MAP)
 *   for each constraint in declaration order:
 *       u8     kind         (VOLEITH_GF8_CONSTRAINT_ZERO=0, EQUAL=1, PRODUCT=2,
 *                            PRODUCT3=3)
 *       u32_le a
 *       u32_le b            (0 if the kind has no second operand)
 *       u32_le c            (0 unless kind == PRODUCT or PRODUCT3)
 *       u32_le d            (ONLY when kind == PRODUCT3; absent otherwise)
 *   then seven sections, one per constraint table, in the order below.  Every
 *   section is present; an empty table is absorbed with n_entries = 0.
 *       u8     section tag
 *       u32_le n_entries
 *       the entries in declaration order
 *
 *   0x01 AES norm round-pair (voleith_gf8_norm_entry_t), per entry:
 *       u32_le nst
 *       u8     last_pair       (0 or 1)
 *       u32_le wire[4*nst]     (state_in, norm, s_tilde, k0)
 *   0x02 Grostl norm round-pair (voleith_gf8_grostl_norm_entry_t), per entry:
 *       u32_le nst
 *       u32_le cols
 *       u8     is_q            (0 or 1)
 *       u8     odd_round
 *       u8     shift[8]        (ShiftBytes row shifts)
 *       u32_le wire[3*nst]     (state_in, norm, s_tilde)
 *   0x03 less-than (voleith_gf8_lt_entry_t), per entry:
 *       u32_le width
 *       u32_le wire[2*width]   (A bits then B bits, MSB first)
 *   0x04 degree-7 S-box (voleith_gf8_d7_entry_t), per entry:
 *       u32_le nst
 *       u32_le wire[2*nst]     (in, out)
 *   0x05 AES degree-7 round-pair (voleith_gf8_aes_d7_entry_t), per entry:
 *       u32_le nst
 *       u32_le wire[3*nst]     (state_in, s_tilde, k_odd)
 *   0x06 Grostl degree-7 round-pair (voleith_gf8_grostl_d7_entry_t), per entry:
 *       u32_le nst
 *       u32_le cols
 *       u8     is_q            (0 or 1)
 *       u8     odd_round
 *       u8     shift[8]        (ShiftBytes row shifts)
 *       u32_le wire[2*nst]     (state_in, s_tilde)
 *   0x07 syndrome (voleith_gf8_syndrome_entry_t), per entry:
 *       u32_le t
 *       u32_le idx_bits
 *       u32_le p
 *       u32_le n0
 *       u64_le m_bytes
 *       u8     M[m_bytes]      (the public matrix)
 *       u32_le wire[t*idx_bits] (index bits, MSB first per index)
 *       u32_le wire[p]         (syndrome bits)
 *
 * VOLEITH_GF8_WIRE_ID_INVALID (= UINT32_MAX) in an unused operand position of a
 * wire or of a constraint is normalized to 0, so the fingerprint is stable
 * regardless of which sentinel a producer uses internally.  The wire ids of a
 * section are absorbed as stored.  The pool offsets of an entry (wires_off,
 * bits_off, idx_off, s_off) are storage positions and are not absorbed.
 *
 * qs_degree is in the header because a degree declared through
 * voleith_gf8_circuit_set_max_qs_degree is recorded in no table.
 *
 * The "-v2" suffix in the domain tag pins this layout.  The "-v1" layout
 * (releases before 2.0.0) absorbed the AES norm and Grostl norm tables only
 * when they were not empty, with no tag, and did not absorb qs_degree or the
 * less-than, degree-7 S-box, AES degree-7, Grostl degree-7 and syndrome
 * tables.  Any change to this encoding MUST come with a new tag.
 */

#ifndef VOLEITH_GF8_CIRCUIT_FINGERPRINT_H
#define VOLEITH_GF8_CIRCUIT_FINGERPRINT_H

#include <stddef.h>
#include <stdint.h>

#include "gf8_circuit.h"

#define VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES 16
#define VOLEITH_GF8_CIRCUIT_FINGERPRINT_DOMAIN_TAG "voleith-gf8-circuit-cf-v2"

/*
 * Compute SHAKE-128 of the canonical serialization of *circuit, truncated
 * to VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES bytes, and write the result to
 * out.
 *
 * Returns 0 on success, -1 if circuit or out is NULL.  Does not modify
 * out on failure.
 */
int voleith_gf8_circuit_fingerprint(
    const voleith_gf8_circuit_t *circuit,
    uint8_t out[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES]);

#endif /* VOLEITH_GF8_CIRCUIT_FINGERPRINT_H */
