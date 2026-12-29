/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * circuit_public.h - which wires of a circuit are public (internal).
 *
 * NOT part of the public API.
 *
 * A wire is public when the verifier can compute its value: an instance
 * wire, a constant, or a gate that costs no VOLE slot (XOR, NOT, XOR with a
 * constant, linear map, square, scale by an instance wire) all of whose
 * operands are public.  A public wire has a zero VOLE tag.  A witness wire
 * and the output of a multiplication (AND) gate are committed, so they are
 * not public, whatever the operands of the gate.
 *
 * The syndrome wires s of a syndrome constraint must be public: the prover
 * and the verifier fold them in as known values, with no tag, and an honest
 * proof over a committed s does not verify.  The circuit validators and the
 * Shipshape parser use the functions below to refuse such an entry.
 */

#ifndef VOLEITH_CIRCUIT_PUBLIC_H
#define VOLEITH_CIRCUIT_PUBLIC_H

#include "circuit.h"
#include "gf16_circuit.h"
#include "gf8_circuit.h"

#include <stddef.h>
#include <stdint.h>

/*
 * Mark the wires [from, to) of c in `bits`: bit i mod 8 of byte i / 8 is set
 * when wire i is public and cleared when it is not.  The wires below `from`
 * must already be marked, so that a caller can extend the map as the circuit
 * grows; `to` must not exceed the wire count and `bits` must hold
 * (to + 7) / 8 bytes.  A gate whose operand is not an earlier wire is marked
 * not public.
 */
void voleith_circuit_mark_public(const voleith_circuit_t *c, uint8_t *bits,
                                 size_t from, size_t to);
void voleith_gf8_circuit_mark_public(const voleith_gf8_circuit_t *c,
                                     uint8_t *bits, size_t from, size_t to);
void voleith_gf16_circuit_mark_public(const voleith_gf16_circuit_t *c,
                                      uint8_t *bits, size_t from, size_t to);

#endif /* VOLEITH_CIRCUIT_PUBLIC_H */
