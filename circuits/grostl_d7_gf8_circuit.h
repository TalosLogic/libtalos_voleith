/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * grostl_d7_gf8_circuit.h - Grostl-256 and Grostl-512 as GF(2^8) element
 * circuits with the FAEST v3 degree-7 S-box (ticket G1).
 *
 * Sibling of grostl_norm_gf8_circuit.h: same hash function, same public
 * output (verified against the norm circuit and the NIST KATs), but
 * each pair of permutation rounds commits only the odd-round reset state
 * s_tilde and proves both S-box layers with the degree-7 conjugate / Frobenius
 * evaluation (FAEST v3 sections 7.4 / A.2) instead of the norm form's packed
 * 4-bit subfield norms.  Dropping the per-S-box norm representation is the
 * witness win: the norm twin commits nst/2 packed-norm bytes plus nst s_tilde
 * bytes per pair-permutation; the d7 twin commits only the nst s_tilde bytes.
 * Grostl has no secret key schedule, so the saving is clean.
 *
 * The linear layer (ShiftBytes / MixBytes / padding / IV injection) is shared
 * verbatim with the norm circuit through grostl_gf8_internal.h; the
 * degree-7 round-pair relation is asserted by
 * voleith_gf8_assert_grostl_d7_roundpair (proof/gf8_circuit.h), which reuses the
 * A1 degree-7 S-box-eval core.  See grostl_d7_gf8_circuit.c for the data path.
 */

#ifndef VOLEITH_GROSTL_D7_GF8_CIRCUIT_H
#define VOLEITH_GROSTL_D7_GF8_CIRCUIT_H

#include "../proof/gf8_circuit.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ================================================================
 * Full-hash circuit builders.  msg is a caller-declared run of witness
 * wires; the circuit appends its own reset-state (s_tilde) witnesses.
 *
 * A msg_bytes whose padded block count would wrap (the last 72 values of
 * size_t for Grostl-256, the last 136 for Grostl-512) is refused: the
 * circuit builder marks the circuit failed (voleith_gf8_circuit_ok() is 0;
 * out holds the wires of the hash of the empty message), the witness
 * builder writes nothing, and the size function returns 0, as it does for
 * a size that does not fit a size_t.
 * ================================================================ */

/* Grostl-256 over GF(2^8) byte-wires, degree-7 S-box.  out is the 32-byte
 * digest. */
void voleith_grostl256_d7_gf8_circuit(voleith_gf8_circuit_t *c,
                                      const voleith_gf8_wire_id *msg,
                                      size_t msg_bytes,
                                      voleith_gf8_wire_id out[32]);

/* Grostl-512 over GF(2^8) byte-wires, degree-7 S-box.  out is the 64-byte
 * digest. */
void voleith_grostl512_d7_gf8_circuit(voleith_gf8_circuit_t *c,
                                      const voleith_gf8_wire_id *msg,
                                      size_t msg_bytes,
                                      voleith_gf8_wire_id out[64]);

/* Witness-array size (in bytes) required by grostl{256,512}_d7_gf8_build
 * _witness: msg_bytes followed by the per-pair s_tilde witnesses. */
size_t voleith_grostl256_d7_gf8_witness_bytes(size_t msg_bytes);
size_t voleith_grostl512_d7_gf8_witness_bytes(size_t msg_bytes);

/* Construct the full witness array for grostl{256,512}_d7_gf8_circuit.
 * witness must hold grostl{256,512}_d7_gf8_witness_bytes(msg_bytes). */
void voleith_grostl256_d7_gf8_build_witness(const uint8_t *msg,
                                            size_t msg_bytes, uint8_t *witness);
void voleith_grostl512_d7_gf8_build_witness(const uint8_t *msg,
                                            size_t msg_bytes, uint8_t *witness);

/*
 * The fixed-input node functions (one, two and N compressions from a given
 * chaining value) are internal: circuits/grostl_gf8_node_internal.h.  They
 * take the chaining value as an argument, and no public function of the
 * library has an IV or chaining-value parameter.  The public form of a
 * Grostl node hash is a node-hash vtable (node_hash_vt.h), whose IV is
 * fixed.  (The Hirose and AES-DM inner nodes have no IV: one child takes
 * its place.  docs/CIRCUIT_DESIGN.md, "L as IV" and the note on siblings.)
 */

/*
 * Solve one Grostl degree-7 round-pair's committed witness from its inputs.
 * state_in[nst] is the even-round SubBytes input (the gadget's state_in pool
 * wires, i.e. state XOR the public even AddRoundConstant); (cols, shift, is_q,
 * odd_round) are the gadget entry's parameters.  Writes the nst-byte s_tilde
 * reset state (no packed-norm bytes, unlike the norm twin).  Used by a generic
 * witness generator to fill witnesses from already-evaluated input wire values.
 * shift has 8 entries (ROWS).
 */
void voleith_grostl_d7_gf8_solve_pair(const uint8_t *state_in, unsigned int nst,
                                      unsigned int cols, const uint8_t shift[8],
                                      int is_q, unsigned int odd_round,
                                      uint8_t *s_tilde_out);

#ifdef __cplusplus
}
#endif

#endif /* VOLEITH_GROSTL_D7_GF8_CIRCUIT_H */
