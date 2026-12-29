/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * grostl_norm_gf8_circuit.h - Grostl-256 and Grostl-512 as GF(2^8) element
 * circuits with the FAEST paired-round norm S-box.
 *
 * The hash is Grostl (output verified against the NIST KATs).  Each pair of
 * permutation rounds commits packed 4-bit subfield norms for the even round
 * and the full reset state for the odd round, an average of 6 committed bits
 * per S-box.  Grostl has no key schedule.
 *
 * The linear layer (ShiftBytes / MixBytes / padding / IV injection) is shared
 * verbatim with the d7 circuit through grostl_gf8_internal.h; the norm
 * round-pair relation is asserted by voleith_gf8_assert_grostl_norm_roundpair
 * (proof/gf8_circuit.h).  See grostl_norm_gf8_circuit.c for the data path.
 */

#ifndef VOLEITH_GROSTL_NORM_GF8_CIRCUIT_H
#define VOLEITH_GROSTL_NORM_GF8_CIRCUIT_H

#include "../proof/gf8_circuit.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ================================================================
 * Full-hash circuit builders.  msg is a caller-declared run of witness
 * wires; the circuit appends its own packed-norm and reset-state witnesses.
 *
 * A msg_bytes whose padded block count would wrap (the last 72 values of
 * size_t for Grostl-256, the last 136 for Grostl-512) is refused: the
 * circuit builder marks the circuit failed (voleith_gf8_circuit_ok() is 0;
 * out holds the wires of the hash of the empty message), the witness
 * builder writes nothing, and the size function returns 0, as it does for
 * a size that does not fit a size_t.
 * ================================================================ */

/* Grostl-256 over GF(2^8) byte-wires, norm S-box.  out is the 32-byte digest. */
void voleith_grostl256_norm_gf8_circuit(voleith_gf8_circuit_t *c,
                                        const voleith_gf8_wire_id *msg,
                                        size_t msg_bytes,
                                        voleith_gf8_wire_id out[32]);

/* Grostl-512 over GF(2^8) byte-wires, norm S-box.  out is the 64-byte digest. */
void voleith_grostl512_norm_gf8_circuit(voleith_gf8_circuit_t *c,
                                        const voleith_gf8_wire_id *msg,
                                        size_t msg_bytes,
                                        voleith_gf8_wire_id out[64]);

/* Witness-array size (in bytes) required by grostl{256,512}_norm_gf8_build
 * _witness: msg_bytes followed by the per-pair norm witnesses. */
size_t voleith_grostl256_norm_gf8_witness_bytes(size_t msg_bytes);
size_t voleith_grostl512_norm_gf8_witness_bytes(size_t msg_bytes);

/* Construct the full witness array for grostl{256,512}_norm_gf8_circuit.
 * witness must hold grostl{256,512}_norm_gf8_witness_bytes(msg_bytes). */
void voleith_grostl256_norm_gf8_build_witness(const uint8_t *msg,
                                              size_t msg_bytes,
                                              uint8_t *witness);
void voleith_grostl512_norm_gf8_build_witness(const uint8_t *msg,
                                              size_t msg_bytes,
                                              uint8_t *witness);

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
 * Solve one Grostl norm round-pair's committed witnesses from its inputs.
 * state_in[nst] is the even-round SubBytes input (the gadget's state_in pool
 * wires, i.e. state XOR the public even AddRoundConstant); (cols, shift, is_q,
 * odd_round) are the gadget entry's parameters.  Writes nst/2 packed-norm
 * bytes and the nst-byte s_tilde reset state.  Used by a generic witness
 * generator to fill norm witnesses from already-evaluated input wire values.
 * shift has 8 entries (ROWS).
 */
void voleith_grostl_norm_gf8_solve_pair(const uint8_t *state_in,
                                        unsigned int nst, unsigned int cols,
                                        const uint8_t shift[8], int is_q,
                                        unsigned int odd_round,
                                        uint8_t *packed_out,
                                        uint8_t *s_tilde_out);

#ifdef __cplusplus
}
#endif

#endif /* VOLEITH_GROSTL_NORM_GF8_CIRCUIT_H */
