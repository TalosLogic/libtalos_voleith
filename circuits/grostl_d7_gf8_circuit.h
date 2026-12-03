/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * grostl_d7_gf8_circuit.h - Grostl-256 and Grostl-512 as GF(2^8) element
 * circuits with the FAEST v3 degree-7 S-box (ticket G1).
 *
 * Drop-in sibling of grostl_norm_gf8_circuit.h: same hash function, same public
 * output (verified against the frozen / norm circuits and the NIST KATs), but
 * each pair of permutation rounds commits only the odd-round reset state
 * s_tilde and proves both S-box layers with the degree-7 conjugate / Frobenius
 * evaluation (FAEST v3 sections 7.4 / A.2) instead of the norm form's packed
 * 4-bit subfield norms.  Dropping the per-S-box norm representation is the
 * witness win: the norm twin commits nst/2 packed-norm bytes plus nst s_tilde
 * bytes per pair-permutation; the d7 twin commits only the nst s_tilde bytes.
 * Grostl has no secret key schedule, so the saving is clean.
 *
 * The linear layer (ShiftBytes / MixBytes / padding / IV injection) is shared
 * verbatim with the frozen / norm circuits through grostl_gf8_internal.h; the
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
 * ================================================================ */

/* Grostl-256 over GF(2^8) byte-wires, degree-7 S-box.  out is the 32-byte
 * digest. */
void grostl256_d7_gf8_circuit(voleith_gf8_circuit_t *c, const gf8_wire_id *msg,
                              size_t msg_bytes, gf8_wire_id out[32]);

/* Grostl-512 over GF(2^8) byte-wires, degree-7 S-box.  out is the 64-byte
 * digest. */
void grostl512_d7_gf8_circuit(voleith_gf8_circuit_t *c, const gf8_wire_id *msg,
                              size_t msg_bytes, gf8_wire_id out[64]);

/* Witness-array size (in bytes) required by grostl{256,512}_d7_gf8_build
 * _witness: msg_bytes followed by the per-pair s_tilde witnesses. */
size_t grostl256_d7_gf8_witness_bytes(size_t msg_bytes);
size_t grostl512_d7_gf8_witness_bytes(size_t msg_bytes);

/* Construct the full witness array for grostl{256,512}_d7_gf8_circuit.
 * witness must hold grostl{256,512}_d7_gf8_witness_bytes(msg_bytes). */
void grostl256_d7_gf8_build_witness(const uint8_t *msg, size_t msg_bytes,
                                    uint8_t *witness);
void grostl512_d7_gf8_build_witness(const uint8_t *msg, size_t msg_bytes,
                                    uint8_t *witness);

/* ================================================================
 * Fixed-input single-compression node circuits: H = Omega(f(iv, block)).
 * iv is injected as public constant wires; block is caller-declared.
 * ================================================================ */

void grostl256_d7_gf8_node_circuit(voleith_gf8_circuit_t *c,
                                   const uint8_t iv[64],
                                   const gf8_wire_id block[64],
                                   gf8_wire_id out[32]);
void grostl512_d7_gf8_node_circuit(voleith_gf8_circuit_t *c,
                                   const uint8_t iv[128],
                                   const gf8_wire_id block[128],
                                   gf8_wire_id out[64]);

/* ================================================================
 * Fixed-input multi-block node circuits:
 * H = Omega(f(... f(f(iv, block0), block1) ..., block_{k-1})).  No MD padding.
 * ================================================================ */

void grostl256_d7_gf8_node2_circuit(voleith_gf8_circuit_t *c,
                                    const uint8_t iv[64],
                                    const gf8_wire_id block[128],
                                    gf8_wire_id out[32]);
void grostl512_d7_gf8_node2_circuit(voleith_gf8_circuit_t *c,
                                    const uint8_t iv[128],
                                    const gf8_wire_id block[256],
                                    gf8_wire_id out[64]);

void grostl256_d7_gf8_nodeN_circuit(voleith_gf8_circuit_t *c,
                                    const uint8_t iv[64],
                                    const gf8_wire_id *blocks, size_t n_blocks,
                                    gf8_wire_id out[32]);

/* ================================================================
 * Node-circuit witness (inv_in) sizes and builders.  Each fills inv_out with
 * the per-pair s_tilde witnesses in circuit-evaluation order, excluding the
 * caller-declared block bytes.
 * ================================================================ */

size_t grostl256_d7_gf8_node_invin_bytes(void);
size_t grostl512_d7_gf8_node_invin_bytes(void);
size_t grostl256_d7_gf8_node2_invin_bytes(void);
size_t grostl512_d7_gf8_node2_invin_bytes(void);
size_t grostl256_d7_gf8_nodeN_invin_bytes(size_t n_blocks);

void grostl256_d7_gf8_node_build_witness(const uint8_t iv[64],
                                         const uint8_t block[64],
                                         uint8_t *inv_out);
void grostl512_d7_gf8_node_build_witness(const uint8_t iv[128],
                                         const uint8_t block[128],
                                         uint8_t *inv_out);
void grostl256_d7_gf8_node2_build_witness(const uint8_t iv[64],
                                          const uint8_t block[128],
                                          uint8_t *inv_out);
void grostl512_d7_gf8_node2_build_witness(const uint8_t iv[128],
                                          const uint8_t block[256],
                                          uint8_t *inv_out);
void grostl256_d7_gf8_nodeN_build_witness(const uint8_t iv[64],
                                          const uint8_t *blocks,
                                          size_t n_blocks, uint8_t *inv_out);

/*
 * Solve one Grostl degree-7 round-pair's committed witness from its inputs.
 * state_in[nst] is the even-round SubBytes input (the gadget's state_in pool
 * wires, i.e. state XOR the public even AddRoundConstant); (cols, shift, is_q,
 * odd_round) are the gadget entry's parameters.  Writes the nst-byte s_tilde
 * reset state (no packed-norm bytes, unlike the norm twin).  Used by a generic
 * witness generator to fill witnesses from already-evaluated input wire values.
 * shift has 8 entries (ROWS).
 */
void grostl_d7_gf8_solve_pair(const uint8_t *state_in, unsigned int nst,
                              unsigned int cols, const uint8_t shift[8],
                              int is_q, unsigned int odd_round,
                              uint8_t *s_tilde_out);

#ifdef __cplusplus
}
#endif

#endif /* VOLEITH_GROSTL_D7_GF8_CIRCUIT_H */
