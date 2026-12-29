/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * node_hash_hirose_norm_gf8.h - Hirose double-block node hash, FAEST
 * paired-round norm S-box data path.
 *
 * voleith_node_hash_hirose_norm / _hirose_fixed32_norm /
 * _hirose_fixed96_norm.  The node output is that of the 1.x vts of the
 * same names without the suffix (same Hirose construction, same IV and
 * c constants, same 128-bit collision resistance, same 14 AES-256
 * rounds), so a 1.x tree keeps its root.  The two inner AES-256
 * encryptions per iteration commit packed 4-bit subfield norms, so the
 * per-iteration witness is 388 bytes: 52 for the one key schedule (one
 * inverse byte per S-box) + 2*168 for the two encryptions.  Round count
 * and the dense c constants do not depend on the data path, so the
 * dense-c / full-round quantum-collision posture is preserved.
 *
 * The construction bodies are shared verbatim with the d7 vts through
 * node_hash_hirose_gf8_internal.h.  The vt instances are declared in
 * node_hash_vt.h (the umbrella vt header).
 */

#ifndef VOLEITH_NODE_HASH_HIROSE_NORM_GF8_H
#define VOLEITH_NODE_HASH_HIROSE_NORM_GF8_H

#include "../proof/gf8_circuit.h"
#include "node_hash_vt.h"
#include <stddef.h>
#include <stdint.h>

/*
 * Per-iteration inv_in witness bytes for the norm data path:
 *   VOLEITH_AES256_GF8_KS_INVIN_BYTES (52)
 *     + 2 * VOLEITH_AES256_NORM_GF8_ENC_INVIN_BYTES (168)
 *   = 388.
 * Exposed as a #define for stack buffers and via the
 * voleith_hirose_norm_gf8_iteration_witness_bytes() accessor.
 */
#define HIROSE_NORM_GF8_ITERATION_WITNESS_BYTES 388

size_t voleith_hirose_norm_gf8_iteration_witness_bytes(void);

/*
 * voleith_hirose_norm_gf8_iteration_circuit / _build_witness - one Hirose
 * iteration with the norm encryptions:
 *
 *   K = H || M (AES-256 key),
 *   G_out = AES_K(G) XOR G,  H_out = AES_K(G XOR c) XOR G XOR c.
 *
 * G, H, M are 16 wires (bytes) each, c_const is the 16-byte iteration
 * constant, G_out / H_out receive the outputs (in build_witness either
 * may be NULL; in the circuit they may alias G / H).  inv_out receives
 * the 388 witness bytes.  Exposed so the iteration primitive can be
 * tested directly.
 */
void voleith_hirose_norm_gf8_iteration_circuit(voleith_gf8_circuit_t *c,
                                               const voleith_gf8_wire_id G[16],
                                               const voleith_gf8_wire_id H[16],
                                               const voleith_gf8_wire_id M[16],
                                               const uint8_t c_const[16],
                                               voleith_gf8_wire_id G_out[16],
                                               voleith_gf8_wire_id H_out[16]);

void voleith_hirose_norm_gf8_iteration_build_witness(
    const uint8_t G[16], const uint8_t H[16], const uint8_t M[16],
    const uint8_t c_const[16],
    uint8_t inv_out[HIROSE_NORM_GF8_ITERATION_WITNESS_BYTES], uint8_t G_out[16],
    uint8_t H_out[16]);

#endif /* VOLEITH_NODE_HASH_HIROSE_NORM_GF8_H */
