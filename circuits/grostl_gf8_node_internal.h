/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * grostl_gf8_node_internal.h - fixed-input Grostl node functions, norm and
 * degree-7 form.  Internal: not part of the public API.
 *
 * H = Omega(f(... f(iv, block0) ..., block_{k-1})) from a chaining value iv
 * given by the caller.  The library's callers pass fixed values only: the
 * node-hash vtables (node_hash_grostl_gf8_internal.h) and the opener KDF
 * (rs_opener_gf8_circuit.c), whose iv is derived from a public domain
 * separator.  The functions were public before 2.0.0; they were made
 * internal so that no public function has an IV or chaining-value
 * parameter: an initial value written by a caller is outside the
 * free-start analysis the library relies on for its node hashes
 * (docs/CIRCUIT_DESIGN.md, "Hirose vs fixed-input Grostl").
 */

#ifndef VOLEITH_GROSTL_GF8_NODE_INTERNAL_H
#define VOLEITH_GROSTL_GF8_NODE_INTERNAL_H

#include "../proof/gf8_circuit.h"
#include <stddef.h>
#include <stdint.h>

/* ================================================================
 * Norm form (degree 3).
 * ================================================================ */

/* ================================================================
 * Fixed-input single-compression node circuits: H = Omega(f(iv, block)).
 * iv is injected as public constant wires; block is caller-declared.
 * ================================================================ */

void voleith_grostl256_norm_gf8_node_circuit(
    voleith_gf8_circuit_t *c, const uint8_t iv[64],
    const voleith_gf8_wire_id block[64], voleith_gf8_wire_id out[32]);
void voleith_grostl512_norm_gf8_node_circuit(
    voleith_gf8_circuit_t *c, const uint8_t iv[128],
    const voleith_gf8_wire_id block[128], voleith_gf8_wire_id out[64]);

/* ================================================================
 * Fixed-input multi-block node circuits:
 * H = Omega(f(... f(f(iv, block0), block1) ..., block_{k-1})).  No MD padding.
 * ================================================================ */

void voleith_grostl256_norm_gf8_node2_circuit(
    voleith_gf8_circuit_t *c, const uint8_t iv[64],
    const voleith_gf8_wire_id block[128], voleith_gf8_wire_id out[32]);
void voleith_grostl512_norm_gf8_node2_circuit(
    voleith_gf8_circuit_t *c, const uint8_t iv[128],
    const voleith_gf8_wire_id block[256], voleith_gf8_wire_id out[64]);

void voleith_grostl256_norm_gf8_nodeN_circuit(voleith_gf8_circuit_t *c,
                                              const uint8_t iv[64],
                                              const voleith_gf8_wire_id *blocks,
                                              size_t n_blocks,
                                              voleith_gf8_wire_id out[32]);

/* ================================================================
 * Node-circuit witness (inv_in) sizes and builders.  Each fills inv_out with
 * the per-pair norm witnesses in circuit-evaluation order, excluding the
 * caller-declared block bytes.
 * ================================================================ */

size_t voleith_grostl256_norm_gf8_node_invin_bytes(void);
size_t voleith_grostl512_norm_gf8_node_invin_bytes(void);
size_t voleith_grostl256_norm_gf8_node2_invin_bytes(void);
size_t voleith_grostl512_norm_gf8_node2_invin_bytes(void);
size_t voleith_grostl256_norm_gf8_nodeN_invin_bytes(size_t n_blocks);

void voleith_grostl256_norm_gf8_node_build_witness(const uint8_t iv[64],
                                                   const uint8_t block[64],
                                                   uint8_t *inv_out);
void voleith_grostl512_norm_gf8_node_build_witness(const uint8_t iv[128],
                                                   const uint8_t block[128],
                                                   uint8_t *inv_out);
void voleith_grostl256_norm_gf8_node2_build_witness(const uint8_t iv[64],
                                                    const uint8_t block[128],
                                                    uint8_t *inv_out);
void voleith_grostl512_norm_gf8_node2_build_witness(const uint8_t iv[128],
                                                    const uint8_t block[256],
                                                    uint8_t *inv_out);
void voleith_grostl256_norm_gf8_nodeN_build_witness(const uint8_t iv[64],
                                                    const uint8_t *blocks,
                                                    size_t n_blocks,
                                                    uint8_t *inv_out);

/* ================================================================
 * Degree-7 form.
 * ================================================================ */

/* ================================================================
 * Fixed-input single-compression node circuits: H = Omega(f(iv, block)).
 * iv is injected as public constant wires; block is caller-declared.
 * ================================================================ */

void voleith_grostl256_d7_gf8_node_circuit(voleith_gf8_circuit_t *c,
                                           const uint8_t iv[64],
                                           const voleith_gf8_wire_id block[64],
                                           voleith_gf8_wire_id out[32]);
void voleith_grostl512_d7_gf8_node_circuit(voleith_gf8_circuit_t *c,
                                           const uint8_t iv[128],
                                           const voleith_gf8_wire_id block[128],
                                           voleith_gf8_wire_id out[64]);

/* ================================================================
 * Fixed-input multi-block node circuits:
 * H = Omega(f(... f(f(iv, block0), block1) ..., block_{k-1})).  No MD padding.
 * ================================================================ */

void voleith_grostl256_d7_gf8_node2_circuit(
    voleith_gf8_circuit_t *c, const uint8_t iv[64],
    const voleith_gf8_wire_id block[128], voleith_gf8_wire_id out[32]);
void voleith_grostl512_d7_gf8_node2_circuit(
    voleith_gf8_circuit_t *c, const uint8_t iv[128],
    const voleith_gf8_wire_id block[256], voleith_gf8_wire_id out[64]);

void voleith_grostl256_d7_gf8_nodeN_circuit(voleith_gf8_circuit_t *c,
                                            const uint8_t iv[64],
                                            const voleith_gf8_wire_id *blocks,
                                            size_t n_blocks,
                                            voleith_gf8_wire_id out[32]);

/* ================================================================
 * Node-circuit witness (inv_in) sizes and builders.  Each fills inv_out with
 * the per-pair s_tilde witnesses in circuit-evaluation order, excluding the
 * caller-declared block bytes.
 * ================================================================ */

size_t voleith_grostl256_d7_gf8_node_invin_bytes(void);
size_t voleith_grostl512_d7_gf8_node_invin_bytes(void);
size_t voleith_grostl256_d7_gf8_node2_invin_bytes(void);
size_t voleith_grostl512_d7_gf8_node2_invin_bytes(void);
size_t voleith_grostl256_d7_gf8_nodeN_invin_bytes(size_t n_blocks);

void voleith_grostl256_d7_gf8_node_build_witness(const uint8_t iv[64],
                                                 const uint8_t block[64],
                                                 uint8_t *inv_out);
void voleith_grostl512_d7_gf8_node_build_witness(const uint8_t iv[128],
                                                 const uint8_t block[128],
                                                 uint8_t *inv_out);
void voleith_grostl256_d7_gf8_node2_build_witness(const uint8_t iv[64],
                                                  const uint8_t block[128],
                                                  uint8_t *inv_out);
void voleith_grostl512_d7_gf8_node2_build_witness(const uint8_t iv[128],
                                                  const uint8_t block[256],
                                                  uint8_t *inv_out);
void voleith_grostl256_d7_gf8_nodeN_build_witness(const uint8_t iv[64],
                                                  const uint8_t *blocks,
                                                  size_t n_blocks,
                                                  uint8_t *inv_out);

#endif /* VOLEITH_GROSTL_GF8_NODE_INTERNAL_H */
