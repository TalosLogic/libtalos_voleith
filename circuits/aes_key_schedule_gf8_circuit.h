/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * aes_key_schedule_gf8_circuit.h - AES S-box and AES-128/256 key schedule
 * as GF(2⁸) element-level circuits
 *
 * Each wire carries one GF(2⁸) element (one byte).  This header holds the
 * pieces of AES that the norm and d7 circuits share:
 *
 *   voleith_aes_gf8_sbox           one S-box: 1 witness slot (inv_in) and
 *                                  2 assert_product checks
 *   voleith_aes128_gf8_expand_key  AES-128 key schedule: 40 S-boxes
 *   voleith_aes256_gf8_expand_key  AES-256 key schedule: 52 S-boxes
 *
 * The encryption data path is not here.  Use voleith_aes128_norm_gf8_circuit
 * (aes_norm_gf8_circuit.h, v2 parameter sets) or voleith_aes128_d7_gf8_circuit
 * (aes_d7_gf8_circuit.h, v3 parameter sets).  Both call the key schedule
 * below, and their split *_encrypt_rk entry points take the round-key wires
 * it returns, so one schedule can serve several encryptions under one key.
 *
 * All linear operations (RotWord, the word XORs, the affine transform,
 * Frobenius squaring) cost zero VOLE slots.
 *
 * Byte ordering: element k of a key or round-key array is byte k of the
 * key or round key; element 0 is the first byte.
 *
 * The Shipshape registry entries aes/sbox, aes/keyschedule_128 and
 * aes/keyschedule_256 are built from these three functions.
 */

#ifndef VOLEITH_AES_KEY_SCHEDULE_GF8_CIRCUIT_H
#define VOLEITH_AES_KEY_SCHEDULE_GF8_CIRCUIT_H

#include "../proof/gf8_circuit.h"
#include <stdint.h>
#include <stddef.h>

/*
 * AES affine transform matrix (8×8 GF(2), row-major).
 *
 * Applied to the GF(2⁸) inverse element as part of the AES S-box.
 * Row i gives which input bits contribute to output bit i:
 *   out_i = b_i ⊕ b_{i+4 mod 8} ⊕ b_{i+5 mod 8} ⊕ b_{i+6 mod 8} ⊕ b_{i+7 mod 8}
 * (FIPS 197 Section 4.2.1)
 *
 * Exposed here so that other circuits (AES norm, Grøstl) can apply the same
 * affine transform without duplicating the constant.
 */
extern const uint8_t VOLEITH_AES_GF8_AFFINE_MATRIX[8];

/*
 * voleith_aes_gf8_sbox - AES S-box at element level.
 *
 * Takes one wire `in` (the S-box input byte, in AES GF(2⁸) polynomial basis).
 * Internally adds one witness wire `inv_in` (prover supplies in^{-1}, or 0 if
 * in = 0) and two assert_product constraints:
 *   assert_product(in², inv_in, in)    checks: in² · inv_in = in
 *   assert_product(in, inv_in², inv_in) checks: in · inv_in² = inv_in
 * These two constraints together prove inv_in = in^{-1} (Proposition 6.4 from
 * the FAEST spec Section 6.2), with trivial satisfaction at x = y = 0.
 * The affine transform and XOR 0x63 are free (GF(2)-linear gates).
 *
 * Returns the wire holding the S-box output byte.
 * VOLE slot cost: 1 (the inv_in witness wire only; assert_product is free).
 * assert_product count: +2.
 */
voleith_gf8_wire_id voleith_aes_gf8_sbox(voleith_gf8_circuit_t *c,
                                         voleith_gf8_wire_id in);

/*
 * S-box counts of the two key schedules.  These are the inv_in byte counts
 * of the matching witness builders.
 */
#define VOLEITH_AES128_GF8_KS_INVIN_BYTES 40 /* voleith_aes128_gf8_expand_key */
#define VOLEITH_AES256_GF8_KS_INVIN_BYTES 52 /* voleith_aes256_gf8_expand_key */

/*
 * voleith_aes128_gf8_expand_key - AES-128 key schedule as a GF(2⁸) element circuit.
 *
 * Expands 16 key wires into 11 round keys of 16 wires each.  Adds 40
 * witness wires (inv_in per SubWord S-box) and 80 assert_product
 * constraints.  No data-path gates emitted.
 *
 * Callers that encrypt several plaintexts under the same key emit the
 * schedule once and reuse the round-key wires across several
 * voleith_aes128_norm_gf8_encrypt_rk or voleith_aes128_d7_gf8_encrypt_rk
 * calls.
 *
 * The round-key output rk is round-major: rk[round][byte] holds byte
 * `byte` of round key `round`.  The flat .circ signature (key : byte[16])
 * -> (rk : byte[176]) numbers the same wire at flat index 16*round + byte.
 *
 * key[0..15]: 16 GF(2⁸) key-byte wires.
 * rk[0..10][0..15]: receives 11 round keys, 16 wire IDs each.
 */
void voleith_aes128_gf8_expand_key(voleith_gf8_circuit_t *c,
                                   const voleith_gf8_wire_id key[16],
                                   voleith_gf8_wire_id rk[11][16]);

/*
 * voleith_aes256_gf8_expand_key - AES-256 key schedule as a GF(2⁸) element circuit.
 *
 * Expands 32 key wires into 15 round keys of 16 wires each.  Adds 52
 * witness wires (inv_in per SubWord S-box) and 104 assert_product
 * constraints.  No data-path gates emitted.
 *
 * Callers that encrypt several plaintexts under the same key (e.g. the
 * Hirose double-block-length compression) emit the schedule once and
 * reuse the round-key wires across several
 * voleith_aes256_norm_gf8_encrypt_rk or voleith_aes256_d7_gf8_encrypt_rk
 * calls.
 *
 * key[0..31]: 32 GF(2⁸) key-byte wires.
 * rk[0..14][0..15]: receives 15 round keys, 16 wire IDs each.
 */
void voleith_aes256_gf8_expand_key(voleith_gf8_circuit_t *c,
                                   const voleith_gf8_wire_id key[32],
                                   voleith_gf8_wire_id rk[15][16]);

/*
 * voleith_aes128_gf8_expand_key_witness - byte-level key schedule for
 * voleith_aes128_gf8_expand_key.
 *
 * Computes the 40 inv_in values for the key-schedule SubWord S-boxes
 * (in the same circuit-evaluation order the circuit consumes them) and
 * returns the expanded round-key byte table.
 *
 * key[16]:    AES-128 key bytes.
 * inv_out[VOLEITH_AES128_GF8_KS_INVIN_BYTES]: receives the 40 inv_in bytes.
 * rk_out[11][16]: receives the expanded round keys (needed by the
 *                 *_encrypt_rk_witness functions of the norm and d7
 *                 circuits).
 *
 * Caller-supplied buffers.  Internal working state is securely zeroed
 * on return; the caller clears rk_out.
 */
void voleith_aes128_gf8_expand_key_witness(
    const uint8_t key[16], uint8_t inv_out[VOLEITH_AES128_GF8_KS_INVIN_BYTES],
    uint8_t rk_out[11][16]);

/*
 * voleith_aes256_gf8_expand_key_witness - byte-level key schedule for
 * voleith_aes256_gf8_expand_key.
 *
 * Computes the 52 inv_in values for the key-schedule SubWord S-boxes
 * (in the same circuit-evaluation order the circuit consumes them) and
 * returns the expanded round-key byte table.
 *
 * key[32]:    AES-256 key bytes.
 * inv_out[VOLEITH_AES256_GF8_KS_INVIN_BYTES]: receives the 52 inv_in bytes.
 * rk_out[15][16]: receives the expanded round keys (needed by the
 *                 *_encrypt_rk_witness functions of the norm and d7
 *                 circuits).
 *
 * Caller-supplied buffers.  Internal working state is securely zeroed
 * on return; the caller clears rk_out.
 */
void voleith_aes256_gf8_expand_key_witness(
    const uint8_t key[32], uint8_t inv_out[VOLEITH_AES256_GF8_KS_INVIN_BYTES],
    uint8_t rk_out[15][16]);

#endif /* VOLEITH_AES_KEY_SCHEDULE_GF8_CIRCUIT_H */
