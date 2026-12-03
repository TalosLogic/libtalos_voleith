/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * aes_cmac_d7_gf8_circuit.h - AES-CMAC as a GF(2^8) element circuit (RFC 4493)
 * with the FAEST v3 degree-7 meet-in-the-middle S-box.
 *
 * Drop-in sibling of aes_cmac_gf8_circuit.h / aes_cmac_norm_gf8_circuit.h: same
 * MAC (same tag, RFC 4493), but each inner AES call uses the degree-7 data
 * path, so the per-call witness is smaller (120 bytes AES-128, 164 AES-256, vs
 * frozen 200/276 and norm 160/220).  The CMAC mode logic is shared verbatim
 * with the frozen and norm circuits through aes_cmac_gf8_internal.h (variant 2).
 * Each inner AES block produces a committed output, so CBC-MAC chaining works
 * exactly as for the other twins.
 */

#ifndef VOLEITH_AES_CMAC_D7_GF8_CIRCUIT_H
#define VOLEITH_AES_CMAC_D7_GF8_CIRCUIT_H

#include "../proof/gf8_circuit.h"
#include "aes_d7_gf8_circuit.h" /* AES{128,256}_D7_GF8_WITNESS_BYTES */
#include <stddef.h>
#include <stdint.h>

/*
 * aes_cmac_d7_gf8_circuit - AES-CMAC, degree-7 S-box data path.  Arguments
 * match aes_cmac_gf8_circuit: key (key_bytes = 16 or 32), message
 * (message_bytes, may be NULL when 0), tag receives the 16-byte CMAC tag.
 */
void aes_cmac_d7_gf8_circuit(voleith_gf8_circuit_t *c, const gf8_wire_id *key,
                             size_t key_bytes, const gf8_wire_id *message,
                             size_t message_bytes, gf8_wire_id tag[16]);

/*
 * Total number of AES calls: 1 (subkey) + n_cbc, where
 * n_cbc = max(1, ceil(message_bytes / 16)).  Same as the frozen circuit.
 */
static inline size_t
aes_cmac_d7_gf8_n_aes_calls(size_t message_bytes)
{
    size_t n_full = message_bytes / 16;
    int needs_padding = (message_bytes == 0) || (message_bytes % 16 != 0);
    return (needs_padding ? n_full + 1 : n_full) + 1;
}

/*
 * Required witness buffer size for aes_cmac_d7_gf8_build_witness:
 *   key_bytes + n_aes_calls * inv_per_call
 * where inv_per_call = AES128_D7_GF8_WITNESS_BYTES - 16 (AES-128) or
 * AES256_D7_GF8_WITNESS_BYTES - 32 (AES-256).
 */
static inline size_t
aes_cmac_d7_gf8_witness_bytes(size_t key_bytes, size_t message_bytes)
{
    size_t inv_per_call = (key_bytes == 16)
                              ? (AES128_D7_GF8_WITNESS_BYTES - 16u)
                              : (AES256_D7_GF8_WITNESS_BYTES - 32u);
    return key_bytes +
           aes_cmac_d7_gf8_n_aes_calls(message_bytes) * inv_per_call;
}

/*
 * aes_cmac_d7_gf8_build_witness - construct the CMAC witness (key prefix then
 * the per-call degree-7 inv_in bytes, in call order) and optionally return the
 * tag.  Mirror of aes_cmac_norm_gf8_build_witness.
 */
void aes_cmac_d7_gf8_build_witness(const uint8_t *key, size_t key_bytes,
                                   const uint8_t *message, size_t message_bytes,
                                   uint8_t *witness_out, uint8_t tag_out[16]);

#endif /* VOLEITH_AES_CMAC_D7_GF8_CIRCUIT_H */
