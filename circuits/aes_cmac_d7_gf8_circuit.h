/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * aes_cmac_d7_gf8_circuit.h - AES-CMAC as a GF(2^8) element circuit (RFC 4493)
 * with the FAEST v3 degree-7 meet-in-the-middle S-box.
 *
 * Sibling of aes_cmac_norm_gf8_circuit.h: same MAC (same tag, RFC 4493), but
 * each inner AES call uses the degree-7 data path, so the per-call witness is
 * smaller (120 bytes AES-128, 164 AES-256, vs norm 160/220).  The CMAC mode
 * logic is shared verbatim with the norm circuit through
 * aes_cmac_gf8_internal.h (variant 2).  Each inner AES block produces a
 * committed output, so CBC-MAC chaining works exactly as for norm.
 */

#ifndef VOLEITH_AES_CMAC_D7_GF8_CIRCUIT_H
#define VOLEITH_AES_CMAC_D7_GF8_CIRCUIT_H

#include "../proof/gf8_circuit.h"
#include "aes_d7_gf8_circuit.h" /* AES{128,256}_D7_GF8_WITNESS_BYTES */
#include <stddef.h>
#include <stdint.h>

/*
 * voleith_aes_cmac_d7_gf8_circuit - AES-CMAC, degree-7 S-box data path.
 * Arguments: key (key_bytes = 16 or 32 wires), message (message_bytes wires,
 * may be NULL when 0), tag receives the 16 wires of the CMAC tag.  On another
 * key length or a NULL key, tag or (with message_bytes > 0) message, nothing
 * is added, tag is filled with VOLEITH_GF8_WIRE_ID_INVALID and
 * voleith_gf8_circuit_ok() returns 0 from then on; the witness builder below
 * then writes nothing.
 */
void voleith_aes_cmac_d7_gf8_circuit(voleith_gf8_circuit_t *c,
                                     const voleith_gf8_wire_id *key,
                                     size_t key_bytes,
                                     const voleith_gf8_wire_id *message,
                                     size_t message_bytes,
                                     voleith_gf8_wire_id tag[16]);

/*
 * Total number of AES calls: 1 (subkey) + n_cbc, where
 * n_cbc = max(1, ceil(message_bytes / 16)).
 */
static inline size_t
voleith_aes_cmac_d7_gf8_n_aes_calls(size_t message_bytes)
{
    size_t n_full = message_bytes / 16;
    int needs_padding = (message_bytes == 0) || (message_bytes % 16 != 0);
    return (needs_padding ? n_full + 1 : n_full) + 1;
}

/*
 * Required witness buffer size for voleith_aes_cmac_d7_gf8_build_witness:
 *   key_bytes + n_aes_calls * inv_per_call
 * where inv_per_call = VOLEITH_AES128_D7_GF8_WITNESS_BYTES - 16 (AES-128) or
 * VOLEITH_AES256_D7_GF8_WITNESS_BYTES - 32 (AES-256).
 */
static inline size_t
voleith_aes_cmac_d7_gf8_witness_bytes(size_t key_bytes, size_t message_bytes)
{
    size_t inv_per_call = (key_bytes == 16)
                              ? (VOLEITH_AES128_D7_GF8_WITNESS_BYTES - 16u)
                              : (VOLEITH_AES256_D7_GF8_WITNESS_BYTES - 32u);
    return key_bytes +
           voleith_aes_cmac_d7_gf8_n_aes_calls(message_bytes) * inv_per_call;
}

/*
 * voleith_aes_cmac_d7_gf8_build_witness - construct the CMAC witness (key prefix then
 * the per-call degree-7 inv_in bytes, in call order) and optionally return the
 * tag.  Mirror of voleith_aes_cmac_norm_gf8_build_witness, with the same
 * return value: 0, or -1 on a refused argument with nothing written.
 */
int voleith_aes_cmac_d7_gf8_build_witness(const uint8_t *key, size_t key_bytes,
                                          const uint8_t *message,
                                          size_t message_bytes,
                                          uint8_t *witness_out,
                                          uint8_t tag_out[16]);

#endif /* VOLEITH_AES_CMAC_D7_GF8_CIRCUIT_H */
