/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * aes_cmac_norm_gf8_circuit.h - AES-CMAC as a GF(2^8) element circuit (RFC
 * 4493) with the FAEST paired-round norm S-box.
 *
 * The MAC is AES-CMAC (same tag, RFC 4493).  Each inner AES call commits
 * packed 4-bit subfield norms on its data path: 160 witness bytes per AES-128
 * call, 220 per AES-256 call.  The CMAC mode logic is shared verbatim with
 * the d7 circuit through aes_cmac_gf8_internal.h.
 */

#ifndef VOLEITH_AES_CMAC_NORM_GF8_CIRCUIT_H
#define VOLEITH_AES_CMAC_NORM_GF8_CIRCUIT_H

#include "../proof/gf8_circuit.h"
#include "aes_norm_gf8_circuit.h" /* AES{128,256}_NORM_GF8_WITNESS_BYTES */
#include <stddef.h>
#include <stdint.h>

/*
 * voleith_aes_cmac_norm_gf8_circuit - AES-CMAC, norm S-box data path.
 * Arguments: key (key_bytes = 16 or 32 wires), message (message_bytes wires,
 * may be NULL when 0), tag receives the 16 wires of the CMAC tag.  On another
 * key length or a NULL key, tag or (with message_bytes > 0) message, nothing
 * is added, tag is filled with VOLEITH_GF8_WIRE_ID_INVALID and
 * voleith_gf8_circuit_ok() returns 0 from then on; the witness builder below
 * then writes nothing.
 */
void voleith_aes_cmac_norm_gf8_circuit(voleith_gf8_circuit_t *c,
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
voleith_aes_cmac_norm_gf8_n_aes_calls(size_t message_bytes)
{
    size_t n_full = message_bytes / 16;
    int needs_padding = (message_bytes == 0) || (message_bytes % 16 != 0);
    return (needs_padding ? n_full + 1 : n_full) + 1;
}

/*
 * Required witness buffer size for voleith_aes_cmac_norm_gf8_build_witness:
 *   key_bytes + n_aes_calls * inv_per_call
 * where inv_per_call = VOLEITH_AES128_NORM_GF8_WITNESS_BYTES - 16 (AES-128) or
 * VOLEITH_AES256_NORM_GF8_WITNESS_BYTES - 32 (AES-256).
 */
static inline size_t
voleith_aes_cmac_norm_gf8_witness_bytes(size_t key_bytes, size_t message_bytes)
{
    size_t inv_per_call = (key_bytes == 16)
                              ? (VOLEITH_AES128_NORM_GF8_WITNESS_BYTES - 16u)
                              : (VOLEITH_AES256_NORM_GF8_WITNESS_BYTES - 32u);
    return key_bytes +
           voleith_aes_cmac_norm_gf8_n_aes_calls(message_bytes) * inv_per_call;
}

/*
 * voleith_aes_cmac_norm_gf8_build_witness - build the full witness vector.  Layout:
 *   [key_bytes key]
 *   [inv_per_call per AES call, in order: subkey AES, then each CBC block]
 * witness_out must hold voleith_aes_cmac_norm_gf8_witness_bytes bytes; tag_out, if
 * non-NULL, receives the 16-byte CMAC tag.
 *
 * Returns 0, or -1 when key or witness_out is NULL, key_bytes is not 16 or
 * 32, or message is NULL with message_bytes > 0; nothing is written then,
 * tag_out included.  (Returned nothing before 2.0.0.)
 */
int voleith_aes_cmac_norm_gf8_build_witness(
    const uint8_t *key, size_t key_bytes, const uint8_t *message,
    size_t message_bytes, uint8_t *witness_out, uint8_t tag_out[16]);

#endif /* VOLEITH_AES_CMAC_NORM_GF8_CIRCUIT_H */
